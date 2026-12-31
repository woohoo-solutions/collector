"""One result out of a run and the run that went back for what it missed.

`collect --retry-failed` collects again the devices a run did not finish,
into a run of its own (the engine marks it ``retry_of``). That run holds
those few devices and nothing of the estate around them, so on its own it is
not what anyone should export. :func:`merge_runs` writes a third snapshot
directory: every device of the first run, with each device the retry reached
taken from the retry instead. One `export` of it ships the whole estate.

The manifest it writes follows the contract `export` and `verify` already
read for a snapshot made of several runs: ``merged_from`` lists each run
that read a device (its id, start, finish, collector version and the hash of
its allowlist), ``device_sources`` and ``device_read_at`` say which run read
which device and when, ``collected_from`` is the earliest start. A merge of
a merge lists the runs themselves, never the merge in between. The source
runs are left exactly as they are.

This module also says which run under a base directory is the estate
(:func:`choose_run`), for `export` and for `collect --retry-failed`, and
what is wrong with shipping a given run (:func:`shipping_warnings`).
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from netstate import __version__, store
from netstate.collector import RedactingFilter

log = logging.getLogger(__name__)
# What a merge logs goes through the redaction of failure text, as every module's log does.
log.addFilter(RedactingFilter())

WHOLE = "whole"          # a finished run of the whole testbed, or a merge
CUT_SHORT = "cut-short"  # a run of the whole testbed that was stopped before its end
SUBSET = "subset"        # a retry round, or a run of `--devices`
PARTIAL = "partial"      # a targeted re-collect of a few commands


class MergeError(RuntimeError):
    """Two runs could not be made one; nothing was written."""


def read_manifest(root: Path | str) -> dict[str, Any]:
    """A run's manifest, or :class:`MergeError` saying in one line why it cannot be read."""
    path = Path(root) / "manifest.json"
    if not path.is_file():
        raise MergeError(f"{root} is not a collect run (it has no manifest.json)")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MergeError(f"{path} cannot be read as a run's manifest: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("devices"), dict):
        raise MergeError(f"{path} is not a run's manifest: it lists no devices")
    return manifest


def run_kind(manifest: dict[str, Any]) -> str:
    """Which of the four kinds of run a manifest describes."""
    if manifest.get("partial"):
        return PARTIAL
    if manifest.get("retry_of") or manifest.get("devices_not_requested"):
        return SUBSET
    if still_missing(manifest):
        return CUT_SHORT
    if store.cut_short(manifest) and (manifest.get("crawl") or {}).get("enabled"):
        return CUT_SHORT   # every listed device finished, but the crawl below them did not
    return WHOLE


def still_missing(manifest: dict[str, Any]) -> list[str]:
    """Devices a run that was cut short never finished and no later run filled in."""
    interrupted = manifest.get("interrupted")
    if not isinstance(interrupted, dict):
        return []
    devices = manifest.get("devices") or {}
    return [str(name) for name in interrupted.get("not_collected") or [] if name not in devices]


def _instant(raw: Any) -> datetime:
    try:
        parsed = datetime.fromisoformat(str(raw or "").strip())
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass
class Run:
    """One run on disk, as far as choosing between runs needs it."""

    root: Path
    manifest: dict[str, Any]

    @property
    def kind(self) -> str:
        return run_kind(self.manifest)

    @property
    def key(self) -> tuple[datetime, str]:
        return _instant(self.manifest.get("created_at")), self.root.name

    @property
    def snapshot_id(self) -> str:
        return str(self.manifest.get("snapshot_id") or self.root.name)


def runs_under(base_dir: Path | str) -> list[Run]:
    """Every readable run under a base directory, oldest first."""
    runs = []
    for directory in store.iter_snapshot_dirs(base_dir):
        try:
            runs.append(Run(directory, read_manifest(directory)))
        except MergeError:
            continue
    return sorted(runs, key=lambda run: run.key)


def connected(manifest: dict[str, Any]) -> int:
    """How many devices of a run were logged in to."""
    return sum(1 for entry in (manifest.get("devices") or {}).values() if entry.get("connected"))


def choose_run(base_dir: Path | str, testbed: Path | str | None = None) -> Run | None:
    """The run that stands for the estate: what `export` ships and `--retry-failed` goes back to.

    The newest run of the whole testbed, a merge included, whether it
    reached its end or was cut short: a later run of a few devices is never
    chosen over it. Only where no run was of the whole testbed is the
    newest run of any other kind taken, and :func:`shipping_warnings` then
    says what it is. With ``testbed``, only runs collected from that file.
    """
    runs = runs_under(base_dir)
    if testbed is not None:
        runs = [run for run in runs if same_testbed(run.manifest, testbed)]
    for kinds in ((WHOLE, CUT_SHORT), (SUBSET,), (PARTIAL,)):
        found = [run for run in runs if run.kind in kinds]
        if found:
            return found[-1]
    return None


def merged_into(run: Run, runs: list[Run]) -> bool:
    """Whether some merge among ``runs`` already holds this run."""
    for other in runs:
        for source in other.manifest.get("merged_from") or []:
            if isinstance(source, dict) and source.get("snapshot_id") == run.snapshot_id:
                return True
    return False


def shipping_warnings(run: Run, base_dir: Path | str | None = None) -> list[str]:
    """Everything wrong with shipping this run as the estate, one line each; empty for none."""
    manifest = run.manifest
    warnings: list[str] = []
    kind = run.kind
    devices = manifest.get("devices") or {}
    if kind == PARTIAL:
        warnings.append(
            f"{run.snapshot_id} is a re-collect of {len(manifest.get('requested_commands') or [])} "
            f"command(s) only, not a collection of the estate"
        )
    elif kind == SUBSET:
        left = manifest.get("devices_not_requested") or []
        if manifest.get("retry_of"):
            warnings.append(
                f"{run.snapshot_id} is a retry of {manifest['retry_of']} and holds only the "
                f"{len(devices)} device(s) that were tried again, not the estate"
            )
        else:
            warnings.append(
                f"{run.snapshot_id} holds {len(devices)} device(s) only: {len(left)} device(s) of the "
                f"testbed were left out with --devices"
            )
    elif kind == CUT_SHORT:
        missing = still_missing(manifest)
        warnings.append(
            f"{run.snapshot_id} was interrupted: {len(missing)} device(s) were never collected"
            + (f" ({', '.join(missing[:8])}{' ...' if len(missing) > 8 else ''})" if missing else "")
        )
    if base_dir is not None:
        runs = runs_under(base_dir)
        later = [
            other for other in runs
            if other.key > run.key and other.root != run.root and other.kind != PARTIAL
            and not merged_into(other, runs)
        ]
        better = [
            other for other in runs
            if other.key < run.key and other.kind == WHOLE and connected(other.manifest) > connected(manifest)
            and same_testbed(other.manifest, str(manifest.get("testbed") or ""))
        ]
        if better:
            best = max(better, key=lambda other: (connected(other.manifest), other.key))
            warnings.append(
                f"an earlier run of this testbed reached more devices: {best.snapshot_id} logged in to "
                f"{connected(best.manifest)}, this one to {connected(manifest)}. To ship that one: "
                f"--snapshot {best.root}"
            )
        if later:
            warnings.append(
                f"{len(later)} later run(s) are not in this archive: "
                + ", ".join(f"{other.snapshot_id} ({len(other.manifest.get('devices') or {})} device(s))"
                            for other in later[:5])
                + (" ..." if len(later) > 5 else "")
            )
    return warnings


def _sources_of(run: Run, taken: list[str]) -> list[dict[str, Any]]:
    """The runs behind one source: itself, or, for a merge, the runs it was made of."""
    earlier = run.manifest.get("merged_from")
    if isinstance(earlier, list) and earlier:
        return [dict(source) for source in earlier if isinstance(source, dict)]
    version = run.manifest.get("netstate_version")
    return [{
        "snapshot_id": run.snapshot_id,
        "created_at": run.manifest.get("created_at"),
        "finished_at": run.manifest.get("finished_at"),
        "utc_offset_minutes": run.manifest.get("utc_offset_minutes", 0),
        "root": str(run.root),
        "devices_taken": list(taken),
        "collector_versions": [str(version)] if version else [],
        "commands_sha256": run.manifest.get("commands_sha256"),
        # The settings the run read its devices under, so a merge of runs
        # made under different ones says which device was read how.
        **{key: run.manifest[key] for key in RUN_SETTINGS if key in run.manifest},
    }]


# The run-level settings that apply to every device a run read. A merge keeps
# the earlier run's at the top level, as 0.5.0 did, names under
# `settings_differ` each one the runs behind it disagree on, and records each
# run's own in `merged_from`.
RUN_SETTINGS = ("double_enable", "connection_policy", "mode", "connect_timeout")


def _read_by(run: Run, name: str) -> tuple[str, str]:
    """The run that read a device of this run, and when."""
    source, when = store.merged_read_by(run.manifest, (name,))
    if source:
        return source, when or str(run.manifest.get("created_at") or "")
    entry = (run.manifest.get("devices") or {}).get(name) or {}
    return run.snapshot_id, str(entry.get("read_at") or run.manifest.get("created_at") or "")


# The comment `finalize` leaves under a block it renamed, the one record of
# what the block was called before.
# The name may stand in quotes, as `finalize` writes one YAML would read as a
# number (`"2960":`); the name is what is between them.
_BLOCK_LINE = re.compile(r"""^  (?P<quote>["']?)(?P<name>[^\s#:"'][^\s:"']*)(?P=quote):(?:\s|$)""")
_WAS_LINE = re.compile(r"^\s+#\s*was (?P<old>\S+) before the device gave its own hostname\s*$")


def renames_in(testbed_text: str) -> dict[str, str]:
    """`the name a block had -> the name it has now`, for the blocks `finalize` renamed.

    Read from the testbed itself: under the name of a block it renamed,
    `finalize` writes `# was <old> before the device gave its own hostname`.
    That line is the proof that a device a run called by its old name is the
    block that now carries the new one; a hostname alone proves nothing,
    since two devices may give the same one. A name that is still (or
    again) the name of a live block is not a rename.
    """
    renamed: dict[str, str] = {}
    live: set[str] = set()
    current = ""
    for line in testbed_text.splitlines():
        block = _BLOCK_LINE.match(line)
        if block:
            current = block["name"]
            live.add(current)
            continue
        if line and not line.startswith(" "):
            current = ""    # another top-level section
            continue
        was = _WAS_LINE.match(line)
        if was and current:
            renamed[was["old"]] = current
    return {old: new for old, new in renamed.items() if old not in live}


def current_names(wanted: list[str], testbed_names: set[str], testbed_text: str = "") -> tuple[dict[str, str], list[str]]:
    """The names the testbed has today for devices a run names: (found, gone).

    ``found`` maps each wanted name to the live block that is provably the
    same device: the block of that name, or the one :func:`renames_in`
    says was renamed from it. ``gone`` are the ones the testbed no longer
    has live (commented out, or removed).
    """
    renamed = renames_in(testbed_text) if testbed_text else {}
    found: dict[str, str] = {}
    gone: list[str] = []
    for name in wanted:
        now = name
        for _step in range(8):     # a block renamed more than once
            if now in testbed_names or now not in renamed:
                break
            now = renamed[now]
        if now in testbed_names and now not in found.values():
            found[name] = now
        else:
            gone.append(name)
    return found, gone


def same_testbed(manifest: dict[str, Any], testbed: Path | str) -> bool:
    """Whether a run was collected from this testbed file, as far as its manifest can say."""
    recorded = str(manifest.get("testbed") or "")
    if not recorded:
        return True
    try:
        if Path(recorded).resolve() == Path(testbed).resolve():
            return True
    except OSError:
        pass
    # A relative path was recorded against the directory collect ran in then.
    return not Path(recorded).is_absolute() and Path(recorded).name == Path(testbed).name


def _place(source: Path, target: Path, replace: bool = False) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if not replace:
            return
        target.unlink()
    try:
        os.link(source, target)
    except OSError:
        shutil.copy2(source, target)


ANSWERED = frozenset({"parsed", "empty", "unparsed", "raw"})
_NO_VERDICT = ("not-attempted", "interrupted")


def _command_files(command: dict[str, Any]) -> list[str]:
    return [str(command[key]) for key in ("raw_file", "state_file") if command.get(key)]


def _answered(command: dict[str, Any]) -> bool:
    return str(command.get("status") or "") in ANSWERED


def _no_verdict(entry: dict[str, Any]) -> bool:
    """A device no login was tried on: the run says nothing about why it cannot be reached."""
    return str(entry.get("failure_kind") or "") == "not-attempted" or \
        str(entry.get("failure_cause") or "") in _NO_VERDICT


def _join_logs(target: Path, runs: list[Run]) -> None:
    """One `collect.log` for the merged run: each source's own log, in order, under its run's name."""
    with target.open("w", encoding="utf-8") as joined:
        for run in runs:
            path = run.root / "collect.log"
            if not path.is_file():
                continue
            if not run.manifest.get("merged_from"):
                joined.write(f"==== collect.log of run {run.snapshot_id} ====\n")
            with path.open(encoding="utf-8", errors="replace") as handle:
                shutil.copyfileobj(handle, joined)


@dataclass
class Merged:
    """What :func:`merge_runs` wrote."""

    root: Path
    manifest: dict[str, Any]
    # Devices whose entry now comes from the newer run, and the ones the newer
    # run tried and whose earlier, better reading was kept.
    replaced: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    # Per device taken from the newer run, the commands whose earlier answer
    # was kept because the newer run did not get one.
    commands_kept: dict[str, list[str]] = field(default_factory=dict)


def merge_runs(
    base_root: Path | str, newer_root: Path | str, base_dir: Path | str | None = None,
    same_device: dict[str, str] | None = None, testbed_names: dict[str, str] | None = None,
    testbed_devices: set[str] | None = None,
) -> Merged:
    """Write one snapshot out of a run and a later run of some of its devices.

    Every device of the earlier run is in the result. A device both runs
    hold (under one name, or under the two names ``same_device`` maps:
    earlier name to newer name, which the caller has proved) is merged:

    * the newer run did not log in: the earlier entry stands if it had
      logged in, or if the newer run never tried (logins stopped, an
      interrupt) and the earlier one says why the device cannot be reached;
      otherwise the newer failure is the newest word;
    * the newer run logged in and the earlier had not: the newer entry;
    * both logged in: the newer entry, with every command the newer run got
      no answer to taken from the earlier run where that one has an answer.
      A good reading is never replaced by a worse one, command by command.

    No name is ever guessed to be another: two devices that give the same
    hostname stay two devices. Every file a taken command names is
    hard-linked into the new directory, or copied where a link cannot be
    made. ``features`` is what every device in the result was asked for.

    ``testbed_names`` maps a name the result holds a device under to the
    name the testbed gives it today, where they differ. A device in the
    testbed that no run behind the result was asked for (added after the
    whole run) is written as `devices_never_collected`, with
    `requested_aliases` for the names that are one device: 0.5.0 dropped
    it, and the merged run then said every device was collected.
    """
    from netstate.collector import (
        _new_snapshot_root,
        _write_json,
        record_snapshot,
        summarise_devices,
    )

    base = Run(Path(base_root).resolve(), read_manifest(base_root))
    newer = Run(Path(newer_root).resolve(), read_manifest(newer_root))
    if PARTIAL in (base.kind, newer.kind):
        raise MergeError("a re-collect of a few commands is not merged: it holds no device whole")
    base_devices: dict[str, Any] = dict(base.manifest["devices"])
    newer_devices: dict[str, Any] = dict(newer.manifest["devices"])
    # Earlier name -> newer name, only where the newer run holds that name
    # and the earlier run does not hold it as another device.
    alias = {
        old: new for old, new in (same_device or {}).items()
        if old != new and old in base_devices and new in newer_devices and new not in base_devices
    }

    devices: dict[str, Any] = {}
    # Per device: where each of its files is taken from, as (run, relative path).
    files: dict[str, list[tuple[Run, str, bool]]] = {}
    origin: dict[str, tuple[Run, str]] = {}
    merged = Merged(root=Path(), manifest={})
    used: set[str] = set()

    def whole(run: Run, entry: dict[str, Any]) -> list[tuple[Run, str, bool]]:
        found = [(run, str(entry["connect_log"]), False)] if entry.get("connect_log") else []
        for command in entry.get("commands") or []:
            found += [(run, relative, False) for relative in _command_files(command)]
        return found

    for name, earlier in base_devices.items():
        later_name = name if name in newer_devices else alias.get(name, "")
        later = newer_devices.get(later_name) if later_name and later_name not in used else None
        if later is None:
            devices[name], files[name], origin[name] = earlier, whole(base, earlier), (base, name)
            continue
        used.add(later_name)
        if not later.get("connected"):
            keep_earlier = bool(earlier.get("connected")) or (_no_verdict(later) and not _no_verdict(earlier))
            if keep_earlier:
                devices[name], files[name], origin[name] = earlier, whole(base, earlier), (base, name)
                merged.kept.append(name)
            else:
                devices[later_name], files[later_name] = later, whole(newer, later)
                origin[later_name] = (newer, later_name)
                merged.replaced.append(later_name)
            continue
        if not earlier.get("connected"):
            devices[later_name], files[later_name] = later, whole(newer, later)
            origin[later_name] = (newer, later_name)
            merged.replaced.append(later_name)
            continue
        # Both logged in: command by command, an answer is never lost.
        before = {str(command.get("command")): command for command in earlier.get("commands") or []}
        commands: list[dict[str, Any]] = []
        taken = [(newer, str(later["connect_log"]), False)] if later.get("connect_log") else []
        kept: list[str] = []
        seen: set[str] = set()
        for command in later.get("commands") or []:
            key = str(command.get("command"))
            seen.add(key)
            old = before.get(key)
            if not _answered(command) and old is not None and _answered(old):
                commands.append(old)
                taken += [(base, relative, True) for relative in _command_files(old)]
                kept.append(key)
            else:
                commands.append(command)
                taken += [(newer, relative, False) for relative in _command_files(command)]
        for key, old in before.items():
            if key not in seen and _answered(old):
                # Asked for by the earlier run only (other feature groups).
                commands.append(old)
                taken += [(base, relative, True) for relative in _command_files(old)]
                kept.append(key)
        devices[later_name] = {**later, "commands": commands}
        files[later_name], origin[later_name] = taken, (newer, later_name)
        merged.replaced.append(later_name)
        if kept:
            merged.commands_kept[later_name] = kept
    for name, later in newer_devices.items():
        if name not in used:
            devices[name], files[name], origin[name] = later, whole(newer, later), (newer, name)
            merged.replaced.append(name)
    if len(devices) < len(base_devices):
        raise MergeError(
            f"the merge would hold {len(devices)} device(s), fewer than the {len(base_devices)} of "
            f"{base.snapshot_id}; nothing was written"
        )

    root = _new_snapshot_root(base_dir if base_dir is not None else base.root.parent, datetime.now(UTC))
    try:
        for name in devices:
            for run, relative, replace in files[name]:
                held = run.root / relative
                if held.is_file():
                    _place(held, root / relative, replace)

        taken_by: dict[str, list[str]] = {}
        device_sources: dict[str, str] = {}
        device_read_at: dict[str, str] = {}
        for name in devices:
            read_by, when = _read_by(*origin[name])
            device_sources[name], device_read_at[name] = read_by, when
            taken_by.setdefault(read_by, []).append(name)
        sources: list[dict[str, Any]] = []
        for run in (base, newer):
            for source in _sources_of(run, []):
                if any(source.get("snapshot_id") == seen_source.get("snapshot_id") for seen_source in sources):
                    continue
                source["devices_taken"] = sorted(taken_by.get(str(source.get("snapshot_id")), []))
                sources.append(source)
        sources.sort(key=lambda source: _instant(source.get("created_at")))
        starts = [source.get("created_at") for source in sources if source.get("created_at")]
        finishes = [source.get("finished_at") for source in sources]
        hashes = {source.get("commands_sha256") for source in sources}

        # What every device in the result was asked for. A run that never
        # recorded its feature groups collected them all.
        asked_by = [run.manifest.get("features") for run in (base, newer)]
        offered = list(dict.fromkeys(
            str(key) for run in (base, newer)
            for key in [*(run.manifest.get("features") or []), *(run.manifest.get("features_skipped") or [])]
        ))
        common = [key for key in offered if all(asked is None or key in asked for asked in asked_by)]
        device_features = {
            name: list(origin[name][0].manifest.get("features") or [])
            for name in devices
            if isinstance(origin[name][0].manifest.get("features"), list)
            and list(origin[name][0].manifest["features"]) != common
        }

        manifest = dict(base.manifest)
        manifest.update(
            netstate_version=__version__,
            snapshot_id=root.name,
            created_at=max(starts, key=_instant) if starts else base.manifest.get("created_at"),
            collected_from=min(starts, key=_instant) if starts else base.manifest.get("created_at"),
            collected_to=max(starts, key=_instant) if starts else base.manifest.get("created_at"),
            finished_at=max(finishes, key=_instant) if all(finishes) else None,
            commands_sha256=next(iter(hashes)) if len(hashes) == 1 and None not in hashes else None,
            merged_from=sources,
            merged_by={"tool": "netstate", "version": __version__},
            device_sources=device_sources,
            device_read_at=device_read_at,
            retry_of="",
            requested_devices=list(devices),
            devices_not_requested=[
                name for name in base.manifest.get("devices_not_requested") or []
                if name not in devices
            ],
            devices=devices,
            summary=summarise_devices(devices),
        )
        if all(asked is not None for asked in asked_by):
            manifest["features"] = common
            manifest["features_skipped"] = [key for key in offered if key not in common]
        for key, value in (("device_features", device_features), ("commands_kept", {
            name: {"from": _read_by(base, _earlier_name(name, alias))[0], "commands": kept}
            for name, kept in merged.commands_kept.items()
        })):
            manifest.pop(key, None)
            if value:
                manifest[key] = value
        differ = [
            key for key in RUN_SETTINGS
            if len({json.dumps(source.get(key), sort_keys=True) for source in sources if key in source}) > 1
        ]
        manifest.pop("settings_differ", None)
        if differ:
            manifest["settings_differ"] = differ
        if not same_testbed(newer.manifest, str(base.manifest.get("testbed") or "")):
            manifest["testbed"] = newer.manifest.get("testbed")
        # The testbed's devices that no run behind this result collected or
        # deliberately left out: what the retry was not asked for, less what
        # the result holds under any of its names, what a run cut short
        # already names, and what the earlier run's own --devices left out.
        held_names = set(devices) | set(alias.values())
        aliases = {
            now: name for name, now in (testbed_names or {}).items() if name in devices and now != name
        }
        aliases.update({new: old for old, new in alias.items()})
        deselected = {str(name) for name in base.manifest.get("devices_not_requested") or []}
        cut_short = set(still_missing(base.manifest)) | set(still_missing(newer.manifest))
        never = [
            str(name) for name in dict.fromkeys([
                *(base.manifest.get("devices_never_collected") or []),
                *(newer.manifest.get("devices_never_collected") or []),
                *(newer.manifest.get("devices_not_requested") or []),
            ])
            if str(name) not in held_names and str(name) not in aliases and str(name) not in deselected
            and str(name) not in cut_short
            # One taken out of the testbed since is no longer the estate's.
            and (testbed_devices is None or str(name) in testbed_devices)
        ]
        manifest.pop("devices_never_collected", None)
        manifest.pop("requested_aliases", None)
        if never:
            manifest["devices_never_collected"] = never
        if aliases:
            manifest["requested_aliases"] = aliases
        manifest.pop("logins_stopped", None)
        if newer.manifest.get("logins_stopped"):
            manifest["logins_stopped"] = newer.manifest["logins_stopped"]
        # A run cut short keeps its mark only for what no run has finished since.
        missing = [
            name for name in still_missing(base.manifest) + still_missing(newer.manifest)
            if name not in devices and alias.get(name, "") not in devices
        ]
        manifest.pop("interrupted", None)
        if missing:
            earlier_mark = base.manifest.get("interrupted") or newer.manifest.get("interrupted") or {}
            abandoned = [name for name in (newer.manifest.get("interrupted") or {}).get("in_session") or []
                         if name in missing]
            manifest["interrupted"] = {
                "reason": str(earlier_mark.get("reason") or "interrupted"),
                "not_collected": list(dict.fromkeys(missing)),
            }
            if abandoned:
                manifest["interrupted"]["in_session"] = abandoned
        _write_json(root / "manifest.json", manifest)
        _join_logs(root / "collect.log", [base, newer])
    except BaseException:
        shutil.rmtree(root, ignore_errors=True)
        raise
    try:
        record_snapshot(manifest, root, store.default_path(root.parent))
    except Exception:  # noqa: BLE001 - the merged run is on disk; the estate database is a convenience
        log.warning("the merged run %s could not be stored in the estate database", root.name, exc_info=True)
    log.info(
        "merged %s and %s into %s: %d device(s), %d taken from the newer run",
        base.snapshot_id, newer.snapshot_id, root.name, len(devices), len(merged.replaced),
    )
    merged.root, merged.manifest = root, manifest
    return merged


def _earlier_name(name: str, alias: dict[str, str]) -> str:
    """The name the earlier run called a device the newer run calls ``name``."""
    return next((old for old, new in alias.items() if new == name), name)
