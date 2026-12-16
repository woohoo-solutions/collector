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
    if store.cut_short(manifest) or still_missing(manifest):
        return CUT_SHORT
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


def choose_run(base_dir: Path | str) -> Run | None:
    """The run that stands for the estate: what `export` ships and `--retry-failed` goes back to.

    The newest run of the whole testbed, a merge included, whether it
    reached its end or was cut short: a later run of a few devices is never
    chosen over it. Only where no run was of the whole testbed is the
    newest run of any other kind taken, and :func:`shipping_warnings` then
    says what it is.
    """
    runs = runs_under(base_dir)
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
    }]


def _read_by(run: Run, name: str) -> tuple[str, str]:
    """The run that read a device of this run, and when."""
    source, when = store.merged_read_by(run.manifest, (name,))
    if source:
        return source, when or str(run.manifest.get("created_at") or "")
    entry = (run.manifest.get("devices") or {}).get(name) or {}
    return run.snapshot_id, str(entry.get("read_at") or run.manifest.get("created_at") or "")


def _hostnames(run: Run) -> dict[str, str]:
    """`device as the run names it -> the name the device gave`, cleaned as a testbed name is."""
    from netstate.collector import CollectionError, Snapshot, learned_hostname
    from netstate.testbedgen import safe_name

    names: dict[str, str] = {}
    try:
        snapshot = Snapshot.load(run.root)
    except CollectionError:
        return names
    try:
        for shown, entry in (snapshot.devices or {}).items():
            raw = str(entry.get("testbed_name") or shown)
            try:
                hostname = learned_hostname(snapshot, shown) if entry.get("connected") else ""
            except Exception:  # noqa: BLE001 - a name is a convenience, never a reason to fail
                hostname = ""
            if hostname:
                names[raw] = safe_name(hostname)
    finally:
        snapshot.close()
    return names


def current_names(base: Run, wanted: list[str], testbed_names: set[str]) -> tuple[dict[str, str], list[str]]:
    """The names the testbed has today for devices a run names: (found, gone).

    `finalize` renames a device's block to the hostname the device gave, so
    a run made before it calls the device by its old name. ``found`` maps
    each wanted name to the block that is the same device; ``gone`` are the
    ones the testbed no longer has live (commented out, or removed).
    """
    hostnames: dict[str, str] | None = None
    found: dict[str, str] = {}
    gone: list[str] = []
    for name in wanted:
        if name in testbed_names:
            found[name] = name
            continue
        if hostnames is None:
            hostnames = _hostnames(base)
        renamed = hostnames.get(name, "")
        if renamed and renamed in testbed_names:
            found[name] = renamed
        else:
            gone.append(name)
    return found, gone


def _place(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        return
    try:
        os.link(source, target)
    except OSError:
        shutil.copy2(source, target)


def _files_of(entry: dict[str, Any]) -> list[str]:
    names = [str(entry["connect_log"])] if entry.get("connect_log") else []
    for command in entry.get("commands") or []:
        for key in ("raw_file", "state_file"):
            if command.get(key):
                names.append(str(command[key]))
    return names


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


def merge_runs(base_root: Path | str, newer_root: Path | str, base_dir: Path | str | None = None) -> Merged:
    """Write one snapshot out of a run and a later run of some of its devices.

    A device the newer run logged in to is taken from it whole. One it did
    not log in to is taken from it too, as the newest word on why, unless
    the older run had logged in: an earlier reading is never replaced by a
    failure. Every file a taken entry names is hard-linked into the new
    directory, or copied where a link cannot be made.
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
    hostnames = _hostnames(base)
    base_devices: dict[str, Any] = dict(base.manifest["devices"])
    newer_devices: dict[str, Any] = dict(newer.manifest["devices"])

    devices: dict[str, Any] = {}
    origin: dict[str, Run] = {}
    origin_name: dict[str, str] = {}
    merged = Merged(root=Path(), manifest={})
    used: set[str] = set()
    for name, entry in base_devices.items():
        # The same device under the name a finalize gave it since.
        later = name if name in newer_devices else hostnames.get(name, "")
        candidate = newer_devices.get(later) if later else None
        if candidate is not None and later not in used and (candidate.get("connected") or not entry.get("connected")):
            used.add(later)
            devices[later] = candidate
            origin[later], origin_name[later] = newer, later
            merged.replaced.append(later)
            continue
        if candidate is not None:
            used.add(later)
            merged.kept.append(name)
        devices[name] = entry
        origin[name], origin_name[name] = base, name
    for name, entry in newer_devices.items():
        if name not in used:
            devices[name] = entry
            origin[name], origin_name[name] = newer, name
            merged.replaced.append(name)

    root = _new_snapshot_root(base_dir if base_dir is not None else base.root.parent, datetime.now(UTC))
    try:
        for name, entry in devices.items():
            for relative in _files_of(entry):
                held = origin[name].root / relative
                if held.is_file():
                    _place(held, root / relative)

        taken: dict[str, list[str]] = {}
        device_sources: dict[str, str] = {}
        device_read_at: dict[str, str] = {}
        for name in devices:
            read_by, when = _read_by(origin[name], origin_name[name])
            device_sources[name], device_read_at[name] = read_by, when
            taken.setdefault(read_by, []).append(name)
        sources: list[dict[str, Any]] = []
        for run in (base, newer):
            for source in _sources_of(run, []):
                if any(source.get("snapshot_id") == seen.get("snapshot_id") for seen in sources):
                    continue
                source["devices_taken"] = sorted(taken.get(str(source.get("snapshot_id")), []))
                sources.append(source)
        sources.sort(key=lambda source: _instant(source.get("created_at")))
        starts = [source.get("created_at") for source in sources if source.get("created_at")]
        finishes = [source.get("finished_at") for source in sources]
        hashes = {source.get("commands_sha256") for source in sources}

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
        for key in ("logins_stopped",):
            manifest.pop(key, None)
            if newer.manifest.get(key):
                manifest[key] = newer.manifest[key]
        # A run cut short keeps its mark only for what no run has finished since.
        missing = [
            name for name in still_missing(base.manifest) + still_missing(newer.manifest)
            if name not in devices and hostnames.get(name, "") not in devices
        ]
        manifest.pop("interrupted", None)
        if missing:
            earlier = base.manifest.get("interrupted") or newer.manifest.get("interrupted") or {}
            manifest["interrupted"] = {
                "reason": str(earlier.get("reason") or "interrupted"),
                "not_collected": list(dict.fromkeys(missing)),
            }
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
