"""`support-bundle`: one archive of what a failed run left behind, for whoever is asked for help.

It holds the run's own log, the manifest, ``failures.txt``, the versions
involved, and for each device that failed the dialog of its login: the whole
dialog of a device that was never logged in to, and of one that was logged
in to only the part before the first show command was sent. What a device
answered to a show command is not packed: no ``raw/``, no ``state/``, no
session past the login, no testbed. (The log and the manifest quote a device
only inside a failure message, redacted.)
It is written to a file and sent nowhere; whether and how it leaves the
machine is the operator's decision, and the command prints every file in it
so that decision can be made by reading.

Every text in it was redacted when the run wrote it. Each is redacted again
here, with the same functions, before it is packed: the logs line by line as
a login dialog is (:func:`netstate.collector.redact_transcript`), and
everything for the values of the ``DISCONET_*`` password variables set in
this environment.
"""

from __future__ import annotations

import io
import json
import os
import platform
import re
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from netstate import __version__, credentials, runreport

BUNDLE_SUFFIX = ".support.tar.gz"
ERROR_LOG_PREFIX = "disconet-collector-error-"
# No log is packed whole past this: the end of it is what says how a run ended.
LOG_LIMIT = 20 << 20


class BundleError(RuntimeError):
    """The bundle could not be written; nothing was."""


@dataclass
class Bundle:
    path: Path
    size: int
    # (name in the archive, bytes), in archive order.
    members: list[tuple[str, int]] = field(default_factory=list)
    # What the run should have had and the bundle could not include.
    missing: list[str] = field(default_factory=list)


def _environment_secrets() -> list[str]:
    """The values of the Collector's password variables set in this process."""
    return [
        value for name, value in os.environ.items()
        if name.startswith("DISCONET_") and credentials.is_secret(name) and value
    ]


def redact_log(text: str, secrets: list[str] | None = None) -> str:
    """A log or login dialog, redacted as the run redacts one."""
    from netstate.collector import redact_transcript, without_testbed_options

    # A run made by a release before 0.5.0's last fix wrote unicon's spawn
    # line whole, the testbed's own ssh options in it, into collect.log and
    # each transcript: cut here too, whatever wrote the file.
    return without_testbed_options(redact_transcript(text, _environment_secrets() if secrets is None else secrets))


def redact_values(text: str, secrets: list[str] | None = None) -> str:
    """A structured file: only known credential values are replaced, so it stays what it was."""
    from netstate.collector import _without_known_secrets

    return _without_known_secrets(text, _environment_secrets() if secrets is None else secrets)


def version_text(manifest: dict[str, Any]) -> str:
    lines = [
        f"disconet-collector {__version__}",
        f"python {sys.version.split()[0]} ({sys.executable})",
        f"platform {platform.platform()}",
        f"run collected by netstate {manifest.get('netstate_version') or '?'}",
    ]
    for name, version in sorted((manifest.get("pyats_versions") or {}).items()):
        lines.append(f"{name} {version or 'not installed'}")
    summary = manifest.get("summary") or {}
    lines.append(
        f"run {manifest.get('snapshot_id') or '?'}: {summary.get('devices_connected', '?')} of "
        f"{summary.get('devices_total', '?')} device(s) logged in to"
    )
    return "\n".join(lines) + "\n"


# unicon's line for a command it is about to send. The session setup
# (`terminal length 0`, `terminal width 0`) belongs to the login; the first
# other command is where the collection, and so the device's output, begins.
_EXECUTING = re.compile(r"executing command '(?P<command>[^']*)'")
LOGIN_ONLY_NOTE = "[the rest of this session is what the device answered to show commands; it is not packed]"


def login_part(transcript: str) -> str | None:
    """A session transcript up to the first command of the collection; None where that point cannot be told."""
    kept: list[str] = []
    for line in transcript.splitlines():
        sent = _EXECUTING.search(line)
        if sent and not sent["command"].strip().lower().startswith(("terminal ", "set cli ", "screen-length")):
            return "\n".join([*kept, LOGIN_ONLY_NOTE]) + "\n"
        kept.append(line)
    return None


def _inside(root: Path, path: Path) -> bool:
    """A regular file of the run itself: not a link, and nowhere outside the run's directory."""
    try:
        return not path.is_symlink() and path.is_file() and path.resolve().is_relative_to(root)
    except OSError:
        return False


def _head(path: Path, limit: int = 2 << 20) -> str:
    """The start of a session transcript: the login is there."""
    with path.open("rb") as handle:
        return handle.read(limit).decode("utf-8", errors="replace")


def _tail(path: Path) -> str:
    with path.open("rb") as handle:
        size = path.stat().st_size
        if size > LOG_LIMIT:
            handle.seek(size - LOG_LIMIT)
        return handle.read().decode("utf-8", errors="replace")


def build_bundle(
    snapshot: Path | str, output: Path | str | None = None, error_logs: Path | str | None = None,
) -> Bundle:
    """Pack the support bundle of one run. ``error_logs`` is where internal-error reports are looked for."""
    root = Path(snapshot).resolve()
    manifest_path = root / "manifest.json"
    manifest: dict[str, Any] = {}
    missing: list[str] = []
    if manifest_path.exists() and not _inside(root, manifest_path):
        missing.append("manifest.json (it is a link, or leads outside the run; not packed)")
    elif manifest_path.is_file():
        try:
            loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            missing.append("manifest.json (unreadable)")
    elif not _inside(root, root / "collect.log"):
        raise BundleError(f"{snapshot} is not a collect run: it has neither a manifest.json nor a collect.log")
    else:
        missing.append("manifest.json (the run stopped before it was written)")

    secrets = _environment_secrets()
    name = f"{root.name}"
    top = f"support-{name}"
    texts: list[tuple[str, str]] = [("version.txt", version_text(manifest))]
    if manifest:
        # As an export carries it: without the testbed's own ssh options and
        # with a proxy command's password replaced (export.manifest_to_send).
        from netstate import export

        sendable = export.manifest_bytes_to_send(manifest_path.read_bytes(), manifest).decode("utf-8")
        texts.append(("manifest.json", redact_values(sendable, secrets)))
        texts.append((runreport.FAILURES_NAME, redact_log(runreport.failures_text(manifest, root), secrets)))
    log_path = root / "collect.log"
    if _inside(root, log_path):
        texts.append(("collect.log", redact_log(_tail(log_path), secrets)))
    elif log_path.exists() or log_path.is_symlink():
        missing.append("collect.log (it is a link, or leads outside the run; not packed)")
    else:
        missing.append("collect.log")
    for device, entry in sorted((manifest.get("devices") or {}).items()):
        relative = str(entry.get("connect_log") or "")
        if runreport.device_code(entry):
            # An HA pair's route processors: each one's login, cut as the
            # transcript's is (a failed pair's dialog is only there).
            folder = (root / relative).parent if relative else root / str(device)
            for member in sorted(folder.glob("connect_[abcd].log")) if folder.is_dir() else []:
                if not _inside(root, member):
                    continue
                text = redact_log(_head(member) if entry.get("connected") else _tail(member), secrets)
                cut = login_part(text)
                if cut is None and entry.get("connected"):
                    missing.append(f"{member.relative_to(root)} ({device} logged in, and where its login "
                                   f"ends cannot be told; not packed)")
                    continue
                texts.append((str(member.relative_to(root)), cut or text))
        if not relative or not runreport.device_code(entry):
            continue
        path = root / relative
        if not _inside(root, path):
            missing.append(f"{relative} ({device}'s login dialog)")
            continue
        dialog = redact_log(_head(path) if entry.get("connected") else _tail(path), secrets)
        if entry.get("connected"):
            # It logged in: past the login the transcript is the device's
            # answers, running configuration included. Only the login goes.
            login = login_part(dialog)
            if login is None:
                missing.append(f"{relative} ({device} logged in, and where its login ends cannot be told; "
                               f"not packed)")
                continue
            dialog = login
        else:
            # Not logged in, as the manifest has it, and yet a command may
            # have been answered: `show version` before a second `enable`
            # that then timed out. Cut there too (0.5.0 packed it whole).
            dialog = login_part(dialog) or dialog
        texts.append((relative, dialog))
    where = Path(error_logs) if error_logs is not None else Path.cwd()
    try:
        reports = sorted(where.glob(f"{ERROR_LOG_PREFIX}*.log"))[-5:]
    except OSError:
        reports = []
    for report in reports:
        if report.is_file():
            texts.append((f"errors/{report.name}", redact_log(_tail(report), secrets)))

    destination = Path(output) if output else root.parent / f"{name}{BUNDLE_SUFFIX}"
    if destination.is_dir():
        destination = destination / f"{name}{BUNDLE_SUFFIX}"
    if destination.resolve().is_relative_to(root):
        raise BundleError(f"{destination} is inside the run it packs; write the bundle somewhere else")
    if not destination.parent.is_dir():
        raise BundleError(f"{destination.parent} is not a directory to write the bundle into")
    members: list[tuple[str, int]] = []
    stamp = int(time.time())
    try:
        with tarfile.open(destination, "w:gz") as archive:
            for relative, text in texts:
                data = text.encode("utf-8")
                info = tarfile.TarInfo(f"{top}/{relative}")
                info.size, info.mtime, info.mode = len(data), stamp, 0o600
                archive.addfile(info, io.BytesIO(data))
                members.append((relative, len(data)))
    except OSError as exc:
        destination.unlink(missing_ok=True)
        raise BundleError(f"could not write {destination}: {exc}") from exc
    return Bundle(path=destination, size=destination.stat().st_size, members=members, missing=missing)
