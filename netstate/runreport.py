"""What a collect run says to the person who started it.

Three things, all plain text and all read from the manifest, so that a run
made of other runs (`collect --retry-failed`) is reported by the same code as
one that came off devices:

* one line per device as it finishes (:class:`Progress`, driven by the
  engine's ``notify``);
* the end-of-run table and the failures grouped by cause, each cause with a
  short code, one line on what to do and a device list ready to paste into
  ``--devices`` (:func:`summary_lines`);
* ``failures.txt`` in the snapshot, with every message in full
  (:func:`failures_text`).

A cause is read from what the engine recorded (`failure_kind`, the error
text); nothing here logs in, and nothing here is stored in the manifest.
"""

from __future__ import annotations

import functools
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FAILURES_NAME = "failures.txt"
# Above this many devices the table lists only the devices that need a look.
TABLE_LIMIT = 40
ANSWERED = ("parsed", "empty", "unparsed", "raw")

AUTH = "auth"
NOT_ATTEMPTED = "not-attempted"
NO_ANSWER = "no-answer"
HOST_KEY = "host-key"
HOST_KEY_UNPINNED = "host-key-unpinned"
HOST_KEY_JUMP = "host-key-jump"
HOST_KEY_CHANGED = "host-key-changed"
NEGOTIATION = "negotiation"
OS_MISMATCH = "os-mismatch"
TIMEOUT = "timeout"
CLOSED = "closed"
ENABLE = "enable"
JUMP_HOST = "jump-host"
NO_CREDENTIAL = "no-credential"
LINE_PASSWORD = "line-password"
TELNET_OFF = "telnet-off"
NO_CLIENT = "no-client"
TESTBED = "testbed"
INTERRUPTED = "interrupted"
NEVER_COLLECTED = "never-collected"
INTERNAL = "internal"
OTHER = "other"
COMMAND_TIMEOUT = "command-timeout"
SESSION_LOST = "session-lost"
COMMAND_FAILED = "command-failed"

# Each cause: what it is, in a few words, and the one thing to do about it.
REASONS: dict[str, tuple[str, str]] = {
    AUTH: (
        "the device refused the username or password",
        "Check DISCONET_USERNAME and DISCONET_PASSWORD (or the credential these devices name in "
        "the testbed), then retry.",
    ),
    NOT_ATTEMPTED: (
        "no login was tried, to spare the account",
        "Logins with this credential were stopped after it was refused elsewhere. Fix that "
        "cause first, then retry; these devices were never touched.",
    ),
    NO_ANSWER: (
        "nothing answered on TCP/22 or TCP/23",
        "Check the address in the testbed, that the device is up, and routing, ACLs and "
        "firewalls between this machine and it, then retry.",
    ),
    HOST_KEY_CHANGED: (
        "the SSH host key differs from the one pinned",
        "If the device was replaced or its key regenerated, remove its line from known_hosts "
        "beside the testbed (ssh-keygen -R <address> -f known_hosts), then retry. Otherwise "
        "find out what answered on that address.",
    ),
    HOST_KEY: (
        "the SSH host key is not pinned, and --strict-host-keys asks before pinning one",
        "Run collect at a terminal and answer the question for each key, or run without "
        "--strict-host-keys to accept new keys on first use. Then retry.",
    ),
    HOST_KEY_UNPINNED: (
        "the SSH host key could not be pinned on first use",
        "Retry. If it repeats, each device's message in failures.txt says how to read its key "
        "and add it to known_hosts beside the testbed by hand.",
    ),
    HOST_KEY_JUMP: (
        "the jump host's own ssh client did not accept the device's host key",
        "That is the jump host's known_hosts, not this machine's: on the jump host, read each "
        "device's key and add it there (failures.txt has the commands), then retry.",
    ),
    NEGOTIATION: (
        "SSH could not be negotiated with the device",
        "The device offers only SSH algorithms that could not be used. Run without "
        "--no-legacy-ssh and --no-telnet; if it still fails, send a support bundle.",
    ),
    OS_MISMATCH: (
        "the testbed's os: is wrong for the device",
        "The device runs another operating system than its os: line says. The Collector "
        "corrects the testbed after the run (finalize); retry.",
    ),
    TIMEOUT: (
        "the login did not finish in time",
        "Slow devices and slow AAA need longer: retry with --connect-timeout 180.",
    ),
    CLOSED: (
        "the device closed the connection before a prompt",
        "Usually every VTY line was in use, or a connection limit was reached. Retry later, "
        "or with --workers 1.",
    ),
    ENABLE: (
        "logged in, but privileged mode was not reached",
        "Check DISCONET_ENABLE_PASSWORD; for devices that ask for enable twice, add "
        "--double-enable. Then retry.",
    ),
    JUMP_HOST: (
        "the login ended at the jump host, or the device behind it never answered",
        "Check the jump host's own login (DISCONET_JUMP_USERNAME, DISCONET_JUMP_PASSWORD or "
        "its block in the testbed), then routing and ACLs from it to these devices. Then retry.",
    ),
    NO_CREDENTIAL: (
        "the testbed gives no username for the device",
        "Set the DISCONET_USERNAME variable the device's block refers to (the message in "
        "failures.txt names it), then retry.",
    ),
    LINE_PASSWORD: (
        "the device has a line password and no username, and it answered on SSH",
        "SSH needs a username. Write `protocol: telnet` in the block of each of these devices "
        "(a line password is a telnet login), or give its credential a username. Then retry.",
    ),
    TELNET_OFF: (
        "the testbed reaches the device over telnet, and --no-telnet rules that out",
        "Nothing was sent. If the device has SSH, write `protocol: ssh` in its block and retry; "
        "if it has none, it can only be collected by a run without --no-telnet.",
    ),
    NO_CLIENT: (
        "no ssh or telnet program on this machine",
        "Install the client the message in failures.txt names on this machine, then retry.",
    ),
    TESTBED: (
        "the device's block in the testbed cannot be used",
        "Correct the block (failures.txt says what is wrong with it), then retry.",
    ),
    NEVER_COLLECTED: (
        "in the testbed, never collected by any run",
        "Retry; only the devices that were not collected are collected, and merged in.",
    ),
    INTERRUPTED: (
        "the run was stopped before this device",
        "Retry; only the devices that were not finished are collected.",
    ),
    INTERNAL: (
        "the Collector failed on the device",
        "An internal error. Run `disconet-collector support-bundle` and send the archive it "
        "writes to your contact.",
    ),
    OTHER: (
        "the connect failed",
        "Read the device's message in failures.txt; if it does not say what to do, run "
        "`disconet-collector support-bundle` and send the archive it writes.",
    ),
    COMMAND_TIMEOUT: (
        "logged in, but some commands timed out",
        "Retry; if the same commands time out again, raise --command-timeout.",
    ),
    SESSION_LOST: (
        "logged in, but the session was lost before every command was sent",
        "Retry; the device is collected again from the start.",
    ),
    COMMAND_FAILED: (
        "logged in, but some commands failed",
        "Retry; failures.txt lists each command and what the device answered.",
    ),
}

# What each OS calls its whole configuration (`raw_only` in commands.yaml).
CONFIGURATION_COMMANDS = ("show running-config", "show configuration")

# The order the groups are printed in: what stops most devices first.
ORDER = (
    AUTH, NOT_ATTEMPTED, NO_CREDENTIAL, LINE_PASSWORD, NO_ANSWER, TIMEOUT, CLOSED, NEGOTIATION, HOST_KEY,
    HOST_KEY_UNPINNED, HOST_KEY_JUMP, HOST_KEY_CHANGED, OS_MISMATCH, ENABLE, JUMP_HOST, TELNET_OFF, NO_CLIENT, TESTBED, NEVER_COLLECTED, INTERRUPTED, INTERNAL, OTHER,
    SESSION_LOST, COMMAND_TIMEOUT, COMMAND_FAILED,
)

_AUTH_WORDS = (
    "permission denied, please try again", "permission denied (", "authentication failed",
    "authentication failure", "login invalid", "login incorrect", "bad password", "bad secrets",
    "access denied", "credentialsexhausted", "too many authentication failures",
    "refused the login", "refused the password", "password was refused",
)
_NEGOTIATION_WORDS = (
    "unable to negotiate", "no matching key exchange", "no matching host key", "no matching cipher",
    "no matching mac", "no hostkey alg", "share no algorithm", "invalid key length", "under 1024 bits",
    "dh gex group out of range", "protocol major versions differ", "legacy ssh", "legacy algorithms",
)
_NO_ANSWER_WORDS = (
    "connection refused", "no route to host", "network is unreachable", "host is unreachable",
    "name or service not known", "could not resolve hostname", "connection timed out",
)
_CLOSED_WORDS = (
    "connection closed", "connection reset", "kex_exchange_identification", "closed by remote host",
    "closed by foreign host", "broken pipe",
)


def _is_probe(command: dict[str, Any]) -> bool:
    return str(command.get("command", "")).startswith("ping ")


def reason_code(entry: dict[str, Any]) -> str:
    """Why a device was not logged in to, as one of the codes in :data:`REASONS`.

    The run recorded it (`failure_cause`, the engine's CAUSE_*) and that is
    what is used. Only a manifest written before the field existed is read
    by the words of its error, which is a guess and is kept to that case.
    """
    recorded = str(entry.get("failure_cause") or "")
    if recorded:
        return recorded if recorded in REASONS else OTHER
    return _guessed_code(entry)


def _guessed_code(entry: dict[str, Any]) -> str:
    """The cause of a failure in a manifest that records none, from its error text."""
    kind = str(entry.get("failure_kind") or "")
    error = str(entry.get("error") or "")
    lowered = error.lower()
    if kind == NOT_ATTEMPTED:
        return INTERRUPTED if "interrupted" in lowered else NOT_ATTEMPTED
    if kind == NO_ANSWER:
        return NO_ANSWER
    if "client is installed on this machine" in lowered or "command not available" in lowered:
        return NO_CLIENT
    if "remote host identification has changed" in lowered or "host key for this address has changed" in lowered:
        return HOST_KEY_CHANGED
    if "testbed declares os:" in lowered:
        return OS_MISMATCH
    if "no username" in lowered and "disconet_username" in lowered:
        return NO_CREDENTIAL
    if (
        "has no 'os' set" in lowered or "no entry in platforms" in lowered
        or "allowlist" in lowered or "login prompt" in lowered and "testbed" in lowered and "declared" in lowered
    ):
        return TESTBED
    if "host key" in lowered and not any(word in lowered for word in _NEGOTIATION_WORDS):
        return HOST_KEY
    if any(word in lowered for word in _AUTH_WORDS):
        return AUTH
    if any(word in lowered for word in _NEGOTIATION_WORDS):
        return NEGOTIATION
    if "jumphost login succeeded" in lowered or "jump host itself" in lowered:
        return JUMP_HOST
    if lowered.startswith("logged in, but") or "second enable" in lowered or "session setup command" in lowered:
        return ENABLE
    if any(word in lowered for word in _NO_ANSWER_WORDS):
        return NO_ANSWER
    if any(word in lowered for word in _CLOSED_WORDS):
        return CLOSED
    if "timeout" in lowered or "timed out" in lowered:
        return TIMEOUT
    if "unexpected error" in lowered:
        return INTERNAL
    return OTHER


def command_counts(entry: dict[str, Any]) -> dict[str, int]:
    """One device's commands by outcome: answered, unsupported, privilege gaps, failed. Probes apart."""
    counts = {"answered": 0, "unsupported": 0, "privilege": 0, "failed": 0, "total": 0}
    for command in entry.get("commands") or []:
        if _is_probe(command):
            continue
        counts["total"] += 1
        status = str(command.get("status") or "")
        if command.get("privilege_gap") is True:
            counts["privilege"] += 1
        elif status in ANSWERED:
            counts["answered"] += 1
        elif status == "unsupported":
            counts["unsupported"] += 1
        else:
            counts["failed"] += 1
    return counts


def command_code(entry: dict[str, Any]) -> str:
    """What went wrong on a device that was logged in to, or "" where nothing did."""
    details = [
        str(command.get("detail") or "").lower() for command in entry.get("commands") or []
        if not _is_probe(command) and command.get("privilege_gap") is not True
        and str(command.get("status") or "") == "failed"
    ]
    if not details:
        return ""
    if any(detail.startswith(("not sent", "not collected")) for detail in details):
        return SESSION_LOST
    if any("timed out" in detail or "timeout" in detail or detail.startswith("no prompt within") for detail in details):
        return COMMAND_TIMEOUT
    return COMMAND_FAILED


def device_code(entry: dict[str, Any]) -> str:
    """The code of what a retry could cure on this device, or "" for one that is done."""
    return command_code(entry) if entry.get("connected") else reason_code(entry)


def _legacy_ssh(entry: dict[str, Any]) -> bool:
    """Was the login offered legacy algorithms: by this run, or by the testbed an earlier one corrected?"""
    access = entry.get("access") or {}
    return bool(access.get("legacy_ssh_added") or access.get("testbed_legacy_ssh") or entry.get("ssh_options"))


def how_reached(entry: dict[str, Any]) -> str:
    """The way in the login took, in a few words; "-" for a device that was not logged in to."""
    if not entry.get("connected"):
        return "-"
    access = entry.get("access") or {}
    protocol = str(access.get("protocol") or entry.get("protocol") or "ssh")
    parts = [protocol]
    if access.get("relay") or entry.get("ssh_client"):
        parts.append("own client")
    elif _legacy_ssh(entry):
        parts.append("legacy")
    if access.get("jump_hosts"):
        parts.append("via jump host")
    return ", ".join(parts)


def device_status(entry: dict[str, Any]) -> str:
    if not entry.get("connected"):
        code = reason_code(entry)
        return "not attempted" if code in (NOT_ATTEMPTED, INTERRUPTED) else f"FAILED {code}"
    counts = command_counts(entry)
    user_exec = (entry.get("access") or {}).get("privilege") == "user-exec"
    if counts["failed"]:
        return "partial"
    return "ok, user EXEC" if user_exec or counts["privilege"] else "ok"


def _not_collected(manifest: dict[str, Any]) -> list[str]:
    """Devices a run cut short names as never finished and holds no entry for."""
    interrupted = manifest.get("interrupted")
    if not isinstance(interrupted, dict):
        return []
    devices = manifest.get("devices") or {}
    return [str(name) for name in interrupted.get("not_collected") or [] if name not in devices]


def never_collected(manifest: dict[str, Any]) -> list[str]:
    """Devices of the testbed a merged result names as collected by no run behind it.

    Only those the testbed still has: one taken out of it since is no gap of
    the estate any more, in the summary, failures.txt, a retry or an export.
    """
    devices = manifest.get("devices") or {}
    aliases = manifest.get("requested_aliases") or {}
    live = testbed_device_names(str(manifest.get("testbed") or ""))
    return [
        str(name) for name in manifest.get("devices_never_collected") or []
        if name not in devices and name not in aliases and (live is None or str(name) in live)
    ]


def testbed_device_names(path: str) -> frozenset[str] | None:
    """The live device names of the testbed at ``path``, or None where it cannot be read."""
    if not path:
        return None
    try:
        stat = Path(path).stat()
    except OSError:
        return None
    return _testbed_device_names(path, stat.st_mtime_ns, stat.st_size)


@functools.lru_cache(maxsize=16)
def _testbed_device_names(path: str, _mtime: int, _size: int) -> frozenset[str] | None:
    import yaml

    try:
        loaded = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        return None
    devices = loaded.get("devices") if isinstance(loaded, dict) else None
    return frozenset(str(name) for name in devices) if isinstance(devices, dict) else None


def retry_names(manifest: dict[str, Any]) -> list[str]:
    """The devices `collect --retry-failed` collects again, as the manifest names them.

    Every device that was not logged in to, every one that was and has a
    command that failed or was never sent, and every one a run cut short
    did not get to. A command refused for lack of privilege is not a reason:
    the same login gets the same refusal.
    """
    names = [str(name) for name, entry in (manifest.get("devices") or {}).items() if device_code(entry)]
    names += [name for name in _not_collected(manifest) if name not in names]
    return names + [name for name in never_collected(manifest) if name not in names]


@dataclass
class Group:
    """The devices one cause stopped."""

    code: str
    devices: list[str] = field(default_factory=list)

    @property
    def title(self) -> str:
        return REASONS[self.code][0]

    @property
    def fix(self) -> str:
        return REASONS[self.code][1]


def failure_groups(manifest: dict[str, Any]) -> list[Group]:
    """The failures by cause, in :data:`ORDER`, each with its devices sorted."""
    found: dict[str, list[str]] = {}
    for name, entry in sorted((manifest.get("devices") or {}).items()):
        code = device_code(entry)
        if code:
            found.setdefault(code, []).append(str(name))
    for name in sorted(_not_collected(manifest)):
        found.setdefault(INTERRUPTED, []).append(name)
    for name in sorted(never_collected(manifest)):
        found.setdefault(NEVER_COLLECTED, []).append(name)
    return [Group(code, found[code]) for code in ORDER if code in found]


def unsupported_by_command(manifest: dict[str, Any]) -> dict[str, list[str]]:
    """Each command some device does not have, with the devices that said so."""
    found: dict[str, list[str]] = {}
    for name, entry in sorted((manifest.get("devices") or {}).items()):
        for command in entry.get("commands") or []:
            if str(command.get("status") or "") == "unsupported" and command.get("privilege_gap") is not True:
                found.setdefault(str(command.get("command") or ""), []).append(str(name))
    return found


def privilege_gaps(manifest: dict[str, Any]) -> dict[str, int]:
    """The devices collected without privilege, each with how many commands that cost."""
    found: dict[str, int] = {}
    for name, entry in sorted((manifest.get("devices") or {}).items()):
        gaps = command_counts(entry)["privilege"]
        if gaps:
            found[str(name)] = gaps
    return found


def exit_state(manifest: dict[str, Any]) -> str:
    """ "complete", "partial" or "nothing": what the run as a whole came to."""
    devices = manifest.get("devices") or {}
    if not any(entry.get("connected") for entry in devices.values()):
        return "nothing"
    if failure_groups(manifest) or privilege_gaps(manifest):
        return "partial"
    return "complete"


def _table(rows: list[tuple[str, ...]]) -> list[str]:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return ["  " + "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows]


def table_lines(manifest: dict[str, Any], limit: int = TABLE_LIMIT) -> list[str]:
    """The device table. Past ``limit`` devices, only the ones that are not plainly ok."""
    devices = sorted((manifest.get("devices") or {}).items())
    shown = devices
    quiet = 0
    if len(devices) > limit:
        shown = [(name, entry) for name, entry in devices if device_status(entry) != "ok"]
        quiet = len(devices) - len(shown)
    rows: list[tuple[str, ...]] = [("Device", "OS", "Reached", "Status", "Answered", "Unsupported", "No privilege", "Failed")]
    for name, entry in shown:
        counts = command_counts(entry)

        def cell(key: str, counts: dict[str, int] = counts) -> str:
            return str(counts[key]) if counts[key] else "-"

        rows.append((
            str(name), str(entry.get("os") or "-"), how_reached(entry), device_status(entry),
            cell("answered"), cell("unsupported"), cell("privilege"), cell("failed"),
        ))
    lines = _table(rows) if len(rows) > 1 else []
    if quiet:
        lines.append(f"  {quiet} more device(s) ok, not listed (every device is in manifest.json)")
    return lines


def _wrapped(text: str, indent: str, width: int = 96) -> list[str]:
    """Words wrapped to the width, never breaking one: a device list stays ready to paste."""
    lines: list[str] = []
    line = ""
    for word in text.split():
        if line and len(indent) + len(line) + 1 + len(word) > width:
            lines.append(indent + line)
            line = word
        else:
            line = f"{line} {word}" if line else word
    if line:
        lines.append(indent + line)
    return lines


def group_lines(manifest: dict[str, Any], renamed: dict[str, str] | None = None) -> list[str]:
    """The failures by cause: code, count, what it is, what to do, and the devices to paste.

    ``renamed`` is what the testbed calls a device now where that is no
    longer what the run called it (`finalize` renames a block to the
    hostname the device gave), so the list pastes into ``--devices``.
    """
    renamed = renamed or {}
    lines: list[str] = []
    for group in failure_groups(manifest):
        lines.append(f"  {group.code}: {len(group.devices)} device(s), {group.title}")
        lines.extend(_wrapped(f"Fix: {group.fix}", "    "))
        lines.append(f"    Devices: {paste_list(renamed.get(name, name) for name in group.devices)}")
    return lines


def paste_list(names: Iterable[str]) -> str:
    """Device names as one `--devices` value, quoted for the shell where a name needs it."""
    import shlex

    return shlex.quote(",".join(names))


def device_note(device: dict[str, Any]) -> str:
    """How a collected device's login differed from plain ssh, and a testbed that is wrong; "" for neither."""
    notes = []
    if device.get("declared_os"):
        notes.append(f"the testbed declares os: {device['declared_os']}; the device proved to run "
                     f"{device.get('os')} and was collected as that")
    if device.get("ssh_options"):
        # Only what the run added: the rest of that line is the testbed's own
        # text (a ProxyCommand, a key's path), and this note is printed, kept
        # in failures.txt and packed by support-bundle.
        # Imported late: export imports the engine.
        from netstate import export

        added = export.run_added_ssh_options(device)
        notes.append("logged in only after adding legacy SSH algorithms" + (f" ({added})" if added else ""))
    if device.get("protocol"):
        notes.append(f"logged in over {device['protocol']}, in clear, after no ssh route reached "
                     f"this device; the testbed still says ssh")
    if device.get("ssh_client"):
        # Said whenever it happened: the next run falls back the same way by
        # itself, and a key this short is weak cryptography to fix on the device.
        bits = device.get("host_key_bits")
        why = (f"OpenSSH refuses this device's RSA host key of {bits} bits" if bits and bits < 1024
               else "OpenSSH could not talk to this device")
        notes.append(f"logged in through {device['ssh_client']}: {why}")
    access = device.get("access") or {}
    if access.get("privilege") == "user-exec":
        gaps = sum(1 for command in device.get("commands", []) if command.get("privilege_gap") is True)
        notes.append(f"collected in user EXEC (enable was refused): {gaps} command(s) need privilege")
    if access.get("setup_refused"):
        notes.append(f"the device refused {', '.join(access['setup_refused'])}")
    if str(access.get("host_key_trust") or "").startswith("accepted-new"):
        where = " on the jump host" if access.get("jump_hosts") else ""
        notes.append(f"host key accepted on first use{where}")
    return "; ".join(notes)


def access_line(manifest: dict[str, Any]) -> str:
    """How many devices needed a way in other than plain ssh, in one line; "" where none did."""
    telnet = legacy = relay = first_use = 0
    for entry in (manifest.get("devices") or {}).values():
        if not entry.get("connected"):
            continue
        access = entry.get("access") or {}
        if str(access.get("protocol") or entry.get("protocol") or "") == "telnet":
            telnet += 1
        if access.get("relay") or entry.get("ssh_client"):
            relay += 1
        elif _legacy_ssh(entry):
            legacy += 1
        if str(access.get("host_key_trust") or "").startswith("accepted-new"):
            first_use += 1
    parts = []
    if telnet:
        parts.append(f"{telnet} over telnet (in clear)")
    if legacy:
        parts.append(f"{legacy} with legacy SSH algorithms")
    if relay:
        parts.append(f"{relay} through the Collector's own ssh client")
    if first_use:
        parts.append(f"{first_use} host key(s) accepted on first use")
    return ", ".join(parts) + f"; each is in manifest.json and {FAILURES_NAME}" if parts else ""


def missing_configuration_lines(manifest: dict[str, Any], renamed: dict[str, str] | None = None) -> list[str]:
    """The devices whose configuration was refused for lack of privilege, and what to do; [] for none.

    Said apart from what is normal on old software: the configuration is
    most of what a collection is for, and a retry does not go back for it.
    """
    renamed = renamed or {}
    names = [
        renamed.get(name, name) for name, entry in (manifest.get("devices") or {}).items()
        if any(
            command.get("privilege_gap") is True and str(command.get("command")) in CONFIGURATION_COMMANDS
            for command in entry.get("commands") or []
        )
    ]
    if not names:
        return []
    return [
        f"Running configuration NOT collected on {len(names)} device(s): no privileged mode.",
        *_wrapped("Fix: Check DISCONET_ENABLE_PASSWORD (or the login's privilege level), then run collect "
                  "again with --devices; --retry-failed does not go back for it.", "    "),
        f"    Devices: {paste_list(names)}",
    ]


def note_lines(manifest: dict[str, Any], limit: int = 8) -> list[str]:
    """What is normal on old equipment and still worth one line: unsupported commands, user EXEC."""
    lines: list[str] = []
    unsupported = unsupported_by_command(manifest)
    for command, devices in sorted(unsupported.items(), key=lambda item: (-len(item[1]), item[0]))[:limit]:
        lines.append(f"  not supported on {len(devices)} device(s): {command}")
    if len(unsupported) > limit:
        lines.append(f"  and {len(unsupported) - limit} more command(s); each is listed in {FAILURES_NAME}")
    gaps = privilege_gaps(manifest)
    if gaps:
        lines.append(
            f"  {len(gaps)} device(s) collected without privileged mode (user EXEC); "
            f"{sum(gaps.values())} command(s) need it: {','.join(gaps)}"
        )
    return lines


def count_line(manifest: dict[str, Any]) -> str:
    """One sentence: how many devices were collected, and how many of each kind were not."""
    devices = manifest.get("devices") or {}
    missing = _not_collected(manifest) + never_collected(manifest)
    total = len(devices) + len(missing)
    statuses = [device_status(entry) for entry in devices.values()]
    done = sum(1 for status in statuses if status.startswith("ok"))
    partial = statuses.count("partial")
    waiting = statuses.count("not attempted") + len(missing)
    failed = len(statuses) - done - partial - statuses.count("not attempted")
    parts = [f"{done} of {total} device(s) collected"]
    if partial:
        parts.append(f"{partial} in part")
    if failed:
        parts.append(f"{failed} failed")
    if waiting:
        parts.append(f"{waiting} not attempted")
    return ", ".join(parts)


def failures_text(manifest: dict[str, Any], snapshot: Path | str | None = None) -> str:
    """`failures.txt`: every failure in full, by cause, then what is normal on old equipment.

    Everything in it comes from the manifest, whose messages the engine
    redacted when it wrote them.
    """
    devices = manifest.get("devices") or {}
    out = [
        f"Failures of collect run {manifest.get('snapshot_id') or ''}".rstrip(),
        f"{count_line(manifest)}.",
        "",
    ]
    groups = failure_groups(manifest)
    cut = manifest.get("interrupted")
    abandoned = {str(name) for name in (cut.get("in_session") or [] if isinstance(cut, dict) else [])}
    if not groups:
        out.append("No device failed.")
    for group in groups:
        out.append(f"== {group.code}: {group.title} ({len(group.devices)} device(s))")
        out.append(f"Fix: {group.fix}")
        out.append(f"Devices: {paste_list(group.devices)}")
        out.append("")
        for name in group.devices:
            entry = devices.get(name) or {}
            out.append(f"{name}")
            if not entry and name in abandoned:
                out.append("  abandoned: still in a session when the run stopped waiting for it; whatever "
                           "it answered is on disk and in no result. A retry collects it from the start")
            elif not entry:
                out.append("  not collected: the run was stopped before this device was logged in to")
            elif not entry.get("connected"):
                out.append(f"  {entry.get('error') or 'no message was recorded'}")
                for number, earlier in enumerate(entry.get("earlier_errors") or [], 1):
                    out.append(f"  attempt {number}: {earlier}")
                if entry.get("connect_log"):
                    out.append(f"  login dialog (redacted): {entry['connect_log']}")
            else:
                for command in entry.get("commands") or []:
                    if (
                        str(command.get("status") or "") == "failed" and not _is_probe(command)
                        and command.get("privilege_gap") is not True
                    ):
                        out.append(f"  {command.get('command')}: {command.get('detail') or 'failed'}")
            out.append("")
    for line in manifest.get("logins_stopped") or []:
        out.append(f"Logins stopped: {line}")
    unsupported = unsupported_by_command(manifest)
    if unsupported:
        out.append("")
        out.append("== Commands some devices do not support (normal on old software; not failures)")
        for command, names in sorted(unsupported.items(), key=lambda item: (-len(item[1]), item[0])):
            out.append(f"{command}: not supported on {len(names)} device(s): {','.join(names)}")
    gaps = privilege_gaps(manifest)
    if gaps:
        out.append("")
        out.append("== Devices collected without privileged mode (user EXEC)")
        for name, count in gaps.items():
            refused = [
                str(command.get("command")) for command in (devices.get(name) or {}).get("commands") or []
                if command.get("privilege_gap") is True
            ]
            out.append(f"{name}: {count} command(s) need privilege: {'; '.join(refused)}")
    noted = [(str(name), device_note(entry)) for name, entry in sorted(devices.items()) if entry.get("connected")]
    if any(note for _name, note in noted):
        out.append("")
        out.append("== How devices were reached, where it was not plain ssh in privileged mode")
        out.extend(f"{name}: {note}" for name, note in noted if note)
    if snapshot is not None:
        out.append("")
        out.append(f"The run's own log is {Path(snapshot) / 'collect.log'}.")
    return "\n".join(out).rstrip() + "\n"


def write_failures(snapshot: Path | str, manifest: dict[str, Any]) -> Path:
    """Write `failures.txt` into the snapshot and return its path."""
    path = Path(snapshot) / FAILURES_NAME
    path.write_text(failures_text(manifest, snapshot), encoding="utf-8")
    return path


def _seconds(value: float) -> str:
    value = max(0.0, value)
    return f"{value:.0f} s" if value < 600 else f"{value / 60:.0f} min"


def progress_line(entry: dict[str, Any], seconds: float | None = None) -> str:
    """What one finished device comes to, after its name: `ok — 42 commands, 38 s`."""
    took = f", {_seconds(seconds)}" if seconds is not None else ""
    if not entry.get("connected"):
        code = reason_code(entry)
        if code in (NOT_ATTEMPTED, INTERRUPTED):
            return f"not attempted — {REASONS[code][0]}"
        return f"FAILED — {code}: {REASONS[code][0]}{took}"
    counts = command_counts(entry)
    answered = counts["answered"]
    extras = []
    if counts["unsupported"]:
        extras.append(f"{counts['unsupported']} not supported")
    if counts["privilege"]:
        extras.append(f"{counts['privilege']} need privilege")
    if counts["failed"]:
        extras.append(f"{counts['failed']} failed")
        return f"PARTIAL — {answered} of {counts['total']} commands, {', '.join(extras)}{took}"
    more = f" ({', '.join(extras)})" if extras else ""
    return f"ok — {answered} commands{more}{took}"


class Progress:
    """The engine's ``notify``, printed: a line per finished device and one per long wait.

    Called from the worker threads, so every line is written under a lock.
    A device that is tried again is not counted twice: its second line is
    marked `[again]`.
    """

    def __init__(
        self, say: Callable[[str], None], total: int = 0,
        clock: Callable[[], float] = time.monotonic,
        will_retry: Callable[[Any], bool] | None = None,
    ) -> None:
        self.say = say
        self.total = total
        self.clock = clock
        # Whether a device that just failed to connect gets another attempt
        # at the end of the wave, as the run's own rule has it.
        self.will_retry = will_retry or (lambda result: bool(getattr(result, "transient", None)))
        self.snapshot_root: Path | None = None
        self.finished: list[str] = []
        self.abandoned: list[str] = []
        self._started: dict[str, float] = {}
        self._lock = threading.Lock()

    def __call__(self, event: str, data: dict[str, Any]) -> None:
        handler = getattr(self, "_on_" + event.replace("-", "_"), None)
        if handler is not None:
            with self._lock:
                handler(data)

    def _on_started(self, data: dict[str, Any]) -> None:
        self.snapshot_root = Path(data["snapshot_root"])
        self.total = max(self.total, len(data.get("devices") or ()))

    def _on_device_started(self, data: dict[str, Any]) -> None:
        self._started[str(data["name"])] = self.clock()

    def _on_device(self, data: dict[str, Any]) -> None:
        if self.abandoned:
            return  # the run stopped waiting; a line now would land in the middle of its summary
        result = data["result"]
        entry = result.as_dict() if hasattr(result, "as_dict") else dict(result)
        name = str(entry.get("name") or getattr(result, "name", ""))
        began = self._started.pop(name, None)
        seconds = self.clock() - began if began is not None else None
        if name in self.finished:
            label = "[again]"
        else:
            self.finished.append(name)
            self.total = max(self.total, len(self.finished))
            label = f"[{len(self.finished)}/{self.total}]"
        line = f"{label} {name} {progress_line(entry, seconds)}"
        if not entry.get("connected") and self.will_retry(result):
            line += " (will be tried again at the end)"
        self.say(line)

    def _on_canary(self, data: dict[str, Any]) -> None:
        self.say(
            f"Logging in to {data.get('name')} alone first, to check {data.get('credential') or 'the login'} "
            f"before the other devices are touched ..."
        )

    def _on_retry_wait(self, data: dict[str, Any]) -> None:
        names = [str(name) for name in data.get("names") or ()]
        self.say(
            f"Waiting {_seconds(float(data.get('seconds') or 0))}, then trying {len(names)} device(s) again "
            f"whose connect may work a second time: {_some(names)}"
        )

    def _on_logins_stopped(self, data: dict[str, Any]) -> None:
        self.say(f"Logins stopped: {data.get('line')}")

    def _on_stopping(self, data: dict[str, Any]) -> None:
        waiting = [str(name) for name in data.get("waiting") or ()]
        if waiting:
            self.say(f"Stopping: waiting for {_some(waiting)} to finish (press Ctrl-C again to abandon)")
        else:
            self.say("Stopping: no device is in a session.")

    def _on_abandoned(self, data: dict[str, Any]) -> None:
        self.abandoned = [str(name) for name in data.get("waiting") or ()]
        if self.abandoned:
            self.say(f"Abandoned: no longer waiting for {_some(self.abandoned)}")


def _some(names: Iterable[str], limit: int = 8) -> str:
    names = list(names)
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")
