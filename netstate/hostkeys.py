"""Host keys: the policy every login from this machine runs under.

Strict by default. Every ssh session DiscoNet spawns on this machine is told
to trust only the keys pinned in one OpenSSH `known_hosts` file beside the
testbed, and to refuse anything else without asking:

    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<file> -o GlobalKnownHostsFile=/dev/null

So OpenSSH itself enforces the pin, and the file is one `ssh-keygen -F`,
`ssh-keygen -R` and `ssh-keyscan` already know how to read and write. Neither
the user's `~/.ssh/known_hosts` nor the system one counts: what a collection
trusts is what this estate pinned, nothing it inherited.

How a key gets into that file is the run's host-key policy:

* STRICT, the engine's own default: an engineer at a terminal is shown the
  fingerprint and says yes (the first-use prompt), or the key is added to the
  file by hand after being checked out of band. Nothing accepts a key by
  itself, and unicon is told to answer "no" to the ssh client's own "continue
  connecting?" question (see `collector.login_dialog`).
* ACCEPT_NEW, what the Collector's command line asks for unless it is given
  `--strict-host-keys`: a key seen for the first time is pinned without a
  question, with or without a terminal, and the file says it was accepted on
  first use and confirmed by nobody. The question on a jump host is answered
  "yes" the same way.

Under both, a key that differs from the pinned one is refused: the session is
still run with StrictHostKeyChecking=yes, and nothing here rewrites a pin.

Through a jump host the ssh client that checks the device's key is the jump
host's, with the jump host's own `known_hosts`. These options would be typed
on the jump host, naming a file that is not there, so a hop is left to that
client; the jump host itself is spawned here and is held to this file.

Reading a key (`ssh-keyscan`) is an unauthenticated SSH handshake: no
credential is sent and no command runs. It is the same contact the login
itself starts with.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import shlex
import shutil
import subprocess
import threading
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# The comment written above a pinned key. Files written before 0.5 carry the
# second spelling, and are read as before.
PINNED_BY = "pinned by the Collector"
PINNED_BY_SPELLINGS = (PINNED_BY, "pinned by DiscoNet")
KNOWN_HOSTS_NAME = "known_hosts"
SSH_PORT = 22
SCAN_TIMEOUT = 5
# The second, patient read of a host key: only for an address whose port
# answered a TCP connect while the first scan read nothing, which is what a
# slow device looks like and a dead address does not.
SLOW_SCAN_TIMEOUT = 20
LISTEN_TIMEOUT = 3

# The two host-key policies a run can be given; see the module docstring.
STRICT = "strict"
ACCEPT_NEW = "accept-new"
POLICIES = (STRICT, ACCEPT_NEW)

# The options that make the pin binding. First on the command line, because
# OpenSSH keeps the first value it is given for an option: a testbed's own
# `-o StrictHostKeyChecking=no` after these changes nothing.
POLICY_KEYS = ("StrictHostKeyChecking", "UserKnownHostsFile", "GlobalKnownHostsFile")

# The key types an ssh-keyscan line may carry. Anything else is not a key.
KEY_TYPES = frozenset({
    "ssh-rsa", "ssh-dss", "ssh-ed25519", "ssh-ed448",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
})


def known_hosts_path(testbed_path: Path | str) -> Path:
    """Where an estate's pins live: beside its testbed.

    `estates/<name>/known_hosts` for an estate, `./known_hosts` for a
    testbed in the working directory.
    """
    return Path(testbed_path).resolve().parent / KNOWN_HOSTS_NAME


def policy_options(path: Path | str) -> str:
    """The ssh options that hold a session to the pins in ``path``."""
    return (
        "-o StrictHostKeyChecking=yes "
        f"-o UserKnownHostsFile={shlex.quote(str(Path(path).resolve()))} "
        "-o GlobalKnownHostsFile=/dev/null"
    )


# One password per login. Refused once, OpenSSH opens a second
# keyboard-interactive request by itself before it prints another prompt. The
# Collector never answers that one, and IOS counts it as a failed login all
# the same: two failures against the account for one wrong password (seen on
# a Cisco 1812, IOS 12.4(15)T6).
ONE_PASSWORD = "-o NumberOfPasswordPrompts=1"
_PROMPTS_KEY = "numberofpasswordprompts"


def without_policy(options: str | None, path: Path | str | None) -> str | None:
    """``options`` with the policy prefix taken off, for what a run records.

    What finalize writes into a testbed is what the device needed, not the
    absolute path of this machine's pin file.
    """
    if not options or path is None:
        return options
    prefix = policy_options(path)
    if options == prefix:
        return None
    if options.startswith(prefix + " "):
        rest = options[len(prefix) + 1:]
        if rest == ONE_PASSWORD or rest.startswith(ONE_PASSWORD + " "):
            rest = rest[len(ONE_PASSWORD):].lstrip()
        return rest or None
    return options


def host_pattern(address: str, port: int = SSH_PORT) -> str:
    """How known_hosts names a host: `10.0.0.1`, or `[10.0.0.1]:2222` off port 22."""
    return address if int(port) == SSH_PORT else f"[{address}]:{int(port)}"


def _hashed_match(entry: str, pattern: str) -> bool:
    """Does a hashed host field (`|1|salt|hash`) name ``pattern``?"""
    parts = entry.split("|")
    if len(parts) != 4 or parts[1] != "1":
        return False
    try:
        salt = base64.b64decode(parts[2])
        expected = base64.b64decode(parts[3])
    except (ValueError, TypeError):
        return False
    digest = hmac.new(salt, pattern.encode(), hashlib.sha1).digest()
    return hmac.compare_digest(digest, expected)


def known_keys(path: Path | str, address: str, port: int = SSH_PORT) -> list[tuple[str, str]]:
    """The (type, base64 key) pairs pinned for this address and port.

    Plain and hashed entries are read; a `@revoked` or `@cert-authority`
    line, a negated or wildcard pattern, is not a pin and is passed over.
    """
    pattern = host_pattern(address, port)
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    found: list[tuple[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("@"):
            continue
        fields = line.split()
        if len(fields) < 3:
            continue
        hosts, key_type, key = fields[0], fields[1], fields[2]
        names = hosts.split(",")
        if any(_hashed_match(name, pattern) if name.startswith("|") else name == pattern for name in names):
            found.append((key_type, key))
    return found


def is_pinned(path: Path | str, address: str, port: int = SSH_PORT) -> bool:
    return bool(known_keys(path, address, port))


def rsa_bits(key_type: str, key: str) -> int | None:
    """The modulus size of an `ssh-rsa` key blob, or None for any other key.

    Read from the wire format itself (string type, mpint e, mpint n), so it
    needs no crypto library and works on a key no client would load.
    """
    if key_type != "ssh-rsa":
        return None
    try:
        blob = base64.b64decode(key)
        fields = []
        offset = 0
        for _ in range(3):
            length = int.from_bytes(blob[offset:offset + 4], "big")
            offset += 4
            fields.append(blob[offset:offset + length])
            offset += length
        modulus = int.from_bytes(fields[2], "big")
    except (ValueError, TypeError, IndexError):
        return None
    return modulus.bit_length() or None


def fingerprint(key: str) -> str:
    """OpenSSH's SHA256 fingerprint of a base64 key blob, as `ssh-keygen -l` prints it."""
    blob = base64.b64decode(key)
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


@dataclass(frozen=True)
class ScannedKey:
    """One key a device offered, as a line ready for known_hosts."""

    pattern: str
    key_type: str
    key: str

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.key)

    @property
    def line(self) -> str:
        return f"{self.pattern} {self.key_type} {self.key}"


# Asked for one at a time, in this order, when the first scan read nothing.
# ssh-keyscan opens one connection per key type it asks for, all at once, and
# an IOS-XR 7.x server (OpenSSH_8.0 PKIX on an NCS 540) closes most of a
# burst like that from one source: the ED25519 probe was among those closed,
# and the one that got through asked for a type the box does not hold. One
# connection asking for one type is answered. Seen on 6 November 2026, on 20
# of 65 NCS 540s in one estate.
SEQUENTIAL_KEY_TYPES = ("ed25519", "rsa", "ecdsa")


def _run_keyscan(address: str, port: int, timeout: int, key_type: str | None = None) -> str:
    command = ["ssh-keyscan", "-T", str(timeout), "-p", str(int(port))]
    if key_type:
        command += ["-t", key_type]
    listed = subprocess.run(
        [*command, address],
        capture_output=True, text=True, timeout=timeout * 4 + 5, check=False,
    )
    # stderr too: the `# host:port SSH-2.0-...` banner line is printed there,
    # and it is what says a server answered at all. No line of it parses as a key.
    return (listed.stdout or "") + (listed.stderr or "")


def scan(
    address: str,
    port: int = SSH_PORT,
    timeout: int = SCAN_TIMEOUT,
    runner: Callable[..., str] | None = None,
    fallback: Callable[[str, int, int], list[ScannedKey]] | None = None,
) -> list[ScannedKey]:
    """The host keys the device offers, read without logging in.

    Every line is checked before it is kept: it must name this address, a
    known key type and a key that decodes. Whatever else the tool printed is
    not a pin candidate.

    One scan asking for every type comes first. When it reads nothing, each
    of SEQUENTIAL_KEY_TYPES is asked for on its own connection, one after the
    other, until one answers (see SEQUENTIAL_KEY_TYPES for why), but only
    when the first scan shows a server answered with its SSH banner. One key
    is enough: the ssh client prefers the type a host has pinned.

    Last, where a server answered and ssh-keyscan still read nothing, the key
    is read by DiscoNet's own client (``fallback``; netstate.legacyssh.scan
    unless a ``runner`` is given): ssh-keyscan is OpenSSH, and refuses an RSA
    host key under 1024 bits exactly as the ssh client does. The key it reads
    is confirmed and pinned like any other, and the collection's own client
    is held to it.
    """
    pattern = host_pattern(address, port)
    if fallback is None and runner is None:
        from netstate import legacyssh

        fallback = legacyssh.scan
    run = runner or _run_keyscan
    if runner is None and shutil.which("ssh-keyscan") is None:
        # No ssh-keyscan on this machine: the Collector's own client reads
        # the key, as it does for a key ssh-keyscan refuses.
        return [key for key in (fallback(address, int(port), timeout) if fallback else []) if key.pattern == pattern]
    first = _scan_output(run, address, port, timeout, None)
    keys = _parsed(pattern, first)
    if keys:
        return keys
    if "SSH-" not in first:
        # No server spoke: the address is down or not SSH. Asking again, one
        # type at a time, would cost a timeout per type and read nothing.
        return []
    for key_type in SEQUENTIAL_KEY_TYPES:
        keys = _parsed(pattern, _scan_output(run, address, port, timeout, key_type))
        if keys:
            log.info(
                "%s: host key read asking for %s alone; a scan asking for every type "
                "at once read nothing", pattern, key_type,
            )
            return keys
    if fallback is not None:
        keys = [key for key in fallback(address, int(port), timeout) if key.pattern == pattern]
        if keys:
            bits = rsa_bits(keys[0].key_type, keys[0].key)
            log.warning(
                "%s: host key read by the Collector's own ssh client; ssh-keyscan read none%s",
                pattern,
                f" (an RSA key of {bits} bits, under OpenSSH's floor of 1024)"
                if bits and bits < 1024 else "",
            )
            return keys
    return []


def _scan_output(
    run: Callable[..., str], address: str, port: int, timeout: int, key_type: str | None
) -> str:
    try:
        if key_type is None:
            return run(address, port, timeout) or ""
        return run(address, port, timeout, key_type) or ""
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("could not read the host key of %s: %s", host_pattern(address, port), exc)
        return ""


def _parsed(pattern: str, output: str) -> list[ScannedKey]:
    keys: list[ScannedKey] = []
    for line in output.splitlines():
        fields = line.strip().split()
        if len(fields) != 3 or line.startswith("#"):
            continue
        host, key_type, key = fields
        if host != pattern or key_type not in KEY_TYPES:
            continue
        try:
            base64.b64decode(key, validate=True)
        except (ValueError, TypeError):
            continue
        keys.append(ScannedKey(pattern, key_type, key))
    return keys


def _open_private(path: Path) -> int:
    """Open for append, created 600; an existing file is narrowed to 600 too."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
    except OSError:  # pragma: no cover - a filesystem without modes
        pass
    return descriptor


def pin(
    path: Path | str, device: str, keys: Sequence[ScannedKey], one_by_one: bool = True,
    first_use: bool = False,
) -> None:
    """Append ``keys`` to the pin file, with a comment naming who and when.

    ``one_by_one`` False records a key pinned under "yes to all": shown at
    the terminal, not confirmed by itself, and the file says so.
    ``first_use`` records a key nobody was shown at all: accepted because it
    was the first one seen for the address (ACCEPT_NEW).
    """
    if not keys:
        return
    stamp = datetime.now(UTC).isoformat(timespec="seconds")
    if first_use:
        how = "accepted on first use: the fingerprint was confirmed by nobody"
    else:
        how = (
            "after the fingerprint was confirmed" if one_by_one
            else "under 'yes to all': the fingerprint was shown, not confirmed by itself"
        )
    text = f"# {device}: {PINNED_BY} {stamp} {how}\n"
    text += "".join(f"{key.line}\n" for key in keys)
    descriptor = _open_private(Path(path))
    with os.fdopen(descriptor, "a", encoding="utf-8") as handle:
        handle.write(text)


# --------------------------------------------------------------------------
# Applying the policy to a testbed's connections
# --------------------------------------------------------------------------


def _connections(device: Any) -> list[Any]:
    connections = getattr(device, "connections", None) or {}
    try:
        values = list(connections.values())
    except AttributeError:
        return []
    return [connection for connection in values if hasattr(connection, "get")]


def address_of(connection: Any) -> str:
    """The address unicon puts on the line: `ip:`, else `host:`, else ""."""
    if not hasattr(connection, "get"):
        return ""
    return str(connection.get("ip") or connection.get("host") or "")


def spawned_here(connection: Any, hop: bool = False) -> bool:
    """Is this an ssh session this machine's own client opens?

    Not a telnet connection, and not a line typed on a jump host. A jump
    host's own connection (``hop``) is opened from here whatever its own
    `proxy:` says: unicon does not follow a jump host's proxy. `host:`
    counts as `ip:` does. Only `protocol: ssh` exactly: unicon builds no
    `ssh_options` into the line of any other spelling, and the collection
    refuses those (:func:`netstate.collector.protocol_not_ssh_or_telnet`).
    """
    if not address_of(connection):
        return False
    if str(connection.get("protocol") or "ssh") != "ssh":
        return False
    return hop or not connection.get("proxy")


def _several_passwords(connection: Any) -> bool:
    """Does the testbed itself ask for more than one password in one login?

    Its own NumberOfPasswordPrompts, or unicon's `login_creds` naming several
    credentials to try in turn on the same session.
    """
    if _PROMPTS_KEY in str(connection.get("ssh_options") or "").lower():
        return True
    arguments = connection.get("arguments")
    for holder in (connection, arguments if hasattr(arguments, "get") else {}):
        named = holder.get("login_creds")
        if isinstance(named, (list, tuple)) and len(named) > 1:
            return True
    return False


# Where a literal command goes, if it is a plain ssh command the policy can
# be put into: (address, port), else None (netstate.collector.plain_ssh_destination).
Literal = Callable[[str], "tuple[str, int] | None"]


def literal_commands(device: Any, hop: bool = False) -> list[tuple[Any, str]]:
    """The literal commands this machine itself spawns for ``device``, with the mapping that holds each.

    A connection's own `command:` where it has no `proxy:` (with one, it is
    typed on the hop). For a first jump host (``hop``) also the commands of
    its own `proxy:` entries: unicon spawns the last of them from here, with
    the jump host's username, in place of the jump host's own line.
    """
    found: list[tuple[Any, str]] = []
    for connection in _connections(device):
        command = connection.get("command")
        if command and (hop or not connection.get("proxy")):
            found.append((connection, "command"))
        if not hop:
            continue
        proxy = connection.get("proxy")
        for entry in proxy if isinstance(proxy, (list, tuple)) else ([proxy] if proxy else []):
            if hasattr(entry, "get") and entry.get("command"):
                found.append((entry, "command"))
    return found


def _pinned_command(command: str, prefix: str) -> str:
    """``command`` with ``prefix`` put right after its program, once."""
    program, _blank, rest = command.strip().partition(" ")
    if rest.startswith(prefix):
        return command
    return f"{program} {prefix} {rest}".strip()


def apply(
    device: Any, path: Path | str, one_password: bool = False, hop: bool = False,
    literal: Literal | None = None,
) -> list[str]:
    """Put the policy in front of every ssh connection this machine spawns for ``device``.

    Idempotent. Returns the policy keys the testbed set itself on those
    connections, which the policy now overrides, so the caller can say so.
    ``one_password`` also holds the client to one password per login
    (ONE_PASSWORD), unless the testbed asks for more itself. ``hop``: the
    device is the first jump host of a login, opened from here whatever its
    own `proxy:` says. ``literal`` tells a literal command that is a plain
    ssh command: the policy goes right after `ssh` in it. Any other literal
    command is outside the policy.
    """
    prefix = policy_options(path)
    overridden: list[str] = []
    if literal is not None:
        for holder, key in literal_commands(device, hop):
            command = str(holder.get(key) or "")
            if literal(command) is None or command.strip().partition(" ")[2].startswith(prefix):
                # Not plain ssh, or held already (a jump host two devices share).
                continue
            overridden.extend(name for name in POLICY_KEYS if name.lower() in command.lower())
            added = f"{prefix} {ONE_PASSWORD}" if one_password and _PROMPTS_KEY not in command.lower() else prefix
            holder[key] = _pinned_command(command, added)
    for connection in _connections(device):
        if not spawned_here(connection, hop):
            continue
        current = str(connection.get("ssh_options") or "")
        if current == prefix or current.startswith(prefix + " "):
            continue
        overridden.extend(key for key in POLICY_KEYS if key.lower() in current.lower())
        added = f"{prefix} {ONE_PASSWORD}" if one_password and not _several_passwords(connection) else prefix
        connection["ssh_options"] = f"{added} {current}".strip()
    return overridden


@dataclass(frozen=True)
class Target:
    """One address this machine will open an ssh session to."""

    device: str
    address: str
    port: int

    @property
    def pattern(self) -> str:
        return host_pattern(self.address, self.port)


def targets(devices: Iterable[Any], hops: Iterable[Any] = (), literal: Literal | None = None) -> list[Target]:
    """Every (device, address, port) the run's own ssh client will open, once each.

    ``hops`` are first jump hosts, opened from here whatever their own
    `proxy:` says. ``literal`` reads where a plain ssh literal command goes.
    """
    found: dict[tuple[str, int], Target] = {}
    for device, hop in [*((device, False) for device in devices), *((device, True) for device in hops)]:
        for holder, key in literal_commands(device, hop) if literal is not None else []:
            assert literal is not None
            where = literal(str(holder.get(key) or ""))
            if where is not None:
                found.setdefault(where, Target(str(getattr(device, "name", "")), where[0], where[1]))
        for connection in _connections(device):
            if not spawned_here(connection, hop):
                continue
            try:
                port = int(connection.get("port") or SSH_PORT)
            except (TypeError, ValueError):
                port = SSH_PORT
            address = address_of(connection)
            found.setdefault((address, port), Target(str(getattr(device, "name", "")), address, port))
    return list(found.values())


# What the first-use prompt is asked: the device, its address and port, and
# the keys it offered. True pins them.
# What a first-use prompt answers: True to pin this key, False not to, or
# TRUSTED_ALL for a key pinned under an earlier "yes to all" in this run.
TRUSTED_ALL = "all"
# What accept_new answers: pin it, and record that nobody confirmed it.
ACCEPTED_NEW = "accepted-new"
Confirm = Callable[[Target, Sequence[ScannedKey]], "bool | str"]


def accept_new(target: Target, keys: Sequence[ScannedKey]) -> str:
    """The ACCEPT_NEW policy's answer to a first-use key: yes, unconfirmed."""
    return ACCEPTED_NEW


def listening(address: str, port: int = SSH_PORT, timeout: float = LISTEN_TIMEOUT) -> bool:
    """Does the port take a TCP connection? Nothing is sent."""
    from netstate.probe import probe_address  # the one place a socket is opened

    answered, _banner = probe_address(address, int(port), timeout)
    return answered


def _slow_scan(address: str, port: int) -> list[ScannedKey]:
    return scan(address, port, timeout=SLOW_SCAN_TIMEOUT)


# One pin at a time: two logins through the same jump host meet its unpinned
# key in two worker threads, and the second must find the first one's pin.
_PIN_LOCK = threading.Lock()


def pin_first_use(
    path: Path | str, device: str, address: str, port: int = SSH_PORT,
    timeout: int = SLOW_SCAN_TIMEOUT,
    scanner: Callable[..., list[ScannedKey]] | None = None,
) -> list[ScannedKey]:
    """Read and pin one address's key as accepted on first use; [] where none was read.

    For a login the ssh client refused as unpinned under ACCEPT_NEW, which
    is proof a server answered there. An address that has a pin by now is
    left alone: a changed key is never accepted here.
    """
    with _PIN_LOCK:
        if is_pinned(path, address, port):
            return []
        keys = (scanner or scan)(address, port, timeout=timeout)
        if keys:
            pin(path, device, keys, first_use=True)
            log.info(
                "%s: host key of %s accepted on first use and pinned in %s (%s)",
                device, host_pattern(address, port), path, ", ".join(key.fingerprint for key in keys),
            )
        return keys


# How a pin came to be in the file, as the comment `pin` wrote above it says.
PINNED_UNCONFIRMED = "accepted-new-unconfirmed"
PINNED_CONFIRMED = "confirmed"
PINNED_SHOWN = "shown-not-confirmed"
PINNED_BY_HAND = "pinned-by-hand"


def pin_origin(path: Path | str, address: str, port: int = SSH_PORT) -> str | None:
    """How the pin for this address got into the file, or None where it has none.

    Read from the file on every run, so a key accepted on first use and
    confirmed by nobody is still that a year later. A key line with no
    comment of `pin`'s above it was put there by hand.
    """
    pattern = host_pattern(address, port)
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    comment = ""
    found: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            comment = ""
            continue
        if line.startswith("#"):
            comment = line if any(mark in line for mark in PINNED_BY_SPELLINGS) else ""
            continue
        if line.startswith("@"):
            continue
        fields = line.split()
        if len(fields) < 3:
            continue
        names = fields[0].split(",")
        if not any(_hashed_match(name, pattern) if name.startswith("|") else name == pattern for name in names):
            continue
        if "accepted on first use" in comment:
            origin = PINNED_UNCONFIRMED
        elif "yes to all" in comment:
            origin = PINNED_SHOWN
        elif "after the fingerprint was confirmed" in comment:
            origin = PINNED_CONFIRMED
        else:
            origin = PINNED_BY_HAND
        # Several keys for one address: the weakest claim is the one to report.
        order = (PINNED_UNCONFIRMED, PINNED_SHOWN, PINNED_BY_HAND, PINNED_CONFIRMED)
        found = origin if found is None else min(found, origin, key=order.index)
    return found


def confirm_first_use(
    devices: Iterable[Any],
    path: Path | str,
    confirm: Confirm,
    scanner: Callable[[str, int], list[ScannedKey]] | None = None,
    slow_scanner: Callable[[str, int], list[ScannedKey]] | None = None,
    answers: Callable[[str, int], bool] | None = None,
    hops: Iterable[Any] = (),
    literal: Literal | None = None,
) -> dict[str, str]:
    """Ask about every unpinned key, one target at a time, before any login.

    ``hops`` are first jump hosts (:func:`targets`).

    Returns, by address pattern, what happened: "pinned", "accepted-new",
    "declined" or "unreadable". A target already pinned is not contacted.

    A scan that read nothing is repeated once, patiently (``slow_scanner``,
    SLOW_SCAN_TIMEOUT), where the port takes a TCP connection (``answers``):
    a slow device is not left unpinned for being slow, and a dead address
    costs no second wait. With a ``scanner`` of the caller's own there is no
    second read unless a ``slow_scanner`` is given too.
    """
    outcome: dict[str, str] = {}
    if slow_scanner is None and scanner is None:
        slow_scanner = _slow_scan
    for target in targets(devices, hops, literal):
        if is_pinned(path, target.address, target.port):
            continue
        keys = (scanner or scan)(target.address, target.port)
        if not keys and slow_scanner is not None and (answers or listening)(target.address, target.port):
            log.info(
                "%s: no host key read from %s in %ds though the port answers; reading again, patiently",
                target.device, target.pattern, SCAN_TIMEOUT,
            )
            keys = slow_scanner(target.address, target.port)
        if not keys:
            outcome[target.pattern] = "unreadable"
            log.warning(
                "%s: could not read a host key from %s (ssh-keyscan read none, asking "
                "for every type at once or for %s one at a time, and neither did "
                "the Collector's own ssh client), so there is nothing to pin yet",
                target.device, target.pattern, ", ".join(SEQUENTIAL_KEY_TYPES),
            )
            continue
        answer = confirm(target, keys)
        if answer == ACCEPTED_NEW:
            pin(path, target.device, keys, first_use=True)
            outcome[target.pattern] = ACCEPTED_NEW
            log.info(
                "%s: host key of %s accepted on first use and pinned in %s (%s)",
                target.device, target.pattern, path, ", ".join(key.fingerprint for key in keys),
            )
        elif answer:
            one_by_one = answer != TRUSTED_ALL
            pin(path, target.device, keys, one_by_one=one_by_one)
            outcome[target.pattern] = "pinned"
            log.info(
                "%s: host key of %s pinned in %s%s", target.device, target.pattern, path,
                "" if one_by_one else " (yes to all)",
            )
        else:
            outcome[target.pattern] = "declined"
            log.warning("%s: host key of %s not trusted; it will not be logged into", target.device, target.pattern)
    return outcome


def unpinned_advice(
    path: Path | str, address: str = "<address>", port: int = SSH_PORT, policy: str = STRICT
) -> str:
    """Why a login was refused as unpinned, and how to pin the key by hand."""
    port_flag = f"-p {port} " if int(port) != SSH_PORT else ""
    by_hand = (
        f"read it with 'ssh-keyscan {port_flag}{address}', check the fingerprint "
        f"('ssh-keygen -lf -') against the device's own 'show crypto key mypubkey' or "
        f"equivalent, and append the line to that file"
    )
    if policy == ACCEPT_NEW:
        return (
            f"its host key is not pinned in {path}: the Collector accepts a new key on first "
            f"use, and none was pinned for this address. Run collect again, or {by_hand}"
        )
    return (
        f"its host key is not pinned in {path}, and under --strict-host-keys the Collector "
        f"never accepts a key by itself. "
        f"Run collect once at a terminal to be shown the fingerprint and asked, or {by_hand}. "
        f"ssh-keyscan reads nothing from an "
        f"RSA key under 1024 bits; the terminal run reads that one with the Collector's own client"
    )
