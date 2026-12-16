"""The Collector's command line: init, collect, finalize, export and verify.

    disconet-collector init --subnet 192.0.2.0/24
    disconet-collector collect --testbed testbed.yaml
    disconet-collector finalize --testbed testbed.yaml
    disconet-collector export --snapshot snapshots/<id>
    disconet-collector verify <file>.export.tar.gz

`python -m netstate` is the same command.

Plain text on stdout, and no prompt: a host key seen for the first time is
pinned and recorded as accepted on first use, unless `--strict-host-keys`
asks for the question, which is then put only to a person at the terminal.
A device is reached with whatever access it has (legacy SSH algorithms, the
Collector's own ssh client, telnet last), and the manifest records which.
Exit codes are the same for every
command: 0 when everything held, 1 when the work was done in part (some
devices did not answer, an archive did not verify), 2 when nothing could be
done (no testbed, an allowlist that will not load, a file that is no archive).

`init` asks only for what its flags left out, and only at a terminal; with
--subnet or --addresses given it asks nothing.

This module imports nothing beyond netstate and the standard library at load
time. `verify` never loads pyATS, so the recipient of an archive can check it
on a machine with no pyATS installed.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, TextIO

from netstate import __version__
from netstate.resilience import Resilience

DEFAULT_BASE_DIR = "snapshots"
# What `collect` runs with where a flag does not say otherwise.
DEFAULT_LOGIN_INTERVAL = Resilience.collector().login_interval
DEFAULT_CONNECT_RETRIES = Resilience.collector().connect_retries
DEFAULT_JUMP_HOST_SESSIONS = Resilience.collector().jump_host_sessions
STATUSES = ("parsed", "empty", "unparsed", "raw", "failed")
PYATS_MODULES = {"pyats", "genie", "unicon"}


def _out(text: str = "", stream: TextIO | None = None) -> None:
    print(text, file=stream or sys.stdout)


def _feature_list(value: str) -> list[str]:
    from netstate.collector import ALL_FEATURES

    text = value.strip().lower()
    if text == "all":
        return list(ALL_FEATURES)
    if text == "none":
        return []
    keys = [part.strip() for part in text.split(",") if part.strip()]
    unknown = [key for key in keys if key not in ALL_FEATURES]
    if unknown:
        raise argparse.ArgumentTypeError(
            f"unknown feature(s) {', '.join(unknown)}. "
            f"Choose from {', '.join(ALL_FEATURES)}, or 'all' or 'none'."
        )
    return keys


def _cidr(value: str) -> list[str]:
    parts = [part.strip() for part in value.split(",") if part.strip()]
    for part in parts:
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"not a subnet: {part}") from exc
    return parts


def _device_list(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def build_parser() -> argparse.ArgumentParser:
    from netstate.collector import (
        ALL_FEATURES,
        DEFAULT_COMMAND_TIMEOUT,
        DEFAULT_COMMANDS_FILE,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_CRAWL_DEPTH,
        DEFAULT_CRAWL_LIMIT,
        DEFAULT_DISCOVERY_MODE,
        DEFAULT_PROBE_LIMIT,
        DEFAULT_WORKERS,
        DISCOVERY_MODES,
    )

    parser = argparse.ArgumentParser(
        prog="disconet-collector",
        description="Read-only collection of network device state: collect, export, verify.",
    )
    parser.add_argument("--version", action="version", version=f"disconet-collector {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser(
        "collect",
        help="log in to the testbed's devices, send only allowlisted show commands, store a redacted snapshot",
        description=(
            "Log in to every device in a pyATS testbed over SSH, send only the commands "
            "in the allowlist, and store the answers, redacted, in a snapshot directory."
        ),
    )
    collect.add_argument("--testbed", required=True, metavar="PATH", help="pyATS testbed YAML")
    collect.add_argument("--devices", type=_device_list, metavar="A,B",
                         help="comma-separated subset of testbed devices (default: all)")
    collect.add_argument("--features", type=_feature_list, metavar="LIST",
                         help=f"optional groups to collect, comma-separated ({', '.join(ALL_FEATURES)}), "
                              f"or 'all' or 'none' (default: all the allowlist offers)")
    collect.add_argument("--mode", choices=list(DISCOVERY_MODES), default=DEFAULT_DISCOVERY_MODE,
                         help=f"how much a link must prove before it counts (default: {DEFAULT_DISCOVERY_MODE}); "
                              f"the commands sent are the same either way")
    collect.add_argument("--base-dir", default=DEFAULT_BASE_DIR, metavar="DIR",
                         help=f"where snapshot directories are written (default: {DEFAULT_BASE_DIR})")
    collect.add_argument("--commands", default=str(DEFAULT_COMMANDS_FILE), metavar="PATH",
                         help="show-command allowlist (default: the commands.yaml installed with netstate)")
    collect.add_argument("--connect-timeout", type=int, default=DEFAULT_CONNECT_TIMEOUT, metavar="SEC",
                         help=f"seconds to establish a session (default: {DEFAULT_CONNECT_TIMEOUT})")
    collect.add_argument("--command-timeout", type=int, default=DEFAULT_COMMAND_TIMEOUT, metavar="SEC",
                         help=f"seconds for one command (default: {DEFAULT_COMMAND_TIMEOUT})")
    collect.add_argument("--workers", type=int, default=DEFAULT_WORKERS, metavar="N",
                         help=f"devices collected in parallel (default: {DEFAULT_WORKERS})")
    collect.add_argument("--login-interval", type=_pause, default=DEFAULT_LOGIN_INTERVAL, metavar="SEC",
                         help="least time between two login starts, across all workers "
                              f"(default: {DEFAULT_LOGIN_INTERVAL:g}; 0 starts them as workers are free)")
    collect.add_argument("--connect-retries", type=int, default=DEFAULT_CONNECT_RETRIES, metavar="N",
                         help="further attempts at a device whose connect failed in a transient way "
                              "(refused, closed before a prompt, timed out), made after the others; "
                              f"a refused login is never made again (default: {DEFAULT_CONNECT_RETRIES})")
    collect.add_argument("--jump-host-sessions", type=_at_least_one, default=DEFAULT_JUMP_HOST_SESSIONS,
                         metavar="N",
                         help="sessions open at once through one jump host "
                              f"(default: {DEFAULT_JUMP_HOST_SESSIONS})")
    collect.add_argument("--session-log", action="store_true",
                         help="write the SSH dialog to session.log in the snapshot, credentials replaced")
    collect.add_argument("--double-enable", action="store_true",
                         help="send 'enable' a second time after login on every device")
    collect.add_argument("--no-legacy-ssh", action="store_true",
                         help="do not retry a refused ssh negotiation with the legacy algorithms the "
                              "device offers (SHA-1 key exchange, ssh-rsa, CBC). By default they are "
                              "tried, and the manifest records that they were needed")
    collect.add_argument("--no-telnet", action="store_true",
                         help="never log in over telnet. By default telnet, which sends the login in "
                              "clear, is tried last: only after every ssh route failed before a "
                              "password was sent, and the manifest records it")
    collect.add_argument("--strict-host-keys", action="store_true",
                         help="ask about each host key seen for the first time, at the terminal, and "
                              "refuse it where nobody is there to ask. By default a new key is pinned "
                              "without asking and recorded as accepted on first use; a key that "
                              "changed is refused either way")
    # Accepted and ignored: both were opt-ins before 0.5 and are the default
    # now, so a command line written for 0.4 still runs and means the same.
    collect.add_argument("--allow-legacy-ssh", action="store_true", help=argparse.SUPPRESS)
    collect.add_argument("--allow-telnet", action="store_true", help=argparse.SUPPRESS)
    collect.add_argument("--verify-reachability", action="store_true",
                         help="also ping the neighbour addresses each device learned; the only thing "
                              "sent that is not a show command, so off by default")
    collect.add_argument("--probe-limit", type=int, default=DEFAULT_PROBE_LIMIT, metavar="N",
                         help=f"maximum probes per device (default: {DEFAULT_PROBE_LIMIT})")
    collect.add_argument("--crawl", action="store_true",
                         help="also log in to switches the devices name over CDP/LLDP, inside --crawl-scope")
    collect.add_argument("--crawl-scope", type=_cidr, action="append", metavar="CIDR",
                         help="subnet the crawl may enter (repeatable, or comma-separated); "
                              "without one the crawl enters nothing")
    collect.add_argument("--crawl-depth", type=int, default=DEFAULT_CRAWL_DEPTH, metavar="N",
                         help=f"hops below the listed devices (default: {DEFAULT_CRAWL_DEPTH})")
    collect.add_argument("--crawl-limit", type=int, default=DEFAULT_CRAWL_LIMIT, metavar="N",
                         help=f"devices the crawl may visit in all (default: {DEFAULT_CRAWL_LIMIT})")
    collect.add_argument("-v", "--verbose", action="store_true", help="log the sessions to the terminal")
    collect.set_defaults(func=cmd_collect)

    export = sub.add_parser(
        "export",
        help="pack a snapshot into one archive: the collection, and the testbed without its secrets",
        description=(
            "Write one gzip-compressed tar file holding the collection and nothing else: the "
            "manifest, every raw and parsed file it names, the testbed with every credential "
            "replaced, and an export manifest with the SHA-256 of each file. Logs, .env, "
            "known_hosts and the estate database are never included."
        ),
    )
    export.add_argument("--snapshot", metavar="DIR",
                        help="snapshot directory (default: the newest under --base-dir)")
    export.add_argument("--base-dir", default=DEFAULT_BASE_DIR, metavar="DIR",
                        help=f"where to look for the newest snapshot (default: {DEFAULT_BASE_DIR})")
    export.add_argument("--testbed", default=None, metavar="PATH",
                        help="the testbed the run used (default: the one the manifest names)")
    export.add_argument("--output", default=None, metavar="FILE",
                        help="where to write the archive (default: beside the snapshot directory)")
    export.add_argument("--sign", action="store_true",
                        help="sign the export manifest with your Ed25519 key, created on first use")
    export.add_argument("--key", default=None, metavar="PATH",
                        help="the private key to sign with (implies --sign)")
    export.set_defaults(func=cmd_export)

    verify = sub.add_parser(
        "verify",
        help="check an export archive: every hash, the summary, the allowlist and any signature",
        description=(
            "Check an archive written by `disconet-collector export` in place, without unpacking it. "
            "Needs no device and no pyATS. Exit 0 when every check holds, 1 when any does "
            "not, 2 when the file is missing or is not a gzip-compressed tar."
        ),
    )
    verify.add_argument("archive", metavar="ARCHIVE", help="the .export.tar.gz file to check")
    verify.add_argument("--public-key", default=None, metavar="KEY",
                        help="the sender's public key line ('ed25519 <kid> <base64>'), or a file holding it")
    verify.add_argument("--allowlist", default=None, metavar="PATH",
                        help="the allowlist to compare with (default: the one installed with netstate)")
    verify.set_defaults(func=cmd_verify)
    _add_testbed_commands(sub)
    return parser


def _seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not 0 < seconds < float("inf"):
        raise argparse.ArgumentTypeError(f"must be a number of seconds above 0, not {value!r}")
    return seconds


def _pause(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = -1.0
    if not 0 <= seconds < float("inf"):
        raise argparse.ArgumentTypeError(f"must be a number of seconds, 0 or more, not {value!r}")
    return seconds


def _at_least_one(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        number = 0
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be a whole number, 1 or more, not {value!r}")
    return number


def _add_testbed_commands(sub: Any) -> None:
    """`init` and `finalize`: the testbed written for you, and corrected from a run."""
    from netstate.builder import DEFAULT_OUTPUT, SWEEP_FROM_JUMP, SWEEP_FROM_LOCAL
    from netstate.inventory import DEFAULT_SWEEP_WORKERS
    from netstate.platforms import DEFAULT_OS, platform_keys
    from netstate.probe import DEFAULT_SWEEP_TIMEOUT

    init = sub.add_parser(
        "init",
        help="write a testbed from a management range and/or a list of addresses",
        description=(
            "Ask every address on TCP/22, then on TCP/23 where 22 is silent, and write a pyATS "
            "testbed of the ones that answer: protocol and port as each answered, os from the SSH "
            "banner where it names one. Addresses in a file are probed like any other, and written "
            "even when silent. No range is too large; the number of addresses is printed first. "
            "IPv4 only. Given --subnet or --addresses, nothing is asked."
        ),
    )
    init.add_argument("--subnet", action="append", type=_cidr, metavar="CIDR",
                      help="management subnet to sweep (repeatable, or comma-separated)")
    init.add_argument("--addresses", metavar="FILE",
                      help="file of management addresses, one per line (or .csv, .xlsx); optional "
                           "columns: name, os, protocol (ssh or telnet). A line that is a subnet is swept")
    init.add_argument("--output", default=None, metavar="PATH",
                      help=f"the testbed to write (default: {DEFAULT_OUTPUT})")
    init.add_argument("--force", action="store_true",
                      help="replace --output if it is there; the old file is kept beside it as "
                           "<output>.bak, or .bak.1, .bak.2 where a backup is already there")
    init.add_argument("--name", default="", metavar="NAME",
                      help="the testbed's name (default: the output file's name)")
    init.add_argument("--jump-host", default="", metavar="ADDRESS",
                      help="Linux jump host the devices are reached through; the sweep runs from it "
                           "(needs bash). Its password is read from DISCONET_JUMP_PASSWORD")
    init.add_argument("--jump-user", default="", metavar="USER",
                      help="the jump host account (default: read from DISCONET_JUMP_USERNAME)")
    init.add_argument("--jump-port", type=int, default=22, metavar="N",
                      help="the jump host's SSH port (default: 22)")
    init.add_argument("--sweep-from", choices=[SWEEP_FROM_JUMP, SWEEP_FROM_LOCAL], default=SWEEP_FROM_JUMP,
                      help="with --jump-host, where the probes are sent from (default: jump). A jump "
                           "host that cannot run the sweep stops the command; it never becomes local by itself")
    init.add_argument("--sweep-workers", type=_at_least_one, default=DEFAULT_SWEEP_WORKERS, metavar="N",
                      help=f"addresses probed at once from this machine (default: {DEFAULT_SWEEP_WORKERS})")
    init.add_argument("--probe-timeout", type=_seconds, default=DEFAULT_SWEEP_TIMEOUT, metavar="SEC",
                      help=f"seconds one TCP connect may take (default: {DEFAULT_SWEEP_TIMEOUT})")
    init.add_argument("--default-os", choices=list(platform_keys()), default=DEFAULT_OS,
                      help=f"os written where the banner names none, marked as a guess (default: {DEFAULT_OS})")
    init.add_argument("--allow-legacy-ssh", action="store_true",
                      help="write allow_legacy_ssh into the testbed, as `collect --allow-legacy-ssh` on every run")
    init.add_argument("--allow-telnet", action="store_true",
                      help="write allow_telnet into the testbed, as `collect --allow-telnet` on every run")
    init.add_argument("--check", action="store_true",
                      help="then log in to each device once, in turn, to prove the credentials and the os. "
                           "Stops after 2 password refusals in a row, so the account is not locked out")
    init.add_argument("--check-limit", type=int, default=0, metavar="N",
                      help="with --check, log in to only the first N devices (default: all)")
    init.add_argument("-v", "--verbose", action="store_true", help="log the sweep to the terminal")
    init.set_defaults(func=cmd_init)

    finalize = sub.add_parser(
        "finalize",
        help="write back into the testbed what the last collect run proved",
        description=(
            "Read a collect run and correct the testbed from it: os as the device proved it, the "
            "hostname and platform it gave, the protocol and ssh options the login needed, "
            "double_enable where the run used it. A device that was not reached is commented out "
            "with the reason, never deleted. Without --snapshot it reads the newest run of the whole "
            "testbed and every run after it, so a later run of a few devices hides nothing. The "
            "previous file is kept as <testbed>.bak, and an existing backup is never overwritten."
        ),
    )
    finalize.add_argument("--testbed", default=None, metavar="PATH",
                          help="the testbed to correct (default: the one the run's manifest names)")
    finalize.add_argument("--snapshot", default=None, metavar="DIR",
                          help="the one collect run to read (default: the newest whole run under "
                               "--base-dir and every run after it)")
    finalize.add_argument("--base-dir", default=DEFAULT_BASE_DIR, metavar="DIR",
                          help=f"where to look for the runs (default: {DEFAULT_BASE_DIR})")
    finalize.add_argument("--dry-run", action="store_true",
                          help="show what would change and write nothing")
    finalize.set_defaults(func=cmd_finalize)


# --- init --------------------------------------------------------------------


def _ask(prompt: str) -> str:
    """One line from the terminal; an empty answer where the input has ended."""
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _yes(prompt: str) -> bool:
    return _ask(prompt).lower() in ("y", "yes")


def _init_request(args: argparse.Namespace, interactive: bool) -> Any:
    """The flags as a request, with what they left out asked for at a terminal.

    With --subnet or --addresses given, nothing is asked, not even whether to
    replace a file that is there: that is --force. Without either, a
    terminal is asked for the one thing that has no default, and offered the
    rest behind a single question whose default is no; no terminal, and the
    missing flag is named.
    """
    from netstate.builder import DEFAULT_OUTPUT, InitRefused, InitRequest

    request = InitRequest(
        subnets=[part for group in (args.subnet or []) for part in group],
        addresses_file=args.addresses or "",
        output=args.output or DEFAULT_OUTPUT,
        name=args.name,
        replace=args.force,
        jump_address=args.jump_host,
        jump_user=args.jump_user,
        jump_port=args.jump_port,
        sweep_from=args.sweep_from,
        workers=args.sweep_workers,
        timeout=args.probe_timeout,
        default_os=args.default_os,
        allow_legacy_ssh=args.allow_legacy_ssh,
        allow_telnet=args.allow_telnet,
        check=args.check,
        check_limit=args.check_limit,
    )
    if not request.subnets and not request.addresses_file:
        if not interactive:
            raise InitRefused("give --subnet CIDR (repeatable) or --addresses FILE; there is no terminal to ask at")
        answer = _ask("Management subnet(s) to sweep, or a file of addresses: ")
        if not answer:
            raise InitRefused("give --subnet CIDR (repeatable) or --addresses FILE")
        if Path(answer).expanduser().is_file():
            request.addresses_file = str(Path(answer).expanduser())
        else:
            request.subnets = [part for part in answer.replace(",", " ").split() if part]
        if _yes("Jump host, login check or another output file? (y/N) "):
            request.output = _ask(f"Testbed to write [{request.output}]: ") or request.output
            request.jump_address = request.jump_address or _ask("Linux jump host address (Enter: none): ")
            if request.jump_address and not request.jump_user:
                request.jump_user = _ask("Jump host user (Enter: read DISCONET_JUMP_USERNAME): ")
            request.check = request.check or _yes("Log in to each device once to check the login and os? (y/N) ")
        if not request.replace and Path(request.output).exists():
            # Only here, where questions are already being asked. With the
            # inputs given as flags an existing file is a refusal naming
            # --force, at a terminal as anywhere else.
            request.replace = _yes(f"{request.output} is already there. Replace it, keeping a backup "
                                   f"beside it? (y/N) ")
    return request


def cmd_init(args: argparse.Namespace) -> int:
    from netstate import builder

    interactive = sys.stdin.isatty()

    def progress(done: int, total: int) -> None:
        if done < total:
            _out(f"  {done} of {total} probed")

    terminal = builder.Terminal(
        say=_out, interactive=interactive,
        confirm_host_key=_confirm_host_key if interactive else None,
        progress=progress,
    )
    try:
        result = builder.run_init(_init_request(args, interactive), terminal)
    except builder.InitRefused as exc:
        _out(f"Refused: {exc}.")
        return 2
    _out()
    for line in builder.next_steps(result):
        _out(line)
    _out()
    return 0 if result.complete else 1


# --- finalize ----------------------------------------------------------------


def cmd_finalize(args: argparse.Namespace) -> int:
    from netstate import testbedgen

    try:
        done = testbedgen.finalize_run(
            testbed_path=args.testbed, snapshot=args.snapshot, base_dir=args.base_dir,
            write_file=not args.dry_run,
        )
    except (testbedgen.TestbedError, OSError) as exc:
        _out(f"Finalize refused: {exc}")
        _out("  Nothing was written.")
        return 2
    report = done.report
    _out()
    _out(f"Finalizing {done.testbed}")
    for number, root in enumerate(done.snapshots, 1):
        _out(f"  Run {number} of {len(done.snapshots)}: {root}"
             + (", the newest word on the devices it holds" if number > 1 else ""))
    for line in testbedgen.report_lines(report):
        _out(f"  {line}")
    _out()
    # By what was done to the file, not by what was counted: the two are
    # kept apart so that neither can be said of the other.
    if report.written:
        _out(f"  {report.changed} change(s) written to {done.testbed}"
             + (f"; the file as it was is kept as {report.backup}" if report.backup else ""))
    elif args.dry_run:
        _out(f"  {report.changed} change(s) found; nothing was written (--dry-run).")
    else:
        _out(f"  {done.testbed} already says everything the run(s) proved; nothing was written.")
    if report.os_corrected and len(report.collected_as_corrected) < len(report.os_corrected):
        _out("  Next: disconet-collector collect --testbed "
             f"{done.testbed}, for the device(s) whose os was corrected")
    _out()
    return 0


# --- collect -----------------------------------------------------------------


def _confirm_host_key(target: Any, keys: Sequence[Any]) -> bool:
    """The first-use prompt: show the fingerprints, pin only on an explicit yes."""
    _out()
    _out(f"  {target.device} ({target.pattern}) offers a host key that is not pinned:")
    for key in keys:
        _out(f"    {key.key_type:<22} {key.fingerprint}")
    _out("  Compare it with the device's own (for example `show crypto key mypubkey rsa`, "
         "`show ssh server` or `show system ssh`) or your records.")
    try:
        answer = input("  Trust and pin it? (y/N) ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


def device_note(device: dict) -> str:
    """What a collected device's row must still say: how the login was made, and a testbed that is wrong."""
    notes = []
    if device.get("declared_os"):
        notes.append(f"the testbed declares os: {device['declared_os']}; the device proved to run "
                     f"{device.get('os')} and was collected as that")
    if device.get("ssh_options"):
        notes.append(f"logged in only after adding legacy SSH algorithms ({device['ssh_options']})")
    if device.get("protocol"):
        notes.append(f"logged in over {device['protocol']}, in clear, after no ssh route reached "
                     f"this device; the testbed still says ssh")
    note = "; ".join(notes) + ". Correct the testbed" if notes else ""
    if device.get("ssh_client"):
        # Said whenever it happened: the next run falls back the same way by
        # itself, and a key this short is weak cryptography to fix on the device.
        bits = device.get("host_key_bits")
        why = (f"OpenSSH refuses this device's RSA host key of {bits} bits" if bits and bits < 1024
               else "OpenSSH could not talk to this device")
        said = f"logged in through {device['ssh_client']}: {why}"
        note = f"{note}; {said}" if note else said
    access = device.get("access") or {}
    more = []
    if access.get("privilege") == "user-exec":
        gaps = sum(1 for command in device.get("commands", []) if command.get("privilege_gap") is True)
        more.append(f"collected in user EXEC (enable was refused): {gaps} command(s) need privilege")
    if access.get("setup_refused"):
        more.append(f"the device refused {', '.join(access['setup_refused'])}")
    if str(access.get("host_key_trust") or "").startswith("accepted-new"):
        where = " on the jump host" if access.get("jump_hosts") else ""
        more.append(f"host key accepted on first use{where}")
    for text in more:
        note = f"{note}; {text}" if note else text
    return note


def collect_table(manifest: dict) -> list[str]:
    """One line per device: OS, connected, the count of each command status, and the error."""
    rows = [("Device", "OS", "Connected", *(s.capitalize() for s in STATUSES), "Note")]
    for name, device in sorted(manifest["devices"].items()):
        counts: dict[str, int] = {}
        for command in device["commands"]:
            # Probes are counted on their own line, as the summary counts them.
            if str(command.get("command", "")).startswith("ping "):
                continue
            counts[command["status"]] = counts.get(command["status"], 0) + 1
        rows.append((
            name, device.get("os") or "-", "yes" if device["connected"] else "no",
            *(str(counts[s]) if counts.get(s) else "-" for s in STATUSES),
            device.get("error") or device_note(device),
        ))
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]) - 1)]
    return ["  " + "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row[:-1])) + "  " + row[-1]
            for row in rows]


def cmd_collect(args: argparse.Namespace) -> int:
    from netstate import hostkeys
    from netstate.collector import (
        CollectionError,
        CommandNotAllowed,
        CommandPolicy,
        feature_label,
        missing_clients,
        run_collect,
    )

    try:
        policy = CommandPolicy.load(args.commands)
    # A malformed file (the engine turns its YAML error into a CollectionError)
    # or an entry that is not a show command is refused here, before any
    # device is contacted.
    except (CommandNotAllowed, CollectionError, OSError) as exc:
        _out(f"Refused: the allowlist did not load: {exc}")
        return 2
    features = list(policy.available_features) if args.features is None else \
        [key for key in args.features if key in policy.available_features]
    crawl_scope = [part for group in (args.crawl_scope or []) for part in group]
    strict = bool(args.strict_host_keys)
    _out(f"Collecting: {', '.join(feature_label(key) for key in features) or 'base state only'}")
    _out(f"Mode:       {args.mode}")
    ways = ["ssh"]
    if not args.no_legacy_ssh:
        ways.append("ssh with legacy algorithms")
    ways.append("the Collector's own ssh client")
    if not args.no_telnet:
        ways.append("telnet (in clear)")
    _out(f"Access:     {', then '.join(ways)}; what each device needed is recorded in the manifest")
    _out("Host keys:  " + (
        "asked about at the terminal on first use (--strict-host-keys)" if strict and sys.stdin.isatty()
        else "strict, and nobody is at a terminal to ask: a key that is not pinned is refused" if strict
        else "a new key is accepted on first use and pinned; a changed key is refused"))
    for note in missing_clients():
        _out(f"Note:       {note}")
    if args.crawl:
        _out(f"Crawl:      up to {args.crawl_limit} switch(es), {args.crawl_depth} hop(s), "
             f"inside {', '.join(crawl_scope) or 'no subnet (nothing will be entered)'}")
    try:
        manifest = run_collect(
            testbed_path=args.testbed,
            base_dir=args.base_dir,
            devices=args.devices,
            commands_file=args.commands,
            log_stdout=args.verbose,
            connect_timeout=args.connect_timeout,
            command_timeout=args.command_timeout,
            workers=args.workers,
            verify_reachability=args.verify_reachability,
            probe_limit=args.probe_limit,
            features=features,
            session_log=args.session_log,
            mode=args.mode,
            double_enable=args.double_enable,
            crawl=args.crawl,
            crawl_depth=args.crawl_depth,
            crawl_limit=args.crawl_limit,
            crawl_scope=crawl_scope,
            # The Collector's own position, passed explicitly: the engine's
            # defaults are the stricter ones another product relies on.
            allow_legacy_ssh=not args.no_legacy_ssh,
            allow_telnet=not args.no_telnet,
            # An explicit no on the command line is final: no `custom:` in the
            # testbed switches it back on.
            no_legacy_ssh=bool(args.no_legacy_ssh),
            no_telnet=bool(args.no_telnet),
            host_keys=hostkeys.STRICT if strict else hostkeys.ACCEPT_NEW,
            confirm_host_key=_confirm_host_key if strict and sys.stdin.isatty() else None,
            tolerate_unprivileged=True,
            # What a run owes fragile devices and the account it logs in
            # with: one device alone first, logins stopped after two
            # refusals in a row, transient failures tried again, logins
            # paced, a TCP probe before a login, a session looked after.
            resilience=Resilience.collector(
                login_interval=max(0.0, args.login_interval),
                connect_retries=max(0, args.connect_retries),
                jump_host_sessions=args.jump_host_sessions,
            ),
        )
    except CommandNotAllowed as exc:
        _out(f"Refused: {exc}")
        return 2
    except CollectionError as exc:
        _out(f"Collection failed: {exc}")
        return 2

    summary = manifest["summary"]
    root = Path(args.base_dir) / manifest["snapshot_id"]
    _out()
    _out(f"Snapshot {manifest['snapshot_id']}")
    for line in collect_table(manifest):
        _out(line)
    _out()
    _out(f"  Snapshot: {root}")
    _out(f"  Log:      {root / 'collect.log'}")
    if args.session_log:
        _out(f"  Session:  {root / 'session.log'} (SSH dialog, credentials removed)")
    if summary.get("redacted_lines"):
        _out(f"  Redacted: {summary['redacted_lines']} line(s) carrying credential material")
    if summary.get("probes_sent"):
        failed = summary.get("probes_failed")
        _out(f"  Probes:   {summary['probes_sent']} ping(s) to learned neighbours"
             + (f", {failed} could not complete" if failed else ""))
    crawl = manifest.get("crawl") or {}
    if crawl.get("enabled"):
        _out(f"  Crawl:    {len(crawl.get('visited') or [])} device(s) visited, "
             f"{len(crawl.get('refused') or [])} declined")
    for line in manifest.get("logins_stopped") or []:
        _out(f"  Stopped:  {line}")
    for device in sorted(manifest["devices"].values(), key=lambda entry: entry["name"]):
        if not device["connected"] and device.get("connect_log"):
            _out(f"  {device['name']}: SSH dialog in {root / device['connect_log']} (redacted)")
    _out()
    if summary["devices_connected"] == 0:
        _out("No device was reachable; nothing was collected.")
        return 1
    not_attempted = sum(
        1 for device in manifest["devices"].values() if device.get("failure_kind") == "not-attempted"
    )
    unreachable = summary["devices_total"] - summary["devices_connected"] - not_attempted
    # A command a user-EXEC session was refused is a privilege gap, said
    # apart from the commands that failed; the run is partial either way.
    refused = sum(
        1 for device in manifest["devices"].values() for command in device["commands"]
        if command.get("privilege_gap") is True and command.get("status") == "failed"
    )
    failed = max(0, summary["commands_failed"] - refused)
    gaps = summary.get("commands_privilege_gap", 0)
    if unreachable or failed or gaps or not_attempted:
        _out("Incomplete: "
             + (f"{not_attempted} device(s) not attempted (logins stopped), " if not_attempted else "")
             + f"{unreachable} device(s) unreachable, {failed} "
             f"command(s) failed"
             + (f", {gaps} command(s) not answered without privilege (user EXEC)" if gaps else "")
             + ". The snapshot is usable but partial.")
        return 1
    return 0


# --- export ------------------------------------------------------------------


def _newest_snapshot(base_dir: Path | str) -> Path | None:
    """The run with the latest created_at in its manifest; the name breaks a tie."""
    from netstate import store

    runs = []
    for path in store.iter_snapshot_dirs(base_dir):
        try:
            created = str(json.loads((path / "manifest.json").read_text(encoding="utf-8")).get("created_at") or "")
        except (OSError, ValueError, AttributeError):
            continue
        runs.append((created, path.name, path))
    return max(runs)[2] if runs else None


def cmd_export(args: argparse.Namespace) -> int:
    from netstate import export as exports
    from netstate.collector import CollectionError

    if not args.snapshot:
        newest = _newest_snapshot(args.base_dir)
        if newest is None:
            _out(f"No snapshot given and nothing under {args.base_dir} looks like one. "
                 f"Pass --snapshot, or collect first.")
            return 2
        args.snapshot = str(newest)
        _out(f"  Snapshot: {newest}, the newest run there")
    _out()
    _out(f"Exporting {args.snapshot}")
    try:
        result = exports.export_snapshot(
            args.snapshot, testbed=args.testbed, output=args.output,
            sign=args.sign or bool(args.key), key_path=args.key,
        )
    # OSError too: the backstop for an I/O failure the engine did not turn
    # into a refusal, so the operator reads a refusal and exit 2, not a traceback.
    except (CollectionError, OSError) as exc:
        _out(f"Export refused: {exc}")
        _out("  Nothing was written.")
        return 2

    _out(f"  Archive:  {result.path}")
    _out(f"  Size:     {exports.human_size(result.size)} ({result.size:,} bytes)")
    _out(f"  SHA-256:  {result.sha256}")
    _out(f"  Files:    {result.member_count} (the manifest, {result.collected_files} collected file(s), "
         f"the testbed and the export manifest" + (", and its signature)" if result.signed else ")"))
    _out(f"  Testbed:  {result.testbed_source}, {result.redacted_values} credential value(s) replaced; "
         f"%ENV and %ASK references and usernames kept, comments dropped")
    if result.left_out:
        _out(f"  Left out: {len(result.left_out)} file(s) in raw/ or state/ that the manifest does not name:")
        for name in result.left_out[:10]:
            _out(f"            {name}")
        if len(result.left_out) > 10:
            _out(f"            and {len(result.left_out) - 10} more")
    if result.synthetic:
        _out(f"  Demo:     {result.synthetic_notice or 'the synthetic demonstration estate'}")
    for warning in result.warnings:
        _out(f"  Note:     {warning}")
    if result.signed:
        made = "created now, " if result.key_created else ""
        _out(f"  Signed:   with {result.key_path} ({made}kept for every export)")
        _out(f"  Public key: {result.public_key_line or ''}")
        _out(f"            {exports.SECOND_CHANNEL}")
    _out()
    _out(f"  Before sending: the archive carries each device's raw/ text as collected, already "
         f"redacted; read it in the snapshot if you have not. `disconet-collector verify {result.path}` "
         f"shows what the recipient will check")
    _out(f"  Next: {exports.NEXT_STEP}, e.g.")
    _out(f"        age -r <their age public key> -o {result.path}.age {result.path}")
    _out()
    return 0


# --- verify ------------------------------------------------------------------


def cmd_verify(args: argparse.Namespace) -> int:
    from netstate import export as exports

    report = exports.verify_archive(args.archive, public_key=args.public_key, allowlist=args.allowlist)
    _out()
    # The archive is someone else's, and the summary is built from what it
    # says; a summary that cannot be printed has not been shown to hold.
    try:
        lines = list(exports.summary_lines(report))
    except Exception as exc:  # noqa: BLE001 - any failure, said as a result
        for problem in report.problems:
            _out(f"  {problem}")
        _out(f"Result: FAILED (the summary could not be printed: {type(exc).__name__})")
        _out()
        return 2 if not report.readable else 1
    for line in lines:
        _out(line)
    _out()
    if not report.readable:
        return 2
    return 0 if report.ok else 1


def _setup_logging(verbose: bool) -> None:
    terminal = logging.INFO if verbose else logging.WARNING
    logging.basicConfig(
        level=terminal,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    # The Collector's own logger records everything, so a run's collect.log
    # says which way in was used, what was tried again and what timed out
    # without -v. A record goes to every handler above its logger whatever
    # the root logger's level is, so the terminal is kept as it was by its
    # handler's level: warnings, and with -v the rest.
    for handler in logging.getLogger().handlers:
        if handler.level == logging.NOTSET:
            handler.setLevel(terminal)
    logging.getLogger("netstate").setLevel(logging.DEBUG)
    # The terminal also gets what pyATS, unicon and Genie log, and a library
    # that warns about device output quotes it: every record printed here
    # goes through the redaction of failure text first.
    from netstate.collector import RedactingFilter

    for handler in logging.getLogger().handlers:
        if not any(isinstance(present, RedactingFilter) for present in handler.filters):
            handler.addFilter(RedactingFilter(whole=True))


def main(argv: Sequence[str] | None = None) -> int:
    # Everything a run writes, and every process it starts (pyATS), is
    # readable by its owner only: a snapshot describes a customer's network.
    from netstate.private import owner_only_umask

    owner_only_umask()
    args = build_parser().parse_args(argv)
    _setup_logging(getattr(args, "verbose", False))
    try:
        return args.func(args)
    except ImportError as exc:
        if (exc.name or "").split(".")[0] not in PYATS_MODULES:
            raise
        _out(f"pyATS is not installed in this Python ({exc}). Install the collector into a "
             f"virtualenv on Linux (`pip install disconet-collector`); on Windows, use WSL2.")
        return 2
    except Exception as exc:  # noqa: BLE001 - a defect: reported as Python reports one, redacted
        # Python would print this traceback itself, with the exception's words
        # as the library wrote them, and a library that fails on device output
        # quotes it. The same traceback is printed here with those words
        # redacted, and the exit status is the one Python gives a traceback.
        try:
            from netstate.collector import format_exception_redacted
        except Exception:  # noqa: BLE001 - nothing to redact with: the defect is in the engine itself
            raise exc from None
        _out(format_exception_redacted(exc), sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
