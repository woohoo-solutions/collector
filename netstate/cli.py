"""The Collector's command line: init, collect, finalize, export, verify and support-bundle.

    disconet-collector init --subnet 192.0.2.0/24
    disconet-collector collect --testbed testbed.yaml
    disconet-collector collect --testbed testbed.yaml --retry-failed
    disconet-collector export
    disconet-collector verify <file>.export.tar.gz
    disconet-collector support-bundle

`python -m netstate` is the same command.

Plain text on stdout. `collect` says what it is about to do and, at a
terminal, asks one question: Enter starts it with everything, `s` opens the
settings (which feature groups, how many devices at once). `--yes` or an
explicit `--features` skips the question, and without a terminal nothing is
ever asked: what happens is what the flags and the defaults say. Logins the
testbed refers to and the environment lacks are asked for at a terminal and
kept in memory only.

A device is reached with whatever access it has (legacy SSH algorithms, the
Collector's own ssh client, telnet last), and the manifest records which. A
host key seen for the first time is pinned and recorded as accepted on first
use, unless `--strict-host-keys` asks for the question.

Exit codes are the same for every command (EXIT_CODES): 0 when everything
held, 1 when the work was done in part, 2 when the command was refused
before it started, 3 when `collect` reached no device at all, 130 when it
was interrupted, 70 on an internal error.

This module imports nothing beyond netstate and the standard library at load
time. `verify` never loads pyATS, so the recipient of an archive can check it
on a machine with no pyATS installed.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import logging
import os
import signal
import sys
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TextIO

from netstate import __version__
from netstate.resilience import Resilience

DEFAULT_BASE_DIR = "snapshots"
# What `collect` runs with where a flag does not say otherwise.
DEFAULT_LOGIN_INTERVAL = Resilience.collector().login_interval
DEFAULT_LOGIN_HOLD = Resilience.collector().login_hold
DEFAULT_CONNECT_RETRIES = Resilience.collector().connect_retries
DEFAULT_JUMP_HOST_SESSIONS = Resilience.collector().jump_host_sessions
STATUSES = ("parsed", "empty", "unparsed", "raw", "failed")
PYATS_MODULES = {"pyats", "genie", "unicon"}
PROGRAM = "disconet-collector"
DEFAULT_TESTBED = "testbed.yaml"
# The annotated example testbed, installed beside this module (package data).
EXAMPLE_TESTBED = Path(__file__).with_name("testbed.example.yaml")

EXIT_COMPLETE = 0
EXIT_PARTIAL = 1
EXIT_REFUSED = 2
EXIT_NOTHING = 3
EXIT_INTERNAL = 70
EXIT_INTERRUPTED = 130
EXIT_CODES = """\
exit codes:
  0    everything held: every device was collected, the archive verified
  1    done in part: some devices or commands were not collected (the summary
       says which and what to do), or an archive did not verify
  2    refused before starting: a missing or unreadable testbed, a login that
       is not set, an allowlist that will not load, a file that is no archive
  3    collect reached no device at all; nothing was collected
  70   internal error; the details are in the file the message names
  130  interrupted (Ctrl-C, SIGTERM or SIGHUP); what finished is kept
"""

# Replaced in tests. A run abandoned on a second Ctrl-C still has sessions
# open in worker threads, which Python would wait for at exit.
_hard_exit = os._exit


class _Refused(Exception):
    """The command cannot start; each line says why, in words an operator can act on."""

    def __init__(self, *lines: str) -> None:
        super().__init__(*lines)
        self.lines = list(lines)


def _interactive() -> bool:
    """Whether somebody is at a terminal to be asked: stdin to answer on, and stdout to read the question on.

    `collect > run.txt` has a keyboard and nobody who can see a question;
    it is asked nothing, as a run from cron is.
    """
    try:
        return bool(sys.stdin.isatty()) and bool(sys.stdout.isatty())
    except (AttributeError, ValueError):
        return False


# Set once stdout cannot be written to any more (`collect | head`, a terminal
# that hung up). The command goes on and ends with its own exit code; it
# just has nobody left to tell.
_stdout_gone = False


def _out(text: str = "", stream: TextIO | None = None) -> None:
    """One line, written through at once so a piped run shows it as it happens."""
    global _stdout_gone
    if _stdout_gone and stream is None:
        return
    try:
        print(text, file=stream or sys.stdout, flush=True)
    except (OSError, ValueError):
        if stream is not None:
            return
        _stdout_gone = True
        # Python flushes stdout once more as it exits, and would report the
        # same dead pipe then: point it somewhere that takes the bytes.
        with contextlib.suppress(Exception):
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _feature_list(value: str) -> list[str]:
    """`--features`: all, none, a list to collect, or a list with `-name` to leave out.

    `ospf,bgp` collects those two; `all,-multicast,-lsdb` (or `-multicast,-lsdb`
    alone) collects every group but those. Order is the allowlist's.
    """
    from netstate.collector import ALL_FEATURES

    parts = [part.strip() for part in value.strip().lower().split(",") if part.strip()]
    excluded = [part[1:].strip() for part in parts if part.startswith("-")]
    included = [part for part in parts if not part.startswith("-")]
    names = f"Choose from {', '.join(ALL_FEATURES)}, or 'all' or 'none'"
    if not parts:
        raise argparse.ArgumentTypeError(f"no feature group was named. {names}.")
    unknown = [key for key in [*included, *excluded] if key not in ALL_FEATURES and key not in ("all", "none")]
    if unknown:
        raise argparse.ArgumentTypeError(f"unknown feature group(s): {', '.join(unknown)}. {names}.")
    if "all" in excluded or "none" in excluded:
        raise argparse.ArgumentTypeError(
            "'-all' and '-none' mean nothing: write 'none' to collect the base state only, or put - before "
            "the groups to leave out (all,-multicast)."
        )
    if "none" in included:
        if len(included) > 1 or excluded:
            raise argparse.ArgumentTypeError("'none' stands alone: it collects the base state only")
        return []
    wanted = list(ALL_FEATURES) if "all" in included or not included else \
        [key for key in ALL_FEATURES if key in included]
    return [key for key in wanted if key not in excluded]


def _cidr(value: str) -> list[str]:
    parts = [part.strip() for part in value.split(",") if part.strip()]
    from netstate.crawl import parse_fence

    for part in parts:
        try:
            ipaddress.ip_network(part, strict=False)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"not a subnet: {part}") from exc
        try:
            # An address with its mask wider than a /16 is refused, both readings named.
            parse_fence([part])
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc
    return parts


def _subnet(value: str) -> list[str]:
    """`init --subnet`: refused as `init` words it, with both readings of a wide address with its mask."""
    from netstate.inventory import InventoryError, parse_subnet

    parts = [part.strip() for part in value.split(",") if part.strip()]
    for part in parts:
        try:
            parse_subnet(part)
        except InventoryError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from exc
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
        prog=PROGRAM,
        description="The Collector: read-only collection of network device state. "
                    "init, collect, export, verify; finalize and support-bundle beside them.",
        epilog=EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"disconet-collector {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser(
        "collect",
        help="log in to the testbed's devices, send only allowlisted show commands, store a redacted snapshot",
        description=(
            "Log in to every device in a pyATS testbed, send only the commands in the "
            "allowlist, and store the answers, redacted, in a snapshot directory. At a "
            "terminal it says what it will do and asks once: Enter starts it with "
            "everything, s opens the settings. Without a terminal it asks nothing. "
            "Afterwards it corrects the testbed from what the run proved (as `finalize` "
            "does, keeping a backup) and says what to do next."
        ),
        epilog=EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    collect.add_argument("--testbed", default=None, metavar="PATH",
                         help=f"pyATS testbed YAML (default: {DEFAULT_TESTBED} here; with --retry-failed, "
                              f"the one that run used)")
    collect.add_argument("--devices", type=_device_list, metavar="A,B",
                         help="comma-separated subset of testbed devices (default: all)")
    collect.add_argument("--features", type=_feature_list, metavar="LIST",
                         help=f"optional groups to collect, comma-separated ({', '.join(ALL_FEATURES)}), "
                              f"or 'all' or 'none'; a name after - is left out, as in "
                              f"all,-multicast,-lsdb. A value that begins with - needs the = form: "
                              f"--features=-multicast (default: all the allowlist offers). Given, "
                              f"the start question is not asked")
    collect.add_argument("-y", "--yes", action="store_true",
                         help="start without the question at the terminal, with everything the flags "
                              "and any remembered settings say")
    collect.add_argument("--retry-failed", action="store_true",
                         help="collect again only the devices of an earlier run that were not logged in "
                              "to, or have commands that failed or were not sent, and merge both into "
                              "one new snapshot that `export` ships as the whole estate")
    collect.add_argument("--snapshot", default=None, metavar="DIR",
                         help="with --retry-failed, the run to go back to (default: the newest run of "
                              "the whole testbed under --base-dir)")
    collect.add_argument("--no-finalize", action="store_true",
                         help="do not correct the testbed after the run. By default what the run proved "
                              "(os, hostname, the ssh options or protocol a login needed) is written "
                              "back, the file as it was is kept as a backup, and no device is disabled")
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
    collect.add_argument("--workers", type=_at_least_one, default=None, metavar="N",
                         help=f"devices collected in parallel (default: {DEFAULT_WORKERS})")
    collect.add_argument("--login-interval", type=_pause, default=DEFAULT_LOGIN_INTERVAL, metavar="SEC",
                         help="least time between two login starts, across all workers "
                              f"(default: {DEFAULT_LOGIN_INTERVAL:g}; 0 starts them as workers are free)")
    collect.add_argument("--login-hold", type=_hold, default=DEFAULT_LOGIN_HOLD, metavar="SEC",
                         help="how long a login that has not yet shown a password prompt keeps the next "
                              "one with its credential waiting, and the next login through the same jump "
                              "host; raise it for devices slow to ask. Above 0 "
                              f"(default: {DEFAULT_LOGIN_HOLD:g})")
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
    collect.add_argument("-v", "--verbose", action="store_true",
                         help="also print the run's log and the sessions to the terminal; without it "
                              "the terminal gets one line per device and collect.log gets the rest")
    collect.set_defaults(func=cmd_collect)

    export = sub.add_parser(
        "export",
        help="pack a snapshot into one archive: the collection, and the testbed without its secrets",
        description=(
            "Write one gzip-compressed tar file holding the collection and nothing else: the "
            "manifest, every raw and parsed file it names, the testbed with every credential "
            "replaced, and an export manifest with the SHA-256 of each file. Logs, "
            "known_hosts and the estate database are never included. Without --snapshot it "
            "takes the newest run of the whole testbed (after `collect --retry-failed`, the "
            "merged one), never a later run of a few devices, and it warns when what it "
            "ships is part of the estate or a run that was interrupted."
        ),
        epilog=EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    export.add_argument("--snapshot", metavar="DIR",
                        help="snapshot directory (default: the newest run of the whole testbed "
                             "under --base-dir)")
    export.add_argument("--base-dir", default=DEFAULT_BASE_DIR, metavar="DIR",
                        help=f"where to look for the runs (default: {DEFAULT_BASE_DIR})")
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

    bundle = sub.add_parser(
        "support-bundle",
        help="pack a run's log, failures and versions into one archive to send when asking for help",
        description=(
            "Write one archive holding a run's collect.log, the manifest, failures.txt, the "
            "versions involved and, for each device that failed, the login part of its session "
            "transcript. It holds no answer to a show command (no raw/ or state/ file) and no "
            "testbed; it does hold failure messages that quote a device, redacted. Every file "
            "in it is redacted again as it is packed, and each is listed. Nothing is sent "
            "anywhere: the file is yours to read and to send."
        ),
        epilog=EXIT_CODES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    bundle.add_argument("--snapshot", default=None, metavar="DIR",
                        help="the run to pack (default: the newest directory under --base-dir, "
                             "finished or not)")
    bundle.add_argument("--base-dir", default=DEFAULT_BASE_DIR, metavar="DIR",
                        help=f"where to look for the run (default: {DEFAULT_BASE_DIR})")
    bundle.add_argument("--output", default=None, metavar="FILE",
                        help="where to write the archive (default: beside the run's directory)")
    bundle.set_defaults(func=cmd_support_bundle)
    return parser


def _seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        seconds = 0.0
    if not 0 < seconds < float("inf"):
        raise argparse.ArgumentTypeError(f"must be a number of seconds above 0, not {value!r}")
    return seconds


def _hold(value: str) -> float:
    """--login-hold: a number of seconds above 0 (0 would hold a login's place for ever)."""
    try:
        seconds = float(value)
    except ValueError:
        seconds = -1.0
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
        epilog=(
            "An annotated example of every form a device block can take (telnet, a jump host, a "
            f"second login, a line password, enable twice) is installed with the Collector: {EXAMPLE_TESTBED}"
        ),
    )
    init.add_argument("--subnet", action="append", type=_subnet, metavar="CIDR",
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
                      help="write allow_legacy_ssh: true into the testbed. `collect` tries legacy ssh "
                           "algorithms by default either way; the line matters to a tool that runs the "
                           "engine with them off")
    telnet = init.add_mutually_exclusive_group()
    telnet.add_argument("--allow-telnet", action="store_true",
                        help="write allow_telnet: true into the testbed. `collect` tries telnet last by "
                             "default either way; the line matters to a tool that runs the engine with it off")
    telnet.add_argument("--no-telnet", action="store_true",
                        help="with --check, log in to no device over telnet: one that offers only telnet is "
                             "named and left out. It is still written into the testbed as telnet; give "
                             "--no-telnet to `collect` too")
    init.add_argument("--check", action="store_true",
                      help="then log in to each device once, in turn, to prove the credentials and the os. "
                           "Stops after 2 password refusals in a row, so the account is not locked out")
    init.add_argument("--check-limit", type=int, default=0, metavar="N",
                      help="with --check, log in to only the first N devices (default: all)")
    init.add_argument("--yes", action="store_true",
                      help="sweep more than a /16 (65,534 addresses) without asking; without it, a sweep "
                           "that large is asked about at a terminal and refused without one")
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
        no_telnet=args.no_telnet,
        check=args.check,
        check_limit=args.check_limit,
        large_sweep=args.yes,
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
    for line in builder.next_steps(result, no_telnet=args.no_telnet):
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
    """How a collected device's login differed from plain ssh, and a testbed that is wrong."""
    from netstate import runreport

    return runreport.device_note(device)


def collect_table(manifest: dict) -> list[str]:
    """The end-of-run device table (:func:`netstate.runreport.table_lines`)."""
    from netstate import runreport

    return runreport.table_lines(manifest)


@dataclass
class _Testbed:
    """What `collect` reads of the testbed before pyATS does: enough to say what will happen."""

    path: Path
    text: str
    # Device name -> the os its block declares ("" where it declares none in plain words).
    devices: dict[str, str] = field(default_factory=dict)
    jump_hosts: set[str] = field(default_factory=set)
    # Device name -> the line that says why its `os:` cannot be collected.
    unknown_os: dict[str, str] = field(default_factory=dict)
    # Device name -> the jump hosts on its way, the DISCONET_* variables its
    # own block refers to, and whether it carries a default login of its own.
    proxies: dict[str, set[str]] = field(default_factory=dict)
    refs: dict[str, list[str]] = field(default_factory=dict)
    own_login: set[str] = field(default_factory=set)
    # The variables everything outside the device blocks refers to.
    common_refs: list[str] = field(default_factory=list)

    def targets(self, named: Sequence[str] | None = None) -> list[str]:
        """The devices a run logs in to and collects: the ones named, or every one that is no jump host."""
        return list(named) if named else [name for name in self.devices if name not in self.jump_hosts]

    def needed_variables(self, targets: Sequence[str]) -> list[str]:
        """The DISCONET_* variables the logins of these devices, and of the jump hosts on their way, resolve."""
        names: list[str] = []
        blocks = list(targets)
        blocks += [hop for name in targets for hop in sorted(self.proxies.get(name, ())) if hop not in blocks]
        if not self.devices or any(name not in self.own_login for name in targets if name in self.devices):
            names += self.common_refs
        for name in blocks:
            names += self.refs.get(name, [])
        return list(dict.fromkeys(names))


def _yaml_get(node: Any, key: str) -> Any:
    """The value node under a key of a YAML mapping node, merge keys (`<<`) followed."""
    import yaml

    if not isinstance(node, yaml.MappingNode):
        return None
    merged: list[Any] = []
    for key_node, value_node in node.value:
        if getattr(key_node, "value", None) == key:
            return value_node
        if getattr(key_node, "value", None) == "<<":
            merged += value_node.value if isinstance(value_node, yaml.SequenceNode) else [value_node]
    for other in merged:
        found = _yaml_get(other, key)
        if found is not None:
            return found
    return None


def _inspect_testbed(path: Path, known_os: Sequence[str]) -> _Testbed:
    """Read the testbed as text and as YAML, and refuse in one plain line what pyATS would refuse in many."""
    import yaml

    from netstate import export as exports

    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise _Refused(f"the testbed {path} is not there. Pass --testbed PATH, or write one with "
                       f"`{PROGRAM} init`.") from None
    except IsADirectoryError:
        raise _Refused(f"{path} is a directory, not a testbed file. Pass --testbed PATH.") from None
    except PermissionError:
        raise _Refused(f"the testbed {path} cannot be read: this user has no permission to read it.") from None
    except UnicodeDecodeError:
        raise _Refused(f"the testbed {path} is not a text file (it is not UTF-8).") from None
    except OSError as exc:
        raise _Refused(f"the testbed {path} cannot be read: {exc.strerror or 'the system refused'}.") from None
    try:
        root = yaml.compose(text, Loader=yaml.SafeLoader)
    except yaml.YAMLError as exc:
        raise _Refused(f"the testbed {path} is not valid YAML: {exports.yaml_problem(exc)}. "
                       f"Correct that line and run again.") from None
    from netstate import credentials

    found = _Testbed(path=path, text=text)
    devices = _yaml_get(root, "devices")
    if not isinstance(devices, yaml.MappingNode) or not devices.value:
        if _yaml_get(root, "extends") is not None:
            found.common_refs = credentials.referenced(text)
            return found  # its devices are in the file it extends; pyATS reads that
        raise _Refused(f"the testbed {path} defines no devices: it has no `devices:` section with a "
                       f"device in it. `{PROGRAM} init` writes one.")
    lines = text.splitlines()
    in_a_block: set[int] = set()
    for key_node, block in devices.value:
        name = str(getattr(key_node, "value", ""))
        if isinstance(key_node, yaml.ScalarNode) and key_node.tag != "tag:yaml.org,2002:str":
            # `2960:` is a number to YAML, `true:` a boolean, `2026-12-16:` a
            # date, and a device's name must be text: pyATS takes the key as
            # it is and the run then knows the device under no name at all.
            raise _Refused(
                f"the device name {name} (line {key_node.start_mark.line + 1} of {path}) is read by YAML "
                f"as a {key_node.tag.rsplit(':', 1)[-1]}, not as a name. Write it in quotes: \"{name}\":"
            )
        span = range(key_node.start_mark.line, max(block.end_mark.line, key_node.start_mark.line + 1))
        in_a_block.update(span)
        found.refs[name] = credentials.referenced("\n".join(lines[span.start:span.stop]))
        if _yaml_get(_yaml_get(block, "credentials"), "default") is not None:
            found.own_login.add(name)
        os_node = _yaml_get(block, "os")
        os_name = str(os_node.value).strip() if isinstance(os_node, yaml.ScalarNode) else ""
        found.devices[name] = "" if "%" in os_name else os_name
        if os_name and "%" not in os_name and os_name not in known_os:
            found.unknown_os[name] = (
                f"{name} has os: {os_name} (line {os_node.start_mark.line + 1} of {path}), which the "
                f"Collector does not know. Known: {', '.join(known_os)}."
            )
        connections = _yaml_get(block, "connections")
        for _key, connection in (connections.value if isinstance(connections, yaml.MappingNode) else ()):
            proxy = _yaml_get(connection, "proxy")
            hops = proxy.value if isinstance(proxy, yaml.SequenceNode) else [proxy]
            for hop in hops:
                if isinstance(hop, yaml.ScalarNode):
                    found.jump_hosts.add(str(hop.value))
                    found.proxies.setdefault(name, set()).add(str(hop.value))
    found.jump_hosts &= set(found.devices)
    found.common_refs = credentials.referenced(
        "\n".join(line for number, line in enumerate(lines) if number not in in_a_block)
    )
    return found


def settings_path(testbed: Path | str) -> Path:
    """Where `collect` remembers a choice made at its start question: beside the testbed."""
    testbed = Path(testbed)
    return testbed.with_name(f"{testbed.stem}.settings.yaml")


def _load_settings(path: Path) -> dict[str, Any]:
    """The remembered choice, {} where there is none; a file that cannot be used is said and ignored."""
    import yaml

    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise ValueError("it is not a list of settings")
        settings: dict[str, Any] = {}
        if data.get("features") is not None:
            settings["features"] = _feature_list(str(data["features"]))
            settings["features_text"] = str(data["features"])
        if data.get("workers") is not None:
            settings["workers"] = _at_least_one(str(data["workers"]))
        return settings
    except (OSError, ValueError, yaml.YAMLError, argparse.ArgumentTypeError) as exc:
        reason = str(exc).splitlines()[0] if str(exc) else "it cannot be read"
        _out(f"Note:       {path} is ignored ({reason}); delete or correct it")
        return {}


def _save_settings(path: Path, features_text: str, workers: int) -> None:
    text = (
        f"# Written by the Collector on {datetime.now(UTC):%Y-%m-%d}, because you answered yes to\n"
        f"# \"Remember this for the next run?\" at the start of `{PROGRAM} collect`.\n"
        f"# Only `collect` with this testbed reads it. A flag on the command line always wins.\n"
        f"# Delete this file to go back to collecting everything.\n"
        f"features: {features_text}\n"
        f"workers: {workers}\n"
    )
    path.write_text(text, encoding="utf-8")


def _features_text(chosen: Sequence[str], available: Sequence[str]) -> str:
    left_out = [key for key in available if key not in chosen]
    if not left_out:
        return "all"
    if not chosen:
        return "none"
    return ",".join(["all", *(f"-{key}" for key in left_out)])


def _settings_dialog(available: Sequence[str], chosen: list[str], workers: int) -> tuple[list[str], int]:
    """The questions behind `s`: which groups to leave out, how many devices at once."""
    from netstate.collector import feature_label

    _out()
    _out("  Optional groups. Everything is collected unless you leave some out:")
    cells = [f"{number:>3} {key:<11} {feature_label(key)}" for number, key in enumerate(available, 1)]
    width = max((len(cell) for cell in cells), default=0) + 2
    for start in range(0, len(cells), 2):
        _out("  " + "".join(cell.ljust(width) for cell in cells[start:start + 2]).rstrip())
    for _attempt in range(3):
        answer = _ask("  Leave out (numbers or names, separated by commas; Enter: none): ")
        left_out, unknown = [], []
        for part in answer.replace(",", " ").split():
            key = part.lower().lstrip("-")
            if key.isdigit() and 1 <= int(key) <= len(available):
                left_out.append(available[int(key) - 1])
            elif key in available:
                left_out.append(key)
            else:
                unknown.append(part)
        if not unknown:
            chosen = [key for key in available if key not in left_out]
            break
        _out(f"  Not a group: {', '.join(unknown)}")
    answer = _ask(f"  Devices collected at the same time [{workers}]: ")
    if answer:
        try:
            workers = _at_least_one(answer)
        except argparse.ArgumentTypeError:
            _out(f"  Kept at {workers}: {answer!r} is not a whole number, 1 or more")
    return chosen, workers


def _command_line(*parts: str | None) -> str:
    return " ".join([PROGRAM, *(str(part) for part in parts if part)])


def _base_flag(args: argparse.Namespace) -> str | None:
    return None if str(args.base_dir) == DEFAULT_BASE_DIR else f"--base-dir {args.base_dir}"


def _access_flags(args: argparse.Namespace) -> list[str]:
    """The run's own restrictions, for the next command it prints.

    They are not remembered between runs: a suggested command without them
    would log in over telnet, or pin a key unasked, after a run that said no.
    """
    return [flag for flag, given in (
        ("--no-legacy-ssh", args.no_legacy_ssh),
        ("--no-telnet", args.no_telnet),
        ("--strict-host-keys", args.strict_host_keys),
        # How the devices were logged in to, so the retry logs in the same
        # way (0.5.0 left it out, and a retry after --double-enable sent one).
        ("--double-enable", getattr(args, "double_enable", False)),
    ) if given]


def _retry_base(args: argparse.Namespace) -> Any:
    """The run `--retry-failed` goes back to."""
    from netstate import merge

    if args.snapshot:
        try:
            run = merge.Run(Path(args.snapshot), merge.read_manifest(args.snapshot))
        except merge.MergeError as exc:
            raise _Refused(f"{exc}. Point --snapshot at a directory `{PROGRAM} collect` wrote.") from None
        if args.testbed is not None and not merge.same_testbed(run.manifest, args.testbed):
            raise _Refused(
                f"{run.root} was collected from {run.manifest.get('testbed')}, not from {args.testbed}: a retry "
                f"merges into the run it goes back to, so both must be of one testbed. Leave --testbed out "
                f"to use that run's, or name a run of {args.testbed} with --snapshot."
            )
        return run
    # The newest run of the whole testbed in use, never one of another testbed.
    chosen = merge.choose_run(args.base_dir, testbed=args.testbed)
    if chosen is None:
        other = merge.choose_run(args.base_dir)
        if other is not None:
            raise _Refused(
                f"no run under {args.base_dir} was collected from {args.testbed}; the newest there, "
                f"{other.snapshot_id}, is of {other.manifest.get('testbed')}. Leave --testbed out to retry "
                f"that one, or run `{PROGRAM} collect --testbed {args.testbed}` first."
            )
        raise _Refused(f"nothing under {args.base_dir} looks like a collect run, so there is nothing "
                       f"to retry. Run `{PROGRAM} collect` first.")
    return chosen


class _AskInterrupted(Exception):
    """Ctrl-C at a question about a login: carried past `credentials.ensure`, which reads it as no answer."""


def _ensure_credentials(testbed: _Testbed, targets: Sequence[str], interactive: bool) -> None:
    """The logins this run's devices need and the environment lacks: asked for at a terminal, named without one.

    Only the variables the selected devices' own logins (and their jump
    hosts') refer to are looked at. A variable set to nothing is set: that
    is an answer. An enable password is never required: without one a
    device that asks for it is collected in user EXEC, and that is said.
    """
    import getpass

    from netstate import credentials
    from netstate.testbed import ENV_ENABLE

    unset = [name for name in testbed.needed_variables(targets) if name not in os.environ]
    optional = [name for name in unset if name.startswith(ENV_ENABLE)]
    required = [name for name in unset if name not in optional]
    if not unset:
        return
    if not interactive:
        if required:
            one = len(required) == 1
            raise _Refused(
                f"{', '.join(required)} {'is' if one else 'are'} not set, and {testbed.path} "
                f"refers to {'it' if one else 'them'}. Set {'it' if one else 'them'} in the environment "
                f"first (export {required[0]}=...), or run this at a terminal to be asked."
            )
        _out(f"Note:       {', '.join(optional)} {'is' if len(optional) == 1 else 'are'} not set: a device "
             f"that asks for an enable password is collected without privileged mode")
        return

    def guarded(ask: Any) -> Any:
        def asking(prompt: str) -> str:
            try:
                return ask(prompt)
            except KeyboardInterrupt:
                raise _AskInterrupted from None
        return asking

    _out()
    _out(f"Logins {testbed.path} refers to that are not set. Typed here, they are kept in memory "
         f"for this run and written nowhere:")
    try:
        credentials.ensure(required, interactive=True, ask=guarded(input), ask_secret=guarded(getpass.getpass))
        for name in optional:
            # Optional: an empty answer means the login password, or no enable at all.
            try:
                credentials.ensure([name], interactive=True, ask=guarded(input),
                                   ask_secret=guarded(getpass.getpass))
            except credentials.CredentialsError:
                os.environ.setdefault(name, "")
    except _AskInterrupted:
        raise KeyboardInterrupt from None
    except credentials.CredentialsError as exc:
        raise _Refused(f"{exc}. Nothing was started.") from None


def cmd_collect(args: argparse.Namespace) -> int:
    try:
        return _collect(args)
    except _Refused as refusal:
        for line in refusal.lines:
            _out(f"Refused: {line}")
        return EXIT_REFUSED


def _collect(args: argparse.Namespace) -> int:
    from netstate import hostkeys, merge, runreport
    from netstate.collector import (
        DEFAULT_WORKERS,
        CollectionError,
        CommandNotAllowed,
        CommandPolicy,
        feature_label,
        missing_clients,
        run_collect,
    )

    interactive = _interactive()
    try:
        policy = CommandPolicy.load(args.commands)
    # A malformed file (the engine turns its YAML error into a CollectionError)
    # or an entry that is not a show command is refused here, before any
    # device is contacted.
    except (CommandNotAllowed, CollectionError, OSError) as exc:
        raise _Refused(f"the allowlist did not load: {exc}") from None

    base = None
    if args.snapshot and not args.retry_failed:
        raise _Refused("--snapshot goes with --retry-failed: it names the run to go back to.")
    if args.retry_failed:
        base = _retry_base(args)
        if base.kind == merge.PARTIAL:
            raise _Refused(f"{base.root} is a re-collect of a few commands; there is no device in it to retry.")
        if args.testbed is None and base.manifest.get("testbed"):
            args.testbed = str(base.manifest["testbed"])
    if args.testbed is None:
        if not Path(DEFAULT_TESTBED).is_file():
            raise _Refused(
                f"no testbed. Pass --testbed PATH, or write one first with "
                f"`{PROGRAM} init --subnet <your management subnet>`"
                + ("." if interactive else " (there is no terminal to ask at).")
            )
        args.testbed = DEFAULT_TESTBED
    testbed = _inspect_testbed(Path(args.testbed), policy.os_names)

    # What to collect and how wide: a flag; then, for a retry, what the run
    # it goes back to collected, so that the merged result is one reading;
    # then what was remembered; then everything.
    available = list(policy.available_features)
    remembered_file = settings_path(testbed.path)
    remembered = _load_settings(remembered_file)
    features = list(available)
    source = ""
    if args.features is not None:
        features = [key for key in args.features if key in available]
        if base is not None and isinstance(base.manifest.get("features"), list) \
                and set(features) != set(base.manifest["features"]):
            source = (f" (run {base.snapshot_id} collected other groups; the merged result records "
                      f"which device was asked for what)")
    elif base is not None and isinstance(base.manifest.get("features"), list):
        features = [key for key in base.manifest["features"] if key in available]
        source = f" (as in {base.snapshot_id})"
    elif "features" in remembered:
        features = [key for key in remembered["features"] if key in available]
        source = f" (remembered in {remembered_file}; delete it to collect everything)"
    workers = args.workers or remembered.get("workers") or DEFAULT_WORKERS

    # Which devices. A retry names them from the run it goes back to.
    same_device: dict[str, str] = {}
    # The devices a retry skips for having left the testbed: said in the run log too.
    retry_not_live: list[str] = []
    devices = args.devices
    if base is not None:
        needed = runreport.retry_names(base.manifest)
        if testbed.devices:
            # A device no run collected is named while the testbed has it:
            # one removed since is not asked for (and does not leave a retry
            # with nothing live to do).
            never = set(runreport.never_collected(base.manifest))
            needed = [name for name in needed if name not in never or name in testbed.devices]
            # And one added to the testbed after the run, which that run's
            # record cannot name (0.5.0 said every device was collected).
            held_now, _gone = merge.current_names(
                [str(name) for name in base.manifest.get("devices") or {}], set(testbed.devices), testbed.text,
            )
            deselected = {str(name) for name in base.manifest.get("devices_not_requested") or []}
            aliases = set((base.manifest.get("requested_aliases") or {}).keys())
            added = [
                name for name in testbed.targets(None)
                if name not in held_now.values() and name not in deselected and name not in aliases
                and name not in needed and name not in testbed.jump_hosts
            ]
            shown = [name for name in added if not args.devices or name in args.devices]
            if shown:
                _out(f"Not in {base.snapshot_id}, added to {testbed.path} since: {', '.join(shown)}; "
                     f"collected now and merged in.")
            needed += added
        wanted = [name for name in needed if name in args.devices] if args.devices else list(needed)
        if not wanted and needed:
            # Only the --devices filter left nothing: the run itself still has
            # devices to retry, and is not complete (0.5.0 said it was, exit 0).
            _out(f"Nothing to retry among {', '.join(args.devices)}: none of them failed in "
                 f"{base.snapshot_id}. These do: {', '.join(needed)}.")
            _out(f"Next: {_command_line('collect', f'--testbed {args.testbed}', '--retry-failed', *_access_flags(args), _base_flag(args))}")
            return EXIT_PARTIAL
        if not wanted:
            left = [name for name in runreport.never_collected(base.manifest)
                    if testbed.devices and name not in testbed.devices]
            record = base.manifest
            if left:
                # A device no run collected has left the testbed since: the
                # record on disk says so, in a merged run of its own, so the
                # summary, failures.txt, gaps() and an export agree with it
                # from wherever they are read.
                try:
                    cleared = merge.merge_runs(
                        base.root, base.root, args.base_dir,
                        testbed_devices=set(testbed.devices),
                    )
                except (merge.MergeError, OSError) as exc:
                    _out(f"Not recorded: {exc}. {', '.join(left)} left {testbed.path}, and "
                         f"{base.snapshot_id} still names them.")
                    return EXIT_PARTIAL
                with contextlib.suppress(OSError):
                    runreport.write_failures(cleared.root, cleared.manifest)
                record = cleared.manifest
                _out(f"Recorded: {', '.join(left)}, which no run collected, has left {testbed.path}; "
                     f"{cleared.root.name} is {base.snapshot_id} without it.")
            state = runreport.exit_state(record)
            if state == "partial":
                # Nothing a retry can cure, but not complete: privilege gaps,
                # or a configuration the account may not read.
                _out(f"Nothing to retry in {base.snapshot_id}: what is missing there a retry would miss "
                     f"again (see {base.root / runreport.FAILURES_NAME}).")
                _out(f"Next: {_command_line('export', _base_flag(args))}")
                return EXIT_PARTIAL
            _out(f"Nothing to retry: every device of {base.snapshot_id} was collected.")
            _out(f"Next: {_command_line('export', _base_flag(args))}")
            return EXIT_COMPLETE
        names, gone = merge.current_names(wanted, set(testbed.devices), testbed.text) if testbed.devices else \
            ({name: name for name in wanted}, [])
        if gone:
            _out(f"Note:       not retried, no longer live in {testbed.path} (commented out or removed): "
                 f"{', '.join(gone)}")
            retry_not_live = list(gone)
        if not names:
            # Every device left to retry has left the testbed since: skipped,
            # as one of several is, not refused (0.5.1 exited 2). Its record
            # is not rewritten: it failed, and no run collected it since.
            _out(f"Nothing to retry in {testbed.path}: the device(s) of {base.snapshot_id} left to retry "
                 f"are no longer in it, and are skipped. {base.snapshot_id} still records them as not "
                 f"collected; to retry them, put their blocks back, or pass the testbed that run used "
                 f"with --testbed.")
            _out(f"Next: {_command_line('export', _base_flag(args))}")
            state = runreport.exit_state(base.manifest)
            return {"complete": EXIT_COMPLETE, "nothing": EXIT_NOTHING}.get(state, EXIT_PARTIAL)
        devices = list(dict.fromkeys(names.values()))
        same_device = {old: new for old, new in names.items() if old != new}

    # An `os:` the Collector does not know matters only on a device this run
    # logs in to: never on a jump host (`os: linux`), never on one --devices
    # left out. Such a device is skipped by the engine and reported with the
    # rest; the run is refused only where it would have nothing to collect.
    targets = testbed.targets(devices)
    unknown = [name for name in targets if name in testbed.unknown_os]
    if unknown and len(unknown) == len(targets):
        raise _Refused(*(testbed.unknown_os[name] for name in unknown))
    for name in unknown:
        _out(f"Note:       {testbed.unknown_os[name]} It is skipped and reported with the failures.")

    crawl_scope = [part for group in (args.crawl_scope or []) for part in group]
    strict = bool(args.strict_host_keys)

    def say_plan(changed_only: bool = False) -> None:
        if not changed_only:
            _out(f"The Collector {__version__}")
        listed = [name for name in testbed.devices if name not in testbed.jump_hosts]
        target = devices if devices else listed
        by_os: dict[str, int] = {}
        for name in target:
            os_name = testbed.devices.get(name, "")
            if os_name:
                by_os[os_name] = by_os.get(os_name, 0) + 1
        mix = ", ".join(f"{count} {os_name}" for os_name, count in sorted(by_os.items()))
        if changed_only:
            pass
        elif base is not None:
            _out(f"Retrying:   {len(target)} device(s) of run {base.snapshot_id} that were not collected "
                 f"in full" + (f" ({mix})" if mix else ""))
        elif devices:
            # Of every device of the testbed: one named that is also a jump
            # host made "3 of 2".
            _out(f"Devices:    {len(target)} of {len(testbed.devices) or '?'} in {testbed.path}"
                 + (f" ({mix})" if mix else ""))
        else:
            _out(f"Devices:    {len(target) or 'those'} in {testbed.path}" + (f" ({mix})" if mix else ""))
        left = [key for key in available if key not in features]
        if not left:
            what = f"everything: base state and all {len(available)} optional group(s)"
        elif not features:
            what = "base state only, no optional group"
        elif len(left) <= len(features):
            what = f"everything except {', '.join(left)} ({len(features)} of {len(available)} optional groups)"
        else:
            what = "base state and " + ", ".join(feature_label(key) for key in features)
        _out(f"Collecting: {what}{source}")
        counts = []
        for os_name in sorted(os_name for os_name in by_os if os_name in policy.os_names):
            plan = policy.plan_for(os_name)
            counts.append(f"{os_name} {len(plan.selected_parse(features)) + len(plan.raw_only)}")
        if counts:
            _out(f"Commands:   {', '.join(counts)} show command(s) per device, from the allowlist; "
                 f"nothing is configured")
        if changed_only:
            _out(f"Workers:    {workers} device(s) at a time")
            return
        _out(f"Mode:       {args.mode}")
        ways = ["ssh"]
        if not args.no_legacy_ssh:
            ways.append("ssh with legacy algorithms")
        ways.append("the Collector's own ssh client")
        if not args.no_telnet:
            ways.append("telnet (in clear)")
        _out(f"Access:     {', then '.join(ways)}; recorded per device")
        _out("Host keys:  " + (
            "asked about at the terminal on first use (--strict-host-keys)" if strict and interactive
            else "strict, and nobody is at a terminal to ask: a key that is not pinned is refused" if strict
            else "a new key is accepted on first use and pinned; a changed key is refused"))
        _out(f"Workers:    {workers} device(s) at a time")
        for note in missing_clients():
            _out(f"Note:       {note}")
        if args.crawl:
            _out(f"Crawl:      up to {args.crawl_limit} switch(es), {args.crawl_depth} hop(s), "
                 f"inside {', '.join(crawl_scope) or 'no subnet (nothing will be entered)'}")

    say_plan()
    # The one question, and only where it can be answered and was not already:
    # an explicit --features, --yes or a retry is an answer.
    if interactive and not args.yes and args.features is None and base is None:
        _out()
        # Only an empty answer starts. Ctrl-D, or input that has ended, is
        # not an answer and starts nothing; anything unrecognised is asked again.
        while True:
            try:
                answer = input("Press Enter to start, or type s and Enter for settings (q: quit): ").strip().lower()
            except EOFError:
                answer = "q"
                _out()
            if answer in ("", "q", "quit", "n", "no", "s", "settings"):
                break
            _out(f"  Not an answer: {answer!r}. Enter alone starts the run; s opens the settings; q quits.")
        if answer in ("q", "quit", "n", "no"):
            _out("Nothing was started.")
            return EXIT_REFUSED
        if answer.startswith("s"):
            features, workers = _settings_dialog(available, features, args.workers or workers)
            source = ""
            if _yes(f"  Remember this for the next run, in {remembered_file}? (y/N) "):
                try:
                    _save_settings(remembered_file, _features_text(features, available), workers)
                    _out(f"  Remembered in {remembered_file}; delete that file to forget it.")
                except OSError as exc:
                    _out(f"  Not remembered: {remembered_file} could not be written "
                         f"({exc.strerror or exc}).")
            _out()
            say_plan(changed_only=True)
    _ensure_credentials(testbed, targets, interactive)

    resilience = Resilience.collector(
        login_interval=max(0.0, args.login_interval),
        login_hold=args.login_hold,
        connect_retries=max(0, args.connect_retries),
        jump_host_sessions=args.jump_host_sessions,
    )
    progress = runreport.Progress(
        _out, total=len(devices or [name for name in testbed.devices if name not in testbed.jump_hosts]),
        will_retry=lambda result: bool(getattr(result, "transient", None))
        and getattr(result, "attempts", 1) <= resilience.retries_for(result.transient),
    )
    _out()
    interrupted = False
    manifest: dict[str, Any] | None = None
    try:
        manifest = run_collect(
            testbed_path=args.testbed,
            base_dir=args.base_dir,
            devices=devices,
            commands_file=args.commands,
            log_stdout=args.verbose,
            connect_timeout=args.connect_timeout,
            command_timeout=args.command_timeout,
            workers=workers,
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
            retry_of=base.snapshot_id if base is not None else "",
            retry_not_live=retry_not_live,
            # The Collector's own position, passed explicitly: the engine's
            # defaults are the stricter ones another product relies on.
            allow_legacy_ssh=not args.no_legacy_ssh,
            allow_telnet=not args.no_telnet,
            # An explicit no on the command line is final: no `custom:` in the
            # testbed switches it back on.
            no_legacy_ssh=bool(args.no_legacy_ssh),
            no_telnet=bool(args.no_telnet),
            host_keys=hostkeys.STRICT if strict else hostkeys.ACCEPT_NEW,
            confirm_host_key=_confirm_host_key if strict and interactive else None,
            tolerate_unprivileged=True,
            # What a run owes fragile devices and the account it logs in
            # with: one device alone first, logins stopped after two
            # refusals in a row, transient failures tried again, logins
            # paced, a TCP probe before a login, a session looked after.
            resilience=resilience,
            # One line per finished device, and a second Ctrl-C abandons.
            notify=progress,
            drain_patience=0,
            # Ordinary on old equipment, counted in the summary: INFO in collect.log.
            routine=("unsupported", "unparsed"),
        )
    except KeyboardInterrupt:
        interrupted = True
    except CommandNotAllowed as exc:
        _out(f"Refused: {exc}")
        return EXIT_REFUSED
    except CollectionError as exc:
        _out(f"Collection failed: {exc}")
        return EXIT_REFUSED
    except ImportError:
        raise
    except Exception as exc:  # noqa: BLE001 - a defect mid-run: said in one line, and what finished is kept
        code = _internal_error(exc, None)
        kept = progress.snapshot_root
        if kept is not None and (kept / "manifest.json").is_file():
            _out(f"  The {len(progress.finished)} device(s) that finished before it are kept in {kept}.")
            _out(f"Next: {_command_line('collect', f'--testbed {args.testbed}', '--retry-failed', *_access_flags(args), _base_flag(args))}")
        return code

    root = progress.snapshot_root
    if manifest is not None:
        root = root or Path(args.base_dir) / str(manifest["snapshot_id"])
    elif root is not None and (root / "manifest.json").is_file():
        # A run cut short keeps the devices that finished in a manifest of its own.
        try:
            manifest = merge.read_manifest(root)
        except merge.MergeError:
            manifest = None
    if manifest is None or root is None:
        _out()
        _out("Interrupted before any device finished; nothing was collected."
             + (f" The run's log is {root / 'collect.log'}." if root is not None else ""))
        _out(f"Next: {_command_line('collect', f'--testbed {args.testbed}', *_access_flags(args), _base_flag(args))}")
        return _leave(EXIT_INTERRUPTED, progress)

    # A retry and the run it went back to become one result.
    result_root, result = root, manifest
    merged_note = ""
    merge_failed = False
    if base is not None:
        try:
            held_now, _gone = merge.current_names(
                [str(name) for name in base.manifest.get("devices") or {}], set(testbed.devices), testbed.text,
            ) if testbed.devices else ({}, [])
            merged = merge.merge_runs(
                base.root, root, args.base_dir, same_device=same_device, testbed_names=held_now,
                testbed_devices=set(testbed.devices) if testbed.devices else None,
            )
            result_root, result = merged.root, merged.manifest
            answers = sum(len(commands) for commands in merged.commands_kept.values())
            merged_note = (
                f"  Merged:   {base.snapshot_id} and this retry ({root.name}) into {merged.root.name}: "
                f"{len(merged.replaced)} device(s) taken from the retry"
                + (f", {len(merged.kept)} kept as first collected" if merged.kept else "")
                + (f"; {answers} answer(s) on {len(merged.commands_kept)} device(s) kept from the earlier "
                   f"run where the retry got none" if answers else "")
            )
        except (merge.MergeError, OSError) as exc:
            merged_note = (f"  Not merged: {exc}. The retry stands alone in {root}; "
                           f"the earlier run is {base.root}")
            merge_failed = True
    with contextlib.suppress(OSError):
        runreport.write_failures(result_root, result)

    finalized: list[str] = []
    renamed: dict[str, str] = {}
    # Only from a run that finished and logged in somewhere: a run that
    # reached nothing proved nothing about the testbed.
    if not args.no_finalize and not interrupted and runreport.exit_state(result) != "nothing":
        finalized, renamed = _finalize_after(Path(args.testbed), result_root)

    summary = result["summary"]
    state = runreport.exit_state(result)
    _out()
    if interrupted:
        left = [str(name) for name in (manifest.get("interrupted") or {}).get("in_session") or []]
        _out(f"Interrupted. {runreport.count_line(result)}"
             + (f"; still in a session when the run stopped waiting: {', '.join(left)}" if left else "") + ".")
    else:
        _out(f"Run {result.get('snapshot_id')}: {runreport.count_line(result)}.")
    for line in runreport.table_lines(result):
        _out(line)
    groups = runreport.group_lines(result, renamed)
    if groups:
        _out()
        _out("Not collected, by cause:")
        for line in groups:
            _out(line)
    missing = runreport.missing_configuration_lines(result, renamed)
    if missing:
        _out()
        for line in missing:
            _out(line)
    notes = runreport.note_lines(result)
    if notes:
        _out()
        _out("Normal on old software, not failures:")
        for line in notes:
            _out(line)
    access = runreport.access_line(result)
    _out()
    if access:
        _out(f"  Access:   {access}")
    if merged_note:
        _out(merged_note)
    _out(f"  Snapshot: {result_root}" + (" (partial: the run was interrupted)" if interrupted else ""))
    if groups or notes:
        _out(f"  Details:  {result_root / runreport.FAILURES_NAME} (every message in full)")
    _out(f"  Log:      {(result_root if (result_root / 'collect.log').is_file() else root) / 'collect.log'}")
    if args.session_log:
        _out(f"  Session:  {root / 'session.log'} (every device's session transcript, redacted)")
    if summary.get("redacted_lines"):
        _out(f"  Redacted: {summary['redacted_lines']} line(s) carrying credential material")
    if summary.get("probes_sent"):
        failed = summary.get("probes_failed")
        _out(f"  Probes:   {summary['probes_sent']} ping(s) to learned neighbours"
             + (f", {failed} could not complete" if failed else ""))
    crawl = result.get("crawl") or {}
    if crawl.get("enabled"):
        _out(f"  Crawl:    {len(crawl.get('visited') or [])} device(s) visited, "
             f"{len(crawl.get('refused') or [])} declined")
    for line in result.get("logins_stopped") or []:
        _out(f"  Stopped:  {line}")
    for line in finalized:
        _out(line)
    _out()

    retry = _command_line("collect", f"--testbed {args.testbed}", "--retry-failed", *_access_flags(args), _base_flag(args))
    export = _command_line("export", _base_flag(args))
    again = len(runreport.retry_names(result))
    if interrupted and not again:
        _out("Every device had finished when the run was stopped; nothing is left to collect.")
        _out(f"Next: {export}")
        return _leave(EXIT_INTERRUPTED, progress)
    if interrupted:
        _out(f"What finished is kept. The {again} device(s) not finished can be collected on their own "
             f"and merged with it:")
        _out(f"Next: {retry}")
        return _leave(EXIT_INTERRUPTED, progress)
    if merge_failed:
        # The retry alone is not the estate, and export would pick the older
        # whole run without the devices retried here: never complete, never
        # "nothing" (0.5.0 said either). The merge is asked for again.
        assert base is not None
        _out(f"The retry was not merged into {base.snapshot_id}, so neither run holds the whole estate. "
             f"Free the space or fix the cause above, then merge them by retrying again:")
        _out(f"Next: {_command_line('collect', f'--testbed {args.testbed}', '--retry-failed', f'--snapshot {base.root}', *_access_flags(args), _base_flag(args))}")
        return EXIT_PARTIAL
    if state == "nothing":
        _out("No device was reached; nothing was collected. Fix the cause above, then:")
        _out(f"Next: {_command_line('collect', f'--testbed {args.testbed}', *_access_flags(args), _base_flag(args))}")
        return EXIT_NOTHING
    if again:
        _out(f"The {again} device(s) above can be collected again on their own and merged into this result.")
        _out(f"  To send what there is now instead: {export}")
        _out(f"Next: {retry}")
        return EXIT_PARTIAL
    _out(f"Next: {export}")
    return EXIT_PARTIAL if state == "partial" else EXIT_COMPLETE


def _leave(code: int, progress: Any) -> int:
    """Return the code, or end the process where sessions the run abandoned would hold it open."""
    if getattr(progress, "abandoned", None):
        sys.stdout.flush()
        sys.stderr.flush()
        _hard_exit(code)
    return code


def _finalize_after(testbed: Path, snapshot: Path) -> tuple[list[str], dict[str, str]]:
    """Correct the testbed from the run, as `finalize` does but disabling nothing: (lines to print, renames)."""
    from netstate import testbedgen

    try:
        # Only what a login proved is written; a fix a failure merely suggests goes in as a comment.
        done = testbedgen.finalize_run(
            testbed_path=testbed, snapshot=snapshot, disable_unreached=False, apply_suggestions=False,
        )
    except (testbedgen.TestbedError, OSError) as exc:
        reason = " ".join(str(exc).split())
        return [f"  Testbed:  not corrected: {reason}"], {}
    report = done.report
    if not report.written:
        return [], {}
    what = f"{report.changed} correction(s) written to {done.testbed}" if report.changed else \
        f"{done.testbed} brought in line with what the devices answered"
    lines = [f"  Testbed:  {what} from this run"
             + (f"; the file as it was is {report.backup}" if report.backup else "")]
    changes = testbedgen.report_lines(report)
    lines += [f"            {line}" for line in changes[:12]]
    if len(changes) > 12:
        lines.append(f"            and {len(changes) - 12} more; compare with the backup to see each")
    return lines, dict(report.renamed)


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
    from netstate import merge
    from netstate.collector import CollectionError

    warnings: list[str] = []
    if not args.snapshot:
        chosen = merge.choose_run(args.base_dir)
        if chosen is None:
            _out(f"No snapshot given and nothing under {args.base_dir} looks like one. "
                 f"Pass --snapshot, or collect first.")
            return EXIT_REFUSED
        args.snapshot = str(chosen.root)
        what = ("a run of the whole testbed merged with its retries" if chosen.manifest.get("merged_from")
                else "the newest run of the whole testbed" if chosen.kind in (merge.WHOLE, merge.CUT_SHORT)
                else "the newest run there")
        _out(f"  Snapshot: {chosen.root}, {what}")
        if not merge.connected(chosen.manifest):
            # Never by default: an archive of a run that logged in nowhere holds nothing.
            good = [run for run in merge.runs_under(args.base_dir) if merge.connected(run.manifest)]
            _out(f"Export refused: {chosen.snapshot_id} logged in to none of its "
                 f"{len(chosen.manifest.get('devices') or {})} device(s); there is nothing in it to send.")
            if good:
                best = max(good, key=lambda run: (run.kind == merge.WHOLE, merge.connected(run.manifest), run.key))
                _out(f"  An earlier run logged in to {merge.connected(best.manifest)} device(s): "
                     f"`{PROGRAM} export --snapshot {best.root}` ships that one.")
            _out(f"  `{PROGRAM} export --snapshot {chosen.root}` exports this run all the same.")
            _out("  Nothing was written.")
            return EXIT_REFUSED
        warnings = merge.shipping_warnings(chosen, args.base_dir)
    else:
        try:
            warnings = merge.shipping_warnings(merge.Run(Path(args.snapshot), merge.read_manifest(args.snapshot)))
        except merge.MergeError:
            warnings = []  # the export itself says what is wrong with it
    _warn_not_whole(warnings)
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
        return EXIT_REFUSED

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
    _warn_not_whole(warnings)
    try:
        from netstate import runreport

        shipped = merge.read_manifest(args.snapshot)
        again = runreport.retry_names(shipped)
        if again and not warnings:
            _out(f"  Devices:  {runreport.count_line(shipped)}. `{PROGRAM} collect --retry-failed` collects "
                 f"the {len(again)} other(s) again and merges them, if you want them in the archive")
    except merge.MergeError:
        pass
    _out()
    _out(f"  Before sending: the archive carries each device's raw/ text as collected, already "
         f"redacted; read it in the snapshot if you have not. `{PROGRAM} verify {result.path}` "
         f"shows what the recipient will check")
    _out(f"  Next: {exports.NEXT_STEP}, e.g.")
    _out(f"        age -r <their age public key> -o {result.path}.age {result.path}")
    _out()
    return EXIT_COMPLETE


def _warn_not_whole(warnings: Sequence[str]) -> None:
    """Said before the export and again after it: this archive is not the whole estate."""
    if not warnings:
        return
    _out()
    _out("  WARNING: THIS IS NOT THE WHOLE ESTATE.")
    for warning in warnings:
        _out(f"  WARNING: {warning}")
    _out(f"  WARNING: `{PROGRAM} collect --retry-failed` collects what is missing and merges it; "
         f"`{PROGRAM} export --snapshot DIR` ships another run.")


# --- support-bundle ----------------------------------------------------------


def _newest_run_directory(base_dir: Path | str) -> Path | None:
    """The newest directory under the base that a run wrote into, finished or not."""
    base = Path(base_dir)
    if not base.is_dir():
        return None
    found = [
        child for child in base.iterdir()
        if child.is_dir() and ((child / "collect.log").is_file() or (child / "manifest.json").is_file())
    ]
    return max(found, key=lambda child: (child.stat().st_mtime, child.name)) if found else None


def cmd_support_bundle(args: argparse.Namespace) -> int:
    from netstate import bundle
    from netstate import export as exports

    snapshot = Path(args.snapshot) if args.snapshot else _newest_run_directory(args.base_dir)
    if snapshot is None:
        _out(f"Refused: nothing under {args.base_dir} looks like a collect run. Pass --snapshot DIR.")
        return EXIT_REFUSED
    try:
        packed = bundle.build_bundle(snapshot, args.output)
    except (bundle.BundleError, OSError) as exc:
        _out(f"Refused: {exc}")
        return EXIT_REFUSED
    _out()
    _out(f"Support bundle of {snapshot}")
    _out(f"  Archive:  {packed.path} ({exports.human_size(packed.size)})")
    _out(f"  Holds {len(packed.members)} file(s), each redacted again as it was packed:")
    for name, size in packed.members:
        _out(f"    {name}  ({exports.human_size(size)})")
    for name in packed.missing:
        _out(f"  Not there to pack: {name}")
    _out("  It holds no raw/ or state/ file and no testbed. Of a device that logged in, only the login is")
    _out("  packed, not what it answered; the log and the manifest quote a device only inside a failure")
    _out("  message, redacted.")
    _out()
    _out("  Nothing was sent. Read it if you wish (tar -tzf lists it, tar -xzf unpacks it), then")
    _out("  send the file to your contact yourself.")
    _out()
    return EXIT_COMPLETE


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


_QUIET = False


def _terminal_filter() -> logging.Filter:
    """The terminal's one filter: everything printed is redacted, and a quiet `collect` prints no log at all."""
    from netstate.collector import RedactingFilter

    class TerminalFilter(RedactingFilter):
        def filter(self, record: logging.LogRecord) -> bool:
            if _QUIET and record.levelno < logging.CRITICAL:
                return False
            return super().filter(record)

    return TerminalFilter(whole=True)


def _setup_logging(verbose: bool, quiet: bool = False) -> None:
    """Logging for one command. ``quiet`` is `collect` without -v: collect.log gets the log, the terminal a line per device."""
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

    global _QUIET
    _QUIET = quiet and not verbose
    for handler in logging.getLogger().handlers:
        if not any(isinstance(present, RedactingFilter) for present in handler.filters):
            handler.addFilter(_terminal_filter())


@contextlib.contextmanager
def _signals_as_interrupt() -> Iterator[None]:
    """SIGTERM and SIGHUP end a command the way Ctrl-C does: what finished is kept and said."""
    previous: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGHUP", "SIGTERM"):
            number = getattr(signal, name, None)
            if number is not None:
                with contextlib.suppress(OSError, ValueError):
                    previous[number] = signal.signal(number, signal.default_int_handler)
    try:
        yield
    finally:
        for number, handler in previous.items():
            with contextlib.suppress(OSError, ValueError):
                signal.signal(number, handler)


def _internal_error(exc: BaseException, argv: Sequence[str] | None) -> int:
    """A defect: its traceback, redacted, goes to a file; the terminal gets one line naming it."""
    import tempfile

    from netstate.bundle import ERROR_LOG_PREFIX

    try:
        from netstate.collector import format_exception_redacted, redact_message

        report = format_exception_redacted(exc)
        command = redact_message(" ".join(str(part) for part in (sys.argv[1:] if argv is None else argv)))
    except Exception:  # noqa: BLE001 - the defect is in the engine itself: say what is safe to say
        report = f"{type(exc).__name__} (its message is withheld: the redaction could not be loaded)\n"
        command = ""
    text = (
        f"{PROGRAM} {__version__}, python {sys.version.split()[0]}\n"
        f"command: {PROGRAM} {command}\n"
        f"when: {datetime.now(UTC).isoformat()}\n\n{report}"
    )
    name = f"{ERROR_LOG_PREFIX}{datetime.now(UTC):%Y%m%dT%H%M%SZ}.log"
    try:
        here = Path.cwd()
    except OSError:
        here = Path(tempfile.gettempdir())
    for folder in (here, Path(tempfile.gettempdir())):
        path = folder / name
        try:
            path.write_text(text, encoding="utf-8")
        except OSError:
            continue
        _out(f"Internal error; details written to {path}")
        _out(f"  Nothing in it is a password. `{PROGRAM} support-bundle` packs it with the run's log "
             f"to send to your contact.")
        return EXIT_INTERNAL
    _out("Internal error; the details could not be written to a file here or in the temporary directory.")
    return EXIT_INTERNAL


def main(argv: Sequence[str] | None = None) -> int:
    # Everything a run writes, and every process it starts (pyATS), is
    # readable by its owner only: a snapshot describes a customer's network.
    from netstate.private import owner_only_umask

    owner_only_umask()
    args = build_parser().parse_args(argv)
    _setup_logging(getattr(args, "verbose", False), quiet=getattr(args, "command", "") == "collect")
    global _stdout_gone
    _stdout_gone = False
    with _signals_as_interrupt():
        try:
            return args.func(args)
        except BrokenPipeError:
            # Whoever read the output went away (`... | head`); not a defect,
            # and nothing more can be said to them.
            _stdout_gone = True
            return EXIT_PARTIAL
        except KeyboardInterrupt:
            # Ctrl-C at a question, or while a command that is not a run was
            # working. A run handles its own, and says what it kept.
            _out()
            _out("Interrupted; nothing more was done.")
            return EXIT_INTERRUPTED
        except ImportError as exc:
            if (exc.name or "").split(".")[0] not in PYATS_MODULES:
                return _internal_error(exc, argv)
            _out(f"pyATS is not installed in this Python ({exc}). Run the Collector from the Python "
                 f"environment it was installed into; `verify` is the one command that needs no pyATS.")
            return EXIT_REFUSED
        except Exception as exc:  # noqa: BLE001 - a defect: reported in one line, its traceback kept in a file
            return _internal_error(exc, argv)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
