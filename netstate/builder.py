"""`disconet-collector init`: from a management range or a list of addresses to a testbed.

The steps, in the order they run, each one said as it happens:

1. Read what was given: subnets, and a file of addresses (which may name
   subnets of its own). Nothing is refused for its size; how many addresses
   will be asked is printed before the first one is.
2. Ask every address on TCP/22, then on TCP/23 where 22 was silent — from the
   jump host where one was given, from this machine otherwise. A jump host
   that cannot be logged in to, or cannot run the probe, stops the command
   and says so: it never turns into a sweep from this machine by itself.
3. Write the testbed: `protocol: ssh` or `protocol: telnet` and the port, as
   each address answered; `os:` from the SSH banner where one named it, and
   otherwise a default marked as a guess for `finalize` to correct.
4. With `--check`, log in to each device once, in turn, to prove the
   credentials and the OS, and write the testbed again with what that proved.

This module asks nothing itself. What a terminal is needed for — a missing
credential, an unpinned host key — goes through :class:`Terminal`, which the
command line fills in and a test replaces.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from netstate import credentials, inventory, testbedgen
from netstate.collector import RedactingFilter
from netstate.inventory import (
    ERROR,
    NOT_PROBED,
    REFUSED,
    TIMED_OUT,
    UNREACHABLE,
    Host,
    InventoryError,
    Survey,
)
from netstate.platforms import DEFAULT_OS, platform_keys
from netstate.probe import (
    DEFAULT_SWEEP_TIMEOUT,
    SSH_PORT,
    TELNET_PORT,
    ProbeError,
    resolve_ipv4,
)
from netstate.testbed import (
    ENV_ENABLE,
    ENV_JUMP_PASSWORD,
    ENV_JUMP_USERNAME,
    ENV_PASSWORD,
    ENV_USERNAME,
)
from netstate.testbedgen import EstatePlan, JumpHost, TestbedError

log = logging.getLogger(__name__)
# Held to the redaction the engine's own loggers are held to (collector.LOGGERS).
log.addFilter(RedactingFilter())

DEFAULT_OUTPUT = "testbed.yaml"
SWEEP_FROM_JUMP = "jump"
SWEEP_FROM_LOCAL = "local"

# How many addresses of one kind are printed before the rest are counted.
SHOWN = 20


class InitRefused(RuntimeError):
    """Nothing was written, and this is why: one line, for the operator."""


# The most addresses `init` sweeps without being asked: the hosts of one /16.
LARGE_SWEEP = 65534


@dataclass
class InitRequest:
    """Everything `init` was told, by flag or by answer."""

    subnets: list[str] = field(default_factory=list)
    addresses_file: str = ""
    output: str = DEFAULT_OUTPUT
    name: str = ""
    # Replace an output file that is already there (kept as .bak).
    replace: bool = False
    jump_address: str = ""
    jump_user: str = ""
    jump_port: int = SSH_PORT
    sweep_from: str = SWEEP_FROM_JUMP
    workers: int = inventory.DEFAULT_SWEEP_WORKERS
    timeout: float = DEFAULT_SWEEP_TIMEOUT
    default_os: str = DEFAULT_OS
    allow_legacy_ssh: bool = False
    allow_telnet: bool = False
    # The run's never: --check logs in to no device written as telnet.
    no_telnet: bool = False
    check: bool = False
    check_limit: int = 0
    # A sweep wider than a /16 is made only when asked for (--yes) or confirmed.
    large_sweep: bool = False


@dataclass
class Terminal:
    """What `init` may use a terminal for. Every field has a silent default."""

    say: Callable[[str], None] = print
    # Whether someone is there to answer. False, a missing credential is an
    # error naming it and an unpinned host key is not asked about.
    interactive: bool = False
    ask: Callable[[str], str] | None = None
    ask_secret: Callable[[str], str] | None = None
    confirm_host_key: Callable[..., bool] | None = None
    # Called with (done, total) as the sweep goes; None prints nothing.
    progress: Callable[[int, int], None] | None = None


@dataclass
class InitResult:
    """What `init` did, for the command line's exit status and for tests."""

    path: Path | None = None
    plan: EstatePlan | None = None
    survey: Survey | None = None
    logins: Any = None  # a logincheck.LoginReport when --check ran
    backup: Path | None = None
    # The lines of the address file that named no device this could use, as
    # (where, line, text, why). Each is a device the file meant to give.
    unread: list[tuple[str, int, str, str]] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        """Written, every line of the list read, every listed address answered, every login tried succeeded."""
        if self.path is None or self.survey is None:
            return False
        if self.survey.listed_silent or self.unread or self.survey.count(ERROR):
            return False
        logins = self.logins
        return logins is None or not (logins.failed or logins.stopped or logins.not_run)


def _shown(addresses: list[str], total: int) -> str:
    listed = ", ".join(addresses[:SHOWN])
    return listed + (f", and {total - min(len(addresses), SHOWN)} more" if total > SHOWN else "")


def _sources(
    request: InitRequest,
) -> tuple[list[Host], list[ipaddress.IPv4Network], list[tuple[str, int, str, str]]]:
    """The listed devices, the subnets to sweep and the lines not read, from the flags and the file."""
    hosts: list[Host] = []
    unread: list[tuple[str, int, str, str]] = []
    named: list[Any] = list(request.subnets)
    if request.addresses_file:
        read = inventory.read_address_file(request.addresses_file)
        hosts = read.hosts
        unread = read.unread
        # As parsed: they are not written out and read again.
        named.extend(read.networks)
    networks = inventory.parse_subnets(named) if named else []
    if not hosts and not networks:
        raise InitRefused(
            "nothing to build from: give --subnet CIDR (repeatable) or --addresses FILE"
        )
    return hosts, networks, unread


def _jump(request: InitRequest) -> tuple[JumpHost | None, set[str], str]:
    """The jump host, its own addresses (never swept, never a device), and a note where they are unknown.

    Given by name, the name is resolved once: the jump host usually sits in
    the management range, answers on TCP/22 like any device, and would be
    written as a device reached through itself — with `--check` then sending
    it the devices' login.
    """
    if not request.jump_address:
        return None, set(), ""
    given = request.jump_address.strip()
    jump = JumpHost(address=given, port=int(request.jump_port), username=request.jump_user.strip())
    try:
        address = ipaddress.ip_address(given)
    except ValueError:
        resolved = resolve_ipv4(given)
        if not resolved:
            return jump, set(), (
                f"the jump host's name {given} does not resolve from this machine, so its own "
                f"address cannot be left out of the sweep: if it lies in a range given here, remove "
                f"its block from the testbed by hand, or give the jump host by address"
            )
        return jump, set(resolved), ""
    jump.address = str(address)
    return jump, {str(address)}, ""


def survey_lines(found: Survey, total_listed: int) -> list[str]:
    """What the sweep found, the silent addresses told apart by why they were silent."""
    lines = [
        f"  Answered:  {found.answered} of {found.probed}: {found.ssh} on TCP/{SSH_PORT} (ssh), "
        f"{found.telnet} on TCP/{TELNET_PORT} only (telnet)"
    ]
    refused_note = (
        "" if found.where == inventory.THIS_MACHINE
        else f"; {found.where} does not tell a refusal from no route"
    )
    for state, label, note in (
        (REFUSED, "Refused:  ", f"a host is there and neither port is open to it{refused_note}"),
        (TIMED_OUT, "Timed out:", "no answer at all: nothing there, or a filter in between"),
        (UNREACHABLE, "No route: ", "this machine has no route to them"),
        (NOT_PROBED, "Not asked:", f"the probe did not run on {found.where}; see the warnings above"),
        (ERROR, "Failed:   ", "the probe itself failed on this machine; not an answer from the address"),
    ):
        count = found.count(state)
        if not count:
            continue
        lines.append(f"  {label} {count} ({note})")
        # A live host that refuses both ports is worth naming; so is anything
        # that was never asked. The addresses that timed out are, in a swept
        # range, most of the range, and are named only where a list gave them.
        if state == ERROR:
            for address, said in list(found.errors.items())[:SHOWN]:
                lines.append(f"             {address}: {said}")
            if count > SHOWN:
                lines.append(f"             and {count - SHOWN} more")
        elif state in (REFUSED, NOT_PROBED) or (state == UNREACHABLE and count <= SHOWN):
            lines.append(f"             {_shown(found.addresses(state), count)}")
    if found.listed_silent:
        lines.append(
            f"  Listed and silent: {len(found.listed_silent)} of {total_listed} address(es) the file "
            f"names did not answer. They are written into the testbed all the same, marked:"
        )
        for address, state in list(found.listed_silent.items())[:SHOWN]:
            lines.append(f"             {address}: {state}")
        if len(found.listed_silent) > SHOWN:
            lines.append(f"             and {len(found.listed_silent) - SHOWN} more")
    for line in found.disagreements[:SHOWN]:
        lines.append(f"  Note:      {line}")
    return lines


def _mark_silent(found: Survey) -> None:
    """Say, in each silent device's own block, that it did not answer and from where."""
    for host in found.hosts:
        state = found.listed_silent.get(host.address)
        if state is None:
            continue
        if state == NOT_PROBED:
            host.note = f"listed; not probed when this file was written (the probe did not run on {found.where})"
        else:
            host.note = (
                f"listed; did not answer on TCP/{SSH_PORT} or TCP/{TELNET_PORT} from {found.where} "
                f"when this file was written ({state})"
            )


def run_init(request: InitRequest, terminal: Terminal | None = None) -> InitResult:
    """Build the testbed. Raises :class:`InitRefused` where nothing could be written."""
    terminal = terminal or Terminal()
    say = terminal.say
    result = InitResult()
    output = Path(request.output)
    if request.default_os not in platform_keys():
        raise InitRefused(
            f"--default-os {request.default_os} is not an OS the Collector knows; "
            f"choose from {', '.join(platform_keys())}"
        )
    if output.exists() and not request.replace:
        raise InitRefused(
            f"{output} is already there. Pass --force to replace it (a backup of it is kept "
            f"beside it), or --output to write somewhere else"
        )
    if request.timeout <= 0:
        raise InitRefused("--probe-timeout must be above 0 seconds")
    if request.workers < 1:
        raise InitRefused("--sweep-workers must be at least 1")
    try:
        hosts, networks, unread = _sources(request)
    except (InventoryError, OSError) as exc:
        raise InitRefused(str(exc)) from exc
    result.unread = unread
    if unread:
        say(f"Not read: {len(unread)} line(s) of the address file name no device this can use. "
            f"Correct them and run this again to have those devices:")
        for where, number, text, why in unread[:SHOWN]:
            # `text` quotes only the line's address-like cells and header words.
            say(f"  {where}, line {number}: {text} — {why}")
        if len(unread) > SHOWN:
            say(f"  and {len(unread) - SHOWN} more")
    jump, exclude, unresolved = _jump(request)
    if unresolved:
        say(f"Note: {unresolved}.")
    left_out = sorted(
        address for address in exclude
        if address in {host.address for host in hosts}
        or any(inventory._is_swept(address, net) for net in networks)
    )
    if left_out:
        say(f"Not probed and not written as a device: {', '.join(left_out)}, the jump host itself.")

    total = inventory.survey_total(networks, hosts, exclude)
    parts = []
    if hosts:
        parts.append(f"{len(hosts)} listed in {request.addresses_file}")
    if networks:
        swept = ", ".join(str(net) for net in networks) if len(networks) <= 6 else \
            f"{len(networks)} subnets from {networks[0]} to {networks[-1]}"
        parts.append(f"the host addresses of {swept}")
    via_jump = jump is not None and request.sweep_from == SWEEP_FROM_JUMP
    origin = f"the jump host {jump.address}" if via_jump and jump else "this machine"
    say(f"Probing {total} address(es) on TCP/{SSH_PORT}, then TCP/{TELNET_PORT} where {SSH_PORT} is "
        f"silent, from {origin}: {' and '.join(parts)}.")
    if total > LARGE_SWEEP and not request.large_sweep:
        # More than a /16. A port scan of that size from a customer's machine
        # sets off whatever watches the network, and a count printed first
        # is read by nobody in a script (0.5.0 went ahead without a word).
        what = f"{total:,} addresses is more than a /16 ({LARGE_SWEEP:,})"
        if terminal.interactive:
            ask = terminal.ask or input
            try:
                answer = ask(f"  {what}. Sweep them all? (y/N) ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                answer = ""
            if answer not in ("y", "yes"):
                raise InitRefused(f"{what}; nothing was probed")
        else:
            raise InitRefused(
                f"{what}, and there is no terminal to confirm it at; nothing was probed. "
                f"Give --yes to sweep them all, or narrower subnets"
            )

    check_refused = ""
    if request.check:
        # Before the sweep, not after it: a sweep can take long, and nobody
        # should come back to it to find a password prompt waiting.
        try:
            asked = credentials.ensure(
                [ENV_USERNAME, ENV_PASSWORD, ENV_ENABLE],
                interactive=terminal.interactive, ask=terminal.ask, ask_secret=terminal.ask_secret,
            )
        except credentials.CredentialsError as exc:
            check_refused = str(exc)
            say(f"  The login check (--check) will not run: {exc}. The testbed is still built.")
        else:
            if asked:
                say(f"  Held for this run only, written nowhere: {', '.join(asked)}")

    session = None
    prober: Any = inventory.LocalProber(timeout=request.timeout, workers=request.workers)
    if via_jump and jump:
        from netstate import hostkeys, logincheck

        wanted = [ENV_JUMP_PASSWORD] if jump.username else [ENV_JUMP_USERNAME, ENV_JUMP_PASSWORD]
        try:
            credentials.ensure(
                wanted, interactive=terminal.interactive, ask=terminal.ask, ask_secret=terminal.ask_secret
            )
        except credentials.CredentialsError as exc:
            raise InitRefused(f"the jump host login is not known: {exc}") from exc
        unavailable = (
            "Nothing was probed and no testbed was written. Fix that, or pass "
            f"--sweep-from {SWEEP_FROM_LOCAL} to probe from this machine instead"
        )
        try:
            session = logincheck.connect_jump_host(
                jump, known_hosts=hostkeys.known_hosts_path(output),
                confirm_host_key=terminal.confirm_host_key,
            )
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 - whatever stopped the login is the reason
            from netstate.collector import known_secrets, summarise_error

            # What the jump host's own prompts were answered with can be a
            # one-time code it echoes; the password variables are taken out
            # wherever a message stands (collector.environment_secrets).
            answers = [
                str(entry.get("response") or "") for entry in jump.login_prompts
                if hasattr(entry, "get") and len(str(entry.get("response") or "")) >= 4
            ]
            with known_secrets(answers):
                said = summarise_error(exc, 300)
            raise InitRefused(
                f"the sweep from the jump host is unavailable: could not log in to "
                f"{jump.address} ({said}). {unavailable}"
            ) from None
        reason = inventory.jump_cannot_sweep(session)
        if reason:
            _disconnect(session)
            raise InitRefused(
                f"the sweep from the jump host is unavailable: {jump.address} is logged in to, "
                f"but {reason}. It needs a Linux jump host with bash. {unavailable}"
            )
        prober = inventory.JumpProber(session, timeout=request.timeout)
        prober.where = f"the jump host {jump.address}"
    elif jump:
        say(f"  Probing from this machine, as asked (--sweep-from {SWEEP_FROM_LOCAL}). A management "
            f"range behind a jump host usually does not answer here.")

    try:
        found = inventory.survey(
            networks, hosts, prober=prober, progress=terminal.progress, exclude=exclude
        )
    except ProbeError as exc:
        raise InitRefused(f"the sweep stopped and no testbed was written: {exc}") from exc
    finally:
        if session is not None:
            _disconnect(session)
    result.survey = found
    for line in survey_lines(found, len(hosts)):
        say(line)
    if not found.hosts:
        raise InitRefused(
            f"nothing answered on TCP/{SSH_PORT} or TCP/{TELNET_PORT} from {found.where}, so there is "
            f"no device to write. Either the range is wrong, or it is not reachable from there"
        )

    _mark_silent(found)
    plan = EstatePlan(
        name=testbedgen.safe_name(request.name or output.stem, "estate"),
        hosts=inventory.sort_hosts(found.hosts),
        jump=jump,
        default_os=request.default_os,
        networks=tuple(str(net) for net in networks),
        allow_legacy_ssh=request.allow_legacy_ssh,
        allow_telnet=request.allow_telnet,
    )
    result.plan = plan
    with testbedgen.one_backup_each():
        existed = output.is_file()
        try:
            if existed:
                # The name it was actually kept under: an earlier backup is
                # never written over, so it is not always <output>.bak.
                result.backup = testbedgen.keep_backup(output, output.read_text(encoding="utf-8"))
            testbedgen.write(plan, output, backup=False)
        except (TestbedError, OSError, UnicodeError) as exc:
            raise InitRefused(f"the testbed could not be written: {exc}") from exc
        result.path = output
        guessed = sum(1 for host in plan.hosts if not host.os)
        say("")
        say(f"  Testbed:   {output} ({len(plan.hosts)} device(s)"
            + (f"; the file that was there is kept as {result.backup}" if existed else "") + ")")
        if found.telnet:
            say(f"  Telnet:    {found.telnet} device(s) are written as telnet, which carries the "
                f"login across the network in clear")
        if guessed:
            say(f"  OS:        {guessed} device(s) did not name theirs and are written as "
                f"{plan.default_os}, marked as a guess"
                + ("" if request.check else "; `disconet-collector finalize` corrects it after a collection"))
        if request.check:
            _check(request, terminal, plan, found, output, result, check_refused)
    return result


def _disconnect(session: Any) -> None:
    try:
        session.disconnect()
    except Exception:  # noqa: BLE001 - cosmetic: the sweep is over
        log.debug("disconnect from the jump host failed", exc_info=True)


def _check(
    request: InitRequest, terminal: Terminal, plan: EstatePlan, found: Survey,
    output: Path, result: InitResult, refused: str = "",
) -> None:
    """`--check`: one login per device, in turn, and the testbed written again with what it proved.

    The logins were asked for before the sweep (``refused`` is why they could
    not be). Nothing is asked here unless the testbed refers to a variable
    that could not be known then, and nothing at all where no device is to
    be tried.
    """
    from netstate import logincheck
    from netstate.collector import CollectionError

    say = terminal.say
    say("")
    if refused:
        say(f"  Login check not run: {refused}. The testbed is written.")
        result.logins = logincheck.LoginReport(not_run=refused)
        return
    names = testbedgen.unique_names(plan.hosts, reserved=(plan.jump.name,) if plan.jump else ())
    silent = [names[address] for address in found.listed_silent if address in names]
    in_clear = [names[host.address] for host in plan.hosts
                if request.no_telnet and host.telnet and names[host.address] not in silent]
    if in_clear:
        say(f"  Not logged in to, telnet only and --no-telnet given: {_shown(in_clear, len(in_clear))}")
    tried = len(plan.hosts) - len(silent) - len(in_clear)
    if request.check_limit > 0:
        tried = min(tried, request.check_limit)
    if tried <= 0:
        why = "every device that answered is telnet only" if in_clear else "no device answered the probe"
        say(f"  Login check not run: {why}, so there is none to log in to.")
        result.logins = logincheck.LoginReport(not_run=why)
        return
    try:
        asked = credentials.ensure_for_testbed(
            output, interactive=terminal.interactive, ask=terminal.ask, ask_secret=terminal.ask_secret
        )
    except credentials.CredentialsError as exc:
        say(f"  Login check not run: {exc}. The testbed is written.")
        result.logins = logincheck.LoginReport(not_run=str(exc))
        return
    if asked:
        say(f"  Held for this run only, written nowhere: {', '.join(asked)}")
    say(f"Login check: {tried} device(s), one at a time. Nothing is sent after the login "
        "but, at a privileged prompt, an `enable` with no password."
        + (f" {len(silent)} that did not answer the probe are not tried." if silent else ""))

    def progress(check: Any) -> None:
        say(f"  {check.name:<24} " + ("ok" + (f" ({check.detected_os})" if check.detected_os else "")
                                    if check.ok else f"FAILED: {check.error}"))

    try:
        report = logincheck.check_logins(
            plan, output, limit=request.check_limit, progress=progress,
            confirm_host_key=terminal.confirm_host_key, skip=[*silent, *in_clear],
        )
    except CollectionError as exc:
        say(f"  Login check not run: {exc}. The testbed is written.")
        result.logins = logincheck.LoginReport(not_run=str(exc))
        return
    result.logins = report
    for line in report.stop_lines():
        say(f"  {line}")
    withheld: list[str] = []
    applied = logincheck.apply_login_fixes(plan, report.checks, withheld)
    if applied or any(check.ok for check in report.checks):
        try:
            testbedgen.write(plan, output)
        except (TestbedError, OSError) as exc:
            say(f"  The testbed could not be written again with what the logins proved: {exc}")
            return
    for line in applied:
        say(f"  Written:   {line}")
    for line in withheld:
        say(f"  Not written: {line}")
    say(f"  Logins:    {len(report.ok)} ok, {len(report.failed)} failed"
        + (f", {sum(len(names) for names in report.not_tried.values())} not tried" if report.stopped else ""))


def next_steps(result: InitResult, no_telnet: bool = False) -> list[str]:
    """What to run next, with the variables the testbed needs in the environment."""
    if result.path is None:
        return []
    needed = credentials.referenced(result.path.read_text(encoding="utf-8"))
    lines = []
    if needed:
        lines.append(f"  The logins ({', '.join(needed)}) are asked for at the terminal when collect starts; "
                     f"for a run without a terminal, export them first.")
    lines.append("  collect corrects this testbed from what the devices answer, keeping a backup.")
    lines.append(f"  Next: disconet-collector collect --testbed {result.path}" + (" --no-telnet" if no_telnet else ""))
    return lines
