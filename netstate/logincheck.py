"""Logging in before collecting: the jump host for a sweep, and each device once.

Two sessions `disconet-collector init` opens, and the only two:

* :func:`connect_jump_host`, so the sweep can be run from where the
  management range is reachable.
* :func:`check_logins` (`init --check`), which logs in to the devices of the
  testbed just written, one after another, asks each for nothing, and logs
  out. A login that is going to fail fails here, in under a minute, and the
  prompt of one that works says what the device runs.

No command is sent to a device by either. The jump host is sent the sweep's
probe and nothing else (`netstate.inventory`).

The login check counts password refusals. Every device of a new testbed logs
in with the same account, and an account refused on device after device is
an account being locked out by its AAA server: after
:data:`MAX_PASSWORD_REFUSALS` refusals in a row for one credential, no
further device is tried with it, and that is said.

Moved here from DiscoNet (`disconet/wizard.py`: `check_logins`,
`apply_login_fixes`, `connect_jump_host`), where the check ran over a sample
of five and did not stop on a refused password.
"""

from __future__ import annotations

import atexit
import logging
import os
import shutil
import tempfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from netstate import testbedgen
from netstate.collector import RedactingFilter
from netstate.testbed import (
    ENV_JUMP_PASSWORD,
    ENV_JUMP_USERNAME,
    ENV_USERNAME,
    credential_sets,
)
from netstate.testbedgen import EstatePlan, JumpHost

log = logging.getLogger(__name__)
# Held to the redaction the engine's own loggers are held to (collector.LOGGERS).
log.addFilter(RedactingFilter())

LOGIN_TIMEOUT = 45
JUMP_LOGIN_TIMEOUT = 60

# How many devices in a row may refuse one credential's password before the
# check stops using it. Two: one refusal can be one device's own local
# account; a second straight after it is the credential, and a third attempt
# is how an account gets locked.
MAX_PASSWORD_REFUSALS = 2

# What a refused password looks like. The first group is read from the login
# dialog and is what the ssh client and the devices themselves say; the
# second from the exception unicon raises once the password it was given has
# been asked for again.
PASSWORD_REFUSAL_IN_DIALOG = (
    "permission denied, please try again",
    "permission denied (",
    "% authentication failed",
    "% login invalid",
    "login invalid",
    "login incorrect",
    "% bad passwords",
    "% access denied",
    "authentication failed",
)
PASSWORD_REFUSAL_IN_ERROR = ("credentialsexhausted", "bad password", "authentication failed")


def password_refused(error: str, dialog: str = "") -> bool:
    """Whether a failed login was the device refusing the password it was given.

    Read generously: a failure wrongly counted as a refusal stops the check
    one device early, and one wrongly not counted is one more attempt
    against an account that may be about to lock.
    """
    said = dialog.lower()
    raised = error.lower()
    return any(marker in said for marker in PASSWORD_REFUSAL_IN_DIALOG) or any(
        marker in raised for marker in PASSWORD_REFUSAL_IN_ERROR + PASSWORD_REFUSAL_IN_DIALOG
    )


def credential_variable(number: str) -> str:
    """The username variable of a credential set: "1" is the testbed's own."""
    return ENV_USERNAME if number in ("", "1") else f"{ENV_USERNAME}_{number}"


@dataclass
class LoginCheck:
    """What one login attempt proved."""

    name: str
    address: str
    ok: bool = False
    error: str = ""
    suggests: str = ""
    # What the prompt said the device runs, when it said anything. A login that
    # "worked" under the wrong plugin is the failure this is here to catch: it
    # would pass as ok and fail the collection thirty commands at a time.
    detected_os: str = ""
    # OpenSSH refused the device's RSA host key for its length, and the login
    # was tried through the Collector's own ssh client, as the collection will.
    relayed: bool = False
    # The device refused the password; counted towards MAX_PASSWORD_REFUSALS.
    refused: bool = False
    # The credential set its block logs in with ("1" is the testbed's own).
    credential: str = "1"


@dataclass
class LoginReport:
    """Every login tried, and the ones that were not."""

    checks: list[LoginCheck] = field(default_factory=list)
    # Devices not logged in to because their credential had been refused
    # MAX_PASSWORD_REFUSALS times in a row, by credential set.
    not_tried: dict[str, list[str]] = field(default_factory=dict)
    # Why no login was tried at all, where none was: a login the testbed
    # refers to was not set, or the testbed would not load.
    not_run: str = ""

    @property
    def ok(self) -> list[LoginCheck]:
        return [check for check in self.checks if check.ok]

    @property
    def failed(self) -> list[LoginCheck]:
        return [check for check in self.checks if not check.ok]

    @property
    def stopped(self) -> bool:
        return bool(self.not_tried)

    def stop_lines(self) -> list[str]:
        """One line per credential the check stopped using, saying so plainly."""
        return [
            f"Stopped after {MAX_PASSWORD_REFUSALS} password refusals in a row for the login in "
            f"{credential_variable(number)}: {len(names)} device(s) were not tried, so that the "
            f"account is not locked out. Check the username and password, then run this again."
            for number, names in sorted(self.not_tried.items())
        ]


def check_logins(
    plan: EstatePlan,
    testbed_path: Path | str,
    limit: int = 0,
    timeout: int = LOGIN_TIMEOUT,
    progress: Callable[[LoginCheck], None] | None = None,
    known_hosts: Path | str | None = None,
    confirm_host_key: Callable[..., bool] | None = None,
    skip: Iterable[str] = (),
) -> LoginReport:
    """Log in to the testbed's devices, one at a time, and report what happened.

    Nothing is collected. The session opens, the device is asked for nothing,
    and the session closes. What comes back is the collector's own diagnosis of
    the failure, so this check and a real run agree about what went wrong.
    The logins the testbed refers to must be in the environment already
    (:mod:`netstate.credentials` asks for them).

    One device at a time, on purpose: the count of refused passwords has to
    be known before the next login is tried. After
    :data:`MAX_PASSWORD_REFUSALS` devices in a row have refused the password
    of one credential, no further device is tried with it; a login that
    succeeds in between starts the count again, and a device that fails for
    any other reason neither adds to it nor clears it.

    ``limit`` above zero checks only the first that many devices; ``skip``
    names devices not to try at all (the ones that answered on no port).

    The login is the collection's: a prompt the jump host declares is
    answered. unicon writes each dialog to a directory of the check's own,
    read for the prompt and removed with everything in it when the check
    ends, rather than to its default in the system temp directory, where
    every transcript stayed unredacted.
    """
    from genie.testbed import load as genie_load  # imported late: heavy dependency

    from netstate import hostkeys, private
    from netstate.collector import (
        QUIET_CONNECT_ARGUMENTS,
        _dialog_size,
        _load_testbed,
        _unicon_log_path,
        connect_dialog_tail,
        connect_failure_hint,
        detect_os,
        is_short_host_key,
        login_dialog,
        login_prompts,
        relay_connection,
        summarise_error,
    )

    testbed = _load_testbed(genie_load, testbed_path)
    skipped = set(skip)
    names = [
        name for name in testbed.devices
        if name != (plan.jump.name if plan.jump else None) and name not in skipped
    ]
    if limit > 0:
        names = names[:limit]
    try:
        sets = credential_sets(Path(testbed_path).read_text(encoding="utf-8"))
    except OSError:
        # Loaded from somewhere this cannot read as text: every device is
        # counted against the one credential, which stops soonest.
        sets = {}
    # Read before anything is opened, as the collection reads them: a
    # declaration it cannot use is the reason the check is skipped, not a
    # login failure blamed on each device in turn.
    dialogs = {name: login_dialog(login_prompts(testbed.devices[name], testbed)) for name in names}

    # Held to the estate's pinned host keys, as the collection is; the first
    # sight of each key is confirmed here, where someone is at the terminal.
    pins = Path(known_hosts) if known_hosts is not None else hostkeys.known_hosts_path(testbed_path)
    reached = [testbed.devices[name] for name in names]
    if plan.jump and plan.jump.name in testbed.devices:
        reached.append(testbed.devices[plan.jump.name])
    for device in reached:
        hostkeys.apply(device, pins)
    if confirm_host_key is not None:
        hostkeys.confirm_first_use(reached, pins, confirm_host_key)

    report = LoginReport()
    refusals: dict[str, int] = {}
    with tempfile.TemporaryDirectory(prefix="disconet-login-") as workdir:
        for name in names:
            credential = sets.get(name, "1")
            if refusals.get(credential, 0) >= MAX_PASSWORD_REFUSALS:
                report.not_tried.setdefault(credential, []).append(name)
                continue
            device = testbed.devices[name]
            cli = getattr(device, "connections", {}).get("cli", {})
            # pyATS gives the connection as an object that is also a mapping.
            address = str(getattr(cli, "ip", "") or (cli.get("ip") if hasattr(cli, "get") else "") or "")
            check = LoginCheck(name=name, address=address, credential=credential)
            logfile = Path(workdir) / f"{testbedgen.safe_name(name)}.login.tmp"
            # Owner-only before unicon writes a byte; unicon gives a file it
            # creates mode 666, and keeps the mode of one that is there.
            private.write_text(logfile, "")
            extra = {"connect_reply": dialogs[name]} if dialogs[name] is not None else {}
            start = 0

            def connect(device: Any = device, logfile: Path = logfile, extra: dict = extra) -> None:
                device.connect(
                    learn_hostname=True,
                    connection_timeout=timeout,
                    init_exec_commands=[],
                    init_config_commands=[],
                    log_stdout=False,
                    logfile=str(logfile),
                    **QUIET_CONNECT_ARGUMENTS,
                    **extra,
                )

            try:
                try:
                    connect()
                except Exception as refused:  # noqa: BLE001 - the relay may still get in
                    # As the collection does: a host key OpenSSH refuses for its
                    # length is logged into through the Collector's own ssh client,
                    # so the check proves the login the collection will make. No
                    # password was typed before that refusal, so this is still
                    # the device's first attempt.
                    transcript = connect_dialog_tail(_unicon_log_path(device, logfile))
                    relay = relay_connection(device, pins) if is_short_host_key(transcript) else None
                    if relay is None or isinstance(relay, str):
                        raise
                    try:
                        device.destroy()
                    except Exception:  # noqa: BLE001 - the refusal stands
                        raise refused from None
                    relay.apply()
                    check.relayed = True
                    # unicon appends the new session's dialog to the same
                    # file; the evidence is what the relay's login wrote.
                    start = _dialog_size(_unicon_log_path(device, logfile))
                    connect()
            except Exception as exc:  # noqa: BLE001 - diagnosing is the job here
                check.error = summarise_error(exc, 400)
                transcript = connect_dialog_tail(_unicon_log_path(device, logfile), start)
                check.detected_os = detect_os(transcript)
                check.refused = password_refused(f"{type(exc).__name__}: {exc}", transcript)
                hint = connect_failure_hint(
                    exc, False, transcript, timeout, known_hosts=pins,
                    via_jump_host=bool(plan.jump),
                )
                if hint:
                    check.error = f"{check.error} — {hint}"
                check.suggests = testbedgen._suggestion(check.error)
            else:
                check.ok = True
                # Read before the disconnect: the prompt is in the dialog the
                # session just wrote, and it is the only evidence of what the
                # device runs that costs no command.
                check.detected_os = detect_os(connect_dialog_tail(_unicon_log_path(device, logfile)))
                try:
                    device.disconnect()
                except Exception:  # noqa: BLE001 - cosmetic
                    log.debug("disconnect from %s failed", name, exc_info=True)
            if check.ok:
                refusals[credential] = 0
            elif check.refused:
                refusals[credential] = refusals.get(credential, 0) + 1
            report.checks.append(check)
            if progress:
                progress(check)
    return report


def apply_login_fixes(
    plan: EstatePlan, checks: Sequence[LoginCheck], withheld: list[str] | None = None,
) -> list[str]:
    """Fold what the login check learned back into the plan.

    A quirk proven on one device is applied to every device of the same OS,
    because that is how these quirks are true — one image, one behaviour. The
    alternative is to apply it to the one device that showed it and leave the
    other thirty of the same kind to fail one at a time.

    Legacy SSH algorithms are written only where the plan allows them: an
    estate built without `--allow-legacy-ssh` keeps strong algorithms, and
    the fix that was not applied is added to ``withheld`` for the caller to
    say so.
    """
    applied: list[str] = []
    by_name = {host.address: host for host in plan.hosts}
    double = set(plan.double_enable_os)
    legacy = set(plan.legacy_ssh_os)
    corrected = 0
    for check in checks:
        # The OS is per device, not per fleet, and it is corrected whether the
        # login succeeded or not: a device that logged in under the wrong
        # plugin is the one that most needs it.
        host = by_name.get(check.address)
        if host is not None and check.detected_os and check.detected_os != (host.os or plan.default_os):
            host.os = check.detected_os
            corrected += 1
        elif host is not None and check.ok and check.detected_os and not host.os:
            # The guess was right, and is a guess no longer.
            host.os = check.detected_os
        if check.ok or not check.suggests:
            continue
        os_name = (host.os if host and host.os else plan.default_os)
        if check.suggests == "legacy_ssh" and os_name not in legacy and not plan.allow_legacy_ssh:
            note = (
                f"legacy SSH algorithms for every {os_name} device: not written, because "
                f"this testbed was built without --allow-legacy-ssh (build it with that "
                f"flag, or collect with --allow-legacy-ssh)"
            )
            if withheld is not None and note not in withheld:
                withheld.append(note)
        elif check.suggests == "legacy_ssh" and os_name not in legacy:
            legacy.add(os_name)
            applied.append(f"legacy SSH algorithms for every {os_name} device")
        elif check.suggests == "double_enable" and os_name not in double:
            double.add(os_name)
            applied.append(f"a second enable for every {os_name} device")
    plan.double_enable_os = tuple(sorted(double))
    plan.legacy_ssh_os = tuple(sorted(legacy))
    if corrected:
        applied.insert(0, f"os: corrected on {corrected} device(s) from the login prompt")
    return applied


# The jump host as a testbed of its own, built in memory. The sweep needs a
# session to the jump host before the testbed file exists — that file is what
# the sweep is being run to produce — so one is assembled here from the same
# answers the generated file would carry.
JUMP_ONLY_TESTBED: dict[str, Any] = {
    "testbed": {"name": "collector-sweep"},
    "devices": {},
}


def connect_jump_host(
    jump: JumpHost,
    timeout: int = JUMP_LOGIN_TIMEOUT,
    known_hosts: Path | str | None = None,
    confirm_host_key: Callable[..., bool] | None = None,
) -> Any:
    """A connected pyATS linux session to the jump host, for the sweep.

    The account is the jump host's: the name given outright (`jump.username`)
    or DISCONET_JUMP_USERNAME, and the password from DISCONET_JUMP_PASSWORD.
    They are passed in the structure rather than through ``%ENV{...}``: this
    testbed is a dict in memory that is never written anywhere, so there is
    nothing for a plaintext password to leak into.

    The session is held to the estate's pinned host keys like every other
    (`known_hosts` beside the testbed about to be written; the working
    directory's without one), and an unpinned key is confirmed first where
    ``confirm_host_key`` is given.
    """
    from genie.testbed import load as genie_load  # imported late: heavy dependency

    from netstate import hostkeys, private
    from netstate.collector import login_dialog, login_prompts

    definition = dict(JUMP_ONLY_TESTBED)
    definition["devices"] = {
        jump.name: {
            "os": "linux",
            "type": "linux",
            "credentials": {
                "default": {
                    "username": jump.username or os.environ.get(ENV_JUMP_USERNAME, ""),
                    "password": os.environ.get(ENV_JUMP_PASSWORD, ""),
                }
            },
            "connections": {
                "cli": {"protocol": "ssh", "ip": jump.address, "port": jump.port}
            },
        }
    }
    if jump.login_prompts:
        definition["devices"][jump.name]["custom"] = {
            "login_prompts": list(jump.login_prompts)
        }

    testbed = genie_load(definition)
    device = testbed.devices[jump.name]
    pins = Path(known_hosts) if known_hosts is not None else hostkeys.known_hosts_path("testbed.yaml")
    hostkeys.apply(device, pins)
    if confirm_host_key is not None:
        hostkeys.confirm_first_use([device], pins, confirm_host_key)
    dialog = login_dialog(login_prompts(device, testbed))
    extra = {"connect_reply": dialog} if dialog is not None else {}
    # unicon writes a transcript of every session. Told nothing, it writes
    # /tmp/<name>-cli-<time>.log and sets it mode 666 whatever the umask, and
    # nobody removes it: the jump host's login dialog, and every address the
    # sweep then probes through it, readable and writable by every account
    # on the machine. So the transcript is given a place of its own, created
    # owner-only before unicon writes a byte (unicon keeps the mode of a file
    # that is there), and it goes when the session does.
    scratch = Path(tempfile.mkdtemp(prefix="disconet-jump-"))  # 0700
    transcript = scratch / "jump.login.tmp"
    private.write_text(transcript, "")
    session = JumpSession(device, scratch)
    try:
        device.connect(
            log_stdout=False,
            learn_hostname=True,
            connection_timeout=timeout,
            init_exec_commands=[],
            init_config_commands=[],
            logfile=str(transcript),
            **extra,
        )
    except BaseException:
        session.discard()
        raise
    return session


class JumpSession:
    """The connected jump host, and the scratch directory its transcript is in.

    Everything asked of it goes to the pyATS device; `disconnect` also
    removes the transcript. The transcript is never read and never kept: it
    exists only because unicon would otherwise write one where every account
    can read it.
    """

    def __init__(self, device: Any, scratch: Path):
        self._device = device
        self._scratch = scratch
        # A run that is interrupted before it disconnects still leaves nothing.
        atexit.register(self.discard)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._device, name)

    def discard(self) -> None:
        shutil.rmtree(self._scratch, ignore_errors=True)
        atexit.unregister(self.discard)

    def disconnect(self, *args: Any, **kwargs: Any) -> Any:
        try:
            return self._device.disconnect(*args, **kwargs)
        finally:
            self.discard()
