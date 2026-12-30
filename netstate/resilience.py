"""How a run treats fragile devices and the account it logs in with.

A customer runs the Collector against old equipment: few VTY lines, slow
CPUs, central AAA that locks an account after a handful of refusals. This
module holds the rules that keep a run from hammering such devices or
locking that account, and nothing that talks to a device itself:

* :class:`Resilience` is the set of switches. Its defaults switch everything
  off, so the engine behaves as it always did for a product that imports
  it; the Collector's command line passes :meth:`Resilience.collector`.
* :class:`RefusalCount` counts password refusals in a row per credential,
  for the collection and for `init --check` alike.
* :class:`LoginGovernor` decides when a login may start: one at a time per
  credential until that login's verdict is in, one at a time through a jump
  host, a minimum interval between starts, and not at all once a credential
  has been refused too often.

Clock, sleep and random numbers are parameters, so tests wait for nothing.
"""

from __future__ import annotations

import contextlib
import random
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from typing import Any

# How many devices in a row may refuse one credential's password before the
# run stops using it. Two: one refusal can be one device's own local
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

    Read generously: a failure wrongly counted as a refusal stops the logins
    one device early, and one wrongly not counted is one more attempt
    against an account that may be about to lock.
    """
    said = dialog.lower()
    raised = error.lower()
    return any(marker in said for marker in PASSWORD_REFUSAL_IN_DIALOG) or any(
        marker in raised for marker in PASSWORD_REFUSAL_IN_ERROR + PASSWORD_REFUSAL_IN_DIALOG
    )


# What unicon itself raises once a device refused the login password: the
# exception's type, or its own message. Not a marker searched for in the
# whole exception text: unicon's TimeoutError lists every pattern its login
# dialog was waiting for, the refusals among them ("Login incorrect",
# "Authentication failed"), so in 0.5.0 a login that only timed out was
# counted as a refused password and stopped the run.
REFUSAL_EXCEPTIONS = ("CredentialsExhaustedError",)
REFUSAL_MESSAGES = ("bad password sent to device", "too many password retries")


def refusal_raised(exc: BaseException | None) -> bool:
    """Did unicon raise, anywhere in this exception's chain, its own refusal of the login password?

    A refused `enable` is not one: that login was accepted.
    """
    seen: set[int] = set()
    current = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if type(current).__name__ in REFUSAL_EXCEPTIONS:
            return True
        message = str(current).lower()
        if any(marker in message for marker in REFUSAL_MESSAGES):
            return True
        # Only `raise ... from`, as collector._chain_text reads it: a login
        # made again inside the handler of the one before carries that one
        # as its context, and its refusal is not this one's.
        current = current.__cause__
    return False


class RefusalCount:
    """Password refusals in a row, per credential. A login that worked starts the count again."""

    def __init__(self, limit: int = MAX_PASSWORD_REFUSALS):
        self.limit = limit
        self._row: dict[str, list[str]] = {}

    def refused(self, credential: str, device: str = "") -> bool:
        """Count one refusal; True once the limit is reached."""
        self._row.setdefault(credential, []).append(device)
        return self.reached(credential)

    def accepted(self, credential: str) -> None:
        self._row.pop(credential, None)

    def count(self, credential: str) -> int:
        return len(self._row.get(credential, ()))

    def devices(self, credential: str) -> list[str]:
        return [name for name in self._row.get(credential, ()) if name]

    def reached(self, credential: str) -> bool:
        return self.limit > 0 and self.count(credential) >= self.limit


# The kinds of connect failure worth another attempt later: the device or
# the path to it was busy, not wrong. Nothing here is ever a refused
# credential, a changed host key or the wrong `os:`.
TRANSIENT_REFUSED = "refused"   # TCP refused: every VTY line is taken
TRANSIENT_CLOSED = "closed"     # reset or closed before a prompt; MaxStartups
TRANSIENT_TIMEOUT = "timeout"   # nothing, or not enough, within the timeout
TRANSIENT_LABELS = {
    TRANSIENT_REFUSED: "the connection was refused (every VTY line may be in use)",
    TRANSIENT_CLOSED: "the connection was closed or reset before a prompt",
    TRANSIENT_TIMEOUT: "the login did not finish within the connect timeout",
}

# Why a device has no session, where that is not a failed login.
FAILURE_NO_ANSWER = "no-answer"          # the TCP probe: nothing listens
FAILURE_NOT_ATTEMPTED = "not-attempted"  # logins were stopped before this device


class LoginsStopped(RuntimeError):
    """No further login is started with a credential: it was refused too often."""


class LoginsInterrupted(LoginsStopped):
    """No further login is started at all: the run is ending."""


def _random_fraction() -> float:
    return random.random()


@dataclass(frozen=True)
class Resilience:
    """The switches of a robust run. The defaults are the engine's behaviour before them."""

    # Log in to one device alone first; a refused credential stops the run
    # there, before any other device is touched.
    canary: bool = False
    # Stop starting logins with a credential after this many devices in a
    # row refused it. 0: never stop.
    refusal_limit: int = 0
    # Further attempts at a device whose connect failed in a transient way,
    # made at the end of the wave. 0: one attempt, as before.
    connect_retries: int = 0
    # Seconds before the first further attempt; each one after waits three
    # times as long, and every wait is stretched by up to `retry_jitter`.
    retry_delay: float = 10.0
    retry_jitter: float = 0.25
    # Minimum seconds between two login starts, across the whole pool.
    login_interval: float = 0.0
    # Sessions open at once through one jump host. 0: as many as workers.
    jump_host_sessions: int = 0
    # How long a login in progress holds back the next one through the same
    # jump host. 0: they wait for the whole connect, as before.
    login_hold: float = 0.0
    # Seconds for one TCP connect to the port of a directly reached device
    # before a login is spawned for it. 0: no probe.
    tcp_probe: float = 0.0
    # Honour the per-command `timeouts:` of the allowlist.
    command_timeouts: bool = False
    # After a command timed out, first wait for the prompt on the session
    # there is, for at most `recover_wait` seconds, before logging in again.
    recover_in_place: bool = False
    recover_wait: float = 30.0
    # Fresh logins one device gets after timeouts and drops. Once that many
    # commands have timed out or sessions been replaced, the optional feature
    # groups not yet sent are not sent. 0: no limit.
    relogin_limit: int = 0
    # After a device's first timeout, its remaining commands get this many
    # times their timeout. 1: unchanged.
    timeout_growth: float = 1.0
    # ... and never more than this many seconds because of that growth.
    timeout_ceiling: int = 900
    # Send the configuration command right after the identification commands.
    config_first: bool = False
    # A session found closed is reopened once by the engine, through the
    # login gate and counted, instead of by unicon, silently.
    reopen_dead_session: bool = False
    # After a connect that failed for good, drop the connection object and
    # whatever it spawned at once, not when the run ends.
    close_failed_connect: bool = False
    # '% Ambiguous command' and Junos 'syntax error' are a command the
    # platform lacks, and a timeout is a timeout whatever its buffer says.
    classify_rejections: bool = False

    clock: Callable[[], float] = field(default=time.monotonic, repr=False, compare=False)
    sleep: Callable[[float], None] = field(default=time.sleep, repr=False, compare=False)
    jitter: Callable[[], float] = field(default=_random_fraction, repr=False, compare=False)

    @classmethod
    def collector(cls, **overrides: Any) -> Resilience:
        """What the Collector's command line runs with."""
        return replace(cls(
            canary=True,
            refusal_limit=MAX_PASSWORD_REFUSALS,
            connect_retries=2,
            login_interval=1.0,
            jump_host_sessions=3,
            login_hold=20.0,
            tcp_probe=2.5,
            command_timeouts=True,
            recover_in_place=True,
            relogin_limit=3,
            timeout_growth=2.0,
            config_first=True,
            reopen_dead_session=True,
            close_failed_connect=True,
            classify_rejections=True,
        ), **overrides)

    @property
    def active(self) -> bool:
        """Does any switch ask the run's scheduling for something it did not do before?"""
        return bool(
            self.canary or self.refusal_limit or self.connect_retries or self.login_interval
            or self.jump_host_sessions or self.login_hold
        )

    @property
    def cares(self) -> bool:
        """Does any switch ask for something of the way commands are sent to an open session?"""
        return bool(
            self.command_timeouts or self.recover_in_place or self.relogin_limit
            or self.timeout_growth > 1.0 or self.reopen_dead_session or self.classify_rejections
        )

    def retries_for(self, kind: str | None) -> int:
        """How many further attempts a failure of ``kind`` gets.

        A login that timed out gets one at most: an address that answers
        nothing costs the whole connect timeout each time it is asked.
        """
        if not kind or self.connect_retries <= 0:
            return 0
        return min(1, self.connect_retries) if kind == TRANSIENT_TIMEOUT else self.connect_retries

    def retry_wait(self, round_number: int) -> float:
        """Seconds before further attempt ``round_number`` (1 is the first)."""
        base = self.retry_delay * (3 ** max(0, round_number - 1))
        return base * (1.0 + self.retry_jitter * min(1.0, max(0.0, self.jitter())))

    def command_timeout(self, base: int, listed: int | None, slowed: bool) -> int:
        """The timeout one command gets: the allowlist's where it is longer, grown after a timeout."""
        timeout = max(base, listed or 0) if self.command_timeouts else base
        if slowed and self.timeout_growth > 1.0:
            # Grown, but never past the ceiling unless the command's own
            # timeout already is: one bad device must not hold a worker, and
            # a place through its jump host, for twenty minutes a command.
            timeout = max(timeout, min(int(round(timeout * self.timeout_growth)), self.timeout_ceiling))
        return timeout


class TimedGate:
    """One login at a time, and never held back longer than ``hold`` seconds.

    A login enters, and the next one waits until it leaves or until it has
    been inside for ``hold`` seconds, whichever comes first: a dead address
    behind a jump host then delays the others by the hold, not by the whole
    connect timeout, and the logins still start one after another. With no
    hold the wait is for the leave alone.
    """

    def __init__(self, hold: float = 0.0, clock: Callable[[], float] = time.monotonic):
        self.hold = hold
        self.clock = clock
        self._changed = threading.Condition()
        self._owner: object | None = None
        self._since = 0.0

    def _remaining(self) -> float | None:
        """Seconds the owner may still hold everyone back; None for no limit, 0 for none."""
        if self._owner is None:
            return 0.0
        if self.hold <= 0:
            return None
        return max(0.0, self.hold - (self.clock() - self._since))

    def enter(self, check: Callable[[], None] | None = None) -> object:
        """Wait for the turn. ``check`` is called while waiting and may raise to give up."""
        token = object()
        with self._changed:
            while True:
                if check is not None:
                    check()
                remaining = self._remaining()
                if remaining == 0.0:
                    break
                self._changed.wait(GATE_POLL if remaining is None else min(remaining, GATE_POLL))
            self._owner = token
            self._since = self.clock()
        return token

    def leave(self, token: object) -> None:
        with self._changed:
            if self._owner is token:
                self._owner = None
                self._changed.notify_all()


# How often something waiting at a gate looks up: for an interrupt, and for
# a login in flight that has stopped counting.
GATE_POLL = 0.5


def jump_key(hop: str) -> str:
    """What refusals at a jump host are counted under: its own login, not a device's."""
    return f"jump:{hop}"


def account_key(username: str | None) -> str | None:
    """What refusals of one username are counted under, whichever password was tried.

    Casefolded: AD and TACACS+ take `Admin` and `admin` for one account.
    """
    return f"user:{username.casefold()}" if username else None


class _Flight:
    """One login under way whose verdict is not in yet."""

    def __init__(self, since: float):
        self.since = since
        self.probe: Callable[[], bool] | None = None
        self.at_prompt = False
        # Whether the far side has shown it is there: an SSH banner read by
        # the probe, or anything the device or its client said.
        self.alive_probe: Callable[[], bool] | None = None
        self.alive = False
        # The keys it is in flight under (LoginGovernor.admit).
        self.keys: tuple[str, ...] = ()


class LoginGate:
    """What one device's logins pass through: a context manager around each connect.

    ``verdict`` is told what the login came to, while the gate is still
    held: True for a refused credential, False for a session, None for
    anything else. The next login with the same credential starts knowing it.
    A refusal on the way, at a jump host, is that jump host's account and is
    counted under it: every device behind it would repeat it. A refusal is
    counted against the username too, whichever password was tried.

    ``alone`` marks the one device logged in to before the others: whatever
    refuses it is stopped at once, not after a second refusal.
    """

    def __init__(
        self, governor: LoginGovernor, credential: str, jump: tuple[str, ...], device: str,
        account: str | None = None, alone: bool = False,
        hop_keys: dict[str, tuple[str | None, ...]] | None = None,
    ):
        self.governor = governor
        self.credential = credential
        self.jump = jump
        self.device = device
        self.account = account
        self.alone = alone
        # Each jump host's own credential and username keys: a refusal at
        # the hop is a refusal of that account too, which the devices behind
        # it, or reached directly, may share.
        self.hop_keys = hop_keys or {}
        self._held: list[tuple[TimedGate, object]] = []
        self._flight: _Flight | None = None
        self._alive = False

    def __enter__(self) -> LoginGate:
        governor = self.governor
        try:
            for gate in governor.gates_for(self.credential, self.jump):
                self._held.append((gate, gate.enter(governor.check_interrupt)))
            self._flight = governor.admit(self.credential, self.account, self.jump, self._hop_accounts())
            self._flight.alive = self._flight.alive or self._alive
            governor.pace()
            governor.check_interrupt()
            reason = governor.blocked(self.credential, self.jump, self.account, self._hop_accounts())
            if reason:
                raise LoginsStopped(reason)
        except BaseException:
            self._release()
            raise
        return self

    def watch(self, at_prompt: Callable[[], bool], alive: Callable[[], bool] | None = None) -> None:
        """How to ask whether this login has got as far as a credential prompt, and whether the far side answers."""
        if self._flight is not None:
            self._flight.probe = at_prompt
            self._flight.alive_probe = alive

    def note_life(self) -> None:
        """The far side has shown it is there (the probe read its SSH banner)."""
        self._alive = True
        if self._flight is not None:
            self._flight.alive = True

    def verdict(self, refused: bool | None, where: str = "", hop: str | None = None) -> None:
        governor = self.governor
        if refused is True:
            if hop:
                governor.refused(jump_key(hop), self.device, where, at_once=self.alone)
                # The jump host's own account was refused: counted under it as
                # well, so a directory account the devices share is not sent a
                # third wrong password directly (0.5.0 counted the hop alone).
                credential, account = (tuple(self.hop_keys.get(hop, ())) + (None, None))[:2]
                if credential:
                    governor.refused(
                        credential, self.device, where,
                        at_once=self.alone and not governor.proven(credential), quiet=True,
                    )
                if account and not governor.proven(account):
                    # A username another password was accepted with in this
                    # run is not stopped by a refusal at the hop (that
                    # password is the jump host's local one, or the wrong
                    # one); otherwise it is, and the stop is said.
                    # Counted towards the limit in a row, never at once: the
                    # jump host's own account may be a local one that shares
                    # only the name.
                    governor.refused(account, self.device, where)
                return
            governor.refused(self.credential, self.device, where, at_once=self.alone)
            if self.account:
                # Said once: where the credential was just stopped, the
                # username is stopped with it and not announced again. Not at
                # once where another password of this username has been
                # accepted in this run: then the refusal is this password's,
                # and stopping the username would leave the proven one's
                # devices untried; it counts towards the limit in a row.
                governor.refused(
                    self.account, self.device, where,
                    at_once=self.alone and not governor.proven(self.account),
                    quiet=governor.stopped(self.credential) is not None,
                )
        elif refused is False:
            governor.accepted(self.credential)
            if self.account:
                governor.accepted(self.account)

    def _hop_accounts(self) -> tuple[str, ...]:
        return tuple(key for keys in self.hop_keys.values() for key in keys if key)

    def port_answered(self) -> bool:
        """Has this device's port answered before in this run?"""
        return self.governor.port_answered(self.device)

    def note_port(self) -> None:
        self.governor.note_port(self.device)

    def _release(self) -> None:
        if self._flight is not None:
            self.governor.dismiss(self.credential, self._flight)
            self._flight = None
        while self._held:
            gate, token = self._held.pop()
            gate.leave(token)

    def __exit__(self, *_exc: Any) -> None:
        self._release()


class LoginGovernor:
    """When a login may start, for one run."""

    def __init__(
        self, resilience: Resilience, labels: Callable[[str], str] | None = None,
        announce: Callable[[str], None] | None = None,
    ):
        self.resilience = resilience
        # How a credential is named in a message, and where the one line
        # that says logins stopped goes.
        self.labels = labels or (lambda credential: f"credential set {credential}")
        self.announce = announce or (lambda _line: None)
        self._lock = threading.Lock()
        # Told whenever a login's verdict is in, for whoever waits for one.
        self._news = threading.Condition()
        self._count = RefusalCount(resilience.refusal_limit)
        self._stopped: dict[str, str] = {}
        # How the last refusal of each credential was put, for the line that stops it.
        self._where: dict[str, str] = {}
        self._proven: set[str] = set()
        self._next_start: float | None = None
        # Logins under way per credential whose verdict is not in yet.
        self._in_flight: dict[str, list[_Flight]] = {}
        self._jump_gates: dict[tuple[str, ...], TimedGate] = {}
        self._jump_slots: dict[tuple[str, ...], threading.BoundedSemaphore] = {}
        self._interrupted = False
        # Devices whose port has answered in this run: not probed again.
        self._answered: set[str] = set()

    # -- the run -----------------------------------------------------------

    def interrupt(self) -> None:
        """The run is ending: no login that has not started is started."""
        self._interrupted = True
        self._tell()

    def check_interrupt(self) -> None:
        if self._interrupted:
            raise LoginsInterrupted("the run was interrupted before this device was logged in to")

    def port_answered(self, device: str) -> bool:
        with self._lock:
            return device in self._answered

    def note_port(self, device: str) -> None:
        with self._lock:
            self._answered.add(device)

    # -- the credential ----------------------------------------------------

    def stopped(self, credential: str | None) -> str | None:
        """Why no login is started with this credential any more, or None."""
        if not credential:
            return None
        with self._lock:
            return self._stopped.get(credential)

    def blocked(
        self, credential: str, jump: tuple[str, ...] = (), account: str | None = None,
        others: Iterable[str] = (),
    ) -> str | None:
        """Why this device is not logged in to: its credential, its username, a jump host on its
        way, or that jump host's own account was stopped."""
        for key in (credential, account, *(jump_key(hop) for hop in jump), *others):
            reason = self.stopped(key)
            if reason:
                return reason
        return None

    def _counts(self, flight: _Flight) -> bool:
        """Does this login still hold a place among those awaiting a verdict?

        A login whose far side has shown it is there (an SSH banner, a
        prompt, anything the device said) holds it until its verdict,
        however slowly the server asks: 0.5.0 let one slow to ask for the
        password (UseDNS, GSSAPI) give its place up after the hold, and a
        credential that stopped working met a third device. A login that
        has shown nothing at all holds it for the hold only, so two silent
        addresses (a wedged sshd, a dead address behind a jump host) do not
        stop every other login of the credential for the connect timeout.
        What remains: a server that shows nothing, not even its SSH banner,
        and then asks for the password after the hold.
        """
        if not flight.at_prompt and flight.probe is not None:
            try:
                flight.at_prompt = bool(flight.probe())
            except Exception:  # noqa: BLE001 - a transcript that cannot be read proves nothing
                flight.at_prompt = False
        if not flight.alive and flight.alive_probe is not None:
            try:
                flight.alive = bool(flight.alive_probe())
            except Exception:  # noqa: BLE001 - a transcript that cannot be read proves nothing
                flight.alive = False
        if flight.at_prompt or flight.alive:
            return True
        hold = self.resilience.login_hold
        return hold <= 0 or self.resilience.clock() - flight.since < hold

    def admit(
        self, credential: str, account: str | None = None, jump: tuple[str, ...] = (),
        others: Iterable[str] = (),
    ) -> _Flight:
        """Wait for this login's turn with its credential.

        Logins under way without a verdict, plus the refusals in a row so
        far, never reach past the limit: with a limit of two, two logins at
        once while the credential is good, one at a time after a refusal.
        However slowly a device refuses, no more than the limit are sent a
        credential that stopped working. A login that has not reached a
        credential prompt within the hold no longer counts (see `_counts`).
        Without a limit nobody waits.
        """
        limit = self.resilience.refusal_limit
        flight = _Flight(self.resilience.clock())
        # Every account this login types a password for: its own credential
        # and username, each jump host on the way (counted under jump:<hop>)
        # and that jump host's own account. Each is held to the limit, so a
        # jump host that is slow to refuse is not sent a third password
        # after the gate's hold has let the next login through (0.5.0).
        keys = list(dict.fromkeys(
            key for key in (credential, account, *(jump_key(hop) for hop in jump), *others) if key
        ))
        with self._news:
            while limit > 0:
                self.check_interrupt()
                if self.blocked(credential, jump, account, others):
                    break
                if all(
                    sum(1 for other in self._in_flight.get(key, ()) if self._counts(other))
                    < max(1, limit - self.refusals(key))
                    for key in keys
                ):
                    break
                self._news.wait(GATE_POLL)
            flight.since = self.resilience.clock()
            flight.keys = tuple(keys)
            for key in keys:
                self._in_flight.setdefault(key, []).append(flight)
        return flight

    def dismiss(self, credential: str, flight: _Flight) -> None:
        with self._news:
            for key in flight.keys or (credential,):
                flights = self._in_flight.get(key, [])
                if flight in flights:
                    flights.remove(flight)
            self._news.notify_all()

    def proven(self, credential: str) -> bool:
        """Has a device accepted this credential in this run?"""
        with self._lock:
            return credential in self._proven

    def refusals(self, credential: str | None) -> int:
        if not credential:
            return 0
        with self._lock:
            return self._count.count(credential)

    def accepted(self, credential: str) -> None:
        with self._lock:
            self._count.accepted(credential)
            self._proven.add(credential)
        self._tell()

    def _tell(self) -> None:
        with self._news:
            self._news.notify_all()

    def wait_for_verdict(self, credential: str, finished: Callable[[], bool], poll: float = 0.1) -> None:
        """Wait until a device has accepted ``credential``, or ``finished`` says give up.

        What the device logged in to alone is waited for: its login, not
        its collection, which may take minutes on a slow device and goes on
        beside the others once the credential is known to work.
        """
        with self._news:
            while not (self.proven(credential) or self._interrupted or finished()):
                self._news.wait(poll)

    def _label(self, credential: str) -> str:
        if credential.startswith("jump:"):
            return f"the jump host {credential[5:]}"
        return self.labels(credential)

    def refused(
        self, credential: str, device: str, where: str = "", at_once: bool = False, quiet: bool = False,
    ) -> None:
        with self._lock:
            reached = self._count.refused(credential, device)
            names = self._count.devices(credential)
            self._where[credential] = where
        if at_once:
            self.stop_after_canary(credential, device, quiet)
        elif reached:
            self.stop(credential, (
                f"{len(names)} devices in a row ({', '.join(names)}) refused the login of "
                f"{self._label(credential)}{where}"
            ), quiet)
        self._tell()

    def stop(self, credential: str, why: str, quiet: bool = False) -> str:
        """Stop starting logins with ``credential``; says so once. Returns the reason."""
        reason = (
            f"{why}. No further login was attempted with it, so this run does "
            f"not lock the account. Check the username and password, then run collect again"
        )
        with self._lock:
            if credential in self._stopped:
                return self._stopped[credential]
            self._stopped[credential] = reason
        if not quiet:
            self.announce(reason)
        self._tell()
        return reason

    def stop_after_canary(self, credential: str, device: str, quiet: bool = False) -> str:
        return self.stop(credential, (
            f"{device}, the one device logged in to before the others, refused the login of "
            f"{self._label(credential)}{self._where.get(credential, '')}, and no other device "
            f"was touched with it"
        ), quiet)

    # -- the gates ---------------------------------------------------------

    def gates_for(self, credential: str, jump: tuple[str, ...]) -> list[TimedGate]:
        """The gates one login passes, always in the same order."""
        resilience = self.resilience
        gates: list[TimedGate] = []
        with self._lock:
            if jump:
                if jump not in self._jump_gates:
                    self._jump_gates[jump] = TimedGate(resilience.login_hold, resilience.clock)
                gates.append(self._jump_gates[jump])
        return gates

    def gate(
        self, credential: str, jump: tuple[str, ...], device: str,
        account: str | None = None, alone: bool = False,
        hop_keys: dict[str, tuple[str | None, ...]] | None = None,
    ) -> LoginGate:
        return LoginGate(self, credential, jump, device, account, alone, hop_keys)

    def pace(self) -> None:
        """Wait until this login's turn: no two start within ``login_interval`` seconds."""
        interval = self.resilience.login_interval
        if interval <= 0:
            return
        with self._lock:
            now = self.resilience.clock()
            start = now if self._next_start is None else max(now, self._next_start)
            self._next_start = start + interval
        if start > now:
            self.resilience.sleep(start - now)

    @contextlib.contextmanager
    def session(self, jump: tuple[str, ...]) -> Iterator[None]:
        """Held for one device's whole session: at most ``jump_host_sessions`` through a jump host."""
        limit = self.resilience.jump_host_sessions
        if not jump or limit <= 0:
            yield
            return
        with self._lock:
            if jump not in self._jump_slots:
                self._jump_slots[jump] = threading.BoundedSemaphore(limit)
            slot = self._jump_slots[jump]
        while not slot.acquire(timeout=GATE_POLL):
            self.check_interrupt()
        try:
            self.check_interrupt()
            yield
        finally:
            slot.release()
