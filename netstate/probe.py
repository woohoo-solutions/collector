"""One TCP probe of one address: the sweep's, and the telnet fallback's.

Connects, reads at most one short banner, and closes. It sends nothing, so it
needs no allowlist entry; it is the only thing the engine does to an address
before a login.
"""

from __future__ import annotations

import errno
import socket

SSH_PORT = 22


# Asked only of the addresses that were silent on 22. An estate old enough to
# have devices reachable by telnet alone still has to be documented whole, and
# a device left out of the testbed is a device left out of the document.
TELNET_PORT = 23
TELNET = "telnet"


# How long one TCP connect gets. A management network is close and a router's
# SSH listener answers immediately or not at all; the cost of being generous
# here is paid once per dead address, and a /22 has a lot of dead addresses.
DEFAULT_SWEEP_TIMEOUT = 1.5


def probe_address(
    address: str, port: int = SSH_PORT, timeout: float = DEFAULT_SWEEP_TIMEOUT
) -> tuple[bool, str]:
    """Is there an SSH listener here? Returns (answered, banner).

    The banner is read because it costs one short receive on a socket that is
    already open, and because it is the only thing an unauthenticated probe can
    learn about what the device is. It is a hint, never a fact: see
    `os_hint` in the inventory reader.
    """
    try:
        with socket.create_connection((address, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            try:
                banner = connection.recv(128).decode("utf-8", "replace").strip()
            except (TimeoutError, OSError):
                banner = ""
            return True, banner.splitlines()[0] if banner else ""
    except (TimeoutError, OSError):
        return False, ""


# What one TCP connect to one port came to. The last three are all "no
# listener to log in to", and are told apart because they send an engineer to
# different places: a refusal is a live host with the port closed or an ACL
# answering for it, a timeout is nothing there or a filter dropping the SYN,
# and unreachable is this machine's own routing saying it has no way there.
OPEN = "open"
REFUSED = "refused"
TIMED_OUT = "timed out"
UNREACHABLE = "unreachable"
# The connect failed for a reason that is this machine's and not the
# address's: the second value returned is then what the system said.
ERROR = "error"

# What "no route" is, and nothing else is.
_NO_ROUTE = frozenset({errno.ENETUNREACH, errno.EHOSTUNREACH})
# This process has no file descriptor left to open a socket with. Every
# probe after it would fail the same way, so it is not one address's answer.
_OUT_OF_SOCKETS = frozenset({errno.EMFILE, errno.ENFILE})


class ProbeError(RuntimeError):
    """The sweep cannot go on from this machine, whatever address is asked."""


def probe_outcome(
    address: str, port: int = SSH_PORT, timeout: float = DEFAULT_SWEEP_TIMEOUT, banner: bool = True,
) -> tuple[str, str]:
    """One TCP connect, with the reason kept: (state, banner).

    :func:`probe_address` answers yes or no. `init` builds a testbed from a
    sweep and reports what did not answer, and has to say which kind of no
    each one was. Sends nothing, like it.

    Only "network unreachable" and "host unreachable" are UNREACHABLE. Any
    other failure of the connect is ERROR, with the system's words in the
    banner's place, so that it is never reported as a missing route; running
    out of file descriptors raises :class:`ProbeError`, since it is true of
    every address after it. With ``banner`` False nothing is read either: the
    connection is closed as soon as it is made.
    """
    try:
        with socket.create_connection((address, port), timeout=timeout) as connection:
            if not banner:
                # Connected and closed at once: on a device with five VTY
                # lines, a probe that waits for a banner holds one of them.
                return OPEN, ""
            connection.settimeout(timeout)
            try:
                said = connection.recv(128).decode("utf-8", "replace").strip()
            except (TimeoutError, OSError):
                said = ""
            return OPEN, said.splitlines()[0] if said else ""
    except ConnectionRefusedError:
        return REFUSED, ""
    except TimeoutError:
        return TIMED_OUT, ""
    except OSError as exc:
        if exc.errno in _NO_ROUTE:
            return UNREACHABLE, ""
        if exc.errno in _OUT_OF_SOCKETS:
            raise ProbeError(
                f"this machine ran out of file descriptors while probing ({exc.strerror or exc}); "
                f"run it again with fewer --sweep-workers"
            ) from exc
        return ERROR, str(exc.strerror or exc)


def resolve_ipv4(name: str) -> list[str]:
    """The IPv4 addresses a host name resolves to from this machine; none if it does not.

    A lookup, not a connection: `init` asks it of a jump host given by name,
    to leave that host's own address out of the sweep.
    """
    try:
        found = socket.getaddrinfo(name, None, socket.AF_INET, socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return sorted({str(entry[4][0]) for entry in found})
