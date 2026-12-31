"""The logins a testbed refers to, asked for at the terminal when the environment has none.

A testbed written by `disconet-collector init` carries no credential: it
carries ``%ENV{DISCONET_USERNAME}`` and its siblings, and pyATS resolves them
from the environment of the process that logs in. This module is the step
between: it reads which of those names a testbed refers to, and for each one
the environment does not hold it asks at the terminal, the passwords without
echo.

What is typed is put in this process's environment and nowhere else. Nothing
here writes a file, and there is no option that would. Without a terminal
nothing is asked: the names that are missing are returned in one error.
"""

from __future__ import annotations

import getpass
import os
import re
import sys
from collections.abc import Callable, Iterable, MutableMapping
from pathlib import Path

from netstate.testbed import ENV_ENABLE, ENV_PASSWORD

# A reference to one of the Collector's own variables, as a testbed writes it.
ENV_REFERENCE = re.compile(r"%ENV\{(?P<name>DISCONET_[A-Z0-9_]+)\}")

# How often an empty answer is asked again before the question is given up.
ATTEMPTS = 3


class CredentialsError(RuntimeError):
    """A login the testbed refers to is not set, and could not be asked for."""


def referenced(text: str) -> list[str]:
    """The DISCONET_* variables a testbed refers to, each once, in the order it names them.

    Only what YAML reads: a reference in a comment, or in a device block
    `finalize` commented out, is not one pyATS will resolve.
    """
    names: list[str] = []
    for line in text.splitlines():
        for match in ENV_REFERENCE.finditer(line.split("#", 1)[0]):
            if match.group("name") not in names:
                names.append(match.group("name"))
    return names


def is_secret(name: str) -> bool:
    """Whether the variable may hold a secret, and so is typed without echo.

    Every variable but a username: `DISCONET_PW`, `DISCONET_TACACS` and
    `DISCONET_OTP` are passwords as much as `DISCONET_PASSWORD` is, and 0.5.0,
    which went by the words PASSWORD and SECRET, echoed them as they were typed.
    """
    upper = name.upper()
    # A word of a secret anywhere in the name decides: DISCONET_USER_PASSWORD
    # is a password whatever else it says.
    if any(word in upper for word in SECRET_WORDS):
        return True
    return not ("USERNAME" in upper or upper.endswith("_USER") or "_USER_" in upper)


# Parts of a variable's name that make it a secret, whatever else it names.
SECRET_WORDS = ("PASS", "PW", "SECRET", "KEY", "TOKEN", "OTP")


def missing(names: Iterable[str], environ: MutableMapping[str, str] | None = None) -> list[str]:
    """The names the environment holds no value for."""
    environ = os.environ if environ is None else environ
    return [name for name in names if not environ.get(name)]


def _login_password_for(name: str) -> str:
    """The login password variable beside an enable password variable, or ""."""
    if not name.startswith(ENV_ENABLE):
        return ""
    return ENV_PASSWORD + name[len(ENV_ENABLE):]


def ensure(
    names: Iterable[str],
    *,
    interactive: bool | None = None,
    environ: MutableMapping[str, str] | None = None,
    ask: Callable[[str], str] | None = None,
    ask_secret: Callable[[str], str] | None = None,
) -> list[str]:
    """Make sure every name has a value in the environment, asking for the ones that have none.

    Returns the names that were asked for. A name already set is not asked
    about. An enable password left empty takes the login password typed
    beside it, which is what it most often is. ``interactive`` defaults to
    whether stdin is a terminal; without one, a missing name raises
    :class:`CredentialsError` naming every one, and nothing is asked.

    The values go into ``environ`` (the process environment by default), so
    pyATS resolves the testbed's ``%ENV{...}`` from them, and nowhere else.
    """
    environ = os.environ if environ is None else environ
    # Looked up when asked, not when defined, so whatever stands in for the
    # terminal in a test or a wrapper is the one that is called.
    ask = ask or input
    ask_secret = ask_secret or getpass.getpass
    wanted = missing(names, environ)
    if not wanted:
        return []
    if interactive is None:
        interactive = sys.stdin.isatty()
    if not interactive:
        raise CredentialsError(
            f"{', '.join(wanted)} {'is' if len(wanted) == 1 else 'are'} not set in the "
            f"environment, and there is no terminal to ask at. Export "
            f"{'it' if len(wanted) == 1 else 'them'} before running this"
        )
    asked: list[str] = []
    for name in wanted:
        fallback = environ.get(_login_password_for(name), "") if _login_password_for(name) else ""
        prompt = f"  {name}" + (" (Enter: the same as the login password)" if fallback else "") + ": "
        value = ""
        for _attempt in range(ATTEMPTS):
            try:
                value = (ask_secret if is_secret(name) else ask)(prompt)
            except (EOFError, KeyboardInterrupt):
                raise CredentialsError(f"no value was given for {name}") from None
            value = value if is_secret(name) else value.strip()
            value = value or fallback
            if value:
                break
        if not value:
            raise CredentialsError(f"no value was given for {name}")
        environ[name] = value
        asked.append(name)
    return asked


def ensure_for_testbed(
    testbed_path: Path | str,
    *,
    interactive: bool | None = None,
    environ: MutableMapping[str, str] | None = None,
    ask: Callable[[str], str] | None = None,
    ask_secret: Callable[[str], str] | None = None,
) -> list[str]:
    """:func:`ensure` for every variable the testbed at this path refers to."""
    text = Path(testbed_path).read_text(encoding="utf-8")
    return ensure(
        referenced(text), interactive=interactive, environ=environ, ask=ask, ask_secret=ask_secret
    )
