"""The logins a testbed refers to: asked for at a terminal when missing, and stored nowhere."""

from __future__ import annotations

import contextlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netstate import credentials
from netstate.credentials import CredentialsError, ensure, ensure_for_testbed, referenced

TESTBED = """\
# %ENV{DISCONET_IN_A_COMMENT} is not a reference
testbed:
  credentials:
    default:
      username: "%ENV{DISCONET_USERNAME}"
      password: "%ENV{DISCONET_PASSWORD}"
    enable:
      password: "%ENV{DISCONET_ENABLE_PASSWORD}"
devices:
  jump-host:
    credentials:
      default:
        username: "%ENV{DISCONET_JUMP_USERNAME}"
        password: "%ENV{DISCONET_JUMP_PASSWORD}"
  # --- NOT REACHED in the last collection; left here, disabled ---
  # R9:
  #   credentials:
  #     default:
  #       username: "%ENV{DISCONET_USERNAME_2}"
  R1:
    os: iosxe
    credentials:
      default:
        username: "%ENV{DISCONET_USERNAME}"
        password: "%ENV{OTHER_TOOLS_VARIABLE}"
"""
ALL = ["DISCONET_USERNAME", "DISCONET_PASSWORD", "DISCONET_ENABLE_PASSWORD",
       "DISCONET_JUMP_USERNAME", "DISCONET_JUMP_PASSWORD"]


class Asked:
    """A terminal that answers from a script and records how each question was put."""

    def __init__(self, **answers: str):
        self.answers = answers
        self.plain: list[str] = []
        self.secret: list[str] = []

    def _answer(self, prompt: str) -> str:
        name = prompt.split()[0].rstrip(":")
        return self.answers.get(name, "")

    def ask(self, prompt: str) -> str:
        self.plain.append(prompt)
        return self._answer(prompt)

    def ask_secret(self, prompt: str) -> str:
        self.secret.append(prompt)
        return self._answer(prompt)


class WhatATestbedRefersTo(unittest.TestCase):
    def test_each_variable_once_in_order_and_only_where_yaml_reads_it(self):
        self.assertEqual(referenced(TESTBED), ALL)

    def test_a_testbed_with_its_logins_written_in_refers_to_nothing(self):
        self.assertEqual(referenced("testbed:\n  credentials:\n    default:\n      username: ops\n"), [])


class OnlyWhatIsMissingIsAsked(unittest.TestCase):
    def test_nothing_is_asked_when_the_environment_has_them_all(self):
        environ = {name: "set" for name in ALL}
        terminal = Asked()
        self.assertEqual(
            ensure(ALL, interactive=True, environ=environ, ask=terminal.ask, ask_secret=terminal.ask_secret), []
        )
        self.assertEqual((terminal.plain, terminal.secret), ([], []))

    def test_a_password_is_asked_without_echo_and_a_username_with(self):
        environ = {"DISCONET_USERNAME": "ops"}
        terminal = Asked(DISCONET_PASSWORD="p1", DISCONET_ENABLE_PASSWORD="e1")
        asked = ensure(ALL[:3], interactive=True, environ=environ, ask=terminal.ask, ask_secret=terminal.ask_secret)
        self.assertEqual(asked, ["DISCONET_PASSWORD", "DISCONET_ENABLE_PASSWORD"])
        self.assertEqual(terminal.plain, [])
        self.assertEqual(len(terminal.secret), 2)
        self.assertEqual(environ, {"DISCONET_USERNAME": "ops", "DISCONET_PASSWORD": "p1",
                                   "DISCONET_ENABLE_PASSWORD": "e1"})
        terminal = Asked(DISCONET_USERNAME="ops")
        ensure(["DISCONET_USERNAME"], interactive=True, environ={}, ask=terminal.ask, ask_secret=terminal.ask_secret)
        self.assertEqual((len(terminal.plain), terminal.secret), (1, []))

    def test_an_empty_enable_password_is_the_login_password(self):
        environ: dict[str, str] = {}
        terminal = Asked(DISCONET_USERNAME="ops", DISCONET_PASSWORD="p1")
        ensure(ALL[:3], interactive=True, environ=environ, ask=terminal.ask, ask_secret=terminal.ask_secret)
        self.assertEqual(environ["DISCONET_ENABLE_PASSWORD"], "p1")
        self.assertIn("Enter: the same as the login password", terminal.secret[-1])

    def test_a_value_that_is_never_given_is_an_error_not_an_empty_login(self):
        terminal = Asked()
        with self.assertRaises(CredentialsError) as caught:
            ensure(["DISCONET_PASSWORD"], interactive=True, environ={}, ask=terminal.ask,
                   ask_secret=terminal.ask_secret)
        self.assertIn("DISCONET_PASSWORD", str(caught.exception))
        self.assertEqual(len(terminal.secret), credentials.ATTEMPTS)

    def test_without_a_terminal_nothing_is_asked_and_every_missing_name_is_said(self):
        terminal = Asked()
        with self.assertRaises(CredentialsError) as caught:
            ensure(ALL[:3], interactive=False, environ={"DISCONET_USERNAME": "ops"}, ask=terminal.ask,
                   ask_secret=terminal.ask_secret)
        message = str(caught.exception)
        self.assertIn("DISCONET_PASSWORD, DISCONET_ENABLE_PASSWORD are not set", message)
        self.assertIn("no terminal to ask at", message)
        self.assertNotIn("\n", message)
        self.assertEqual((terminal.plain, terminal.secret), ([], []))

    def test_whether_there_is_a_terminal_is_read_from_stdin_by_default(self):
        with mock.patch.object(credentials.sys, "stdin", mock.Mock(isatty=lambda: False)):
            with self.assertRaises(CredentialsError):
                ensure(["DISCONET_PASSWORD"], environ={})

    def test_the_terminal_s_own_input_and_getpass_are_the_default(self):
        with mock.patch("builtins.input", return_value="ops") as plain, \
                mock.patch("getpass.getpass", return_value="p1") as secret, mock.patch.dict(os.environ):
            for name in ALL:
                os.environ.pop(name, None)
            ensure(ALL[:2], interactive=True)
            self.assertEqual((os.environ["DISCONET_USERNAME"], os.environ["DISCONET_PASSWORD"]), ("ops", "p1"))
        self.assertEqual((plain.call_count, secret.call_count), (1, 1))


class NothingIsStored(unittest.TestCase):
    def test_what_is_typed_reaches_the_environment_and_no_file(self):
        with tempfile.TemporaryDirectory() as directory:
            testbed = Path(directory) / "testbed.yaml"
            testbed.write_text(TESTBED, encoding="utf-8")
            before = testbed.read_bytes()
            environ: dict[str, str] = {}
            terminal = Asked(DISCONET_USERNAME="ops", DISCONET_PASSWORD="Planted-Secret-77",
                             DISCONET_JUMP_USERNAME="jump", DISCONET_JUMP_PASSWORD="Planted-Secret-88")
            with mock.patch.dict(os.environ), contextlib.chdir(directory):
                asked = ensure_for_testbed(testbed, interactive=True, environ=environ, ask=terminal.ask,
                                           ask_secret=terminal.ask_secret)
            self.assertEqual(asked, ALL)
            self.assertEqual(environ["DISCONET_PASSWORD"], "Planted-Secret-77")
            self.assertEqual(testbed.read_bytes(), before)
            self.assertEqual([path.name for path in Path(directory).iterdir()], ["testbed.yaml"])

    def test_the_module_has_no_way_to_write_a_file(self):
        source = Path(credentials.__file__).read_text(encoding="utf-8")
        for writer in ("write_text", "open(", ".write(", "dotenv"):
            self.assertNotIn(writer, source.split('"""', 2)[2], writer)


if __name__ == "__main__":
    unittest.main()
