"""0.5.1: what `init` writes and prints, and what leaves a message.

Each class is one defect of 0.5.0; its test failed on 0.5.0. Addresses are
documentation ranges; nothing here opens a connection.
"""

from __future__ import annotations

import os
import unittest
from unittest import mock

from netstate import collector, credentials


class EveryVariableButAUsernameIsTypedUnseen(unittest.TestCase):
    def test_any_name_for_a_password_is_a_secret(self):
        for name in ("DISCONET_PASSWORD", "DISCONET_PW", "DISCONET_TACACS", "DISCONET_OTP",
                     "DISCONET_ENABLE_PASSWORD_2", "DISCONET_JUMP_PASSWORD"):
            with self.subTest(name=name):
                self.assertTrue(credentials.is_secret(name))

    def test_a_username_is_not(self):
        for name in ("DISCONET_USERNAME", "DISCONET_USERNAME_2", "DISCONET_JUMP_USERNAME", "DISCONET_RO_USER"):
            with self.subTest(name=name):
                self.assertFalse(credentials.is_secret(name))

    def test_it_is_asked_without_echo(self):
        asked: list[str] = []
        environ: dict[str, str] = {}
        credentials.ensure(
            ["DISCONET_OTP"], interactive=True, environ=environ,
            ask=lambda prompt: asked.append("echoed") or "123456",
            ask_secret=lambda prompt: asked.append("unseen") or "123456",
        )
        self.assertEqual(asked, ["unseen"])


class APasswordVariableNeverLeavesAMessage(unittest.TestCase):
    """Outside a run (init, its check, the jump host's sweep) the secret variables are still taken out."""

    def test_the_jump_password_is_not_in_a_summarised_error(self):
        with mock.patch.dict(os.environ, {"DISCONET_JUMP_PASSWORD": "Jp4ss-77Qx"}):
            said = collector.summarise_error(TimeoutError("timeout occurred: Got: 'jump$ Jp4ss-77Qx\\r\\n'"), 300)
        self.assertNotIn("Jp4ss-77Qx", said)

    def test_a_username_is_left_as_it_is(self):
        with mock.patch.dict(os.environ, {"DISCONET_USERNAME": "netops"}):
            said = collector.summarise_error(RuntimeError("login as netops refused"), 300)
        self.assertIn("netops", said)


if __name__ == "__main__":
    unittest.main()
