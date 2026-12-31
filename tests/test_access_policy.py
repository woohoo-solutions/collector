"""0.5, the access policy: use the access the customer has, and record it.

The Collector is run by an ISP against its own, often old, equipment. It does
not judge how a device is reached; a separate tool does, from what the
manifest records. So:

1. legacy SSH and telnet are tried by default (the command line's defaults:
   tests/test_cli.py; the engine's own stay off for the product sharing it);
2. the order is fixed: SSH, SSH with legacy algorithms, the Collector's own
   ssh client, telnet last, and nothing more once a credential was sent;
3. the Collector's own client takes every refusal OpenSSH cannot speak to;
4. telnet is the way in where SSH is not there at all;
5. a new host key is pinned without a question, a changed one is refused;
6. a jump host is told yes about a new key, and telnet is typed on it;
7. a refused `enable` leaves a user-EXEC session that collects what it may;
8. the manifest says how each device was reached.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from netstate import collector, export, hostkeys, legacyssh
from netstate.collector import CommandPolicy, CommandResult, DeviceResult, Snapshot
from tests.test_collector_enable import (
    CONNECT_FAILED,
    HOSTKEY_REFUSED,
    KEX_OPTION,
    KEX_REFUSED,
    LOGIN_REFUSED,
    SHORT_HOST_KEY,
    DoubleEnableTestCase,
    RecordingDevice,
)

try:
    import unicon  # noqa: F401 - imported only to learn whether it is installed
    HAVE_UNICON = True
except Exception:  # noqa: BLE001 - any import failure means "not here"
    HAVE_UNICON = False

ADDRESS = "192.0.2.12"
ED25519_KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f"
OTHER_KEY = "AAAAC3NzaC1lZDI1NTE5AAAAIP/+/fz7+vn49/b19PPy8fDv7u3s6+rp6Ofm5eTj4uHg"

PORT_CLOSED = f"ssh: connect to host {ADDRESS} port 22: Connection refused\n"
PROTOCOL_ONE = "Protocol major versions differ: 2 vs. 1\n"
GEX_TOO_SMALL = f"ssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: DH GEX group out of range\n"
KEY_CHANGED = (
    "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
    "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
    "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@\n"
    "Host key verification failed.\n"
)
KEY_UNPINNED = (
    f"No ED25519 host key is known for {ADDRESS} and you have requested strict checking.\n"
    "Host key verification failed.\n"
)
ENABLE_REFUSED = RuntimeError(
    "failed to connect to emo_mce_1\nUniconAuthenticationError: Bad enable password sent to device spawn"
)
WIDTH_REFUSED = RuntimeError(
    "failed to connect to emo_mce_1\n('Command execution failed', SubCommandFailure('sub_command failure, "
    "patterns matched in the output:', 'terminal width 0\\r\\n% Invalid input detected at marker.'))"
)
INVALID_INPUT = RuntimeError("sub_command failure: % Invalid input detected at '^' marker.")
# What unicon raises when the program it was told to spawn is not on PATH
# (unicon 26.10, checked against the real thing with an empty PATH).
NO_SSH_PROGRAM = RuntimeError("SpawnInitError: 'ssh' command not available. Please fix your PATH env")
NO_TELNET_PROGRAM = RuntimeError("SpawnInitError: 'telnet' command not available. Please fix your PATH env")
ACCEPTED = "2026-11-06 10:00:02,000: %UNICON-INFO: +++ initializing handle +++\n"


class SteppingDevice(RecordingDevice):
    """A RecordingDevice that also keeps how its connection read at every login."""

    def __init__(self, *args, refuse=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.steps: list[dict] = []
        self.refuse = set(refuse)  # commands answered with invalid input, every time

    def connect(self, **kwargs):
        cli = self.connections["cli"]
        self.steps.append({key: cli.get(key) for key in ("protocol", "port", "command", "ssh_options", "proxy")})
        super().connect(**kwargs)

    def execute(self, command, timeout=None, reply=None, **kwargs):
        if command in self.refuse:
            self.sent.append((command, reply))
            raise INVALID_INPUT
        return super().execute(command, timeout=timeout, reply=reply, **kwargs)


class LadderTestCase(DoubleEnableTestCase):
    """The engine as the Collector's command line runs it: every way in allowed."""

    def setUp(self):
        super().setUp()
        self.patched: dict[str, mock.Mock] = {}
        for name, value in (
            ("client_algorithms", None), ("port_answers", True),
            ("probe_address", (True, "SSH-2.0-Cisco-1.25")),
            ("relay_connection", "no relay in this test"),
        ):
            patcher = mock.patch.object(collector, name, return_value=value)
            self.patched[name] = patcher.start()
            self.addCleanup(patcher.stop)
        # The engine asks this machine for no program: what a login does is
        # the same on a host with no ssh or telnet installed.
        patcher = mock.patch.object(collector.shutil, "which", side_effect=AssertionError("asked the host for a program"))
        self.which = patcher.start()
        self.addCleanup(patcher.stop)

    def collect(self, device, **kwargs):
        kwargs.setdefault("allow_legacy_ssh", True)
        kwargs.setdefault("allow_telnet", True)
        kwargs.setdefault("tolerate_unprivileged", True)
        return super().collect(device, **kwargs)

    def device(self, *dialogs, errors=(), connection=None, **kwargs):
        connection = dict(connection or {"protocol": "ssh", "ip": ADDRESS})
        kwargs.setdefault("credentials", {
            "default": {"username": "netops", "password": "login-secret"},
            "enable": {"password": "enable-secret"},
        })
        device = SteppingDevice(
            dialogs=dialogs, connect_errors=list(errors), connections={"cli": connection}, **kwargs,
        )
        device.default._logfile = str(self.root / "dialog.log")
        return device

    def relay(self, device):
        """Let the relay take the login over, with a command a test can recognise."""
        plan = collector.RelayPlan(device.connections["cli"], "the-relay-command", None)
        self.patched["relay_connection"].return_value = plan
        return plan


# --------------------------------------------------------------------------
# 2. The order
# --------------------------------------------------------------------------


class TelnetIsNeverADowngradeFromSshThatWorks(LadderTestCase):
    def test_a_device_that_only_needs_legacy_algorithms_is_logged_into_over_ssh(self):
        device = self.device(KEX_REFUSED, "pe-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(outcome.ssh_options, KEX_OPTION)
        self.assertIsNone(outcome.protocol)
        self.assertEqual([step["protocol"] for step in device.steps], ["ssh", "ssh"])
        self.patched["port_answers"].assert_not_called()

    def test_with_legacy_ssh_switched_off_the_same_device_is_not_sent_to_telnet(self):
        # The defect this order fixes: telnet allowed, legacy not, and a
        # device one option away from an encrypted login was logged into in clear.
        device = self.device(KEX_REFUSED, errors=[CONNECT_FAILED])
        outcome = self.collect(device, allow_legacy_ssh=False)

        self.assertFalse(outcome.connected)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()
        self.assertIn("telnet was not tried: SSH with legacy algorithms would reach this device", outcome.error)
        self.assertIn("--no-legacy-ssh", outcome.error)

    def test_the_order_is_ssh_then_legacy_then_the_relay_then_telnet(self):
        # The legacy option gets past the key exchange and the next refusal is
        # one no OpenSSH option lifts; the relay fails before any password;
        # telnet is what is left.
        device = self.device(
            KEX_REFUSED, SHORT_HOST_KEY, f"ssh: {ADDRESS} port 22: Key exchange failed\n", "sw-1#\n",
            errors=[CONNECT_FAILED, CONNECT_FAILED, CONNECT_FAILED, None],
        )
        self.relay(device)
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(
            [(step["protocol"], step["command"], bool(step["ssh_options"])) for step in device.steps],
            [("ssh", None, False), ("ssh", None, True), ("ssh", "the-relay-command", True), ("telnet", None, False)],
        )
        self.assertEqual(outcome.protocol, "telnet")
        self.assertEqual(outcome.as_dict()["access"]["protocol"], "telnet")
        # Telnet is what reached it: nothing of the ssh attempts is claimed.
        self.assertIsNone(outcome.ssh_client)
        self.assertIsNone(outcome.ssh_options)

    def test_a_password_asked_for_by_the_relay_ends_the_ladder(self):
        device = self.device(
            SHORT_HOST_KEY, "Password: \nPermission denied, please try again.\n",
            errors=[CONNECT_FAILED, RuntimeError("Bad Password")],
        )
        self.relay(device)
        outcome = self.collect(device)

        self.assertFalse(outcome.connected)
        self.assertEqual([step["protocol"] for step in device.steps], ["ssh", "ssh"])
        self.patched["port_answers"].assert_not_called()
        # And the connection is ssh's again, not the relay's.
        self.assertNotIn("command", device.connections["cli"])

    def test_a_refused_password_is_never_followed_by_another_way_in(self):
        for dialog in (LOGIN_REFUSED, "Password: \n", f"netops@{ADDRESS}: Permission denied (password).\n"):
            with self.subTest(dialog=dialog):
                device = self.device(dialog, errors=[CONNECT_FAILED])
                self.relay(device)
                outcome = self.collect(device)
                self.assertEqual(device.commands, ["<connect>"])
                self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()
        self.patched["probe_address"].assert_not_called()

    def test_a_failure_nobody_recognises_from_a_server_that_speaks_ssh_2_goes_nowhere(self):
        device = self.device("something nobody has seen before\n", errors=[CONNECT_FAILED])
        outcome = self.collect(device)

        self.assertEqual(device.commands, ["<connect>"])
        self.patched["probe_address"].assert_called_once_with(ADDRESS, 22)
        self.patched["port_answers"].assert_not_called()
        self.assertFalse(outcome.connected)


class TheTestbedCanSwitchAWayInOffForOneDevice(LadderTestCase):
    def test_false_under_custom_wins_over_the_run(self):
        device = self.device(PORT_CLOSED, errors=[CONNECT_FAILED], custom={"allow_telnet": False})
        outcome = self.collect(device)

        self.assertEqual(device.commands, ["<connect>"])
        self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()

    def test_the_run_s_explicit_no_is_final_whatever_custom_says(self):
        # --no-telnet / --no-legacy-ssh: `custom: true` in a testbed must not
        # quietly switch back on what the operator switched off for the run.
        device = self.device(PORT_CLOSED, errors=[CONNECT_FAILED], custom={"allow_telnet": True})
        outcome = self.collect(device, allow_telnet=False, no_telnet=True)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()
        self.assertIn("telnet was not tried: it is switched off for this device", outcome.error)

        device = self.device(KEX_REFUSED, errors=[CONNECT_FAILED], custom={"allow_legacy_ssh": True})
        outcome = self.collect(device, allow_legacy_ssh=False, no_legacy_ssh=True, no_telnet=True)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIsNone(outcome.ssh_options)

        testbed = SimpleNamespace(custom={"allow_telnet": True})
        self.assertFalse(collector.opted_in(RecordingDevice(testbed=testbed), "allow_telnet", False, never=True))

    def test_the_run_s_no_covers_a_testbed_that_names_telnet_itself(self):
        # Found preparing the first lab run: --no-telnet stopped the fallback
        # only, and a block `init` had written as `protocol: telnet` was
        # logged into in clear all the same.
        jump = SimpleNamespace(name="jh", connections={"cli": {"protocol": "telnet", "ip": "192.0.2.9"}})
        behind = SimpleNamespace(devices={"jh": jump})
        for connection, testbed in (
            ({"protocol": "telnet", "ip": ADDRESS}, None),
            ({"protocol": "TELNET", "ip": ADDRESS, "port": 2001}, None),
            ({"command": f"telnet {ADDRESS}"}, None),
            ({"command": f"ssh -t bastion /usr/bin/telnet {ADDRESS}"}, None),
            ({"protocol": "ssh", "ip": ADDRESS, "proxy": [{"device": "h", "command": f"telnet {ADDRESS}"}]}, None),
            ({"protocol": "ssh", "ip": ADDRESS, "proxy": "jh"}, behind),
        ):
            with self.subTest(connection=connection):
                device = self.device("sw-1#\n", errors=[None], connection=connection,
                                     custom={"allow_telnet": True}, testbed=testbed)
                outcome = self.collect(device, allow_telnet=False, no_telnet=True)
                self.assertFalse(outcome.connected)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF)
                # A literal command is refused as not plain ssh (0.5.1), a
                # telnet block as telnet; both name the flag.
                self.assertIn("--no-telnet", outcome.error)
                self.patched["port_answers"].assert_not_called()

    def test_a_declared_telnet_device_is_still_reached_where_the_run_did_not_say_never(self):
        # allow_telnet False alone is the engine's default, not a no.
        device = self.device("sw-1#\n", errors=[None], connection={"protocol": "telnet", "ip": ADDRESS})
        self.assertTrue(self.collect(device, allow_telnet=False).connected)
        for command in ("ssh telnet-gw.example", "ssh -l netops 192.0.2.1"):
            self.assertIsNone(collector.declared_telnet(self.device(connection={"command": command})))

    def test_merely_not_asking_still_lets_custom_switch_it_on_as_it_always_did(self):
        # The engine's own default, for a caller that is not the command line.
        device = self.device(PORT_CLOSED, "sw-1#\n", errors=[CONNECT_FAILED, None], custom={"allow_telnet": True})
        outcome = self.collect(device, allow_telnet=False)
        self.assertEqual(outcome.protocol, "telnet")
    def test_the_device_s_word_comes_before_the_testbed_s(self):
        testbed = SimpleNamespace(custom={"allow_legacy_ssh": False})
        self.assertFalse(collector.opted_in(RecordingDevice(testbed=testbed), "allow_legacy_ssh", True))
        device = RecordingDevice(custom={"allow_legacy_ssh": True}, testbed=testbed)
        self.assertTrue(collector.opted_in(device, "allow_legacy_ssh", False))
        self.assertTrue(collector.opted_in(RecordingDevice(), "allow_legacy_ssh", True))
        self.assertFalse(collector.opted_in(RecordingDevice(), "allow_legacy_ssh", False))


# --------------------------------------------------------------------------
# 3. The relay
# --------------------------------------------------------------------------


class TheRelayTakesWhatOpenSshCannotSpeak(LadderTestCase):
    def test_a_group_exchange_modulus_openssh_calls_out_of_range(self):
        device = self.device(GEX_TOO_SMALL, "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.relay(device)
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(outcome.ssh_client, legacyssh.CLIENT_NAME)
        self.assertEqual(device.steps[1]["command"], "the-relay-command")
        self.assertEqual(outcome.as_dict()["access"]["relay"], legacyssh.CLIENT_NAME)
        self.patched["port_answers"].assert_not_called()

    def test_an_offer_this_machine_s_client_was_built_without(self):
        # `ssh -Q kex` lists neither of the two algorithms the device offers.
        self.patched["client_algorithms"].return_value = {"kex": ("curve25519-sha256",)}
        device = self.device(KEX_REFUSED, "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.relay(device)
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(outcome.ssh_client, legacyssh.CLIENT_NAME)
        self.assertIsNone(outcome.ssh_options)

    def test_a_negotiation_the_added_option_did_not_get_past(self):
        device = self.device(KEX_REFUSED, KEX_REFUSED, "sw-1#\n", errors=[CONNECT_FAILED, CONNECT_FAILED, None])
        self.relay(device)
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual([step["command"] for step in device.steps], [None, None, "the-relay-command"])

    def test_a_server_that_drops_the_connection_before_its_banner(self):
        dialog = f"kex_exchange_identification: read: Connection reset by peer\nConnection reset by {ADDRESS} port 22\n"
        device = self.device(dialog, "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.relay(device)
        self.assertEqual(self.collect(device).ssh_client, legacyssh.CLIENT_NAME)

    def test_with_legacy_ssh_switched_off_only_the_short_key_goes_through_it(self):
        for dialog, relayed in ((SHORT_HOST_KEY, True), (GEX_TOO_SMALL, False), (KEX_REFUSED, False)):
            with self.subTest(dialog=dialog):
                device = self.device(dialog, "sw-1#\n", errors=[CONNECT_FAILED, None])
                self.relay(device)
                self.patched["port_answers"].return_value = False
                outcome = self.collect(device, allow_legacy_ssh=False)
                self.assertEqual(outcome.ssh_client == legacyssh.CLIENT_NAME, relayed)

    def test_a_port_nobody_listens_on_and_an_ssh_1_server_are_not_given_to_it(self):
        for dialog in (PORT_CLOSED, PROTOCOL_ONE):
            with self.subTest(dialog=dialog):
                device = self.device(dialog, "sw-1#\n", errors=[CONNECT_FAILED, None])
                self.relay(device)
                outcome = self.collect(device)
                self.assertIsNone(outcome.ssh_client)
                self.assertEqual(outcome.protocol, "telnet")

    def test_behind_a_jump_host_the_report_says_in_one_sentence_why_not(self):
        device = self.device(
            SHORT_HOST_KEY, errors=[CONNECT_FAILED],
            connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"},
        )
        self.patched["relay_connection"].return_value = collector.RELAY_BEHIND_JUMP_HOST
        outcome = self.collect(device, allow_telnet=False)
        self.assertIn(
            "the Collector's own ssh client cannot be used behind a jump host: the ssh client that "
            "refused this device is the jump host's, and nothing started on this machine can stand in for it",
            outcome.error,
        )


class TheRelayReasonBehindAJumpHost(unittest.TestCase):
    def test_relay_connection_refuses_a_proxied_device_with_that_sentence(self):
        device = RecordingDevice(connections={"cli": {"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"}})
        self.assertEqual(collector.relay_connection(device, None), collector.RELAY_BEHIND_JUMP_HOST)
        self.assertEqual(collector.RELAY_BEHIND_JUMP_HOST.count(". "), 0, "one sentence")


# --------------------------------------------------------------------------
# 4. Telnet where SSH is not there
# --------------------------------------------------------------------------


class TelnetWhenSshIsSimplyNotThere(LadderTestCase):
    def test_tcp_22_refused_and_tcp_23_answering(self):
        device = self.device(PORT_CLOSED, "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(outcome.protocol, "telnet")
        self.patched["port_answers"].assert_called_once_with(ADDRESS, 23)
        self.assertEqual(device.steps[1], {"protocol": "telnet", "port": 23, "command": None,
                                           "ssh_options": None, "proxy": None})

    def test_tcp_22_silent_is_found_by_asking_the_port(self):
        # A connect cut off by its own timeout wrote nothing at all.
        self.patched["probe_address"].return_value = (False, "")
        device = self.device("", "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device)

        self.patched["probe_address"].assert_called_once_with(ADDRESS, 22)
        self.assertEqual(outcome.protocol, "telnet")

    def test_the_ssh_client_saying_the_connection_timed_out(self):
        dialog = f"ssh: connect to host {ADDRESS} port 22: Connection timed out\n"
        device = self.device(dialog, "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.assertEqual(self.collect(device).protocol, "telnet")

    def test_an_ssh_1_only_server_by_what_the_client_says(self):
        device = self.device(PROTOCOL_ONE, "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device)
        self.assertEqual(outcome.protocol, "telnet")
        self.assertEqual(collector.ssh_failure_kind(PROTOCOL_ONE), collector.NOSSH_PROTOCOL_ONE)

    def test_an_ssh_1_only_server_by_its_banner(self):
        self.patched["probe_address"].return_value = (True, "SSH-1.5-Cisco-1.25")
        device = self.device("", "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.assertEqual(self.collect(device).protocol, "telnet")

    def test_a_server_that_speaks_both_protocols_is_not_an_ssh_1_server(self):
        self.patched["probe_address"].return_value = (True, "SSH-1.99-Cisco-1.25")
        device = self.device("", errors=[CONNECT_FAILED])
        outcome = self.collect(device)
        self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()

    def test_tcp_23_closed_as_well_is_said_and_nothing_is_tried(self):
        self.patched["port_answers"].return_value = False
        device = self.device(PORT_CLOSED, errors=[CONNECT_FAILED])
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIn("TCP/23 did not answer, so telnet is not a way in either", outcome.error)

    def test_no_telnet_program_on_this_machine_is_said_plainly(self):
        # Found by trying: unicon says the program is not there.
        device = self.device(PORT_CLOSED, "", errors=[CONNECT_FAILED, NO_TELNET_PROGRAM])
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertIn("TCP/23 answers, and no `telnet` client is installed on this machine", outcome.error)
        self.assertEqual(device.connections["cli"], {"protocol": "ssh", "ip": ADDRESS})
    def test_a_testbed_that_says_telnet_with_no_telnet_program_says_which_program(self):
        device = self.device("", errors=[NO_TELNET_PROGRAM], connection={"protocol": "telnet", "ip": ADDRESS})
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertTrue(outcome.error.startswith(
            "not logged in: no `telnet` client is installed on this machine"), outcome.error)
    def test_a_failed_telnet_login_puts_the_connection_back_and_reports_both(self):
        device = self.device(PORT_CLOSED, "Username: \n", errors=[CONNECT_FAILED, RuntimeError("no prompt")])
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertEqual(device.connections["cli"], {"protocol": "ssh", "ip": ADDRESS})
        self.assertIn("TCP/23 answered, and the login over telnet failed too", outcome.error)
        self.assertIsNone(outcome.protocol)

    def test_no_ssh_program_on_this_machine_goes_on_to_the_relay(self):
        device = self.device("", "sw-1#\n", errors=[NO_SSH_PROGRAM, None])
        self.relay(device)
        outcome = self.collect(device)
        self.assertTrue(outcome.connected)
        self.assertEqual([step["command"] for step in device.steps], [None, "the-relay-command"])
        self.patched["probe_address"].assert_not_called()
    def test_no_ssh_program_and_no_other_way_in_says_which_program_is_missing(self):
        self.patched["port_answers"].return_value = False
        device = self.device("", errors=[NO_SSH_PROGRAM])
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertTrue(outcome.error.startswith(
            "not logged in: no `ssh` client is installed on this machine (the openssh-client package)"
        ), outcome.error)

    def test_the_engine_never_asks_this_machine_which_programs_it_has(self):
        # Every login in this file runs with shutil.which failing the test;
        # here, the plain ones: ssh, declared telnet, and a telnet fallback.
        for connection, dialogs, errors in (
            ({"protocol": "ssh", "ip": ADDRESS}, ["pe-1#\n"], [None]),
            ({"protocol": "telnet", "ip": ADDRESS}, ["sw-1#\n"], [None]),
            ({"protocol": "ssh", "ip": ADDRESS}, [PORT_CLOSED, "sw-1#\n"], [CONNECT_FAILED, None]),
        ):
            device = self.device(*dialogs, errors=errors, connection=connection)
            self.assertTrue(self.collect(device).connected)
        self.which.assert_not_called()
    def test_the_three_programs_are_checked_for_at_start_up(self):
        self.assertEqual(collector.missing_clients(lambda name: f"/usr/bin/{name}"), [])
        notes = collector.missing_clients(lambda name: None)
        self.assertEqual(len(notes), 3)
        for program, note in zip(("ssh", "ssh-keyscan", "telnet"), notes, strict=True):
            self.assertTrue(note.startswith(f"no `{program}`"), note)


class ALinePasswordWithNoUsername(LadderTestCase):
    """`line vty` / `password` / `login`: the device asks for a password and nothing else."""

    CREDENTIALS = {"default": {"password": "line-secret"}, "enable": {"password": "enable-secret"}}

    def test_ssh_is_tried_first_as_it_always_was_and_telnet_follows_where_ssh_is_not_there(self):
        # A VTY with a line password has no SSH: the port is closed, and
        # telnet is the next thing tried, as for any device.
        device = self.device(PORT_CLOSED, "Password: \nsw-1>\n", errors=[CONNECT_FAILED, None],
                             credentials=self.CREDENTIALS)
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual([step["protocol"] for step in device.steps], ["ssh", "telnet"])
        self.assertEqual(outcome.protocol, "telnet")

    def test_the_engine_s_own_defaults_do_exactly_what_they_did(self):
        device = self.device("pe-1#\n", errors=[None], credentials=self.CREDENTIALS)
        outcome = self.collect(device, allow_telnet=False, allow_legacy_ssh=False, tolerate_unprivileged=False)
        self.assertTrue(outcome.connected)
        self.assertEqual([step["protocol"] for step in device.steps], ["ssh"])
    def test_where_ssh_asked_for_a_password_nothing_goes_to_telnet_and_the_report_names_the_credential(self):
        # The ssh client ran under this machine's own user and was asked for
        # a password: a credential was sent, so the ladder is over.
        device = self.device(f"root@{ADDRESS}'s password: \nPermission denied, please try again.\n",
                             errors=[CONNECT_FAILED], credentials=self.CREDENTIALS)
        outcome = self.collect(device)

        self.assertEqual(device.commands, ["<connect>"])
        self.patched["port_answers"].assert_not_called()
        # Said in the words that name the fix, and recorded as its own cause: the
        # operator is not sent to check a username this block does not have.
        self.assertIn("this device's credential has a line password and no username, and the device answered "
                      "on SSH: SSH needs a username, so the ssh client logged in under this machine's own user "
                      "name", outcome.error)
        self.assertIn("write `protocol: telnet` in this device's block, or give its credential a username",
                      outcome.error)
        self.assertEqual(outcome.failure_cause, collector.CAUSE_LINE_PASSWORD)
    def test_a_testbed_that_says_telnet_logs_in_with_the_password_alone(self):
        device = self.device("Password: \nsw-1>\n", errors=[None], credentials=self.CREDENTIALS,
                             connection={"protocol": "telnet", "ip": ADDRESS})
        self.assertTrue(self.collect(device).connected)

    def test_a_username_that_resolved_to_nothing_is_still_the_credential_that_did_not_load(self):
        device = self.device(credentials={"default": {"username": "", "password": "x-secret"}})
        outcome = self.collect(device)
        self.assertEqual(device.commands, [])
        self.assertIn("has no username", outcome.error)
        self.assertFalse(collector.line_password_only(device))

    def test_what_counts_as_a_line_password(self):
        self.assertTrue(collector.line_password_only(self.device(credentials=self.CREDENTIALS)))
        self.assertFalse(collector.line_password_only(self.device()))
        self.assertFalse(collector.line_password_only(self.device(credentials={})))
        on_the_connection = self.device(
            credentials=self.CREDENTIALS,
            connection={"protocol": "ssh", "ip": ADDRESS, "credentials": {"default": {"username": "netops"}}},
        )
        self.assertFalse(collector.line_password_only(on_the_connection))


# --------------------------------------------------------------------------
# 5. Host keys
# --------------------------------------------------------------------------


def scanned(address, port=22, key=ED25519_KEY):
    return [hostkeys.ScannedKey(hostkeys.host_pattern(address, port), "ssh-ed25519", key)]


class ANewHostKeyIsAcceptedOnFirstUse(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pins = Path(tmp.name) / "known_hosts"
        self.device = SimpleNamespace(name="R1", connections={"cli": {"protocol": "ssh", "ip": ADDRESS}})

    def test_it_is_pinned_without_a_question_and_the_file_says_nobody_confirmed_it(self):
        outcome = hostkeys.confirm_first_use([self.device], self.pins, hostkeys.accept_new, scanner=scanned)

        self.assertEqual(outcome, {ADDRESS: "accepted-new"})
        self.assertEqual(hostkeys.known_keys(self.pins, ADDRESS), [("ssh-ed25519", ED25519_KEY)])
        comment = self.pins.read_text().splitlines()[0]
        self.assertIn("R1: pinned by the Collector", comment)
        self.assertIn("accepted on first use: the fingerprint was confirmed by nobody", comment)
        self.assertEqual(self.pins.stat().st_mode & 0o777, 0o600)

    def test_a_pinned_address_is_not_contacted_and_its_pin_is_never_replaced(self):
        hostkeys.pin(self.pins, "R1", scanned(ADDRESS), first_use=True)
        before = self.pins.read_text()

        def no_scan(address, port):
            raise AssertionError("a pinned address was scanned")

        self.assertEqual(hostkeys.confirm_first_use([self.device], self.pins, hostkeys.accept_new, scanner=no_scan), {})
        # The device now offers another key: accept-new accepts new keys, not changed ones.
        def other(address, port, timeout=5):
            return scanned(address, port, OTHER_KEY)

        self.assertEqual(hostkeys.pin_first_use(self.pins, "R1", ADDRESS, scanner=other), [])
        self.assertEqual(self.pins.read_text(), before)

    def test_a_slow_device_is_read_again_patiently_where_its_port_answers(self):
        calls: list[str] = []

        def fast(address, port):
            calls.append("fast")
            return []

        def slow(address, port):
            calls.append("slow")
            return scanned(address, port)

        outcome = hostkeys.confirm_first_use(
            [self.device], self.pins, hostkeys.accept_new, scanner=fast, slow_scanner=slow,
            answers=lambda address, port: True,
        )
        self.assertEqual(calls, ["fast", "slow"])
        self.assertEqual(outcome, {ADDRESS: "accepted-new"})
        self.assertGreater(hostkeys.SLOW_SCAN_TIMEOUT, hostkeys.SCAN_TIMEOUT)

    def test_a_dead_address_costs_no_second_wait(self):
        def slow(address, port):
            raise AssertionError("a dead address was scanned twice")

        outcome = hostkeys.confirm_first_use(
            [self.device], self.pins, hostkeys.accept_new, scanner=lambda address, port: [],
            slow_scanner=slow, answers=lambda address, port: False,
        )
        self.assertEqual(outcome, {ADDRESS: "unreadable"})
        self.assertFalse(self.pins.exists())

    def test_without_ssh_keyscan_the_collector_s_own_client_reads_the_key(self):
        with mock.patch.object(hostkeys.shutil, "which", return_value=None), \
                mock.patch.object(hostkeys, "_run_keyscan", side_effect=AssertionError("spawned ssh-keyscan")):
            keys = hostkeys.scan(ADDRESS, fallback=lambda address, port, timeout: scanned(address, port))
        self.assertEqual([key.key for key in keys], [ED25519_KEY])

    def test_strict_still_asks_and_still_records_a_confirmed_pin_as_confirmed(self):
        outcome = hostkeys.confirm_first_use([self.device], self.pins, lambda target, keys: True, scanner=scanned)
        self.assertEqual(outcome, {ADDRESS: "pinned"})
        self.assertIn("after the fingerprint was confirmed", self.pins.read_text())
        self.assertNotIn("first use", self.pins.read_text())


class TheLoginDialogAnswersTheHostKeyQuestion(unittest.TestCase):
    """What unicon is told to type at "continue connecting (yes/no)?"."""

    @unittest.skipUnless(HAVE_UNICON, "builds a real unicon Dialog")
    def test_no_under_strict_and_yes_recorded_under_accept_new(self):
        spawn = mock.Mock()
        strict = collector.login_dialog(())
        strict.statements[0].action(spawn)
        spawn.sendline.assert_called_once_with("no")
        self.assertEqual(strict.statements[0].pattern, collector.HOST_KEY_QUESTION)

        told: list[str] = []
        spawn = mock.Mock()
        accepting = collector.login_dialog((), accept_new_host_key=True, accepted=lambda: told.append("yes"))
        accepting.statements[0].action(spawn)
        spawn.sendline.assert_called_once_with("yes")
        self.assertEqual(told, ["yes"])
        self.assertEqual(accepting.statements[0].pattern, collector.HOST_KEY_QUESTION_WHOLE)

    @unittest.skipUnless(HAVE_UNICON, "builds a real unicon Dialog")
    def test_yes_is_typed_at_most_once_for_each_client_on_the_way(self):
        told: list[str] = []
        spawn = mock.Mock()
        dialog = collector.login_dialog((), accept_new_host_key=True, accepted=lambda: told.append("yes"), answers=2)
        for _ in range(5):
            dialog.statements[0].action(spawn)
        # Asked again it is answered no (0.5.1), never left to unicon's own "yes".
        self.assertEqual([call.args[0] for call in spawn.sendline.call_args_list], ["yes", "yes", "no", "no", "no"])
        self.assertEqual(told, ["yes", "yes"])

    def test_yes_needs_openssh_s_whole_question_last_in_the_buffer(self):
        import re

        whole = re.compile(collector.HOST_KEY_QUESTION_WHOLE)
        for fingerprint in ("(yes/no)? ", "(yes/no/[fingerprint])? "):
            asked = (
                "The authenticity of host '192.0.2.12 (192.0.2.12)' can't be established.\r\n"
                "RSA key fingerprint is SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8.\r\n"
                "This key is not known by any other names.\r\n"
                f"Are you sure you want to continue connecting {fingerprint}"
            )
            self.assertTrue(whole.search(asked), asked)
            self.assertTrue(whole.search("jump$ ssh -l netops 192.0.2.12\r\n" + asked))
        # A device's banner quoting the question, with a prompt after it or
        # without OpenSSH's paragraph above it, is not the question.
        for banner in (
            "Unauthorised access prohibited. Do you want to continue connecting (yes/no)? \r\nPassword: ",
            "Are you sure you want to continue connecting (yes/no)? ",
            "The authenticity of host 'x' can't be established.\r\nAre you sure you want to continue "
            "connecting (yes/no)? \r\nUsername: ",
        ):
            self.assertIsNone(whole.search(banner), banner)
    def test_the_question_is_openssh_s_in_both_its_wordings(self):
        import re

        for line in ("Are you sure you want to continue connecting (yes/no)?",
                     "Are you sure you want to continue connecting (yes/no/[fingerprint])?"):
            self.assertTrue(re.search(collector.HOST_KEY_QUESTION, line), line)


class AChangedKeyIsRefusedUnderEveryPolicy(LadderTestCase):
    def test_no_other_way_in_is_tried_after_it(self):
        for policy in (hostkeys.STRICT, hostkeys.ACCEPT_NEW):
            with self.subTest(policy=policy):
                device = self.device(KEY_CHANGED, errors=[CONNECT_FAILED])
                self.relay(device)
                with mock.patch.object(hostkeys, "pin_first_use", side_effect=AssertionError("re-pinned")):
                    outcome = self.collect(device, host_keys=policy, known_hosts=self.root / "known_hosts")
                self.assertFalse(outcome.connected)
                self.assertEqual(device.commands, ["<connect>"])
                self.assertIn("the host key for this address has changed since it was pinned", outcome.error)
                self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()
        self.patched["probe_address"].assert_not_called()

    def test_the_classifier_never_calls_a_host_key_refusal_a_way_to_telnet(self):
        for dialog in (KEY_CHANGED, KEY_UNPINNED, KEY_CHANGED + PORT_CLOSED):
            self.assertTrue(collector.host_key_refused(dialog))
            self.assertIsNone(collector.ssh_failure_kind(dialog))


class ANewKeyIsPinnedAtTheLoginThatMeetsIt(LadderTestCase):
    def scanning(self, seen=None):
        def late(address, port, timeout):
            self.assertGreaterEqual(timeout, hostkeys.SLOW_SCAN_TIMEOUT)
            if seen is not None:
                seen.append((address, port))
            return scanned(address, port)

        return mock.patch.object(hostkeys, "scan", side_effect=late)

    def test_under_accept_new_the_refusal_is_followed_by_a_patient_read_and_one_more_login(self):
        pins = self.root / "known_hosts"
        device = self.device(KEY_UNPINNED, "pe-1#\n", errors=[CONNECT_FAILED, None])
        with self.scanning():
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)

        self.assertTrue(outcome.connected)
        self.assertEqual(device.commands[:3], ["<connect>", "<destroy>", "<connect>"])
        self.assertTrue(hostkeys.is_pinned(pins, ADDRESS))
        self.assertIn("accepted on first use", pins.read_text())
        self.assertEqual(outcome.as_dict()["access"]["host_key_trust"], "accepted-new-unconfirmed")

    def test_on_the_legacy_rung_too_where_an_old_device_is_first_refused_as_unpinned(self):
        # The refusal for the key only appears once the client can negotiate.
        pins = self.root / "known_hosts"
        device = self.device(KEX_REFUSED, KEY_UNPINNED, "sw-1#\n", errors=[CONNECT_FAILED, CONNECT_FAILED, None])
        with self.scanning():
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)

        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual([bool(step["ssh_options"]) for step in device.steps], [False, True, True])
        self.assertEqual(outcome.ssh_options, KEX_OPTION)
        self.assertTrue(hostkeys.is_pinned(pins, ADDRESS))
        self.patched["port_answers"].assert_not_called()

    def test_on_the_relay_rung_too(self):
        pins = self.root / "known_hosts"
        device = self.device(SHORT_HOST_KEY, KEY_UNPINNED, "sw-1#\n", errors=[CONNECT_FAILED, CONNECT_FAILED, None])
        self.relay(device)
        with self.scanning():
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)

        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual([step["command"] for step in device.steps], [None, "the-relay-command", "the-relay-command"])
        self.assertEqual(outcome.ssh_client, legacyssh.CLIENT_NAME)

    def test_a_jump_host_s_own_key_is_pinned_under_the_jump_host_s_address(self):
        pins = self.root / "known_hosts"
        jump = SimpleNamespace(name="jumphost", connections={"cli": {"protocol": "ssh", "ip": "192.0.2.1"}})
        testbed = SimpleNamespace(custom={}, devices={"jumphost": jump})
        refused = ("No ED25519 host key is known for 192.0.2.1 and you have requested strict checking.\n"
                   "Host key verification failed.\n")
        device = self.device(refused, HOP_TYPED + "pe-1#\n", errors=[CONNECT_FAILED, None], testbed=testbed,
                             connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"})
        seen: list = []
        with self.scanning(seen):
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=pins)

        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(seen, [("192.0.2.1", 22)])
        self.assertTrue(hostkeys.is_pinned(pins, "192.0.2.1"))
        self.assertFalse(hostkeys.is_pinned(pins, ADDRESS))
        self.assertIn("# jumphost: pinned by the Collector", pins.read_text())

    def test_an_address_the_client_names_that_is_not_this_login_s_is_never_pinned(self):
        refused = ("No ED25519 host key is known for 203.0.113.9 and you have requested strict checking.\n"
                   "Host key verification failed.\n")
        device = self.device(refused, errors=[CONNECT_FAILED])
        with mock.patch.object(hostkeys, "scan", side_effect=AssertionError("scanned a stranger")):
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=self.root / "known_hosts")
        self.assertEqual(device.commands, ["<connect>"])
        self.assertFalse(outcome.connected)
    def test_under_strict_the_same_refusal_stays_a_refusal(self):
        device = self.device(KEY_UNPINNED, errors=[CONNECT_FAILED])
        with mock.patch.object(hostkeys, "scan", side_effect=AssertionError("scanned under strict")):
            outcome = self.collect(device, known_hosts=self.root / "known_hosts")
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIn("never accepts a key by itself", outcome.error)
        self.patched["port_answers"].assert_not_called()

    def test_where_no_key_can_be_read_the_report_says_only_what_happened(self):
        device = self.device(KEY_UNPINNED, errors=[CONNECT_FAILED])
        with mock.patch.object(hostkeys, "scan", return_value=[]) as scan:
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW, known_hosts=self.root / "known_hosts")
        self.assertEqual(device.commands, ["<connect>"])
        scan.assert_called_once()
        self.assertIn("the Collector accepts a new key on first use, and none was pinned for this address",
                      outcome.error)
        self.assertNotIn("never accepts", outcome.error)
        self.assertNotIn("could be read", outcome.error)


class AWholeRunUnderAcceptNew(unittest.TestCase):
    """run_collect with the Collector's policy: no terminal, a crawl, the manifest."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.base = self.dir / "snapshots"
        self.testbed_path = self.dir / "testbed.yaml"
        self.testbed_path.write_text("devices: {}\n", encoding="utf-8")
        jump = SimpleNamespace(name="jump", os="linux", custom={}, credentials={},
                               connections={"cli": {"protocol": "ssh", "ip": "192.0.2.1"}})
        r1 = SimpleNamespace(name="R1", os="iosxe", custom={}, credentials={},
                             connections={"cli": {"protocol": "ssh", "ip": "192.0.2.10", "proxy": "jump"}})
        r2 = SimpleNamespace(name="R2", os="iosxe", custom={}, credentials={},
                             connections={"cli": {"protocol": "ssh", "ip": "192.0.2.11"}})
        self.testbed = SimpleNamespace(devices={"jump": jump, "R1": r1, "R2": r2})
        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = lambda path: self.testbed
        patcher = mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.calls: list[tuple[str, dict]] = []
        self.pins = hostkeys.known_hosts_path(self.testbed_path)
        self.pinned_at_login: dict[str, bool] = {}

    def collect_device(self, device, *args, **kwargs):
        self.calls.append((device.name, kwargs))
        address = device.connections["cli"]["ip"]
        self.pinned_at_login[device.name] = hostkeys.is_pinned(self.pins, address)
        result = DeviceResult(name=device.name, os="iosxe", connected=True)
        result.commands.append(CommandResult(command="show version", status="parsed"))
        return result

    def collect(self, **kwargs):
        scan = mock.patch.object(hostkeys, "scan", side_effect=lambda address, port, **_kw: scanned(address, port))
        with mock.patch.object(collector, "_collect_device", side_effect=self.collect_device), \
                mock.patch.object(collector, "record_snapshot"), scan as self.scan:
            return collector.run_collect(self.testbed_path, base_dir=self.base, workers=1, **kwargs)

    def test_under_accept_new_nothing_is_scanned_before_the_logins(self):
        # 300 addresses with no SSH at all must not cost a serial scan each
        # before the first login: the login that meets a key pins it.
        scan = mock.patch.object(hostkeys, "scan", side_effect=AssertionError("scanned before a login"))
        listening = mock.patch.object(hostkeys, "listening", side_effect=AssertionError("probed before a login"))
        with mock.patch.object(collector, "_collect_device", side_effect=self.collect_device), \
                mock.patch.object(collector, "record_snapshot"), scan, listening:
            manifest = collector.run_collect(
                self.testbed_path, base_dir=self.base, workers=1, host_keys=hostkeys.ACCEPT_NEW,
            )

        self.assertEqual(manifest["connection_policy"]["host_keys"], "accept-new")
        for _name, kwargs in self.calls:
            self.assertEqual(kwargs["host_keys"], "accept-new")
            self.assertEqual(kwargs["known_hosts"], self.pins)
        # Held strictly to the pin all the same: StrictHostKeyChecking=yes.
        self.assertIn("StrictHostKeyChecking=yes", self.testbed.devices["R2"].connections["cli"]["ssh_options"])
        self.assertIn("StrictHostKeyChecking=yes", self.testbed.devices["jump"].connections["cli"]["ssh_options"])
    def test_the_run_s_final_no_reaches_every_device_and_the_manifest(self):
        manifest = self.collect(allow_telnet=True, allow_legacy_ssh=True, no_telnet=True)
        self.assertTrue(all(kwargs["no_telnet"] and not kwargs["no_legacy_ssh"] for _name, kwargs in self.calls))
        self.assertEqual(
            (manifest["connection_policy"]["allow_telnet"], manifest["connection_policy"]["allow_legacy_ssh"]),
            (False, True),
        )
    def test_the_engine_s_own_default_is_still_strict_and_pins_nothing_by_itself(self):
        manifest = self.collect()
        self.assertFalse(self.pins.exists())
        self.assertEqual(manifest["connection_policy"]["host_keys"], "strict")
        self.assertTrue(all(kwargs["host_keys"] == "strict" for _name, kwargs in self.calls))
        self.assertTrue(all(kwargs["tolerate_unprivileged"] is False for _name, kwargs in self.calls))
        self.assertTrue(all(kwargs["no_telnet"] is False and kwargs["no_legacy_ssh"] is False for _n, kwargs in self.calls))

    def test_an_unknown_policy_is_refused_before_anything_is_contacted(self):
        with self.assertRaises(collector.CollectionError) as caught:
            self.collect(host_keys="whatever")
        self.assertIn("strict, accept-new", str(caught.exception))
        self.assertEqual(self.calls, [])

    def crawl(self, **kwargs):
        """A crawl whose one wave is a switch that joined the testbed mid-run."""
        def fake_crawl(testbed, policy, snapshot_root, started, testbed_path, results, selected, logins,
                       gates, *rest):
            collect_wave = rest[-2]
            switch = SimpleNamespace(name="dev_192_0_2_20", os="ios", custom={}, credentials={},
                                     connections={"cli": {"protocol": "ssh", "ip": "192.0.2.20"}})
            testbed.devices[switch.name] = switch
            logins[switch.name] = ()
            selected.append(switch.name)
            results.extend(collect_wave([switch.name]))

        with mock.patch.object(collector, "_crawl", side_effect=fake_crawl):
            return self.collect(crawl=True, crawl_scope=["192.0.2.0/24"], **kwargs)

    def test_a_crawl_wave_s_switch_is_held_to_the_pins_and_handed_the_same_policy(self):
        self.crawl(host_keys=hostkeys.ACCEPT_NEW)

        self.assertIn("StrictHostKeyChecking=yes",
                      self.testbed.devices["dev_192_0_2_20"].connections["cli"]["ssh_options"])
        crawled = dict(self.calls)["dev_192_0_2_20"]
        self.assertEqual((crawled["host_keys"], crawled["known_hosts"]), ("accept-new", self.pins))
    def test_under_strict_the_prompt_is_asked_for_a_crawl_wave_too(self):
        asked: list[str] = []

        def confirm(target, keys):
            asked.append(target.pattern)
            return True

        self.crawl(confirm_host_key=confirm)
        self.assertEqual(sorted(asked), ["192.0.2.1", "192.0.2.11", "192.0.2.20"])
        self.assertTrue(self.pinned_at_login["dev_192_0_2_20"])


@unittest.skipUnless(
    legacyssh.available() and shutil.which("ssh") and shutil.which("ssh-keyscan"),
    "needs asyncssh, ssh and ssh-keyscan",
)
class AgainstARealSshServerWithOpenSshItself(unittest.TestCase):
    """ssh-keyscan and ssh, as installed here, against a server whose key then changes."""

    def setUp(self):
        import asyncssh

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pins = Path(tmp.name) / "known_hosts"
        self.asyncssh = asyncssh
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.server = None
        self.port = 0
        self.serve(asyncssh.generate_private_key("ssh-ed25519"))
        self.device = SimpleNamespace(
            name="R1", connections={"cli": {"protocol": "ssh", "ip": "127.0.0.1", "port": self.port}},
        )

    def serve(self, key):
        async def start():
            if self.server is not None:
                self.server.close()
                await self.server.wait_closed()
            self.server = await self.asyncssh.create_server(
                self.asyncssh.SSHServer, "127.0.0.1", self.port, server_host_keys=[key], reuse_address=True,
            )
            self.port = self.server.sockets[0].getsockname()[1]

        asyncio.run_coroutine_threadsafe(start(), self.loop).result(15)

    def stop(self):
        if self.server is not None:
            self.loop.call_soon_threadsafe(self.server.close)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)

    def ssh(self) -> str:
        ran = subprocess.run(
            ["ssh", *shlex.split(hostkeys.policy_options(self.pins)), "-o", "BatchMode=yes",
             "-o", "ConnectTimeout=10", "-p", str(self.port), "-l", "netops", "127.0.0.1", "true"],
            capture_output=True, text=True, timeout=60, check=False,
        )
        return ran.stdout + ran.stderr

    def test_a_new_key_is_pinned_unasked_and_the_key_that_replaces_it_is_refused(self):
        with mock.patch.object(legacyssh, "scan", return_value=[]):
            outcome = hostkeys.confirm_first_use([self.device], self.pins, hostkeys.accept_new)
        pattern = f"[127.0.0.1]:{self.port}"
        self.assertEqual(outcome, {pattern: "accepted-new"})
        self.assertIn("accepted on first use", self.pins.read_text())
        # OpenSSH takes the pin: the handshake is past the host key, and what
        # it then refuses is the login, which nothing here can make.
        said = self.ssh()
        self.assertNotIn("Host key verification failed", said)
        self.assertIn("Permission denied", said)

        # The device is rebuilt, or something else answers at its address.
        before = self.pins.read_text()
        self.serve(self.asyncssh.generate_private_key("ssh-ed25519"))
        self.assertEqual(hostkeys.confirm_first_use([self.device], self.pins, hostkeys.accept_new), {})
        self.assertEqual(hostkeys.pin_first_use(self.pins, "R1", "127.0.0.1", self.port), [])
        self.assertEqual(self.pins.read_text(), before)
        said = self.ssh()
        self.assertIn("REMOTE HOST IDENTIFICATION HAS CHANGED", said)
        self.assertIn("Host key verification failed", said)
        self.assertTrue(collector.host_key_refused(said))
        self.assertIsNone(collector.ssh_failure_kind(said))
        hint = collector.connect_failure_hint(
            RuntimeError("failed to connect"), False, said, known_hosts=self.pins, host_keys=hostkeys.ACCEPT_NEW,
        )
        self.assertIn("has changed since it was pinned", hint)

    def test_a_wrong_password_is_one_failed_login_on_the_device(self):
        # A Cisco 1812 logged two for one password sent: the client's second
        # request, opened unasked and never answered, counted as well.
        opened: list[str] = []

        class LikeIos(self.asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return False

            def kbdint_auth_supported(self):
                return True

            def get_kbdint_challenge(self, username, lang, submethods):
                opened.append(username)
                return "", "", "", [("Password: ", False)]

            def validate_kbdint_response(self, username, responses):
                return False

        async def start():
            return await self.asyncssh.create_server(
                LikeIos, "127.0.0.1", 0, server_host_keys=[self.asyncssh.generate_private_key("ssh-ed25519")],
            )

        server = asyncio.run_coroutine_threadsafe(start(), self.loop).result(15)
        self.addCleanup(self.loop.call_soon_threadsafe, server.close)
        port = server.sockets[0].getsockname()[1]
        answer = self.pins.parent / "askpass"
        answer.write_text("#!/bin/sh\necho wrong\n")
        answer.chmod(0o700)
        device = SimpleNamespace(name="R1", connections={"cli": {"protocol": "ssh", "ip": "127.0.0.1", "port": port}})
        with mock.patch.object(legacyssh, "scan", return_value=[]):
            hostkeys.confirm_first_use([device], self.pins, hostkeys.accept_new)
        for one_password, requests in ((True, 1), (False, 3)):
            with self.subTest(one_password=one_password):
                opened.clear()
                cli = {"protocol": "ssh", "ip": "127.0.0.1", "port": port}
                hostkeys.apply(SimpleNamespace(connections={"cli": cli}), self.pins, one_password=one_password)
                subprocess.run(
                    ["ssh", *shlex.split(cli["ssh_options"]), "-o", "ConnectTimeout=10", "-o", "PubkeyAuthentication=no",
                     "-p", str(port), "-l", "netops", "127.0.0.1", "true"],
                    capture_output=True, timeout=60, check=False, stdin=subprocess.DEVNULL,
                    env={**os.environ, "SSH_ASKPASS": str(answer), "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"},
                )
                self.assertEqual(len(opened), requests)


# --------------------------------------------------------------------------
# 6. The jump host
# --------------------------------------------------------------------------

HOP_TYPED = (
    "2026-11-06 10:00:00,000: %UNICON-INFO: connection to jumphost\n"
    "jump$ \n"
    "2026-11-06 10:00:01,000: %UNICON-INFO: connection to emo_mce_1\n"
)


class ThroughAJumpHost(LadderTestCase):
    def proxied(self, *dialogs, errors=(), proxy="jumphost"):
        return self.device(*dialogs, errors=errors, connection={"protocol": "ssh", "ip": ADDRESS, "proxy": proxy})

    def test_telnet_is_typed_on_the_jump_host_and_this_machine_probes_nothing(self):
        self.patched["port_answers"].side_effect = AssertionError("probed from here")
        refused = HOP_TYPED + f"ssh: connect to host {ADDRESS} port 22: Connection refused\njump$ \n"
        device = self.proxied(refused, HOP_TYPED + "sw-1#\n", errors=[CONNECT_FAILED, None])
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(outcome.protocol, "telnet")
        # unicon types `telnet <ip> <port>` on the hop when the protocol says telnet.
        self.assertEqual(device.steps[1], {"protocol": "telnet", "port": 23, "command": None,
                                           "ssh_options": None, "proxy": "jumphost"})
        access = outcome.as_dict()["access"]
        self.assertEqual((access["protocol"], access["jump_hosts"], access["host_key_trust"]),
                         ("telnet", ["jumphost"], None))

    def test_a_hop_written_as_a_literal_ssh_command_is_rewritten_to_telnet(self):
        hop = [{"device": "jumphost", "command": f" ssh {ADDRESS} netops"}]
        refused = HOP_TYPED + PROTOCOL_ONE + "jump$ \n"
        device = self.proxied(refused, HOP_TYPED + "sw-1#\n", errors=[CONNECT_FAILED, None], proxy=hop)
        outcome = self.collect(device)

        self.assertEqual(outcome.protocol, "telnet")
        self.assertEqual(device.steps[1]["proxy"], [{"device": "jumphost", "command": f"telnet {ADDRESS}"}])
        self.assertEqual(hop, [{"device": "jumphost", "command": f" ssh {ADDRESS} netops"}], "the testbed's own list")

    def test_a_failed_telnet_through_the_hop_puts_the_connection_back(self):
        hop = [{"device": "jumphost", "command": f"ssh -l netops {ADDRESS}"}]
        refused = HOP_TYPED + f"ssh: connect to host {ADDRESS} port 22: Connection refused\njump$ \n"
        device = self.proxied(refused, HOP_TYPED, errors=[CONNECT_FAILED, RuntimeError("no prompt")], proxy=hop)
        outcome = self.collect(device)

        self.assertFalse(outcome.connected)
        self.assertEqual(device.connections["cli"], {"protocol": "ssh", "ip": ADDRESS, "proxy": hop})
        self.assertIn("telnet was typed on the jump host jumphost, and the login over telnet failed too", outcome.error)

    def test_a_hop_command_that_is_not_ssh_is_left_alone_and_said(self):
        hop = [{"device": "jumphost", "command": f"connect {ADDRESS}"}]
        refused = HOP_TYPED + PROTOCOL_ONE
        device = self.proxied(refused, errors=[CONNECT_FAILED], proxy=hop)
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIn("telnet was not tried through the jump host", outcome.error)

    def test_a_jump_host_that_could_not_be_reached_itself_is_not_a_device_without_ssh(self):
        # No hop was typed: the refusal is the jump host's own port.
        dialog = "ssh: connect to host 192.0.2.1 port 22: Connection refused\n"
        device = self.proxied(dialog, errors=[CONNECT_FAILED])
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIsNone(outcome.protocol)

    def test_a_hop_that_was_never_answered_is_not_typed_a_second_time_as_telnet(self):
        # Silence is a dead address more often than a telnet-only device, and
        # from here nobody can ask the jump host which.
        dialog = HOP_TYPED + f"ssh -l netops {ADDRESS}\n"
        device = self.proxied(dialog, errors=[CONNECT_FAILED])
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIn("never answered", outcome.error)

    def test_the_jump_host_s_own_password_prompt_does_not_count_as_the_device_s(self):
        dialog = (
            "Password: \n" + HOP_TYPED
            + f"ssh: connect to host {ADDRESS} port 22: Connection refused\njump$ \n"
        )
        self.assertEqual(collector.ssh_failure_kind(dialog, hops=1), collector.NOSSH_ABSENT)
        self.assertIsNone(collector.ssh_failure_kind(HOP_TYPED + "Password: \nPermission denied, please try again.\n", hops=1))

    def test_the_question_is_answered_yes_under_accept_new_and_no_under_strict(self):
        built: list[dict] = []
        real = collector.login_dialog

        def recording(prompts, **kwargs):
            built.append(kwargs)
            if kwargs.get("accepted"):
                kwargs["accepted"]()  # as if the jump host's client had asked
            return None

        collector.login_dialog = recording
        self.addCleanup(setattr, collector, "login_dialog", real)

        device = self.proxied(HOP_TYPED + "pe-1#\n", errors=[None])
        with self.assertLogs("netstate.collector", level=logging.WARNING) as logged:
            outcome = self.collect(device, host_keys=hostkeys.ACCEPT_NEW)
        self.assertIs(built[-1]["accept_new_host_key"], True)
        self.assertIn("answered yes (accepted on first use)", "\n".join(logged.output))
        self.assertEqual(outcome.as_dict()["access"]["host_key_trust"], "accepted-new-on-jump-host")

        device = self.proxied(HOP_TYPED + "pe-1#\n", errors=[None])
        outcome = self.collect(device)
        self.assertEqual(built[-1], {}, "strict asks for the dialog exactly as before")
        self.assertEqual(outcome.as_dict()["access"]["host_key_trust"], "jump-host")

    def test_under_strict_the_refusal_names_the_option_that_caused_it(self):
        dialog = HOP_TYPED + "Are you sure you want to continue connecting (yes/no/[fingerprint])? no\nHost key verification failed.\n"
        hint = collector.connect_failure_hint(RuntimeError("x"), False, dialog, via_jump_host=True)
        self.assertIn("the Collector answered no: under --strict-host-keys it never accepts a key by itself", hint)
        hint = collector.connect_failure_hint(
            RuntimeError("x"), False, HOP_TYPED + "Host key verification failed.\n", via_jump_host=True,
            host_keys=hostkeys.ACCEPT_NEW,
        )
        self.assertIn("refused a host key it had not seen without asking", hint)
        self.assertNotIn("answered no", hint)


# --------------------------------------------------------------------------
# 7. User EXEC
# --------------------------------------------------------------------------

USER_EXEC_POLICY = CommandPolicy({"iosxe": {
    "parse": ["show version", "show ip interface brief"], "raw_only": ["show running-config"],
}})
IOSXE_SETUP = ["terminal length 0", "terminal width 0"]


class ARefusedEnableLeavesAUserExecSession(LadderTestCase):
    def collect(self, device, **kwargs):
        kwargs.setdefault("allow_legacy_ssh", True)
        kwargs.setdefault("allow_telnet", True)
        kwargs.setdefault("tolerate_unprivileged", True)
        return collector._collect_device(device, USER_EXEC_POLICY, self.root, **kwargs)

    def test_the_device_is_logged_into_again_without_enable_and_collected(self):
        device = self.device(
            "sw-1>enable\nPassword: \n% Bad secrets\nsw-1>\n", "sw-1>\n", errors=[ENABLE_REFUSED, None],
            refuse={"show running-config"},
        )
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertIsNone(outcome.error)
        # The second login keeps its state (unicon's `mit`) and is sent no
        # init commands by unicon; the setup is typed here instead.
        self.assertNotIn("mit", device.connect_kwargs[0])
        self.assertIs(device.connect_kwargs[1]["mit"], True)
        self.assertEqual(device.connect_kwargs[1]["init_exec_commands"], [])
        self.assertEqual(device.connect_kwargs[1]["init_config_commands"], [])
        self.assertEqual(device.commands[:5], ["<connect>", "<destroy>", "<connect>", *IOSXE_SETUP])
        self.assertNotIn("enable", device.commands)
        # Not another way in: the login worked.
        self.patched["port_answers"].assert_not_called()

        by_command = {result.command: result for result in outcome.commands}
        self.assertEqual(by_command["show version"].status, "parsed")
        self.assertFalse(by_command["show version"].privilege_gap)
        refused = by_command["show running-config"]
        self.assertEqual(refused.status, "failed")
        self.assertTrue(refused.privilege_gap)
        self.assertEqual(refused.detail, collector.USER_EXEC_GAP_DETAIL)

        entry = outcome.as_dict()
        self.assertEqual(entry["access"]["privilege"], "user-exec")
        self.assertIs(entry["commands"][-1]["privilege_gap"], True)
        self.assertNotIn("privilege_gap", entry["commands"][0])

    def test_every_wording_unicon_has_for_a_refused_enable(self):
        for words in ("Bad enable password sent to device spawn", "No password set on this device",
                      "Too many enable password retries", "R1: Could not find an enable credential."):
            with self.subTest(words=words):
                error = RuntimeError(f"failed to connect to R1\n{words}")
                self.assertEqual(collector.unprivileged_failure(error, IOSXE_SETUP), "enable")
        inner = RuntimeError("Bad enable password sent to device spawn")
        outer = RuntimeError("failed to connect to R1")
        outer.__cause__ = inner
        self.assertEqual(collector.unprivileged_failure(outer, IOSXE_SETUP), "enable")
        self.assertIsNone(collector.unprivileged_failure(CONNECT_FAILED, IOSXE_SETUP))

    def test_without_the_tolerance_the_engine_reports_the_device_as_it_always_did(self):
        device = self.device("sw-1>\n", errors=[ENABLE_REFUSED])
        outcome = self.collect(device, tolerate_unprivileged=False)
        self.assertFalse(outcome.connected)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIn("connect failed", outcome.error)

    def test_a_second_login_that_fails_is_reported_as_that(self):
        device = self.device("sw-1>\n", "", errors=[ENABLE_REFUSED, RuntimeError("timeout occurred")])
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertIn("the login made again to stay in user EXEC failed", outcome.error)
        self.assertEqual(device.commands, ["<connect>", "<destroy>", "<connect>"])

    def test_a_refused_terminal_width_is_not_the_end_of_the_device(self):
        device = self.device("sw-1#\n", "sw-1#\n", errors=[WIDTH_REFUSED, None], refuse={"terminal width 0"})
        outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(device.connect_kwargs[0]["init_exec_commands"], IOSXE_SETUP)
        self.assertEqual(device.connect_kwargs[1]["init_exec_commands"], [])
        self.assertNotIn("mit", device.connect_kwargs[1])
        self.assertEqual(device.commands[2:5], ["<connect>", *IOSXE_SETUP])
        access = outcome.as_dict()["access"]
        self.assertEqual(access["setup_refused"], ["terminal width 0"])
        self.assertEqual(access["privilege"], "privileged-exec")
        self.assertTrue(all(result.status == "parsed" or result.status == "raw" for result in outcome.commands))

    def test_a_setup_command_that_times_out_is_still_the_session_s_failure(self):
        device = self.device("sw-1#\n", "sw-1#\n", errors=[WIDTH_REFUSED, None], fail_once={"terminal length 0"})
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertIn("the login made again without it failed", outcome.error)

    def test_a_second_enable_the_device_refuses_keeps_the_session_it_has(self):
        device = self.device("sw-1#\n", errors=[None], custom={"double_enable": True},
                             refuse={"enable", "show running-config"})
        with mock.patch.object(collector, "identify_before_enable", return_value=""):
            outcome = self.collect(device)

        self.assertTrue(outcome.connected)
        self.assertEqual(device.commands.count("<connect>"), 1)
        self.assertEqual(outcome.as_dict()["access"]["privilege"], "user-exec")
        self.assertTrue({result.command: result for result in outcome.commands}["show running-config"].privilege_gap)

    def test_a_timed_out_command_reconnects_into_user_exec_again(self):
        device = self.device("sw-1>\n", "sw-1>\n", "sw-1>\n", errors=[ENABLE_REFUSED, None, None],
                             fail_once={"show ip interface brief"})
        with mock.patch.object(collector.time, "sleep"):
            outcome = self.collect(device)
        self.assertTrue(outcome.connected)
        self.assertIs(device.connect_kwargs[2]["mit"], True)
        self.assertNotIn("enable", device.commands)


class WhatTheManifestSaysOfPrivilegeGaps(unittest.TestCase):
    def device(self):
        result = DeviceResult(name="R1", os="iosxe", connected=True, access_protocol="ssh",
                              privilege=collector.PRIVILEGE_USER_EXEC)
        result.commands = [
            CommandResult("show version", "parsed", state_file="R1/state/show_version.json"),
            CommandResult("show running-config", "failed", detail=collector.PRIVILEGE_REFUSAL_DETAIL),
            CommandResult("show ip ospf neighbor", "unsupported", detail="the platform rejected the command as invalid input"),
            CommandResult("show inventory", "failed", detail="no prompt within 60s"),
        ]
        collector._mark_privilege_gaps(result)
        return result

    def test_only_what_is_known_to_need_privilege_is_a_privilege_gap(self):
        result = self.device()
        self.assertEqual([c.status for c in result.commands], ["parsed", "failed", "unsupported", "failed"])
        # The configuration command is one every device has: refused, it is
        # privilege. `show ip ospf neighbor` may simply not exist on an old
        # image: it stays unsupported, with its own detail and a hint.
        self.assertEqual([c.privilege_gap for c in result.commands], [False, True, False, False])
        unsupported = result.commands[2]
        self.assertTrue(unsupported.detail.startswith("the platform rejected the command as invalid input"))
        self.assertIn(collector.USER_EXEC_MAYBE_DETAIL, unsupported.detail)
        summary = collector.summarise_devices({"R1": result.as_dict()})
        self.assertEqual(summary["commands_failed"], 2)
        self.assertEqual(summary["commands_privilege_gap"], 1)
        collector._mark_privilege_gaps(result)
        self.assertEqual(unsupported.detail.count(collector.USER_EXEC_MAYBE_DETAIL), 1)
    def test_a_run_with_none_has_no_such_key_so_older_manifests_read_the_same(self):
        result = DeviceResult(name="R1", os="iosxe", connected=True)
        result.commands = [CommandResult("show version", "parsed")]
        self.assertNotIn("commands_privilege_gap", collector.summarise_devices({"R1": result.as_dict()}))

    def test_the_gap_list_says_it_once_per_device_and_keeps_the_real_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            snapshot = Snapshot(Path(folder), {"devices": {"R1": self.device().as_dict()}})
            gaps = snapshot.gaps()
        said = [gap for gap in gaps if gap.startswith("R1:")]
        self.assertIn("R1: collected in user EXEC, because the device refused `enable`; 1 command(s) need "
                      "privilege and were not answered", said)
        self.assertTrue(any("show inventory failed" in gap for gap in said))
        self.assertFalse(any("show running-config" in gap for gap in gaps), gaps)
        # The platform gap is still reported as one.
        self.assertTrue(any(gap.startswith("show ip ospf neighbor") for gap in gaps), gaps)


def _mock_device_cli() -> str | None:
    beside = Path(sys.executable).parent / "mock_device_cli"
    return str(beside) if beside.exists() else shutil.which("mock_device_cli")


MOCK_DATA = """\
user_exec:
  prompt: "%N>"
  commands:
    "enable":
      new_state: enable_password
    "terminal length 0": ""
    "terminal width 0": "% Invalid input detected at '^' marker."
    "show version": |
      Cisco IOS XE Software, Version 16.09.04
      Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.9.4
    "show running-config": "% Invalid input detected at '^' marker."
enable_password:
  prompt: "Password: "
  commands:
    "wrong-secret":
      response: "% Bad secrets"
      new_state: user_exec
    "right-secret":
      new_state: privileged
privileged:
  prompt: "%N#"
  commands:
    "terminal length 0": ""
    "terminal width 0": "% Invalid input detected at '^' marker."
    "show version": |
      Cisco IOS XE Software, Version 16.09.04
      Cisco IOS Software [Fuji], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.9.4
    "show running-config": |
      hostname Router
      end
line_password:
  prompt: "Password: "
  commands:
    "line-secret":
      new_state: user_exec
"""


@unittest.skipUnless(
    HAVE_UNICON and sys.platform != "win32" and _mock_device_cli(), "needs pyATS, unicon and its mock devices",
)
class OnARealUniconSession(unittest.TestCase):
    """unicon itself, against its own mock device taught to refuse `enable` and `terminal width`."""

    POLICY = CommandPolicy({"iosxe": {"parse": ["show version"], "raw_only": ["show running-config"]}})

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "mock" / "iosxe").mkdir(parents=True)
        (self.dir / "mock" / "iosxe" / "access.yaml").write_text(MOCK_DATA, encoding="utf-8")
        self.sent: list[str] = []

    def collect(self, state: str, credentials: dict, **kwargs):
        from genie.testbed import load
        from unicon.eal.backend import spawn

        testbed = load({"devices": {"Router": {
            "os": "iosxe", "type": "router", "credentials": credentials,
            "connections": {
                "defaults": {"class": "unicon.Unicon"},
                "cli": {"command": f"{_mock_device_cli()} --os iosxe --state {state} "
                                   f"--mock_data_dir {self.dir / 'mock'}"},
            },
        }}})
        original = spawn.RawSpawn.send

        def recording(self_, data, *args, **kw):
            self.sent.append(str(data).rstrip("\r\n"))
            return original(self_, data, *args, **kw)

        with mock.patch.object(spawn.RawSpawn, "send", recording):
            return collector._collect_device(
                testbed.devices["Router"], self.POLICY, self.dir / "snapshot",
                connect_timeout=30, command_timeout=20, **kwargs,
            )

    def test_enable_refused_stays_in_user_exec_and_collects_what_that_allows(self):
        outcome = self.collect(
            "user_exec",
            {"default": {"username": "netops", "password": "login-secret"}, "enable": {"password": "wrong-secret"}},
            tolerate_unprivileged=True,
        )
        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(outcome.privilege, collector.PRIVILEGE_USER_EXEC)
        # The enable secret was sent once, on the first login, and never again.
        self.assertEqual(self.sent.count("enable"), 1)
        self.assertEqual(self.sent.count("wrong-secret"), 1)
        by_command = {result.command: result for result in outcome.commands}
        self.assertIsNotNone(by_command["show version"].raw_file)
        self.assertIn("Version 16.09.04", (self.dir / "snapshot" / by_command["show version"].raw_file).read_text())
        self.assertTrue(by_command["show running-config"].privilege_gap)
        self.assertEqual(outcome.setup_refused, ["terminal width 0"])
        # Everything sent is the login's enable, the terminal setup and the allowlist.
        self.assertLessEqual(
            {line for line in self.sent if line},
            {"enable", "wrong-secret", "terminal length 0", "terminal width 0", "show version", "show running-config"},
        )

    def test_without_the_tolerance_the_same_device_is_lost_as_before(self):
        outcome = self.collect(
            "user_exec",
            {"default": {"username": "netops", "password": "login-secret"}, "enable": {"password": "wrong-secret"}},
        )
        self.assertFalse(outcome.connected)

    def test_a_refused_terminal_width_on_a_privileged_session_is_not_fatal(self):
        outcome = self.collect(
            "privileged", {"default": {"username": "netops", "password": "login-secret"}},
            tolerate_unprivileged=True,
        )
        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(outcome.privilege, collector.PRIVILEGE_ENABLED)
        self.assertEqual(outcome.setup_refused, ["terminal width 0"])
        self.assertEqual([result.status for result in outcome.commands if result.command == "show running-config"], ["raw"])

    def test_a_line_password_and_no_username_logs_in_and_enables(self):
        outcome = self.collect(
            "line_password", {"default": {"password": "line-secret"}, "enable": {"password": "right-secret"}},
            tolerate_unprivileged=True,
        )
        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(outcome.privilege, collector.PRIVILEGE_ENABLED)
        # The password alone, first, at the device's own prompt: no username was asked for or sent.
        self.assertEqual(self.sent[0], "line-secret")
        self.assertNotIn("netops", self.sent)


# --------------------------------------------------------------------------
# 8. The access record
# --------------------------------------------------------------------------


class TheManifestRecordsHowEachDeviceWasReached(LadderTestCase):
    KEYS = {"protocol", "ssh_options_added", "testbed_ssh_options", "legacy_ssh_added", "relay",
            "host_key_bits", "host_key_trust", "jump_hosts", "privilege", "setup_refused"}

    def test_a_plain_ssh_login(self):
        pins = self.root / "known_hosts"
        pins.write_text(f"{ADDRESS} ssh-ed25519 {ED25519_KEY}\n")
        device = self.device("pe-1#\n", errors=[None])
        access = self.collect(device, known_hosts=pins).as_dict()["access"]
        self.assertEqual(set(access), self.KEYS)
        self.assertEqual(access, {
            "protocol": "ssh", "ssh_options_added": None, "testbed_ssh_options": False,
            "legacy_ssh_added": False, "relay": None,
            "host_key_bits": None, "host_key_trust": "pinned-by-hand", "jump_hosts": [],
            "privilege": "privileged-exec", "setup_refused": [],
        })
    def test_legacy_algorithms_added_by_the_run_are_recorded_and_the_testbed_s_own_text_is_not(self):
        device = self.device(KEX_REFUSED, "pe-1#\n", errors=[CONNECT_FAILED, None])
        access = self.collect(device).as_dict()["access"]
        self.assertEqual((access["ssh_options_added"], access["legacy_ssh_added"], access["testbed_ssh_options"]),
                         (KEX_OPTION, True, False))

        pins = self.root / "known_hosts"
        written = "-o ProxyCommand='sshpass -p bastion-secret-9 ssh -W %h:%p ops@bastion.example.net' -i /home/ops/.ssh/id_estate"
        device = self.device(KEX_REFUSED, "pe-1#\n", errors=[CONNECT_FAILED, None], connection={
            "protocol": "ssh", "ip": ADDRESS, "ssh_options": f"{hostkeys.policy_options(pins)} {written}",
        })
        access = self.collect(device, known_hosts=pins).as_dict()["access"]
        # That the testbed had options of its own is recorded; what they say is not.
        self.assertEqual((access["ssh_options_added"], access["testbed_ssh_options"]), (KEX_OPTION, True))
        for secret in ("bastion-secret-9", "bastion.example.net", "id_estate", "ProxyCommand"):
            self.assertNotIn(secret, str(access))
    def test_legacy_algorithms_the_testbed_already_lists_are_still_reported(self):
        # finalize writes them after the first run; the second one is no less legacy.
        from netstate import runreport

        for options, legacy in ((KEX_OPTION, True), ("-o ServerAliveInterval=5", False)):
            device = self.device("pe-1#\n", errors=[None], connection={
                "protocol": "ssh", "ip": ADDRESS, "ssh_options": options})
            entry = self.collect(device).as_dict()
            self.assertEqual(entry["access"].get("testbed_legacy_ssh", False), legacy)
            self.assertFalse(entry["access"]["legacy_ssh_added"])
            self.assertEqual(runreport.how_reached(entry), "ssh, legacy" if legacy else "ssh")

    def test_how_the_key_is_trusted_is_read_from_the_pin_file_on_every_run(self):
        pins = self.root / "known_hosts"
        key = scanned(ADDRESS)
        for how, said in (
            ({"first_use": True}, "accepted-new-unconfirmed"), ({}, "confirmed"),
            ({"one_by_one": False}, "shown-not-confirmed"),
        ):
            with self.subTest(said=said):
                pins.unlink(missing_ok=True)
                hostkeys.pin(pins, "emo_mce_1", key, **how)
                # Twice: the second run has no memory of the first, and must
                # not call a key nobody confirmed simply "pinned".
                for _run in range(2):
                    device = self.device("pe-1#\n", errors=[None])
                    access = self.collect(device, known_hosts=pins).as_dict()["access"]
                    self.assertEqual(access["host_key_trust"], said)
        pins.write_text(f"# a note of the operator's own\n{ADDRESS} ssh-ed25519 {ED25519_KEY}\n")
        self.assertEqual(hostkeys.pin_origin(pins, ADDRESS), "pinned-by-hand")
        self.assertIsNone(hostkeys.pin_origin(pins, "192.0.2.99"))
        self.assertIsNone(hostkeys.pin_origin(self.root / "absent", ADDRESS))
        # Two keys for one address, one of them unconfirmed: that is what is reported.
        hostkeys.pin(pins, "emo_mce_1", scanned(ADDRESS, key=OTHER_KEY), first_use=True)
        self.assertEqual(hostkeys.pin_origin(pins, ADDRESS), "accepted-new-unconfirmed")
    def test_a_testbed_that_says_telnet_and_one_with_a_command_of_its_own(self):
        device = self.device("sw-1#\n", errors=[None], connection={"protocol": "telnet", "ip": ADDRESS})
        access = self.collect(device).as_dict()["access"]
        self.assertEqual((access["protocol"], access["host_key_trust"]), ("telnet", None))

        # 0.5.1 round 9: a plain ssh command carries the run's pins, and its
        # trust is read from them (none here: no known_hosts); any other
        # command is outside the host-key policy.
        device = self.device("sw-1#\n", errors=[None], connection={"command": "ssh -l netops 192.0.2.12"})
        access = self.collect(device).as_dict()["access"]
        self.assertEqual((access["protocol"], access["host_key_trust"]), ("command", None))
        device = self.device("sw-1#\n", errors=[None], connection={"command": "sshpass-wrapper 192.0.2.12"})
        access = self.collect(device).as_dict()["access"]
        self.assertEqual((access["protocol"], access["host_key_trust"]), ("command", "unmanaged"))

    def test_a_platform_with_no_enable_step_is_recorded_as_what_the_login_gives(self):
        policy = CommandPolicy({"iosxr": {"parse": ["show version"]}})
        device = self.device("RP/0/RP0/CPU0:pe-1#\n", errors=[None], os_name="iosxr")
        outcome = collector._collect_device(device, policy, self.root)
        self.assertEqual(outcome.as_dict()["access"]["privilege"], "login")

    def test_a_device_that_was_not_logged_into_has_no_access_record(self):
        device = self.device(LOGIN_REFUSED, errors=[CONNECT_FAILED])
        entry = self.collect(device).as_dict()
        self.assertFalse(entry["connected"])
        self.assertNotIn("access", entry)

    def test_the_older_keys_are_all_still_there(self):
        device = self.device(KEX_REFUSED, "pe-1#\n", errors=[CONNECT_FAILED, None])
        entry = self.collect(device).as_dict()
        self.assertEqual(entry["ssh_options"], KEX_OPTION)
        for key in ("name", "os", "platform", "connected", "error", "connect_log", "probed", "detected_os", "commands"):
            self.assertIn(key, entry)


# --------------------------------------------------------------------------
# Found in review of the first cut
# --------------------------------------------------------------------------


class ARefusedEnableIsSurvivedOnEveryRung(LadderTestCase):
    """The devices this is for are the old ones: reached by legacy SSH, the relay or telnet."""

    def collect(self, device, **kwargs):
        kwargs.setdefault("allow_legacy_ssh", True)
        kwargs.setdefault("allow_telnet", True)
        kwargs.setdefault("tolerate_unprivileged", True)
        return collector._collect_device(device, USER_EXEC_POLICY, self.root, **kwargs)

    def check(self, device, outcome, logins):
        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(device.commands.count("<connect>"), logins)
        # The last login keeps its state and is the same route as the one before.
        self.assertIs(device.connect_kwargs[-1]["mit"], True)
        self.assertNotIn("mit", device.connect_kwargs[-2])
        self.assertEqual(device.steps[-1], device.steps[-2])
        self.assertEqual(outcome.as_dict()["access"]["privilege"], "user-exec")
        self.assertTrue({r.command: r for r in outcome.commands}["show running-config"].privilege_gap)

    def test_after_the_legacy_retry(self):
        device = self.device(KEX_REFUSED, ACCEPTED + "sw-1>\n", "sw-1>\n", refuse={"show running-config"},
                             errors=[CONNECT_FAILED, ENABLE_REFUSED, None])
        outcome = self.collect(device)
        self.check(device, outcome, 3)
        self.assertEqual(outcome.ssh_options, KEX_OPTION)
        self.assertTrue(device.steps[-1]["ssh_options"])
        self.patched["port_answers"].assert_not_called()

    def test_after_the_relay(self):
        device = self.device(SHORT_HOST_KEY, "Password: \n" + ACCEPTED + "sw-1>\n", "sw-1>\n",
                             refuse={"show running-config"}, errors=[CONNECT_FAILED, ENABLE_REFUSED, None])
        self.relay(device)
        outcome = self.collect(device)
        self.check(device, outcome, 3)
        self.assertEqual(device.steps[-1]["command"], "the-relay-command")
        self.assertEqual(outcome.ssh_client, legacyssh.CLIENT_NAME)
        self.patched["port_answers"].assert_not_called()

    def test_after_telnet(self):
        device = self.device(PORT_CLOSED, "Password: \n" + ACCEPTED + "sw-1>\n", "sw-1>\n",
                             refuse={"show running-config"}, errors=[CONNECT_FAILED, ENABLE_REFUSED, None])
        outcome = self.collect(device)
        self.check(device, outcome, 3)
        self.assertEqual(device.steps[-1]["protocol"], "telnet")
        self.assertEqual(outcome.protocol, "telnet")

    def test_after_telnet_typed_on_a_jump_host(self):
        hop = [{"device": "jumphost", "command": f"ssh -l netops {ADDRESS}"}]
        refused = HOP_TYPED + f"ssh: connect to host {ADDRESS} port 22: Connection refused\njump$ \n"
        device = self.device(
            refused, HOP_TYPED + "Password: \n" + ACCEPTED + "sw-1>\n", HOP_TYPED + "sw-1>\n",
            refuse={"show running-config"}, errors=[CONNECT_FAILED, ENABLE_REFUSED, None],
            connection={"protocol": "ssh", "ip": ADDRESS, "proxy": hop},
        )
        outcome = self.collect(device)
        self.check(device, outcome, 3)
        self.assertEqual(device.steps[-1]["proxy"], [{"device": "jumphost", "command": f"telnet {ADDRESS}"}])
        self.assertEqual(outcome.as_dict()["access"]["protocol"], "telnet")

    def test_a_refused_terminal_width_after_telnet(self):
        device = self.device(PORT_CLOSED, ACCEPTED + "sw-1#\n", "sw-1#\n", refuse={"terminal width 0"},
                             errors=[CONNECT_FAILED, WIDTH_REFUSED, None])
        outcome = self.collect(device)
        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(outcome.setup_refused, ["terminal width 0"])
        self.assertEqual(outcome.protocol, "telnet")

    def test_an_enable_refused_and_a_login_that_then_fails_tries_no_other_way_in(self):
        device = self.device(ACCEPTED + "sw-1>\n", "", errors=[ENABLE_REFUSED, RuntimeError("no prompt")])
        self.relay(device)
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertEqual(device.commands, ["<connect>", "<destroy>", "<connect>"])
        self.patched["port_answers"].assert_not_called()
        self.patched["probe_address"].assert_not_called()


BANNER = "".join(f"* line {number} of the message of the day, which says connection refused somewhere\n"
                 for number in range(60))


class WhetherACredentialWasSentIsReadFromTheWholeDialog(LadderTestCase):
    def test_a_long_banner_after_an_accepted_login_does_not_hide_the_password_prompt(self):
        # SSH took the password, the device printed sixty lines and the
        # session was reset: the last forty lines show no prompt at all.
        dialog = "Password: \n" + BANNER + f"Connection reset by {ADDRESS} port 22\n"
        self.assertGreater(len(dialog.splitlines()), collector.DIALOG_TAIL_LINES + 10)
        device = self.device(dialog, errors=[CONNECT_FAILED])
        self.relay(device)
        outcome = self.collect(device)

        self.assertFalse(outcome.connected)
        self.assertEqual(device.commands, ["<connect>"], "the login was repeated another way")
        self.patched["port_answers"].assert_not_called()
        self.patched["probe_address"].assert_not_called()
        self.assertIsNone(outcome.ssh_client)

    def test_a_session_unicon_opened_without_any_prompt_counts_as_a_login_too(self):
        # Key or `none` authentication: no password was asked for, and the
        # device is logged into all the same.
        dialog = ACCEPTED + BANNER + f"Connection reset by {ADDRESS} port 22\n"
        device = self.device(dialog, errors=[CONNECT_FAILED])
        self.relay(device)
        outcome = self.collect(device)
        self.assertEqual(device.commands, ["<connect>"])
        self.assertTrue(collector.login_accepted(dialog))
        self.assertIsNone(collector.ssh_failure_kind(dialog))
        self.assertFalse(outcome.connected)

    def test_a_jump_host_s_session_is_not_the_device_s(self):
        dialog = ("2026-11-06 10:00:00,000: %UNICON-INFO: connection to jumphost\n" + ACCEPTED
                  + "2026-11-06 10:00:01,000: %UNICON-INFO: connection to emo_mce_1\n"
                  + f"ssh: connect to host {ADDRESS} port 22: Connection refused\n")
        self.assertFalse(collector.login_accepted(dialog))
        self.assertEqual(collector.ssh_failure_kind(dialog, hops=1), collector.NOSSH_ABSENT)

    def test_words_a_device_prints_are_never_the_ssh_client_s_lines(self):
        for said in (
            BANNER,
            "% Last login failed: Connection refused by the AAA server\n",
            "note: ssh: connect to host is how the client says it\n",
            "the peer said Connection closed by 192.0.2.12 port 22 yesterday\n",
            "logging: no matching cipher found for the tunnel to the far end\n",
            "syslog: Protocol major versions differ on the trunk\n",
            "invalid key length in the certificate of the web server\n",
        ):
            with self.subTest(said=said[:40]):
                self.assertIsNone(collector.ssh_failure_kind(said))
                device = self.device(said, errors=[CONNECT_FAILED])
                self.relay(device)
                outcome = self.collect(device)
                self.assertEqual(device.commands, ["<connect>"])
                self.assertIsNone(outcome.protocol)
        self.patched["port_answers"].assert_not_called()

    def test_the_client_s_own_lines_in_their_own_shape_are_each_recognised(self):
        for line, kind in (
            (f"ssh: connect to host {ADDRESS} port 22: Connection refused", collector.NOSSH_ABSENT),
            (f"ssh: connect to host {ADDRESS} port 22: Connection timed out", collector.NOSSH_ABSENT),
            (f"ssh: connect to host {ADDRESS} port 22: No route to host", collector.NOSSH_ABSENT),
            (f"  ssh: connect to host {ADDRESS} port 2222: Network is unreachable\r", collector.NOSSH_ABSENT),
            ("kex_exchange_identification: Connection closed by remote host", collector.NOSSH_CLOSED),
            ("ssh_exchange_identification: read: Connection reset by peer", collector.NOSSH_CLOSED),
            (f"Connection closed by {ADDRESS} port 22", collector.NOSSH_CLOSED),
            (f"Connection reset by {ADDRESS} port 22", collector.NOSSH_CLOSED),
            (f"ssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: Broken pipe", collector.NOSSH_CLOSED),
            (SHORT_HOST_KEY.strip(), collector.NOSSH_SHORT_KEY),
            (GEX_TOO_SMALL.strip(), collector.NOSSH_CRYPTO),
            (f"ssh_dispatch_run_fatal: Connection to {ADDRESS} port 22: error in libcrypto", collector.NOSSH_CRYPTO),
            (KEX_REFUSED.strip(), collector.NOSSH_NEGOTIATION),
            (HOSTKEY_REFUSED.strip(), collector.NOSSH_NEGOTIATION),
            (PROTOCOL_ONE.strip(), collector.NOSSH_PROTOCOL_ONE),
        ):
            with self.subTest(line=line):
                self.assertEqual(collector.ssh_failure_kind(line + "\n"), kind)


class WithTheEnginesOwnDefaultsNothingIsNewForACallerThatIsNotTheCommandLine(LadderTestCase):
    def collect(self, device, **kwargs):
        return collector._collect_device(device, USER_EXEC_POLICY, self.root, **kwargs)

    def test_a_closed_or_silent_port_gets_no_probe_and_no_note_about_telnet(self):
        for dialog in (PORT_CLOSED, "", PROTOCOL_ONE, GEX_TOO_SMALL):
            with self.subTest(dialog=dialog):
                device = self.device(dialog, errors=[CONNECT_FAILED])
                outcome = self.collect(device)
                self.assertEqual(device.commands, ["<connect>"])
                self.assertNotIn("telnet was not tried", outcome.error)
                self.assertNotIn("--no-", outcome.error)
        self.patched["probe_address"].assert_not_called()
        self.patched["port_answers"].assert_not_called()
        self.patched["relay_connection"].assert_not_called()

    def test_the_two_refusals_that_always_earned_the_note_still_do(self):
        for dialog in (SHORT_HOST_KEY, KEX_REFUSED):
            device = self.device(dialog, errors=[CONNECT_FAILED])
            self.assertIn("telnet was not tried", self.collect(device).error)
        proxied = self.device(SHORT_HOST_KEY, errors=[CONNECT_FAILED],
                              connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"})
        self.assertNotIn("telnet was not tried", self.collect(proxied).error)

    def test_a_refused_enable_and_an_unpinned_key_are_reported_as_they_were(self):
        device = self.device(ACCEPTED + "sw-1>\n", errors=[ENABLE_REFUSED])
        self.assertEqual(self.collect(device).connected, False)
        self.assertEqual(device.commands, ["<connect>"])
        device = self.device(KEY_UNPINNED, errors=[CONNECT_FAILED])
        with mock.patch.object(hostkeys, "scan", side_effect=AssertionError("scanned under strict")):
            outcome = self.collect(device, known_hosts=self.root / "known_hosts")
        self.assertEqual(device.commands, ["<connect>"])
        self.assertIn("never accepts a key by itself", outcome.error)


class TheTelnetHopNeverLeaksIntoTheTestbed(LadderTestCase):
    HOP = [{"device": "jumphost", "command": f"ssh -l netops {ADDRESS}"}]

    def logged_in_over_the_hop(self, **kwargs):
        hop = [dict(entry) for entry in self.HOP]
        refused = HOP_TYPED + PROTOCOL_ONE + "jump$ \n"
        device = self.device(refused, HOP_TYPED + "sw-1#\n", HOP_TYPED + "sw-1#\n", errors=[CONNECT_FAILED, None, None],
                             connection={"protocol": "ssh", "ip": ADDRESS, "proxy": hop}, **kwargs)
        return device, hop

    def test_after_the_login_the_connection_holds_the_testbed_s_own_proxy_again(self):
        device, hop = self.logged_in_over_the_hop()
        outcome = self.collect(device)

        self.assertEqual(outcome.protocol, "telnet")
        self.assertEqual(device.steps[1]["proxy"], [{"device": "jumphost", "command": f"telnet {ADDRESS}"}])
        # What a crawl copies to the switches this device names, and what
        # the run records as the proxy of each: the ssh hop, as written.
        self.assertIs(device.connections["cli"]["proxy"], hop)
        self.assertEqual(hop, self.HOP)
        self.assertEqual(collector._proxy_record(device), self.HOP)

    def test_a_reconnect_after_a_timed_out_command_types_telnet_again(self):
        device, hop = self.logged_in_over_the_hop(fail_once={"show ip interface brief"})
        with mock.patch.object(collector.time, "sleep"):
            outcome = collector._collect_device(
                device, USER_EXEC_POLICY, self.root, allow_legacy_ssh=True, allow_telnet=True,
            )
        self.assertTrue(outcome.connected)
        self.assertEqual(device.steps[2]["proxy"], [{"device": "jumphost", "command": f"telnet {ADDRESS}"}])
        self.assertIs(device.connections["cli"]["proxy"], hop)

    def test_a_connect_that_raises_puts_the_proxy_back_as_well(self):
        hop = [dict(entry) for entry in self.HOP]
        refused = HOP_TYPED + PROTOCOL_ONE + "jump$ \n"
        device = self.device(refused, HOP_TYPED, errors=[CONNECT_FAILED, RuntimeError("no prompt")],
                             connection={"protocol": "ssh", "ip": ADDRESS, "proxy": hop})
        self.collect(device)
        self.assertEqual(device.connections["cli"], {"protocol": "ssh", "ip": ADDRESS, "proxy": hop})
        self.assertEqual(hop, self.HOP)

    def test_a_hop_the_testbed_itself_writes_as_telnet_is_recorded_as_telnet(self):
        # What was typed, whatever `protocol:` says beside it.
        hop = [{"device": "jumphost", "command": f"telnet {ADDRESS}"}]
        device = self.device(HOP_TYPED + "sw-1#\n", errors=[None],
                             connection={"protocol": "ssh", "ip": ADDRESS, "proxy": hop})
        access = self.collect(device).as_dict()["access"]
        self.assertEqual((access["protocol"], access["host_key_trust"]), ("telnet", None))


class AJumpHostThatFailsIsNotTheDevice(LadderTestCase):
    def test_a_jump_host_refusing_the_negotiation_is_not_walked_through_the_ladder(self):
        dialog = (
            "2026-11-06 10:00:00,000: %UNICON-INFO: connection to jumphost\n"
            "Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found. "
            "Their offer: diffie-hellman-group1-sha1\n"
        )
        device = self.device(dialog, errors=[CONNECT_FAILED],
                             connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"})
        self.relay(device)
        outcome = self.collect(device)

        self.assertEqual(device.commands, ["<connect>"])
        self.assertNotIn("ssh_options", device.connections["cli"])
        self.assertIsNone(outcome.protocol)
        self.assertIn("the login ended on the way, at a jump host (jumphost): this device was never asked for",
                      outcome.error)
        self.assertIsNone(collector.ssh_failure_kind(dialog, hops=1))
        self.assertTrue(collector.hop_not_typed(dialog, 1))
        self.assertFalse(collector.hop_not_typed(HOP_TYPED, 1))


class ASecondEnableThatTimesOutIsNotARefusal(LadderTestCase):
    def collect(self, device, **kwargs):
        kwargs.setdefault("tolerate_unprivileged", True)
        return collector._collect_device(device, USER_EXEC_POLICY, self.root, **kwargs)

    def failing(self, cause):
        def second_enable(device, timeout):
            raise collector.SecondEnableError("the second enable failed") from cause

        return mock.patch.object(collector, "_second_enable", side_effect=second_enable)

    def test_nothing_is_typed_into_a_password_prompt_that_may_still_be_waiting(self):
        device = self.device("sw-1#\n", errors=[None], custom={"double_enable": True})
        with self.failing(TimeoutError("timeout occurred: timeout value: 60")), \
                mock.patch.object(collector, "identify_before_enable", return_value=""):
            outcome = self.collect(device)

        self.assertFalse(outcome.connected)
        self.assertIn("logged in, but", outcome.error)
        self.assertEqual(device.commands, ["<connect>"], "something was typed after the enable timed out")

    def test_a_refusal_keeps_the_session(self):
        device = self.device("sw-1#\n", errors=[None], custom={"double_enable": True})
        with self.failing(RuntimeError("% Access denied")), \
                mock.patch.object(collector, "identify_before_enable", return_value=""):
            outcome = self.collect(device)
        self.assertTrue(outcome.connected)
        self.assertEqual(outcome.privilege, collector.PRIVILEGE_USER_EXEC)


class YesIsArmedOnlyWhereAnotherSshClientIsOnTheWay(LadderTestCase):
    def setUp(self):
        super().setUp()
        self.built: list[dict] = []
        real = collector.login_dialog

        def recording(prompts, **kwargs):
            self.built.append(kwargs)
            return None

        collector.login_dialog = recording
        self.addCleanup(setattr, collector, "login_dialog", real)

    def test_a_session_this_machine_opens_under_the_pin_file_is_never_armed(self):
        self.collect(self.device("pe-1#\n", errors=[None]), host_keys=hostkeys.ACCEPT_NEW)
        self.assertEqual(self.built[-1], {})

    def test_once_for_each_jump_host_and_once_for_a_literal_command(self):
        two = [{"device": "jump-a"}, {"device": "jump-b"}]
        for connection, answers in (
            ({"protocol": "ssh", "ip": ADDRESS, "proxy": "jumphost"}, 1),
            ({"protocol": "ssh", "ip": ADDRESS, "proxy": two}, 2),
            ({"command": f"ssh -l netops {ADDRESS}"}, 1),
        ):
            self.collect(self.device("pe-1#\n", errors=[None], connection=connection), host_keys=hostkeys.ACCEPT_NEW)
            self.assertIs(self.built[-1]["accept_new_host_key"], True)
            self.assertEqual(self.built[-1]["answers"], answers)


class NothingOfTheTestbedsSshOptionsReachesAnExport(unittest.TestCase):
    """manifest.json is packed into an export as it is: the access record must be safe to send."""

    SECRET = "bastion-secret-9"

    def test_a_password_written_into_ssh_options_is_in_no_member_of_the_archive(self):
        from tests.test_collector_export import EXPORTED_AT, build_estate, contents

        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            estate, snapshot = build_estate(base)
            pins = base / "known_hosts"
            written = f"-o ProxyCommand='sshpass -p {self.SECRET} ssh -W %h:%p ops@bastion.example.net'"
            device = RecordingDevice(
                dialogs=["pe-1#\n"], credentials={"default": {"username": "netops", "password": "login-secret"}},
                connections={"cli": {"protocol": "ssh", "ip": ADDRESS,
                                     "ssh_options": f"{hostkeys.policy_options(pins)} {written}"}},
            )
            device.default._logfile = str(base / "dialog.log")
            with mock.patch.object(collector.tempfile, "gettempdir", new=lambda: folder):
                outcome = collector._collect_device(
                    device, CommandPolicy({"iosxe": {"parse": ["show version"]}}), base / "run", known_hosts=pins,
                )
            access = outcome.as_dict()["access"]
            self.assertIs(access["testbed_ssh_options"], True)

            path = snapshot / "manifest.json"
            import json

            manifest = json.loads(path.read_text())
            first = sorted(manifest["devices"])[0]
            manifest["devices"][first]["access"] = access
            path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
            result = export.export_snapshot(
                snapshot, testbed=estate / "testbed.yaml", output=base / "x.export.tar.gz", exported_at=EXPORTED_AT,
            )
            for name, data in contents(result.path).items():
                self.assertNotIn(self.SECRET.encode(), data, name)
                self.assertNotIn(b"bastion.example.net", data, name)
            self.assertIn(b'"testbed_ssh_options": true', contents(result.path)[f"{snapshot.name}/manifest.json"])
            # Additive: an archive whose manifest carries the record verifies.
            report = export.verify_archive(result.path)
            self.assertTrue(report.ok, report.problems)


class TheTestbedsOwnOptionsStayOnTheMachine(LadderTestCase):
    """What a run records of the testbed's own text for `finalize` is in no archive.

    A device's `ssh_options` in manifest.json is the whole option line its
    login ran with: the testbed's own options first (a ProxyCommand with a
    bastion's address and login, a key's path, a password on an sshpass
    command line), then what the run added. `finalize` writes that line back
    into the device's block, so the file on disk keeps it. An export and a
    support bundle carry only what the run added.
    """

    SECRET = "bastion-secret-9"
    WRITTEN = (f"-o ProxyCommand='sshpass -p {SECRET} ssh -W %h:%p ops@bastion.example.net' "
               f"-i /home/ops/.ssh/id_estate")
    PRIVATE = (SECRET, "bastion.example.net", "id_estate", "ProxyCommand", "sshpass")

    def entry_of_a_login_that_needed_both(self) -> dict:
        pins = self.root / "known_hosts"
        device = self.device(KEX_REFUSED, "pe-1#\n", errors=[CONNECT_FAILED, None], connection={
            "protocol": "ssh", "ip": ADDRESS, "ssh_options": f"{hostkeys.policy_options(pins)} {self.WRITTEN}",
        })
        return self.collect(device, known_hosts=pins).as_dict()

    def estate(self, **entry) -> tuple[Path, Path, str]:
        import json

        from tests.test_collector_export import build_estate

        estate, snapshot = build_estate(self.root)
        path = snapshot / "manifest.json"
        manifest = json.loads(path.read_text())
        first = sorted(manifest["devices"])[0]
        manifest["devices"][first].update(entry)
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        return estate, snapshot, first

    def exported(self, estate: Path, snapshot: Path) -> tuple[dict[str, bytes], Path]:
        from tests.test_collector_export import EXPORTED_AT, contents

        result = export.export_snapshot(
            snapshot, testbed=estate / "testbed.yaml", output=self.root / "x.export.tar.gz", exported_at=EXPORTED_AT,
        )
        return contents(result.path), result.path

    def test_the_run_s_own_record_holds_the_whole_line_and_the_archive_only_what_the_run_added(self):
        import json

        entry = self.entry_of_a_login_that_needed_both()
        # What finalize writes back: the testbed's options and the run's, in that order.
        self.assertEqual(entry["ssh_options"], f"{self.WRITTEN} {KEX_OPTION}")
        self.assertEqual(entry["access"]["ssh_options_added"], KEX_OPTION)
        estate, snapshot, name = self.estate(ssh_options=entry["ssh_options"], access=entry["access"])
        on_disk = (snapshot / "manifest.json").read_bytes()
        members, archive = self.exported(estate, snapshot)
        for member, data in members.items():
            for private in self.PRIVATE:
                self.assertNotIn(private.encode(), data, f"{private} in {member}")
        sent = json.loads(members[f"{snapshot.name}/manifest.json"])
        self.assertEqual(sent["devices"][name]["ssh_options"], KEX_OPTION)
        self.assertEqual(sent["devices"][name]["access"], entry["access"])
        # Nothing else of the manifest changed on the way out.
        local = json.loads(on_disk)
        local["devices"][name]["ssh_options"] = KEX_OPTION
        self.assertEqual(sent, local)
        # The file on disk is as the run wrote it, and finalize reads the whole line from it.
        self.assertEqual((snapshot / "manifest.json").read_bytes(), on_disk)
        from netstate import testbedgen

        outcomes = testbedgen.learn_outcomes(testbedgen._load_run(snapshot))
        self.assertEqual(outcomes[name].ssh_options, f"{self.WRITTEN} {KEX_OPTION}")
        report = export.verify_archive(archive)
        self.assertTrue(report.ok, report.problems)

    def test_a_manifest_written_before_the_access_record_is_held_to_the_same(self):
        import json

        for recorded, sent_as in (
            (f"{self.WRITTEN} {KEX_OPTION} -o HostKeyAlgorithms=+ssh-rsa", f"{KEX_OPTION} -o HostKeyAlgorithms=+ssh-rsa"),
            (self.WRITTEN, None),
            (f"-oCiphers=+aes128-cbc -o MACs=+hmac-sha1 -l {self.SECRET} -o SendEnv=+{self.SECRET}",
             "-oCiphers=+aes128-cbc -o MACs=+hmac-sha1"),
            # Not an addition to the client's defaults: not what a run writes.
            (f"-o KexAlgorithms=diffie-hellman-group1-sha1 -o Ciphers=+aes128-cbc;{self.SECRET}", None),
        ):
            with self.subTest(recorded=recorded), tempfile.TemporaryDirectory() as folder:
                self.root = Path(folder)
                estate, snapshot, name = self.estate(ssh_options=recorded)
                members, archive = self.exported(estate, snapshot)
                device = json.loads(members[f"{snapshot.name}/manifest.json"])["devices"][name]
                self.assertEqual(device.get("ssh_options"), sent_as)
                self.assertEqual("ssh_options" in device, sent_as is not None)
                for member, data in members.items():
                    self.assertNotIn(self.SECRET.encode(), data, member)
                self.assertTrue(export.verify_archive(archive).ok)

    def test_a_device_that_was_never_logged_in_to_has_no_access_record_and_is_held_to_the_same(self):
        import json

        estate, snapshot, name = self.estate(ssh_options=f"{self.WRITTEN} {KEX_OPTION}", connected=False,
                                             error="the device refused the username or password", commands=[])
        members, _archive = self.exported(estate, snapshot)
        self.assertEqual(json.loads(members[f"{snapshot.name}/manifest.json"])["devices"][name]["ssh_options"],
                         KEX_OPTION)
        for member, data in members.items():
            self.assertNotIn(self.SECRET.encode(), data, member)

    def test_a_manifest_with_nothing_to_keep_back_is_packed_byte_for_byte(self):
        for entry in ({}, {"ssh_options": KEX_OPTION},
                      {"ssh_options": KEX_OPTION, "access": {"ssh_options_added": KEX_OPTION}}):
            with self.subTest(entry=entry), tempfile.TemporaryDirectory() as folder:
                self.root = Path(folder)
                estate, snapshot, _name = self.estate(**entry)
                # Not the collector's own layout: an older writer's bytes are kept as they are.
                path = snapshot / "manifest.json"
                import json

                path.write_text(json.dumps(json.loads(path.read_text())), encoding="utf-8")
                members, _archive = self.exported(estate, snapshot)
                self.assertEqual(members[f"{snapshot.name}/manifest.json"], path.read_bytes())

    def test_a_crawled_switch_s_proxy_command_is_sent_as_the_exported_testbed_holds_one(self):
        import json

        estate, snapshot, _name = self.estate()
        testbed = estate / "testbed.yaml"
        testbed.write_text(
            testbed.read_text(encoding="utf-8").replace(
                "testbed:\n", "testbed:\n  custom:\n    bastion_password: hunter2-of-the-testbed\n", 1),
            encoding="utf-8")
        path = snapshot / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["crawl"] = {"enabled": True, "fence": ["192.0.2.0/24"], "depth": 2, "limit": 50, "refused": [],
                             "visited": [
            {"name": "dev_192_0_2_90", "address": "192.0.2.90", "os": "ios", "via": "pe-1", "depth": 1,
             "connected": True, "custom": {}, "proxy": [
                 {"device": "jump", "command": f" sshpass -p {self.SECRET} ssh -l ops 192.0.2.90"}]},
            {"name": "dev_192_0_2_91", "address": "192.0.2.91", "os": "ios", "via": "pe-1", "depth": 1,
             "connected": True, "custom": {}, "proxy": [
                 {"device": "jump", "command": " ssh -l ops 192.0.2.91 # hunter2-of-the-testbed"}]},
            {"name": "dev_192_0_2_92", "address": "192.0.2.92", "os": "ios", "via": "pe-1", "depth": 1,
             "connected": True, "custom": {}, "proxy": "jump"},
        ]}
        path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        members, archive = self.exported(estate, snapshot)
        for member, data in members.items():
            self.assertNotIn(self.SECRET.encode(), data, member)
            self.assertNotIn(b"hunter2-of-the-testbed", data, member)
        visited = json.loads(members[f"{snapshot.name}/manifest.json"])["crawl"]["visited"]
        self.assertEqual(visited[0]["proxy"][0]["command"],
                         f" sshpass -p {export.REDACTION_MARKER} ssh -l ops 192.0.2.90")
        self.assertEqual(visited[1]["proxy"][0]["command"], f" ssh -l ops 192.0.2.91 # {export.REDACTION_MARKER}")
        self.assertEqual(visited[2], manifest["crawl"]["visited"][2])
        self.assertTrue(export.verify_archive(archive).ok)
        # On disk the record is whole: finalize appends the switch's block from it.
        self.assertIn(self.SECRET, path.read_text())

    def test_a_support_bundle_holds_no_more_of_it_than_an_export_does(self):
        import json
        import tarfile

        from netstate import bundle

        entry = self.entry_of_a_login_that_needed_both()
        _estate, snapshot, name = self.estate(ssh_options=entry["ssh_options"], access=entry["access"])
        (snapshot / "collect.log").write_text("the run's log\n", encoding="utf-8")
        packed = bundle.build_bundle(snapshot, output=self.root / "x.support.tar.gz", error_logs=self.root)
        with tarfile.open(packed.path) as archive:
            members = {info.name: archive.extractfile(info).read() for info in archive if info.isfile()}
        for member, data in members.items():
            for private in self.PRIVATE:
                self.assertNotIn(private.encode(), data, f"{private} in {member}")
        sent = json.loads(members[f"support-{snapshot.name}/manifest.json"])
        self.assertEqual(sent["devices"][name]["ssh_options"], KEX_OPTION)

    def test_the_summary_s_note_names_what_the_run_added_and_nothing_of_the_testbed_s(self):
        from netstate import runreport

        entry = self.entry_of_a_login_that_needed_both()
        note = runreport.device_note(entry)
        self.assertIn(f"logged in only after adding legacy SSH algorithms ({KEX_OPTION})", note)
        for private in self.PRIVATE:
            self.assertNotIn(private, note)

    def test_the_run_s_log_names_what_it_added_and_nothing_of_the_testbed_s(self):
        with self.assertLogs("netstate.collector", level="INFO") as logged:
            self.entry_of_a_login_that_needed_both()
        said = "\n".join(logged.output)
        self.assertIn(f"logged in with {KEX_OPTION}", said)
        for private in self.PRIVATE:
            self.assertNotIn(private, said)


class TheSpawnLineAndTheSshClientsOwnWords(LadderTestCase):
    """unicon writes the program it starts, the device's whole ssh option line included, into every transcript.

    `+++ connection to spawn: ssh 192.0.2.12 <policy> <the testbed's
    ssh_options>, id: 1 +++` is in the session transcript and, through
    unicon's logger, in collect.log, and the ssh client repeats what an option
    names when it fails. Up to d9d77f8 none of that was touched, and a
    support bundle shipped a ProxyCommand's sshpass password, the bastion's
    address and a key's path. What the run itself decided stays readable:
    the program, the address, the port, the host-key policy and the
    algorithm options it added.
    """

    SECRET = "bastion-secret-9"
    WRITTEN = (f"-o ProxyCommand='sshpass -p {SECRET} ssh -W %h:%p ops@bastion.example.net' "
               f"-i /home/ops/.ssh/id_estate")
    PRIVATE = (SECRET, "bastion.example.net", "id_estate", "ProxyCommand", "/home/ops")

    def spawn(self, options: str) -> str:
        return (f"2026-11-06 10:00:00,000: %UNICON-INFO: +++ connection to spawn: ssh {ADDRESS} -p 22 "
                f"{options}, id: 140421369371088 +++\n")

    def test_of_an_ssh_line_only_what_the_run_decided_is_kept(self):
        policy = "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/work/known_hosts -o GlobalKnownHostsFile=/dev/null"
        for command, shown, cut in (
            (f"ssh -l netops {ADDRESS} -p 22 {policy} {self.WRITTEN} {KEX_OPTION}",
             f"ssh -l netops {ADDRESS} -p 22 {policy} {KEX_OPTION}", True),
            (f"ssh {ADDRESS} {policy}", f"ssh {ADDRESS} {policy}", False),
            (f"ssh -l netops {ADDRESS}", f"ssh -l netops {ADDRESS}", False),
            (f"ssh -oCiphers=+aes128-cbc -J ops@bastion.example.net -v {ADDRESS} cat /etc/passwd",
             f"ssh -oCiphers=+aes128-cbc {ADDRESS}", True),
            (f"/usr/bin/ssh -F /home/ops/cfg -o SendEnv={self.SECRET} {ADDRESS}", f"ssh {ADDRESS}", True),
            (f"telnet {ADDRESS} 23", f"telnet {ADDRESS} 23", False),
            # An option that is not an addition to the client's defaults is not one a run writes.
            (f"ssh {ADDRESS} -o KexAlgorithms=diffie-hellman-group1-sha1", f"ssh {ADDRESS}", True),
            # A command the testbed spells out is the testbed's text, whole.
            (f"sshpass -p {self.SECRET} ssh -l ops bastion.example.net", f"sshpass {collector.SPAWN_COMMAND_NOTE}", True),
        ):
            with self.subTest(command=command):
                self.assertEqual(collector.spawn_command_to_show(command), (shown, cut))
        # The Collector's own ssh client is a line the run built: kept as it is.
        relay = legacyssh.relay_command(ADDRESS, 22, "netops", "/work/known_hosts")
        self.assertEqual(collector.spawn_command_to_show(relay), (relay, False))

    def test_a_transcript_and_a_log_record_lose_it_and_reading_again_changes_nothing(self):
        text = self.spawn(f"-o StrictHostKeyChecking=yes {self.WRITTEN} {KEX_OPTION}") + "Password: \n"
        for redact in (collector.redact_transcript, collector.redact_message, collector.without_testbed_options):
            with self.subTest(redact=redact.__name__):
                once = redact(text)
                for private in self.PRIVATE:
                    self.assertNotIn(private, once)
                self.assertIn(f"connection to spawn: ssh {ADDRESS} -p 22 -o StrictHostKeyChecking=yes {KEX_OPTION}, "
                              f"id: 140421369371088 +++{collector.SPAWN_OPTIONS_NOTE}", once)
                self.assertEqual(collector.without_testbed_options(once), once)
        # A hop a jump host's shell echoes: the password of its sshpass goes, the rest is the dialog.
        echoed = f"jump$ sshpass -p '{self.SECRET}' ssh -l ops {ADDRESS}\nPassword: \n"
        self.assertEqual(collector.without_testbed_options(echoed),
                         f"jump$ sshpass -p {collector.REDACTION_MARKER} ssh -l ops {ADDRESS}\nPassword: \n")
        # A spawn line with nothing of the testbed's in it is left as unicon wrote it.
        plain = self.spawn("-o StrictHostKeyChecking=yes")
        self.assertEqual(collector.without_testbed_options(plain), plain)

    def test_what_the_options_name_is_looked_for_in_everything_the_ssh_client_says(self):
        pins = self.root / "known_hosts"
        words = collector.testbed_option_words(f"{hostkeys.policy_options(pins)} {self.WRITTEN} {KEX_OPTION}")
        self.assertEqual(words, {self.SECRET, "ops@bastion.example.net", "bastion.example.net",
                                 "/home/ops/.ssh/id_estate"})
        # Nothing of the run's own: not the pin file's path, not an algorithm.
        self.assertEqual(collector.testbed_option_words(f"{hostkeys.policy_options(pins)} {KEX_OPTION}"), set())
        self.assertEqual(collector.testbed_option_words(""), set())
        device = self.device(connection={"protocol": "ssh", "ip": ADDRESS, "ssh_options": self.WRITTEN})
        self.assertLessEqual(words, collector.testbed_secrets(SimpleNamespace(devices={"R1": device})))

    def whole_run(self) -> tuple[Path, Path]:
        """collect, as the command line runs it, of one device that is refused and one that answers."""
        base = self.root / "snapshots"
        testbed_path = self.root / "testbed.yaml"
        pins = hostkeys.known_hosts_path(testbed_path)
        pins.write_text(f"{ADDRESS} ssh-ed25519 {ED25519_KEY}\n192.0.2.13 ssh-ed25519 {ED25519_KEY}\n")
        options = f"{self.WRITTEN}"
        testbed_path.write_text(
            "testbed:\n  name: lab\n  credentials:\n    default:\n      username: netops\n"
            "      password: \"%ENV{DISCONET_PASSWORD}\"\ndevices:\n"
            + "".join(
                f"  {name}:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n"
                f"        ip: {address}\n        ssh_options: \"{options}\"\n"
                for name, address in (("R1", ADDRESS), ("R2", "192.0.2.13"))
            ), encoding="utf-8")
        said_by_ssh = "Warning: Identity file /home/ops/.ssh/id_estate not accessible: No such file or directory.\n"
        policy = hostkeys.policy_options(pins)
        refused = self.device(
            self.spawn(f"{policy} {options}") + said_by_ssh + KEX_REFUSED,
            self.spawn(f"{policy} {options} {KEX_OPTION}") + said_by_ssh
            + "ssh: Could not resolve hostname bastion.example.net: Name or service not known\n" + LOGIN_REFUSED,
            errors=[CONNECT_FAILED, CONNECT_FAILED],
            connection={"protocol": "ssh", "ip": ADDRESS, "ssh_options": options},
        )
        refused.name = "R1"
        answers = self.device(
            self.spawn(f"{policy} {options}") + KEX_REFUSED, self.spawn(f"{policy} {options} {KEX_OPTION}") + "pe-2#\n",
            errors=[CONNECT_FAILED, None],
            connection={"protocol": "ssh", "ip": "192.0.2.13", "ssh_options": options},
        )
        answers.name = "R2"
        for device in (refused, answers):
            device.default._logfile = str(self.root / f"{device.name}-dialog.log")
        testbed = SimpleNamespace(devices={"R1": refused, "R2": answers})
        genie, genie_testbed = types.ModuleType("genie"), types.ModuleType("genie.testbed")
        genie_testbed.load = lambda path: testbed
        with mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}), \
                mock.patch.object(collector, "record_snapshot"), \
                mock.patch.object(collector, "missing_clients", return_value=[]), \
                mock.patch.object(collector.tempfile, "gettempdir", new=lambda: str(self.root)):
            manifest = collector.run_collect(
                testbed_path, base_dir=base, workers=1, features=[], allow_legacy_ssh=True, allow_telnet=True,
                host_keys=hostkeys.ACCEPT_NEW, tolerate_unprivileged=True,
            )
        self.assertEqual({name: entry["connected"] for name, entry in manifest["devices"].items()},
                         {"R1": False, "R2": True})
        return base / manifest["snapshot_id"], testbed_path

    def test_collect_then_support_bundle_ships_none_of_it(self):
        import tarfile

        from netstate import bundle

        snapshot, _testbed = self.whole_run()
        # The run wrote none of it into its own directory either.
        on_disk = {path: path.read_bytes() for path in snapshot.rglob("*") if path.is_file()}
        self.assertIn(snapshot / "R1" / "connect.log", on_disk)
        self.assertIn(snapshot / "collect.log", on_disk)
        for path, data in on_disk.items():
            if path.name == "manifest.json":
                continue        # keeps the whole option line for finalize; never shipped as it is
            for private in self.PRIVATE:
                self.assertNotIn(private.encode(), data, f"{private} in {path}")
        self.assertIn(b"connection to spawn: ssh 192.0.2.12 -p 22", on_disk[snapshot / "R1" / "connect.log"])
        self.assertIn(KEX_OPTION.encode(), on_disk[snapshot / "R1" / "connect.log"])

        packed = bundle.build_bundle(snapshot, output=self.root / "x.support.tar.gz", error_logs=self.root)
        with tarfile.open(packed.path) as archive:
            members = {info.name: archive.extractfile(info).read() for info in archive if info.isfile()}
        self.assertIn(f"support-{snapshot.name}/R1/connect.log", members)
        self.assertIn(f"support-{snapshot.name}/collect.log", members)
        for member, data in members.items():
            for private in self.PRIVATE:
                self.assertNotIn(private.encode(), data, f"{private} in {member}")

    def test_a_run_an_earlier_release_wrote_is_cut_as_it_is_packed(self):
        import json
        import tarfile

        from netstate import bundle

        snapshot = self.root / "snapshots" / "20261101T100000Z"
        (snapshot / "R1").mkdir(parents=True)
        whole = self.spawn(f"-o StrictHostKeyChecking=yes {self.WRITTEN}") + LOGIN_REFUSED
        (snapshot / "R1" / "connect.log").write_text(whole, encoding="utf-8")
        (snapshot / "collect.log").write_text(whole, encoding="utf-8")
        (snapshot / "manifest.json").write_text(json.dumps({
            "snapshot_id": snapshot.name, "created_at": "2026-11-01T10:00:00+00:00",
            "devices": {"R1": {"name": "R1", "os": "iosxe", "connected": False, "connect_log": "R1/connect.log",
                               "error": "connect failed", "failure_cause": "auth", "commands": []}},
            "summary": {"devices_total": 1, "devices_connected": 0},
        }), encoding="utf-8")
        packed = bundle.build_bundle(snapshot, output=self.root / "old.support.tar.gz", error_logs=self.root)
        with tarfile.open(packed.path) as archive:
            members = {info.name: archive.extractfile(info).read() for info in archive if info.isfile()}
        self.assertIn(f"support-{snapshot.name}/R1/connect.log", members)
        for member, data in members.items():
            for private in (self.SECRET, "bastion.example.net", "id_estate", "ProxyCommand"):
                self.assertNotIn(private.encode(), data, f"{private} in {member}")

    def test_collect_then_export_ships_no_password_and_no_option_text_in_the_manifest(self):
        import json

        from tests.test_collector_export import EXPORTED_AT, contents

        snapshot, testbed_path = self.whole_run()
        # On disk the manifest keeps the whole line: finalize writes it back.
        local = json.loads((snapshot / "manifest.json").read_text())
        self.assertEqual(local["devices"]["R2"]["ssh_options"], f"{self.WRITTEN} {KEX_OPTION}")
        result = export.export_snapshot(snapshot, testbed=testbed_path, output=self.root / "x.export.tar.gz",
                                        exported_at=EXPORTED_AT)
        members = contents(result.path)
        for member, data in members.items():
            self.assertNotIn(self.SECRET.encode(), data, member)
        manifest = members[f"{snapshot.name}/manifest.json"]
        for private in self.PRIVATE:
            self.assertNotIn(private.encode(), manifest, private)
        self.assertEqual(json.loads(manifest)["devices"]["R2"]["ssh_options"], KEX_OPTION)
        # The exported testbed is the one member that keeps the operator's own line, its password replaced.
        self.assertIn(b"bastion.example.net", members[f"{snapshot.name}/testbed.yaml"])
        self.assertTrue(export.verify_archive(result.path).ok)


if __name__ == "__main__":
    unittest.main()
