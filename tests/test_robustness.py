"""0.5, robustness: a run survives fragile devices and does not lock the account.

The Collector is run against old equipment: few VTY lines, slow CPUs, AAA
that locks an account after a handful of refusals. So, on the command line
(the engine's own defaults do none of it, for the product that imports it):

1. one device is logged in to alone first, and logins stop after two
   refusals in a row of one credential;
2. a transient connect failure is tried again at the end of the wave, a
   refused login never;
3. logins are paced, and a jump host is neither flooded nor blocked by one
   dead address behind it;
4. an address where nothing listens is known in seconds;
5. a heavy command has its own timeout, a timed-out session is recovered in
   place before it is replaced, and fresh logins per device are capped;
6. the configuration is collected right after the identification;
7. a session that dropped is reopened by the engine, counted;
8. a failed connect leaves nothing open;
9. a rejected command is not a failure, and a timeout is a timeout;
10. collect.log says what happened without -v.
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from netstate import cli, collector, logincheck, probe, resilience, testbedgen
from netstate.collector import CollectionError, CommandPolicy, SessionCare
from netstate.resilience import (
    FAILURE_NO_ANSWER,
    FAILURE_NOT_ATTEMPTED,
    LoginGovernor,
    LoginsStopped,
    RefusalCount,
    Resilience,
    TimedGate,
)
from tests.test_access_policy import (
    ACCEPTED,
    ADDRESS,
    HAVE_UNICON,
    KEY_CHANGED,
    PORT_CLOSED,
    LadderTestCase,
    SteppingDevice,
    _mock_device_cli,
)
from tests.test_collector_enable import (
    CONNECT_FAILED,
    KEX_REFUSED,
    LOGIN_REFUSED,
    OwnTempDirectoryTestCase,
)

PASSWORD_ASKED = "Password: \n"
KEX_DROPPED = "kex_exchange_identification: Connection closed by remote host\n"
CONNECT_TIMED_OUT = RuntimeError(
    'failed to connect to emo_mce_1\nTimeoutError: timeout occurred: timeout value: 90'
)
TIMED_OUT = "timeout occurred: timeout value: {timeout}"

POLICY = CommandPolicy({"iosxe": {
    "parse": ["show version", "show inventory", "show interfaces"],
    "raw_only": ["show running-config"],
    "features": {"ospf": {"parse": ["show ip ospf neighbor"]}, "bgp": {"parse": ["show ip bgp summary"]}},
    "timeouts": {"show running-config": 600, "show interfaces": 300},
}})
ORDER_BEFORE = ["show version", "show inventory", "show interfaces", "show ip ospf neighbor",
                "show ip bgp summary", "show running-config"]
ORDER_CONFIG_FIRST = ["show version", "show running-config", "show inventory", "show interfaces",
                      "show ip ospf neighbor", "show ip bgp summary"]


class FakeTime:
    """A clock that moves only when something sleeps on it."""

    def __init__(self):
        self.now = 1000.0
        self.sleeps: list[float] = []
        self._lock = threading.Lock()

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        with self._lock:
            self.sleeps.append(seconds)
            self.now += seconds


class FakeSpawn:
    """What in-place recovery needs of a unicon spawn."""

    def __init__(self):
        self.sent: list[str] = []
        self.buffer = "the tail of an answer that timed out"
        self.prompt_returns = True
        self.answer_to_an_empty_line = "\r\npe-1#"

    def send(self, data):
        self.sent.append(data)
        if data == "\r" and self.prompt_returns:
            # The echo of an empty line, and the prompt.
            self.buffer += self.answer_to_an_empty_line

    def read_update_buffer(self):
        return True



class FragileDevice(SteppingDevice):
    """A device whose commands time out and whose session drops, as told."""

    def __init__(self, *args, name="emo_mce_1", **kwargs):
        super().__init__(*args, **kwargs)
        self.name = name
        self.connected = False
        self.timeouts: list[tuple[str, int]] = []
        # command -> how many more times it times out
        self.times_out: dict[str, int] = {}
        # commands after whose answer the session closes (an idle timeout, a
        # cleared line), once each
        self.drops_after: set[str] = set()
        # commands that fail because the session dropped under them, once each
        self.drops_during: set[str] = set()
        self.spawn = FakeSpawn()
        self.default.spawn = self.spawn
        self.default.state_machine = SimpleNamespace(
            current_state="enable", get_state=lambda _name: SimpleNamespace(pattern=r"#\s*$"),
        )
        # When each login started, on whatever clock the test hands in.
        self.clock = None
        self.connected_at: list[float] = []

    def connect(self, **kwargs):
        if self.clock is not None:
            self.connected_at.append(self.clock())
        super().connect(**kwargs)
        self.connected = True

    def destroy(self):
        super().destroy()
        self.connected = False

    def disconnect(self):
        self.connected = False

    def execute(self, command, timeout=None, reply=None, **kwargs):
        if not self.connected:
            # What unicon does by itself on a closed connection: log in again.
            self.sent.append(("<silent reconnect>", None))
            self.connected = True
        self.timeouts.append((command, timeout))
        if command in self.drops_during:
            self.drops_during.discard(command)
            self.connected = False
            self.sent.append((command, reply))
            raise RuntimeError("EOF: the connection was closed by the remote host")
        if self.times_out.get(command, 0) > 0:
            self.times_out[command] -= 1
            self.sent.append((command, reply))
            raise TimeoutError(TIMED_OUT.format(timeout=timeout))
        answer = super().execute(command, timeout=timeout, reply=reply, **kwargs)
        if command in self.drops_after:
            self.drops_after.discard(command)
            self.connected = False
        return answer

    @property
    def logins(self) -> int:
        return self.commands.count("<connect>")

    @property
    def show_commands(self) -> list[str]:
        return [command for command in self.commands if command.startswith("show ")]


class FragileTestCase(LadderTestCase):
    """One device, collected as the command line collects it."""

    def setUp(self):
        super().setUp()
        self.time = FakeTime()
        patcher = mock.patch.object(collector, "probe_outcome", return_value=(probe.OPEN, ""))
        self.probe = patcher.start()
        self.addCleanup(patcher.stop)

    def resilience(self, **overrides) -> Resilience:
        overrides.setdefault("clock", self.time.clock)
        overrides.setdefault("sleep", self.time.sleep)
        overrides.setdefault("jitter", lambda: 0.0)
        return Resilience.collector(**overrides)

    def device(self, *dialogs, errors=(), connection=None, **kwargs):
        connection = dict(connection or {"protocol": "ssh", "ip": ADDRESS})
        kwargs.setdefault("credentials", {
            "default": {"username": "netops", "password": "login-secret"},
            "enable": {"password": "enable-secret"},
        })
        device = FragileDevice(
            dialogs=dialogs, connect_errors=list(errors), connections={"cli": connection}, **kwargs,
        )
        device.default._logfile = str(self.root / "dialog.log")
        return device

    def collect(self, device, policy=POLICY, **kwargs):
        kwargs.setdefault("allow_legacy_ssh", True)
        kwargs.setdefault("allow_telnet", True)
        kwargs.setdefault("tolerate_unprivileged", True)
        kwargs.setdefault("resilience", self.resilience())
        return collector._collect_device(device, policy, self.root, **kwargs)

    @staticmethod
    def by_command(outcome) -> dict:
        return {result.command: result for result in outcome.commands}


# --------------------------------------------------------------------------
# 0. The engine's own defaults
# --------------------------------------------------------------------------


class TheEngineDefaultsAreWhatTheyWere(FragileTestCase):
    """A product that imports `netstate` and passes nothing gets none of this."""

    def test_the_switches_are_all_off(self):
        plain = Resilience()
        self.assertFalse(plain.active)
        self.assertFalse(plain.cares)
        self.assertFalse(plain.canary)
        self.assertEqual(
            (plain.refusal_limit, plain.connect_retries, plain.login_interval, plain.jump_host_sessions,
             plain.login_hold, plain.tcp_probe, plain.relogin_limit), (0, 0, 0.0, 0, 0.0, 0.0, 0),
        )
        self.assertFalse(plain.command_timeouts or plain.recover_in_place or plain.config_first)
        self.assertFalse(plain.reopen_dead_session or plain.classify_rejections)
        self.assertEqual(plain.timeout_growth, 1.0)
        self.assertEqual(plain.command_timeout(120, 600, slowed=True), 120)
        self.assertEqual(plain.retries_for(resilience.TRANSIENT_REFUSED), 0)

    def test_one_device_no_probe_no_care_the_old_order_and_the_old_timeout(self):
        device = self.device("pe-1#\n")
        self.probe.side_effect = AssertionError("the engine probed an address by default")
        with mock.patch.object(collector, "SessionCare", side_effect=AssertionError("care by default")), \
                mock.patch.object(collector, "recover_in_place", side_effect=AssertionError("recovery by default")):
            outcome = collector._collect_device(device, POLICY, self.root, command_timeout=120)

        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(device.show_commands, ORDER_BEFORE)
        # The allowlist's own timeouts are not honoured unless asked for.
        self.assertEqual({timeout for _command, timeout in device.timeouts}, {120})
        self.assertEqual(outcome.attempts, 1)
        entry = outcome.as_dict()
        for key in ("connect_attempts", "earlier_errors", "failure_kind", "relogins"):
            self.assertNotIn(key, entry)

    def test_a_transient_failure_is_one_attempt_and_a_dropped_session_is_left_to_unicon(self):
        refused = self.device(PORT_CLOSED, errors=[CONNECT_FAILED])
        outcome = collector._collect_device(refused, POLICY, self.root)
        self.assertFalse(outcome.connected)
        self.assertEqual(refused.logins, 1)
        self.assertIsNone(outcome.failure_kind)

        dropped = self.device("pe-1#\n")
        dropped.drops_after = {"show version"}
        outcome = collector._collect_device(dropped, POLICY, self.root)
        self.assertEqual(dropped.logins, 1)
        self.assertIn("<silent reconnect>", dropped.commands)
        self.assertEqual(outcome.relogins, 0)

    def test_the_old_classification_stands(self):
        ambiguous = RuntimeError("sub_command failure: % Ambiguous command:  \"show ip o\"")
        self.assertEqual(collector.describe_failure(ambiguous, 120)[0], "failed")
        buffered = TimeoutError("timeout occurred: timeout value: 120 buffer: ... % Invalid command at ...")
        self.assertEqual(collector.describe_failure(buffered, 120)[0], "unsupported")
        self.assertNotIn("ambiguous command", collector.UNSUPPORTED_MARKERS)


# --------------------------------------------------------------------------
# 1 to 4. The run: canary, breaker, further attempts, pacing, the probe
# --------------------------------------------------------------------------


class RobustRunTestCase(OwnTempDirectoryTestCase):
    """A whole `run_collect` over fake devices, with the real `_collect_device`."""

    CREDENTIALS = {"default": {"username": "netops", "password": "login-secret"}}

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.base = self.dir / "snapshots"
        self.testbed_path = self.dir / "testbed.yaml"
        self.testbed_path.write_text("devices: {}\n", encoding="utf-8")
        self.commands_file = self.dir / "commands.yaml"
        self.commands_file.write_text(
            "iosxe:\n  parse:\n    - show version\n  raw_only:\n    - show running-config\n", encoding="utf-8",
        )
        self.time = FakeTime()
        self.devices: dict[str, FragileDevice] = {}
        self.testbed = SimpleNamespace(devices=self.devices)
        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = lambda path: self.testbed
        patches = [
            mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}),
            mock.patch.object(collector, "record_snapshot"),
            mock.patch.object(collector, "missing_clients", return_value=[]),
            mock.patch.object(collector, "client_algorithms", return_value=None),
            mock.patch.object(collector, "port_answers", return_value=False),
            mock.patch.object(collector, "probe_address", return_value=(True, "SSH-2.0-Cisco-1.25")),
            mock.patch.object(collector, "relay_connection", return_value="no relay in this test"),
            mock.patch.object(collector.hostkeys, "apply", return_value=[]),
        ]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(collector, "probe_outcome", return_value=(probe.OPEN, ""))
        self.probe = patcher.start()
        self.addCleanup(patcher.stop)

    def add(self, name, *dialogs, errors=(), credentials=None, connection=None) -> FragileDevice:
        connection = dict(connection or {"protocol": "ssh", "ip": f"192.0.2.{len(self.devices) + 10}"})
        device = FragileDevice(
            name=name, dialogs=dialogs, connect_errors=list(errors), connections={"cli": connection},
            credentials=dict(credentials or self.CREDENTIALS),
        )
        device.default._logfile = str(self.dir / f"{name}.dialog.log")
        device.clock = self.time.clock
        self.devices[name] = device
        return device

    def answering(self, name, **kwargs) -> FragileDevice:
        return self.add(name, f"{name}#\n", **kwargs)

    def refusing(self, name, **kwargs) -> FragileDevice:
        return self.add(name, PASSWORD_ASKED + LOGIN_REFUSED, errors=[CONNECT_FAILED] * 5, **kwargs)

    def resilience(self, **overrides) -> Resilience:
        overrides.setdefault("clock", self.time.clock)
        overrides.setdefault("sleep", self.time.sleep)
        overrides.setdefault("jitter", lambda: 0.0)
        return Resilience.collector(**overrides)

    def run_collect(self, plain=False, **kwargs):
        kwargs.setdefault("workers", 5)
        if not plain:
            kwargs.setdefault("resilience", self.resilience())
            kwargs.setdefault("allow_legacy_ssh", True)
            kwargs.setdefault("allow_telnet", True)
        return collector.run_collect(
            self.testbed_path, base_dir=self.base, commands_file=self.commands_file, **kwargs,
        )

    def touched(self) -> list[str]:
        return [name for name, device in self.devices.items() if device.logins]


class AWrongPasswordIsNotSentToEveryDevice(RobustRunTestCase):
    def test_the_canary_alone_meets_a_wrong_password(self):
        for number in range(1, 7):
            self.refusing(f"R{number}")
        with self.assertLogs("netstate", level="ERROR") as logged:
            manifest = self.run_collect()

        self.assertEqual(self.touched(), ["R1"])
        self.assertEqual(self.devices["R1"].logins, 1)
        # One line says why, and that nothing else was touched.
        [line] = manifest["logins_stopped"]
        self.assertIn("R1", line)
        self.assertIn("refused the login", line)
        self.assertIn("No further login was attempted", line)
        self.assertEqual(sum("logins stopped" in record.getMessage() for record in logged.records), 1)
        self.assertFalse(manifest["devices"]["R1"].get("failure_kind"))
        for name in ("R2", "R3", "R4", "R5", "R6"):
            entry = manifest["devices"][name]
            self.assertFalse(entry["connected"])
            self.assertEqual(entry["failure_kind"], FAILURE_NOT_ATTEMPTED)
            self.assertIn("not attempted", entry["error"])
        # The password itself is in no message.
        self.assertNotIn("login-secret", json.dumps(manifest))

    def test_the_others_wait_for_the_canarys_login_not_for_its_collection(self):
        canary = self.answering("R1")
        other = self.answering("R2")
        other_logged_in = threading.Event()
        real_connect = other.connect

        def connect(**kwargs):
            real_connect(**kwargs)
            other_logged_in.set()

        other.connect = connect
        real_execute = canary.execute
        waited = []

        def slow_collection(command, **kwargs):
            # The canary's own commands go on only once another device is in.
            waited.append(other_logged_in.wait(10))
            return real_execute(command, **kwargs)

        canary.execute = slow_collection
        manifest = self.run_collect(workers=2)
        self.assertTrue(waited and all(waited), "the pool waited for the canary's whole collection")
        self.assertGreater(other.connected_at[0], canary.connected_at[0])
        self.assertTrue(manifest["devices"]["R1"]["connected"] and manifest["devices"]["R2"]["connected"])

    def test_a_password_that_stops_working_mid_run_meets_two_devices_at_most(self):
        self.answering("R1")
        for number in range(2, 9):
            self.refusing(f"R{number}")
        manifest = self.run_collect(workers=5)

        refused = [name for name in self.touched() if name != "R1"]
        self.assertEqual(len(refused), 2, refused)
        self.assertTrue(manifest["devices"]["R1"]["connected"])
        [line] = manifest["logins_stopped"]
        self.assertIn("2 devices in a row", line)
        for name in refused:
            self.assertIn(name, line)
        not_attempted = [n for n, e in manifest["devices"].items() if e.get("failure_kind") == FAILURE_NOT_ATTEMPTED]
        self.assertEqual(len(not_attempted), 5)

    def test_a_refusal_followed_by_a_login_that_works_starts_the_count_again(self):
        self.answering("R1")
        self.refusing("R2")
        self.answering("R3")
        self.refusing("R4")
        self.answering("R5")
        manifest = self.run_collect(workers=1)

        self.assertEqual(self.touched(), ["R1", "R2", "R3", "R4", "R5"])
        self.assertNotIn("logins_stopped", manifest)
        self.assertEqual(
            [manifest["devices"][name]["connected"] for name in ("R1", "R2", "R3", "R4", "R5")],
            [True, False, True, False, True],
        )

    def test_each_credential_is_counted_on_its_own(self):
        other = {"default": {"username": "legacy-admin", "password": "another-secret"}}
        self.refusing("A1")
        self.refusing("A2")
        self.answering("B1", credentials=other)
        self.answering("B2", credentials=other)
        manifest = self.run_collect(workers=1)

        # The first set stopped at its canary; the second was never held to it.
        self.assertEqual(self.touched(), ["A1", "B1", "B2"])
        self.assertTrue(manifest["devices"]["B1"]["connected"])
        self.assertTrue(manifest["devices"]["B2"]["connected"])
        self.assertEqual(manifest["devices"]["A2"]["failure_kind"], FAILURE_NOT_ATTEMPTED)
        self.assertEqual(len(manifest["logins_stopped"]), 1)

    def test_two_sets_that_name_the_same_account_are_one_account(self):
        first = collector.credential_key(self.refusing("A1"), "1")
        second = collector.credential_key(self.refusing("A2"), "2")
        self.assertEqual(first, second)
        self.assertNotIn("login-secret", first)

    def test_a_canary_that_never_reached_its_credential_proves_nothing(self):
        self.add("R1", PORT_CLOSED, errors=[CONNECT_FAILED] * 5)
        self.refusing("R2")
        self.refusing("R3")
        manifest = self.run_collect(resilience=self.resilience(connect_retries=0))

        # R1 was refused at TCP, so R2 was the device that tried the password.
        self.assertEqual(self.touched(), ["R1", "R2"])
        self.assertIn("R2", manifest["logins_stopped"][0])
        self.assertEqual(manifest["devices"]["R3"]["failure_kind"], FAILURE_NOT_ATTEMPTED)

    def test_finalize_leaves_a_device_that_was_not_attempted_alone(self):
        snapshot = SimpleNamespace(
            devices={
                "R1": {"name": "R1", "os": "iosxe", "connected": False, "error": "connect failed: refused"},
                "R2": {"name": "R2", "os": "iosxe", "connected": False, "error": collector.NOT_ATTEMPTED_ERROR,
                       "failure_kind": FAILURE_NOT_ATTEMPTED},
            },
            produced_data=lambda name: False, root=None,
        )
        outcomes = testbedgen.learn_outcomes(snapshot)
        self.assertIn("R1", outcomes)
        self.assertNotIn("R2", outcomes)

    def test_the_login_check_counts_with_the_same_code(self):
        self.assertIs(logincheck.password_refused, resilience.password_refused)
        self.assertIs(logincheck.MAX_PASSWORD_REFUSALS, resilience.MAX_PASSWORD_REFUSALS)
        self.assertEqual(Resilience.collector().refusal_limit, resilience.MAX_PASSWORD_REFUSALS)


class ATransientFailureIsTriedAgainAndARefusalIsNot(RobustRunTestCase):
    def test_a_refused_connection_is_tried_again_after_the_others_and_succeeds(self):
        self.answering("R1")
        busy = self.add("R2", PORT_CLOSED, "R2#\n", errors=[CONNECT_FAILED, None])
        self.answering("R3")
        with self.assertLogs("netstate", level="WARNING") as logged:
            manifest = self.run_collect(workers=1)

        entry = manifest["devices"]["R2"]
        self.assertTrue(entry["connected"])
        self.assertEqual(entry["connect_attempts"], 2)
        self.assertEqual(len(entry["earlier_errors"]), 1)
        self.assertIn("connect failed", entry["earlier_errors"][0])
        self.assertEqual(busy.logins, 2)
        # After the rest of the wave, not in its place in it, and after a wait
        # nobody slept through for real.
        self.assertGreater(busy.connected_at[1], self.devices["R3"].connected_at[0])
        self.assertIn(10.0, self.time.sleeps)
        self.assertTrue(any("trying again in 10s" in record.getMessage() for record in logged.records))
        self.assertNotIn("connect_attempts", manifest["devices"]["R1"])
        self.assertEqual(manifest["summary"]["devices_connected"], 3)

    def test_whoever_watches_the_run_is_told_of_the_canary_the_wait_and_each_attempt(self):
        """0.5 operator experience: `notify` carries what the terminal prints, over the real login path."""
        from netstate import runreport

        self.answering("R1")
        self.add("R2", PORT_CLOSED, "R2#\n", errors=[CONNECT_FAILED, None])
        self.answering("R3")
        events: list[tuple[str, dict]] = []
        said: list[str] = []
        progress = runreport.Progress(said.append)

        def notify(event, data):
            events.append((event, data))
            progress(event, data)

        manifest = self.run_collect(workers=1, notify=notify)
        self.assertEqual(manifest["summary"]["devices_connected"], 3)
        kinds = [event for event, _data in events]
        self.assertEqual(kinds[0], "started")
        self.assertEqual(kinds.count("canary"), 1)
        self.assertEqual(events[kinds.index("canary")][1]["name"], "R1")
        [wait] = [data for event, data in events if event == "retry-wait"]
        self.assertEqual((wait["names"], wait["seconds"]), (["R2"], 10.0))
        # R2 is reported once per attempt, and the wait is said between the two.
        attempts = [data["result"] for event, data in events if event == "device" and data["result"].name == "R2"]
        self.assertEqual([result.connected for result in attempts], [False, True])
        self.assertTrue(any(line.startswith("Logging in to R1 alone first") for line in said), said)
        failed = next(line for line in said if "R2 FAILED" in line)
        self.assertIn("(will be tried again at the end)", failed)
        waiting = next(index for index, line in enumerate(said) if line.startswith("Waiting 10 s, then trying 1 device(s) again"))
        self.assertTrue(said[waiting + 1].startswith("[again] R2 ok"), said)
        self.assertEqual(sum(line.startswith("[3/3]") for line in said), 1)

    def test_the_manifest_records_why_each_device_was_not_logged_in_to(self):
        """0.5: `failure_cause`, written by the run that told the causes apart, over the real login path."""
        self.answering("R1")
        self.refusing("R2")
        self.add("R3", PORT_CLOSED, PORT_CLOSED, PORT_CLOSED, errors=[CONNECT_FAILED] * 5)
        self.add("R4", "", errors=[TimeoutError("timeout occurred: no prompt")] * 5)
        self.answering("R5")
        manifest = self.run_collect(workers=1)
        causes = {name: entry.get("failure_cause") for name, entry in manifest["devices"].items()}
        self.assertEqual(causes["R1"], None)
        self.assertEqual(causes["R2"], collector.CAUSE_AUTH)
        self.assertEqual(causes["R3"], collector.CAUSE_BUSY)
        self.assertEqual(causes["R4"], collector.CAUSE_TIMEOUT)
        self.assertTrue(manifest["devices"]["R5"]["connected"])
        # `failure_kind` is what it was: set for the two cases it always named, and no other.
        self.assertEqual({name for name, entry in manifest["devices"].items() if entry.get("failure_kind")}, set())

    def test_a_device_never_tried_and_one_nothing_listens_at_record_their_cause_too(self):
        for number in range(1, 4):
            self.refusing(f"R{number}")
        manifest = self.run_collect()
        self.assertEqual(manifest["devices"]["R1"]["failure_cause"], collector.CAUSE_AUTH)
        self.assertEqual(manifest["devices"]["R2"]["failure_cause"], collector.CAUSE_NOT_ATTEMPTED)
        self.assertEqual(manifest["devices"]["R2"]["failure_kind"], FAILURE_NOT_ATTEMPTED)
        self.devices.clear()
        self.answering("R8")
        self.answering("R9")
        self.probe.side_effect = lambda *args, **kwargs: (probe.REFUSED, "")
        manifest = self.run_collect(resilience=self.resilience(connect_retries=0))
        self.assertEqual({entry.get("failure_cause") for entry in manifest["devices"].values()},
                         {collector.CAUSE_NO_ANSWER})

    def test_logins_stopped_reaches_whoever_watches(self):
        for number in range(1, 4):
            self.refusing(f"R{number}")
        events: list[tuple[str, dict]] = []
        manifest = self.run_collect(notify=lambda event, data: events.append((event, data)))
        [stopped] = [data["line"] for event, data in events if event == "logins-stopped"]
        self.assertEqual([stopped], manifest["logins_stopped"])

    def test_the_waits_grow_and_the_attempts_stop_at_two_more(self):
        self.answering("R1")
        busy = self.add("R2", PORT_CLOSED, PORT_CLOSED, PORT_CLOSED, errors=[CONNECT_FAILED] * 5)
        manifest = self.run_collect(workers=1)

        self.assertEqual(busy.logins, 3)
        self.assertEqual(manifest["devices"]["R2"]["connect_attempts"], 3)
        self.assertEqual(len(manifest["devices"]["R2"]["earlier_errors"]), 2)
        waits = [seconds for seconds in self.time.sleeps if seconds >= 10]
        self.assertEqual(waits, [10.0, 30.0])

    def test_jitter_stretches_a_wait_and_never_shortens_it(self):
        steady = Resilience.collector(jitter=lambda: 0.0)
        jittery = Resilience.collector(jitter=lambda: 1.0)
        self.assertEqual([steady.retry_wait(n) for n in (1, 2)], [10.0, 30.0])
        self.assertEqual([jittery.retry_wait(n) for n in (1, 2)], [12.5, 37.5])

    def test_a_dropped_key_exchange_is_tried_again(self):
        self.answering("R1")
        dropped = self.add("R2", KEX_DROPPED, "R2#\n", errors=[CONNECT_FAILED, None])
        manifest = self.run_collect(workers=1)
        self.assertTrue(manifest["devices"]["R2"]["connected"])
        self.assertEqual(dropped.logins, 2)

    def test_a_login_that_timed_out_gets_one_more_attempt_only(self):
        self.answering("R1")
        silent = self.add("R2", errors=[CONNECT_TIMED_OUT] * 5)
        manifest = self.run_collect(workers=1, allow_telnet=False)
        self.assertEqual(silent.logins, 2)
        self.assertEqual(manifest["devices"]["R2"]["connect_attempts"], 2)

    def test_a_refused_login_is_never_made_again(self):
        self.answering("R1")
        refusing = self.refusing("R2")
        manifest = self.run_collect(workers=1)
        self.assertEqual(refusing.logins, 1)
        self.assertNotIn("connect_attempts", manifest["devices"]["R2"])

    def test_a_timeout_after_a_password_was_asked_for_is_not_tried_again(self):
        self.answering("R1")
        slow = self.add("R2", PASSWORD_ASKED, errors=[CONNECT_TIMED_OUT] * 5)
        self.run_collect(workers=1)
        self.assertEqual(slow.logins, 1)

    def test_devices_that_take_the_password_and_never_answer_stop_nothing(self):
        # A slow device or an AAA server that cannot be reached is not a
        # wrong password: no verdict, for the canary or for the count.
        for number in range(1, 6):
            self.add(f"R{number}", "Username: \n" + PASSWORD_ASKED, errors=[CONNECT_TIMED_OUT] * 5)
        self.answering("R6")
        manifest = self.run_collect(workers=2)
        self.assertNotIn("logins_stopped", manifest)
        self.assertEqual(self.touched(), ["R1", "R2", "R3", "R4", "R5", "R6"])
        self.assertTrue(manifest["devices"]["R6"]["connected"])
        # And none of them is tried again: a password was asked for.
        self.assertTrue(all(self.devices[f"R{n}"].logins == 1 for n in range(1, 6)))

    def test_a_password_answered_by_a_closed_connection_is_a_refusal(self):
        closings = (
            f"Connection closed by {ADDRESS} port 22\n",
            f"Received disconnect from {ADDRESS} port 22:2: Too many authentication failures\n",
            "Connection closed by foreign host.\n",
            f"Connection to {ADDRESS} closed by remote host.\n",
        )
        for closing in closings:
            with self.subTest(closing=closing):
                self.devices.clear()
                for number in range(1, 5):
                    self.add(f"R{number}", PASSWORD_ASKED + closing, errors=[CONNECT_FAILED] * 5)
                manifest = self.run_collect(workers=2)
                self.assertEqual(self.touched(), ["R1"])
                self.assertIn("closed after the password was sent", manifest["logins_stopped"][0])
        self.assertTrue(collector.closed_after_password(PASSWORD_ASKED + closings[0]))
        # Closed before any password prompt is the transient kind, not this one.
        self.assertFalse(collector.closed_after_password(closings[0] + PASSWORD_ASKED))
        self.assertFalse(collector.closed_after_password("Username: \n" + closings[0]))
        self.assertFalse(collector.closed_after_password(PASSWORD_ASKED))

    def test_a_banner_that_quotes_a_refusal_is_not_one(self):
        banner = "Unauthorised access: authentication failed attempts are logged. Login incorrect is reported.\n"
        for number in range(1, 5):
            self.add(f"R{number}", banner, errors=[CONNECT_TIMED_OUT] * 5)
        manifest = self.run_collect(workers=1, allow_telnet=False)
        self.assertNotIn("logins_stopped", manifest)
        self.assertEqual(self.touched(), ["R1", "R2", "R3", "R4"])

    def test_a_banner_exchange_that_timed_out_is_tried_again(self):
        said = "Connection timed out during banner exchange\n"
        self.assertEqual(
            collector.transient_connect_failure(CONNECT_FAILED, said, False), resilience.TRANSIENT_TIMEOUT)

    def test_a_changed_host_key_is_never_tried_again(self):
        self.answering("R1")
        changed = self.add("R2", KEY_CHANGED, errors=[CONNECT_FAILED] * 5)
        self.run_collect(workers=1)
        self.assertEqual(changed.logins, 1)

    def test_no_shared_algorithm_is_not_transient(self):
        self.assertIsNone(collector.transient_connect_failure(CONNECT_FAILED, KEX_REFUSED, False))
        self.assertIsNone(collector.transient_connect_failure(CONNECT_FAILED, PORT_CLOSED, True))
        self.assertEqual(
            collector.transient_connect_failure(CONNECT_FAILED, PORT_CLOSED, False), resilience.TRANSIENT_REFUSED,
        )
        self.assertEqual(
            collector.transient_connect_failure(CONNECT_FAILED, KEX_DROPPED, False), resilience.TRANSIENT_CLOSED,
        )
        self.assertEqual(
            collector.transient_connect_failure(
                CONNECT_FAILED, "Connection closed by foreign host.\n", False), resilience.TRANSIENT_CLOSED,
        )
        # Behind a jump host its own password prompt is in every dialog: the
        # device that then refused the connection is still tried again, and a
        # login that ended at the jump host's prompt is not.
        through = (
            "2026-11-06 10:00:00,000: %UNICON-INFO: +++ connection to spawn: ssh bastion +++\n"
            "2026-11-06 10:00:00,100: %UNICON-INFO: connection to bastion\n"
            "netops@bastion's password: \nnetops@bastion:~$ \n"
            "2026-11-06 10:00:01,000: %UNICON-INFO: connection to R2\n" + PORT_CLOSED
        )
        self.assertEqual(
            collector.transient_connect_failure(CONNECT_FAILED, through, False, hops=1),
            resilience.TRANSIENT_REFUSED,
        )
        at_the_bastion = (
            "2026-11-06 10:00:00,000: %UNICON-INFO: +++ connection to spawn: ssh bastion +++\n"
            "2026-11-06 10:00:00,100: %UNICON-INFO: connection to bastion\n"
            "netops@bastion's password: \n"
        )
        self.assertIsNone(collector.transient_connect_failure(CONNECT_TIMED_OUT, at_the_bastion, False, hops=1))
        # A device's banner that quotes the words is not the client's line.
        banner = "  * Unauthorised use: connection refused and reported *\n"
        self.assertIsNone(collector.transient_connect_failure(CONNECT_FAILED, banner, False))

    def test_an_os_mismatch_is_not_tried_again(self):
        self.answering("R1")
        # The prompt proves IOS-XR under a testbed that says iosxe.
        other = self.add("R2", ACCEPTED + "RP/0/RP0/CPU0:R2#\n", "RP/0/RP0/CPU0:R2#\n")
        other.connect_errors = []
        self.run_collect(workers=1)
        self.assertLessEqual(other.logins, 2)  # the login and the one reconnect as the proven OS
        self.assertEqual(self.time.sleeps.count(10.0), 0)

    def test_without_the_parameter_there_is_one_attempt(self):
        self.answering("R1")
        busy = self.add("R2", PORT_CLOSED, "R2#\n", errors=[CONNECT_FAILED, None])
        with mock.patch.object(collector, "LoginGovernor", side_effect=AssertionError("a governor by default")):
            manifest = self.run_collect(plain=True, workers=1)
        self.assertEqual(busy.logins, 1)
        self.assertFalse(manifest["devices"]["R2"]["connected"])
        self.assertEqual(self.time.sleeps, [])
        self.probe.assert_not_called()
        self.assertNotIn("resilience", manifest["connection_policy"])
        self.assertNotIn("logins_stopped", manifest)

    def test_the_manifest_records_what_the_run_was_asked_to_do(self):
        self.answering("R1")
        manifest = self.run_collect(workers=1)
        recorded = manifest["connection_policy"]["resilience"]
        self.assertEqual(recorded["connect_retries"], 2)
        self.assertEqual(recorded["refusal_limit"], 2)
        self.assertTrue(recorded["canary"])
        json.dumps(manifest)  # nothing in it that a manifest cannot hold


class LoginsArePaced(RobustRunTestCase):
    def test_no_two_logins_start_within_the_interval(self):
        for number in range(1, 7):
            self.answering(f"R{number}")
        # One worker, so the fake clock is moved by one sleeper at a time.
        self.run_collect(workers=1, resilience=self.resilience(login_interval=1.0))

        starts = sorted(moment for device in self.devices.values() for moment in device.connected_at)
        self.assertEqual(len(starts), 6)
        gaps = [later - earlier for earlier, later in zip(starts, starts[1:], strict=False)]
        self.assertTrue(all(gap >= 1.0 for gap in gaps), gaps)

    def test_no_interval_no_waiting(self):
        for number in range(1, 5):
            self.answering(f"R{number}")
        self.run_collect(workers=2, resilience=self.resilience(login_interval=0.0))
        self.assertEqual(self.time.sleeps, [])

    def test_the_governor_reserves_each_start_in_turn(self):
        governor = LoginGovernor(self.resilience(login_interval=2.0))
        for _ in range(3):
            governor.pace()
        self.assertEqual(self.time.sleeps, [2.0, 2.0])
        # Time that passed by itself is not waited for again.
        self.time.now += 10
        governor.pace()
        self.assertEqual(self.time.sleeps, [2.0, 2.0])


class AJumpHostIsNeitherFloodedNorBlocked(unittest.TestCase):
    def setUp(self):
        self.time = FakeTime()

    def test_a_login_past_its_hold_no_longer_holds_the_next_one_back(self):
        gate = TimedGate(hold=20.0, clock=self.time.clock)
        dead = gate.enter()  # a dead address: its connect will take the whole timeout
        self.time.now += 21
        entered = threading.Event()

        def next_login():
            token = gate.enter()
            entered.set()
            gate.leave(token)

        worker = threading.Thread(target=next_login, daemon=True)
        worker.start()
        self.assertTrue(entered.wait(5), "the next login waited for a dead address past the hold")
        worker.join(5)
        gate.leave(dead)  # the late leave of the first changes nothing

    def test_inside_the_hold_logins_are_still_taken_one_at_a_time(self):
        gate = TimedGate(hold=20.0, clock=self.time.clock)
        first = gate.enter()
        entered = threading.Event()
        worker = threading.Thread(target=lambda: (gate.leave(gate.enter()), entered.set()), daemon=True)
        worker.start()
        self.assertFalse(entered.wait(0.2))
        gate.leave(first)
        self.assertTrue(entered.wait(5))
        worker.join(5)

    def test_with_no_hold_the_gate_is_the_lock_it_was(self):
        gate = TimedGate(hold=0.0, clock=self.time.clock)
        first = gate.enter()
        self.time.now += 3600
        entered = threading.Event()
        worker = threading.Thread(target=lambda: (gate.leave(gate.enter()), entered.set()), daemon=True)
        worker.start()
        self.assertFalse(entered.wait(0.2))
        gate.leave(first)
        self.assertTrue(entered.wait(5))
        worker.join(5)

    def test_logins_through_one_jump_host_share_a_gate_and_others_do_not(self):
        governor = LoginGovernor(Resilience.collector(clock=self.time.clock, sleep=self.time.sleep))
        behind = governor.gates_for("account", ("bastion",))
        again = governor.gates_for("account", ("bastion",))
        direct = governor.gates_for("account", ())
        other = governor.gates_for("account", ("other-bastion",))
        self.assertIs(behind[0], again[0])
        self.assertIsNot(behind[0], other[0])
        # A direct login waits at no jump host's gate.
        self.assertEqual(direct, [])

    def governor(self, **overrides):
        overrides.setdefault("login_interval", 0)
        return LoginGovernor(Resilience.collector(clock=self.time.clock, sleep=self.time.sleep, **overrides))

    def test_however_slowly_devices_refuse_no_more_than_the_limit_are_at_the_prompt(self):
        governor = self.governor()
        governor.accepted("account")
        release = threading.Event()
        sent: list[str] = []
        lock = threading.Lock()

        def login(name):
            try:
                with governor.gate("account", (), name) as gate:
                    gate.watch(lambda: True)  # it has reached the password prompt
                    with lock:
                        sent.append(name)
                    release.wait(5)  # a device that takes its time to refuse
                    gate.verdict(True)
            except LoginsStopped:
                pass

        workers = [threading.Thread(target=login, args=(f"R{n}",), daemon=True) for n in range(8)]
        for worker in workers:
            worker.start()
        time.sleep(0.3)
        # Time passing lets nobody else in while those two await their verdict.
        self.time.now += 3600
        time.sleep(0.8)
        self.assertEqual(len(sent), 2, sent)
        release.set()
        for worker in workers:
            worker.join(5)
        self.assertEqual(len(sent), 2, sent)
        self.assertIsNotNone(governor.stopped("account"))

    def test_an_address_that_says_nothing_holds_a_place_for_the_hold_only(self):
        governor = self.governor()
        silent = [governor.gate("account", (), f"dead{n}") for n in range(2)]
        for gate in silent:
            gate.__enter__()
            gate.watch(lambda: False, lambda: False)  # no prompt, no word, no banner
        entered = threading.Event()
        third = governor.gate("account", (), "R3")
        worker = threading.Thread(target=lambda: (third.__enter__(), entered.set()), daemon=True)
        worker.start()
        self.assertFalse(entered.wait(0.7), "a third login started beside two that may yet be refused")
        self.time.now += 21  # past the hold: the pool is not stalled for the connect timeout
        self.assertTrue(entered.wait(5))
        worker.join(5)
        for gate in (*silent, third):
            gate.__exit__(None, None, None)

    def test_a_login_whose_server_answered_holds_its_place_until_it_ends(self):
        # 0.5.1: past the hold a login whose far side has shown it is there
        # (its SSH banner) still holds its place: a server that asks for the
        # password after the hold (UseDNS, GSSAPI) would otherwise meet a
        # third login with a credential that may have stopped working.
        governor = self.governor()
        slow = [governor.gate("account", (), f"slow{n}") for n in range(2)]
        for gate in slow:
            gate.note_life()
            gate.__enter__()
            gate.watch(lambda: False, lambda: False)
        entered = threading.Event()
        third = governor.gate("account", (), "R3")
        worker = threading.Thread(target=lambda: (third.__enter__(), entered.set()), daemon=True)
        worker.start()
        self.time.now += 21
        self.assertFalse(entered.wait(0.7), "the hold gave a place up")
        slow[0].__exit__(None, None, None)
        self.assertTrue(entered.wait(5))
        worker.join(5)
        for gate in (slow[1], third):
            gate.__exit__(None, None, None)

    def test_after_one_refusal_logins_with_that_credential_go_one_at_a_time(self):
        governor = self.governor()
        with governor.gate("account", (), "R1") as gate:
            gate.verdict(True)
        inside = threading.Event()
        release = threading.Event()

        def login():
            with governor.gate("account", (), "R2") as gate:
                inside.set()
                release.wait(5)
                gate.verdict(False)

        first = threading.Thread(target=login, daemon=True)
        first.start()
        self.assertTrue(inside.wait(5))
        second_in = threading.Event()
        second = threading.Thread(
            target=lambda: (governor.gate("account", (), "R3").__enter__(), second_in.set()), daemon=True)
        second.start()
        self.assertFalse(second_in.wait(0.7))
        release.set()
        self.assertTrue(second_in.wait(5))
        first.join(5)
        second.join(5)

    def test_a_refusal_at_a_jump_host_is_that_hops_account(self):
        governor = self.governor()
        for name, credential in (("A1", "set-a"), ("B1", "set-b")):
            with governor.gate(credential, ("bastion", "inner"), name) as gate:
                gate.verdict(True, " on the way, at the jump host bastion", "bastion")
        # Two refusals of that hop's login, whichever device's set was on its way,
        # and whichever chain of hops it is part of.
        self.assertIn("the jump host bastion", governor.blocked("set-c", ("bastion",)))
        self.assertIsNotNone(governor.blocked("set-c", ("bastion", "other")))
        self.assertIsNone(governor.blocked("set-c", ("inner",)))
        # A device reached directly with the same credential is not held to it.
        self.assertIsNone(governor.blocked("set-a", ()))
        with self.assertRaises(LoginsStopped):
            with governor.gate("set-c", ("bastion",), "C1"):
                self.fail("a login started through a jump host that refuses the account")

    def test_a_device_logged_in_to_alone_stops_a_jump_host_at_its_first_refusal(self):
        said = []
        governor = LoginGovernor(Resilience.collector(login_interval=0), announce=said.append)
        with governor.gate("set-a", ("bastion",), "A1", alone=True) as gate:
            gate.verdict(True, " on the way, at the jump host bastion", "bastion")
        self.assertIsNotNone(governor.blocked("set-b", ("bastion",)))
        self.assertEqual(len(said), 1)
        self.assertIn("A1", said[0])

    def test_one_username_tried_with_three_passwords_is_one_account(self):
        said = []
        governor = LoginGovernor(Resilience.collector(login_interval=0), announce=said.append)
        with governor.gate("netops+pw1", (), "A1", account="user:netops") as gate:
            gate.verdict(True)
        self.assertIsNone(governor.blocked("netops+pw2", (), "user:netops"))
        with governor.gate("netops+pw2", (), "B1", account="user:netops") as gate:
            gate.verdict(True)
        # Two refusals of the username, one per password set: the third set is not tried.
        self.assertIsNotNone(governor.blocked("netops+pw3", (), "user:netops"))
        self.assertIsNone(governor.blocked("other+pw", (), "user:other"))
        self.assertEqual(len(said), 1)

    def test_an_interrupt_stops_every_login_that_has_not_started(self):
        governor = self.governor()
        held = governor.gate("account", ("bastion",), "R1")
        held.__enter__()
        outcome = []

        def waiting():
            try:
                with governor.gate("account", ("bastion",), "R2"):
                    outcome.append("started")
            except LoginsStopped as stopped:
                outcome.append(type(stopped).__name__)

        worker = threading.Thread(target=waiting, daemon=True)
        worker.start()
        time.sleep(0.2)
        governor.interrupt()
        worker.join(5)
        self.assertEqual(outcome, ["LoginsInterrupted"])
        held.__exit__(None, None, None)
        with self.assertRaises(LoginsStopped):
            with governor.session(("bastion",)):
                self.fail("a session started after the interrupt")

    def test_sessions_through_one_jump_host_are_capped(self):
        governor = LoginGovernor(Resilience.collector(jump_host_sessions=2))
        inside = threading.Semaphore(0)
        release = threading.Event()
        peak = []
        count = [0]
        lock = threading.Lock()

        def session():
            with governor.session(("bastion",)):
                with lock:
                    count[0] += 1
                    peak.append(count[0])
                inside.release()
                release.wait(5)
                with lock:
                    count[0] -= 1

        workers = [threading.Thread(target=session, daemon=True) for _ in range(5)]
        for worker in workers:
            worker.start()
        self.assertTrue(inside.acquire(timeout=5))
        self.assertTrue(inside.acquire(timeout=5))
        self.assertFalse(inside.acquire(timeout=0.2), "a third session went through the jump host")
        release.set()
        for worker in workers:
            worker.join(5)
        self.assertEqual(max(peak), 2)
        # A device reached directly is under no cap.
        with governor.session(()), governor.session(()), governor.session(()):
            pass

    def test_a_stopped_credential_is_refused_at_the_gate(self):
        said = []
        governor = LoginGovernor(
            Resilience.collector(clock=self.time.clock, sleep=self.time.sleep), announce=said.append,
        )
        with governor.gate("account", (), "R1") as gate:
            gate.verdict(True)
        self.assertIsNone(governor.stopped("account"))
        with governor.gate("account", (), "R2") as gate:
            gate.verdict(True)
        self.assertIn("R1, R2", governor.stopped("account"))
        with self.assertRaises(LoginsStopped):
            with governor.gate("account", (), "R3"):
                self.fail("a login started with a stopped credential")
        self.assertEqual(len(said), 1)
        # The gate was given back: another credential's login is not stuck behind it.
        with governor.gate("other", (), "R4") as gate:
            gate.verdict(False)
        self.assertTrue(governor.proven("other"))

    def test_the_count(self):
        count = RefusalCount(2)
        self.assertFalse(count.refused("a", "R1"))
        count.accepted("a")
        self.assertFalse(count.refused("a", "R2"))
        self.assertFalse(count.refused("b", "R3"))
        self.assertTrue(count.refused("a", "R4"))
        self.assertEqual(count.devices("a"), ["R2", "R4"])
        self.assertFalse(RefusalCount(0).refused("a", "R1"))


def _a_loopback_that_refuses() -> str:
    """The loopback address on which this host answers a closed port with a reset.

    WSL2 in mirrored networking mode hands all of 127.0.0.0/8 to Windows, which
    lets a connect to a closed port time out instead of refusing it, even to a
    port Linux holds; ::1 stays Linux's own. What the test proves is how the
    Collector treats a real refusal, not which loopback a host refuses on.
    Where neither refuses, 127.0.0.1 is returned and the test fails as before.
    """
    import socket

    for address in ("127.0.0.1", "::1"):
        try:
            with socket.create_connection((address, 1), timeout=1):
                pass
        except ConnectionRefusedError:
            return address
        except OSError:
            continue
    return "127.0.0.1"


class ADeadAddressFailsInSeconds(RobustRunTestCase):
    def test_nothing_listening_is_its_own_failure_and_no_login_is_spawned(self):
        self.answering("R1")
        dead = self.add("R2")
        self.probe.side_effect = lambda address, port, timeout, **_kw: (
            (probe.UNREACHABLE, "") if address == dead.connections["cli"]["ip"] else (probe.OPEN, "")
        )
        manifest = self.run_collect(workers=1)

        entry = manifest["devices"]["R2"]
        self.assertEqual(dead.logins, 0)
        self.assertEqual(entry["failure_kind"], FAILURE_NO_ANSWER)
        self.assertIn("no answer on TCP/22 or TCP/23", entry["error"])
        self.assertIn("22 unreachable, 23 unreachable", entry["error"])
        # Seconds each, never the connect timeout, never asked twice. TCP/23
        # is connect-only; on the SSH port the server's banner is read (one
        # read, then closed, 0.5.1), so a login whose server is there holds
        # its place among those awaiting a verdict.
        asked = [call for call in self.probe.call_args_list if call.args[0] == dead.connections["cli"]["ip"]]
        self.assertEqual([call.args[1:] for call in asked], [(22, 2.5), (23, 2.5)])
        self.assertEqual([call.kwargs for call in asked], [{"banner": True}, {"banner": False}])
        self.assertNotIn("connect_attempts", entry)

    def test_a_probe_that_timed_out_is_unknown_and_the_login_is_made(self):
        # An ssh client configured outside the testbed (ProxyJump in
        # ~/.ssh/config) reaches what this machine's own connect cannot.
        device = self.answering("R1")
        self.probe.side_effect = None
        self.probe.return_value = (probe.TIMED_OUT, "")
        manifest = self.run_collect(workers=1)
        self.assertEqual(device.logins, 1)
        self.assertTrue(manifest["devices"]["R1"]["connected"])

    def test_a_proxy_in_the_ssh_options_means_no_probe_at_all(self):
        self.probe.side_effect = AssertionError("probed past a proxy option")
        for options in ("-J bastion", "-o ProxyJump=bastion", "-o ProxyCommand='ssh -W %h:%p b'", "-F cfg"):
            device = FragileDevice(connections={"cli": {"protocol": "ssh", "ip": ADDRESS, "ssh_options": options}})
            self.assertIsNone(collector.no_listener(device, True, 2.5), options)

    def test_a_port_that_answered_in_this_run_is_not_asked_again(self):
        device = FragileDevice(connections={"cli": {"protocol": "ssh", "ip": ADDRESS}})
        self.probe.side_effect = AssertionError("probed a port that had answered")
        self.assertIsNone(collector.no_listener(device, True, 2.5, known=True))

    def test_the_probe_reads_no_banner(self):
        import socket

        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        started = time.monotonic()
        state, said = probe.probe_outcome("127.0.0.1", listener.getsockname()[1], 2.5, banner=False)
        self.assertEqual((state, said), (probe.OPEN, ""))
        self.assertLess(time.monotonic() - started, 1)

    def test_no_route_is_final_and_a_refusal_is_asked_again(self):
        device = FragileDevice(connections={"cli": {"protocol": "ssh", "ip": ADDRESS}})
        self.probe.side_effect = None
        self.probe.return_value = (probe.UNREACHABLE, "")
        self.assertEqual(collector.no_listener(device, False, 2.5)[1], False)
        self.probe.return_value = (probe.REFUSED, "")
        self.assertEqual(collector.no_listener(device, False, 2.5)[1], True)

    def test_a_real_closed_port_is_known_in_well_under_the_connect_timeout(self):
        self.probe.side_effect = probe.probe_outcome
        self.add("R1", connection={"protocol": "ssh", "ip": _a_loopback_that_refuses(), "port": 1})
        started = time.monotonic()
        manifest = self.run_collect(workers=1, allow_telnet=False, resilience=self.resilience(connect_retries=0))
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.devices["R1"].logins, 0)
        self.assertEqual(manifest["devices"]["R1"]["failure_kind"], FAILURE_NO_ANSWER)

    def test_a_port_that_refuses_is_a_device_that_is_there_and_is_asked_again(self):
        self.answering("R1")
        busy = self.add("R2", "R2#\n")
        answers = iter([(probe.REFUSED, ""), (probe.REFUSED, ""), (probe.OPEN, "")])
        self.probe.side_effect = lambda address, port, timeout, **_kw: (
            next(answers) if address == busy.connections["cli"]["ip"] else (probe.OPEN, "")
        )
        manifest = self.run_collect(workers=1)
        self.assertTrue(manifest["devices"]["R2"]["connected"])
        self.assertEqual(manifest["devices"]["R2"]["connect_attempts"], 2)
        self.assertEqual(busy.logins, 1)

    def test_telnet_alone_open_is_a_device_to_log_in_to(self):
        device = self.add("R1", PORT_CLOSED, errors=[CONNECT_FAILED])
        self.probe.side_effect = lambda address, port, timeout, **_kw: (
            (probe.OPEN, "") if port == 23 else (probe.REFUSED, "")
        )
        self.run_collect(workers=1, resilience=self.resilience(connect_retries=0))
        self.assertGreaterEqual(device.logins, 1)

    def test_what_cannot_be_asked_from_here_is_not_asked(self):
        behind = FragileDevice(connections={"cli": {"protocol": "ssh", "ip": ADDRESS, "proxy": "bastion"}})
        literal = FragileDevice(connections={"cli": {"command": "ssh -l netops 192.0.2.1"}})
        self.probe.side_effect = AssertionError("probed an address that is not reached from here")
        self.assertIsNone(collector.no_listener(behind, True, 2.5))
        self.assertIsNone(collector.no_listener(literal, True, 2.5))

    def test_a_probe_this_machine_could_not_make_does_not_condemn_the_device(self):
        device = FragileDevice(connections={"cli": {"protocol": "ssh", "ip": ADDRESS}})
        self.probe.side_effect = None
        self.probe.return_value = (probe.ERROR, "Too many open files")
        self.assertIsNone(collector.no_listener(device, True, 2.5))
        self.probe.side_effect = probe.ProbeError("out of sockets")
        self.assertIsNone(collector.no_listener(device, True, 2.5))


# --------------------------------------------------------------------------
# 5. Command timeouts
# --------------------------------------------------------------------------


class AHeavyCommandHasItsOwnTimeout(FragileTestCase):
    def test_the_allowlists_timeout_is_honoured_where_it_is_longer(self):
        device = self.device("pe-1#\n")
        self.collect(device, command_timeout=120)
        asked = dict(device.timeouts)
        self.assertEqual(asked["show running-config"], 600)
        self.assertEqual(asked["show interfaces"], 300)
        self.assertEqual(asked["show version"], 120)

    def test_a_longer_run_timeout_is_not_shortened(self):
        device = self.device("pe-1#\n")
        self.collect(device, command_timeout=900)
        self.assertEqual({timeout for _command, timeout in device.timeouts}, {900})

    def test_after_a_first_timeout_the_rest_of_the_device_waits_twice_as_long(self):
        device = self.device("pe-1#\n")
        device.times_out = {"show inventory": 1}
        outcome = self.collect(device, command_timeout=120)

        asked = device.timeouts
        self.assertEqual(asked[0], ("show version", 120))
        self.assertEqual(asked[1], ("show running-config", 600))
        self.assertEqual(asked[2:4], [("show inventory", 120), ("show inventory", 240)])
        self.assertEqual(dict(asked[4:])["show interfaces"], 600)
        self.assertEqual(dict(asked[4:])["show ip ospf neighbor"], 240)
        self.assertEqual(self.by_command(outcome)["show inventory"].status, "parsed")

    def test_the_bundled_allowlist_names_the_heavy_commands(self):
        policy = CommandPolicy.load(collector.DEFAULT_COMMANDS_FILE)
        for os_name in policy.os_names:
            plan = policy.plan_for(os_name)
            config = "show configuration" if os_name == "junos" else "show running-config"
            self.assertGreaterEqual(policy.timeout_for(os_name, config), 600, os_name)
            self.assertLessEqual({command for command, _seconds in plan.timeouts}, set(plan.commands), os_name)
        self.assertGreaterEqual(policy.timeout_for("iosxe", "show mac address-table"), 300)
        self.assertGreaterEqual(policy.timeout_for("iosxe", "show ip ospf database router"), 300)
        self.assertGreaterEqual(policy.timeout_for("iosxe", "show ip mroute"), 300)
        self.assertGreaterEqual(policy.timeout_for("nxos", "show interface"), 300)
        self.assertIsNone(policy.timeout_for("iosxe", "show version"))

    def test_a_timeout_for_a_command_the_os_does_not_list_is_refused(self):
        with self.assertRaises(CollectionError) as refused:
            CommandPolicy({"iosxe": {"parse": ["show version"], "timeouts": {"show runing-config": 600}}})
        self.assertIn("not a command this OS lists", str(refused.exception))
        for seconds in (0, -5, "long", 2.5, True, 999999):
            with self.assertRaises(CollectionError):
                CommandPolicy({"iosxe": {"parse": ["show version"], "timeouts": {"show version": seconds}}})
        with self.assertRaises(CollectionError):
            CommandPolicy({"iosxe": {"parse": ["show version"], "timeouts": ["show version"]}})

    def test_a_timeout_sends_nothing_and_allows_nothing(self):
        policy = CommandPolicy({"iosxe": {"parse": ["show version"], "timeouts": {"show version": 300}}})
        self.assertEqual(policy.allowed_commands("iosxe"), {"show version"})


class APerVrfTableGetsTheSameCare(FragileTestCase):
    POLICY = CommandPolicy({"iosxe": {
        "parse": ["show version"], "raw_only": ["show running-config"],
        "per_vrf": ["show ip arp vrf {vrf}"], "timeouts": {"show ip arp vrf {vrf}": 400},
    }})
    CONFIG = "vrf definition RED\n!\nvrf definition BLUE\n!\n"

    def test_its_templates_timeout_recovery_in_place_and_a_second_attempt(self):
        device = self.device("pe-1#\n", outputs={"show running-config": self.CONFIG})
        device.times_out = {"show ip arp vrf RED": 1}
        outcome = self.collect(device, policy=self.POLICY, command_timeout=120)

        asked = [(command, timeout) for command, timeout in device.timeouts if "arp" in command]
        self.assertEqual(asked, [
            ("show ip arp vrf RED", 400), ("show ip arp vrf RED", 800), ("show ip arp vrf BLUE", 800),
        ])
        self.assertEqual(device.logins, 1)
        self.assertEqual(outcome.relogins, 0)
        results = self.by_command(outcome)
        self.assertEqual(results["show ip arp vrf RED"].status, "parsed")
        self.assertEqual(results["show ip arp vrf BLUE"].status, "parsed")

    def test_a_dropped_session_is_reopened_for_it_too(self):
        device = self.device("pe-1#\n", "pe-1#\n", outputs={"show running-config": self.CONFIG})
        device.drops_after = {"show ip arp vrf RED"}
        outcome = self.collect(device, policy=self.POLICY)
        self.assertEqual(device.logins, 2)
        self.assertNotIn("<silent reconnect>", device.commands)
        self.assertEqual(self.by_command(outcome)["show ip arp vrf BLUE"].status, "parsed")

    def test_without_the_parameter_it_is_sent_as_it_was(self):
        device = self.device("pe-1#\n", outputs={"show running-config": self.CONFIG})
        device.times_out = {"show ip arp vrf RED": 1}
        outcome = collector._collect_device(device, self.POLICY, self.root, command_timeout=120)
        asked = [(command, timeout) for command, timeout in device.timeouts if "arp" in command]
        self.assertEqual(asked, [("show ip arp vrf RED", 120), ("show ip arp vrf BLUE", 120)])
        self.assertEqual(self.by_command(outcome)["show ip arp vrf RED"].status, "failed")
        self.assertEqual(device.logins, 2)  # the fresh session after a timeout, as before


class ATimedOutSessionIsRecoveredInPlace(FragileTestCase):
    def test_the_prompt_comes_back_and_no_new_login_is_made(self):
        device = self.device("pe-1#\n")
        device.times_out = {"show interfaces": 1}
        outcome = self.collect(device)

        self.assertEqual(device.logins, 1)
        self.assertEqual(outcome.relogins, 0)
        self.assertNotIn("relogins", outcome.as_dict())
        self.assertEqual(self.by_command(outcome)["show interfaces"].status, "parsed")
        # The break key, one empty line, and one more to prove the session
        # is in step; never a command.
        self.assertEqual(device.spawn.sent, ["\x1e", "\r", "\r"])
        # What was left of the answer that timed out is not read as the next one.
        self.assertEqual(device.spawn.buffer, "")
        self.assertEqual(device.show_commands.count("show interfaces"), 2)

    def test_another_platform_gets_ctrl_c(self):
        device = self.device("pe-1#\n")
        self.assertTrue(collector.recover_in_place(device, "junos", 30, self.time.clock, self.time.sleep))
        self.assertEqual(device.spawn.sent, ["\x03", "\r", "\r"])

    def test_no_prompt_means_a_fresh_login_counted(self):
        device = self.device("pe-1#\n", "pe-1#\n")
        device.spawn.prompt_returns = False
        device.times_out = {"show interfaces": 1}
        outcome = self.collect(device)

        self.assertEqual(device.logins, 2)
        self.assertEqual(outcome.relogins, 1)
        self.assertEqual(outcome.as_dict()["relogins"], 1)
        self.assertEqual(self.by_command(outcome)["show interfaces"].status, "parsed")

    def test_an_answer_still_arriving_after_the_wait_is_not_a_recovery(self):
        device = self.device("pe-1#\n")
        growing = iter(range(10_000))

        def still_printing():
            device.spawn.buffer += f"line {next(growing)}\n"
            return True

        device.spawn.read_update_buffer = still_printing
        self.assertFalse(collector.recover_in_place(device, "iosxe", 30, self.time.clock, self.time.sleep))
        self.assertNotIn("\r", device.spawn.sent)
        # It waited the wait and no longer, on the clock it was given.
        self.assertLess(sum(self.time.sleeps), 35)

    def test_silence_is_not_proof_a_late_prompt_keeps_the_session_unproven(self):
        # A device that only paused: every empty line is answered by the
        # tail of the old answer and a prompt, never by one prompt alone.
        device = self.device("pe-1#\n")
        device.spawn.answer_to_an_empty_line = "more of the old table\r\npe-1#\r\npe-1#"
        self.assertFalse(collector.recover_in_place(device, "iosxe", 30, self.time.clock, self.time.sleep))
        self.assertEqual(device.spawn.sent.count("\r"), 1 + collector.RECOVER_ROUNDS)

    def test_a_round_that_comes_clean_after_a_late_prompt_is_proof(self):
        device = self.device("pe-1#\n")
        answers = iter(["tail of the table\r\npe-1#", "\r\npe-1#\r\npe-1#", "\r\npe-1#"])
        real_send = device.spawn.send

        def send(data):
            if data == "\r":
                device.spawn.answer_to_an_empty_line = next(answers)
            real_send(data)

        device.spawn.send = send
        self.assertTrue(collector.recover_in_place(device, "iosxe", 30, self.time.clock, self.time.sleep))
        self.assertEqual(device.spawn.buffer, "")

    def test_what_comes_back_must_be_the_prompt(self):
        device = self.device("pe-1#\n")
        device.spawn.answer_to_an_empty_line = "\r\n --More-- "
        self.assertFalse(collector.recover_in_place(device, "iosxe", 30, self.time.clock, self.time.sleep))

    def test_the_first_answer_after_a_recovery_must_begin_after_its_own_echo(self):
        self.assertTrue(collector.out_of_step(
            "show inventory", "tail of the table\npe-1#show inventory\nNAME: Chassis\n"))
        self.assertTrue(collector.out_of_step("show inventory", "x\npe-1# show  inventory\nNAME: Chassis"))
        self.assertFalse(collector.out_of_step("show inventory", "NAME: Chassis, DESCR: show inventory text\n"))
        self.assertFalse(collector.out_of_step("show running-config", "alias exec sr show running-config\nend\n"))

        # Sent again on a fresh session, and the shifted answer is thrown away.
        device = self.device("pe-1#\n", "pe-1#\n")
        device.times_out = {"show inventory": 1}
        shifted = iter(["rest of an old answer\npe-1#show inventory\nNAME: Chassis"])
        real = device.execute

        def execute(command, **kwargs):
            answer = real(command, **kwargs)
            return next(shifted, answer) if command == "show inventory" else answer

        device.execute = execute
        outcome = self.collect(device)
        self.assertEqual(device.logins, 2)
        self.assertEqual(outcome.relogins, 1)
        kept = (self.root / self.by_command(outcome)["show inventory"].raw_file).read_text(encoding="utf-8")
        self.assertNotIn("rest of an old answer", kept)

    def test_a_session_with_no_spawn_is_not_recovered(self):
        device = self.device("pe-1#\n")
        device.default.spawn = None
        self.assertFalse(collector.recover_in_place(device, "iosxe", 30, self.time.clock, self.time.sleep))


class FreshLoginsPerDeviceAreCapped(FragileTestCase):
    def collect_capped(self, device, **kwargs):
        return self.collect(device, resilience=self.resilience(recover_in_place=False, relogin_limit=3), **kwargs)

    def test_after_the_third_the_optional_groups_are_left_out_and_the_base_goes_on(self):
        device = self.device("pe-1#\n")
        # Sent in this order: version, running-config, inventory, interfaces, the groups.
        device.times_out = {"show running-config": 2, "show inventory": 1}
        with self.assertLogs("netstate", level="WARNING") as logged:
            outcome = self.collect_capped(device)

        self.assertEqual(device.logins, 4)  # the login and three fresh ones
        self.assertEqual(outcome.relogins, 3)
        results = self.by_command(outcome)
        self.assertEqual(results["show running-config"].status, "failed")
        self.assertEqual(results["show inventory"].status, "parsed")
        self.assertEqual(results["show interfaces"].status, "parsed")
        for optional in ("show ip ospf neighbor", "show ip bgp summary"):
            self.assertEqual(results[optional].status, "failed")
            self.assertIn("not sent", results[optional].detail)
            self.assertIn("3 fresh login(s)", results[optional].detail)
            self.assertIn("optional feature groups", results[optional].detail)
            self.assertNotIn(optional, device.show_commands)
        self.assertTrue(any("optional feature groups" in record.getMessage() for record in logged.records))

    def test_a_timeout_past_the_cap_ends_the_device_and_no_fourth_login_is_made(self):
        device = self.device("pe-1#\n")
        device.times_out = {"show running-config": 2, "show inventory": 2}
        outcome = self.collect_capped(device)

        self.assertEqual(device.logins, 4)
        results = self.by_command(outcome)
        self.assertEqual(results["show inventory"].status, "failed")
        self.assertIn("already been logged in to again 3 time(s)", results["show inventory"].detail)
        for later in ("show interfaces", "show ip ospf neighbor"):
            self.assertIn("not sent", results[later].detail)
            self.assertNotIn(later, device.show_commands)

    def test_recovery_in_place_uses_none_of_them(self):
        device = self.device("pe-1#\n")
        device.times_out = {"show inventory": 1, "show interfaces": 1, "show ip bgp summary": 1}
        outcome = self.collect(device)
        self.assertEqual(device.logins, 1)
        self.assertEqual(outcome.relogins, 0)
        self.assertEqual({result.status for result in outcome.commands}, {"parsed", "raw"})

    def test_three_timed_out_commands_leave_the_optional_groups_out_even_with_no_fresh_login(self):
        device = self.device("pe-1#\n")
        device.times_out = {"show running-config": 1, "show inventory": 1, "show interfaces": 1}
        outcome = self.collect(device)
        self.assertEqual(device.logins, 1)
        results = self.by_command(outcome)
        self.assertEqual(results["show interfaces"].status, "parsed")
        self.assertIn("optional feature groups", results["show ip ospf neighbor"].detail)
        self.assertNotIn("show ip ospf neighbor", device.show_commands)

    def test_the_grown_timeout_has_a_ceiling(self):
        care = Resilience.collector()
        self.assertEqual(care.command_timeout(120, None, slowed=True), 240)
        self.assertEqual(care.command_timeout(120, 300, slowed=True), 600)
        # 600 listed is not doubled to twenty minutes, and is not cut either.
        self.assertEqual(care.command_timeout(120, 600, slowed=True), 900)
        self.assertEqual(care.command_timeout(1800, None, slowed=True), 1800)

    def test_no_cap_by_default(self):
        self.assertEqual(Resilience().relogin_limit, 0)
        care = SessionCare(self.device(), "iosxe", POLICY, Resilience(), lambda: True)
        for _ in range(10):
            self.assertTrue(care.relogin("a test"))
        self.assertFalse(care.capped or care.lost)


# --------------------------------------------------------------------------
# 6. The configuration first
# --------------------------------------------------------------------------


class TheConfigurationIsCollectedEarly(FragileTestCase):
    def test_right_after_the_identification_and_before_every_feature_group(self):
        device = self.device("pe-1#\n")
        outcome = self.collect(device)
        self.assertEqual(device.show_commands, ORDER_CONFIG_FIRST)
        self.assertEqual([result.command for result in outcome.commands], ORDER_CONFIG_FIRST)
        self.assertEqual(self.by_command(outcome)["show running-config"].status, "raw")

    def test_a_session_lost_on_a_feature_command_no_longer_loses_it(self):
        device = self.device("pe-1#\n", errors=[None, CONNECT_FAILED, CONNECT_FAILED])
        device.spawn.prompt_returns = False
        device.times_out = {"show ip ospf neighbor": 2}
        outcome = self.collect(device)
        results = self.by_command(outcome)
        self.assertEqual(results["show running-config"].status, "raw")
        self.assertTrue((self.root / results["show running-config"].raw_file).is_file())
        self.assertIn("not sent", results["show ip bgp summary"].detail)

    def test_where_no_show_version_is_planned_it_goes_first(self):
        policy = CommandPolicy({"iosxe": {"parse": ["show inventory"], "raw_only": ["show running-config"]}})
        device = self.device(ACCEPTED + "pe-1#\n", outputs={"show version": "Cisco IOS XE Software"})
        self.collect(device, policy=policy, commands=["show inventory", "show running-config"])
        self.assertEqual(device.show_commands, ["show running-config", "show inventory"])

    def test_logins_stopped_on_a_later_rung_are_that_rungs_failure_and_the_testbed_is_put_back(self):
        class Stops:
            entered = 0

            def __enter__(self):
                Stops.entered += 1
                if Stops.entered > 1:
                    raise LoginsStopped("logins stopped: elsewhere")

            def __exit__(self, *_exc):
                return None

        self.patched["port_answers"].return_value = True
        device = self.device(PORT_CLOSED, errors=[CONNECT_FAILED])
        outcome = self.collect(device, login_gate=Stops(), resilience=self.resilience(tcp_probe=0))
        self.assertIsNone(outcome.failure_kind)
        self.assertIn("connect failed", outcome.error)
        self.assertEqual(device.connections["cli"].get("protocol"), "ssh")

    def test_only_the_configuration_moves_up(self):
        policy = CommandPolicy({"iosxe": {
            "parse": ["show version", "show inventory"], "raw_only": ["show running-config", "show logging"],
        }})
        device = self.device("pe-1#\n")
        self.collect(device, policy=policy)
        self.assertEqual(
            device.show_commands, ["show version", "show running-config", "show inventory", "show logging"])

    def test_a_caller_that_passed_nothing_gets_no_new_line_in_its_log(self):
        device = self.device("pe-1#\n")
        with self.assertLogs("netstate", level="DEBUG") as logged:
            collector._collect_device(device, POLICY, self.root)
        self.assertFalse([r for r in logged.records if "login(s)" in r.getMessage()])

    def test_the_vrf_names_still_come_from_it(self):
        policy = APerVrfTableGetsTheSameCare.POLICY
        device = self.device("pe-1#\n", outputs={"show running-config": APerVrfTableGetsTheSameCare.CONFIG})
        outcome = self.collect(device, policy=policy)
        self.assertIn("show ip arp vrf RED", self.by_command(outcome))

    def test_a_snapshot_reads_the_same_whatever_the_order(self):
        first = self.collect(self.device("pe-1#\n"))
        entries = {result.command: (result.status, result.raw_file) for result in first.commands}
        second = collector._collect_device(self.device("pe-1#\n"), POLICY, self.root)
        self.assertEqual(entries, {result.command: (result.status, result.raw_file) for result in second.commands})


# --------------------------------------------------------------------------
# 7. A session that drops
# --------------------------------------------------------------------------


class ADroppedSessionIsReopenedByTheEngine(FragileTestCase):
    def test_found_closed_before_a_command_it_is_reopened_once_and_the_rest_is_collected(self):
        device = self.device("pe-1#\n", "pe-1#\n")
        device.drops_after = {"show inventory"}
        with self.assertLogs("netstate", level="INFO") as logged:
            outcome = self.collect(device)

        self.assertEqual(device.logins, 2)
        self.assertNotIn("<silent reconnect>", device.commands)
        self.assertEqual(outcome.relogins, 1)
        self.assertEqual({result.status for result in outcome.commands}, {"parsed", "raw"})
        self.assertTrue(any("found closed" in record.getMessage() for record in logged.records))

    def test_dropped_under_a_command_the_command_is_sent_again_on_the_new_session(self):
        device = self.device("pe-1#\n", "pe-1#\n")
        device.drops_during = {"show inventory"}
        outcome = self.collect(device)
        self.assertEqual(device.logins, 2)
        self.assertEqual(outcome.relogins, 1)
        self.assertEqual(self.by_command(outcome)["show inventory"].status, "parsed")
        self.assertEqual(device.show_commands.count("show inventory"), 2)

    def test_a_reopen_goes_through_the_login_gate(self):
        entered = []

        class Gate:
            def __enter__(self):
                entered.append("in")

            def __exit__(self, *_exc):
                return None

            def verdict(self, refused, where=""):
                entered.append(refused)

        device = self.device("pe-1#\n", "pe-1#\n")
        device.drops_after = {"show inventory"}
        self.collect(device, login_gate=Gate())
        self.assertEqual(entered, ["in", False, "in", False])

    def test_a_session_that_cannot_be_reopened_ends_the_device_and_says_so(self):
        device = self.device("pe-1#\n", errors=[None, CONNECT_FAILED])
        device.drops_after = {"show inventory"}
        outcome = self.collect(device)
        results = self.by_command(outcome)
        self.assertEqual(results["show inventory"].status, "parsed")
        for later in ("show interfaces", "show ip ospf neighbor"):
            self.assertEqual(results[later].status, "failed")
            self.assertIn("not sent", results[later].detail)
            self.assertNotIn(later, device.show_commands)

    def test_a_probe_does_not_leave_the_reopening_to_unicon(self):
        policy = CommandPolicy({"iosxe": {"parse": ["show version", "show ip arp"], "probe": ["ping {addr}"]}})
        device = self.device("pe-1#\n", "pe-1#\n")
        care = SessionCare(device, "iosxe", policy, self.resilience(), lambda: (device.connect(), True)[1])
        device.connect()
        device.connected = False  # the line was cleared before the first ping
        arp = collector.CommandResult(command="show ip arp", status="parsed", state_file="pe/state/arp.json")
        (self.root / "pe" / "state").mkdir(parents=True)
        (self.root / arp.state_file).write_text(json.dumps(
            {"interfaces": {"Gi0/0": {"ipv4": {"neighbors": {"192.0.2.9": {"ip": "192.0.2.9", "origin": "dynamic"}}}}}}
        ), encoding="utf-8")
        results = collector._probe_device(
            device, "iosxe", policy, self.root, "pe", [arp], 5, 10, care=care,
        )
        self.assertEqual([result.command for result in results], ["ping 192.0.2.9"])
        self.assertNotIn("<silent reconnect>", device.commands)
        self.assertEqual(care.relogins, 1)

    def test_a_refused_enable_is_not_typed_again_when_the_session_is_reopened(self):
        device = self.device(
            "pe-1#\n", "pe-1#\n", custom={"double_enable": True},
            outputs={"show version": "Cisco IOS XE Software, Version 16.09.04"},
        )
        refused = collector.SecondEnableError("the second enable was refused: % Bad secrets")
        with mock.patch.object(collector, "_second_enable", side_effect=refused) as second:
            device.drops_after = {"show inventory"}
            outcome = self.collect(device)
        self.assertEqual(device.logins, 2)
        self.assertEqual(second.call_count, 1)
        self.assertTrue(outcome.connected)

    def test_it_counts_toward_the_cap(self):
        device = self.device("pe-1#\n")
        device.drops_after = {"show running-config", "show inventory", "show interfaces"}
        outcome = self.collect(device, resilience=self.resilience(relogin_limit=2))
        self.assertEqual(outcome.relogins, 2)
        self.assertEqual(device.logins, 3)
        results = self.by_command(outcome)
        self.assertEqual(results["show interfaces"].status, "parsed")
        # Two used: the optional groups were left out before a third could be needed.
        self.assertIn("optional feature groups", results["show ip ospf neighbor"].detail)


# --------------------------------------------------------------------------
# 8. After a failed connect
# --------------------------------------------------------------------------


class AFailedConnectLeavesNothingOpen(FragileTestCase):
    def test_the_connection_is_destroyed_on_the_failure_path(self):
        device = self.device(PASSWORD_ASKED + LOGIN_REFUSED, errors=[CONNECT_FAILED])
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertEqual(device.commands[-1], "<destroy>")
        self.assertFalse(device.connected)

    def test_a_destroy_that_fails_changes_nothing_reported(self):
        device = self.device(PASSWORD_ASKED + LOGIN_REFUSED, errors=[CONNECT_FAILED])
        device.destroy_error = RuntimeError("nothing to destroy")
        outcome = self.collect(device)
        self.assertIn("connect failed", outcome.error)

    def test_without_the_parameter_the_engine_does_what_it_did(self):
        device = self.device(PASSWORD_ASKED + LOGIN_REFUSED, errors=[CONNECT_FAILED])
        collector._collect_device(device, POLICY, self.root)
        self.assertEqual(device.commands, ["<connect>"])


# --------------------------------------------------------------------------
# 9. Classification
# --------------------------------------------------------------------------


class ARejectedCommandIsNotAFailure(FragileTestCase):
    def test_ambiguous_and_its_kin_are_commands_the_platform_lacks(self):
        for said in (
            '% Ambiguous command:  "show ip o"', "% Unrecognized command", "% Unknown command",
            "% Syntax error while parsing 'show foo'", "% Invalid parameter detected at '^' marker.",
            "% Incomplete command.", "% Invalid input detected at '^' marker.",
        ):
            status, detail = collector.describe_failure(
                RuntimeError(f"sub_command failure: {said}"), 120, extended=True,
            )
            self.assertEqual(status, "unsupported", said)
            self.assertIn("rejected the command", detail)

    def test_a_timeout_is_a_timeout_whatever_its_buffer_holds(self):
        buffered = TimeoutError(
            "timeout occurred: timeout value: 120 last_command: 'show logging' buffer: "
            "%SYS-5: user typed an invalid command ... % Invalid input detected"
        )
        status, detail = collector.describe_failure(buffered, 120, extended=True)
        self.assertEqual(status, "failed")
        self.assertIn("no prompt within 120s", detail)

    def test_the_configuration_refused_is_still_a_matter_of_privilege(self):
        refused = RuntimeError("sub_command failure: % Ambiguous command")
        status, detail = collector.describe_failure(refused, 120, everywhere=True, extended=True)
        self.assertEqual((status, detail), ("failed", collector.PRIVILEGE_REFUSAL_DETAIL))

    def test_a_run_counts_an_ambiguous_command_as_unsupported(self):
        class Ambiguous(FragileDevice):
            def execute(self, command, timeout=None, reply=None, **kwargs):
                if command == "show ip ospf neighbor":
                    self.sent.append((command, reply))
                    raise RuntimeError('SubCommandFailure: % Ambiguous command:  "show ip ospf neighbor"')
                return super().execute(command, timeout=timeout, reply=reply, **kwargs)

        device = Ambiguous(
            dialogs=["pe-1#\n"], connections={"cli": {"protocol": "ssh", "ip": ADDRESS}},
            credentials={"default": {"username": "netops", "password": "login-secret"}},
        )
        device.default._logfile = str(self.root / "dialog.log")
        outcome = self.collect(device)
        result = self.by_command(outcome)["show ip ospf neighbor"]
        self.assertEqual(result.status, "unsupported")
        self.assertEqual(device.logins, 1)
        self.assertEqual(device.show_commands.count("show ip ospf neighbor"), 1)

    def test_a_rejection_unicon_does_not_raise_for_is_read_from_the_answer(self):
        for said in (
            "% Unrecognized command", "% Syntax error while parsing 'show foo'",
            "                ^\n% Invalid parameter detected at '^' marker.", '% Ambiguous command:  "show ip o"',
        ):
            self.assertTrue(collector.answer_rejected("nxos", said), said)
        self.assertFalse(collector.answer_rejected("iosxe", "Cisco IOS XE Software, Version 16.09.04"))
        long_answer = "\n".join(["interface Gi0/0", " description % Unknown command in a banner"] + ["!"] * 20)
        self.assertFalse(collector.answer_rejected("iosxe", long_answer))

        device = self.device("pe-1#\n", outputs={"show ip ospf neighbor": "% Unrecognized command"})
        outcome = self.collect(device)
        result = self.by_command(outcome)["show ip ospf neighbor"]
        self.assertEqual((result.status, result.raw_file), ("unsupported", None))

    def test_junos_says_it_in_the_answer(self):
        self.assertTrue(collector.junos_rejected("                 ^\nsyntax error, expecting <command>.\n"))
        self.assertTrue(collector.junos_rejected("       ^\nunknown command.\n"))
        self.assertTrue(collector.junos_rejected("error: syntax error: foo\n"))
        self.assertFalse(collector.junos_rejected(""))
        self.assertFalse(collector.junos_rejected("Hostname: mx-1\nModel: mx204\nJunos: 21.4R3\n"))
        config = "\n".join(["system {", "    host-name mx-1;"] + [f"    /* line {n} */" for n in range(20)]
                           + ['    description "syntax error seen on ge-0/0/0";', "}"])
        self.assertFalse(collector.junos_rejected(config))

    def test_a_junos_rejection_is_unsupported_and_is_not_kept_as_an_answer(self):
        policy = CommandPolicy({"junos": {"parse": ["show version", "show lldp neighbors"]}})
        rejection = "                    ^\nsyntax error, expecting <command>.\n"
        device = self.device(
            "netops@mx-1> \n", os_name="junos",
            outputs={"show version": "Hostname: mx-1\nModel: mx204\nJunos: 21.4R3\n", "show lldp neighbors": rejection},
        )
        outcome = self.collect(device, policy=policy)
        result = self.by_command(outcome)["show lldp neighbors"]
        self.assertEqual(result.status, "unsupported")
        self.assertIsNone(result.raw_file)
        self.assertEqual(self.by_command(outcome)["show version"].status, "parsed")

        # Without the parameter it is stored as the answer it is not, as before.
        device = self.device(
            "netops@mx-1> \n", os_name="junos",
            outputs={"show version": "Hostname: mx-1\nModel: mx204\nJunos: 21.4R3\n", "show lldp neighbors": rejection},
        )
        before = collector._collect_device(device, policy, self.root)
        self.assertIsNotNone(self.by_command(before)["show lldp neighbors"].raw_file)


# --------------------------------------------------------------------------
# 10. The log
# --------------------------------------------------------------------------


class TheLogFileSaysWhatHappenedWithoutVerbose(unittest.TestCase):
    def setUp(self):
        root = logging.getLogger()
        netstate = logging.getLogger("netstate")
        saved = (root.level, list(root.handlers), [handler.level for handler in root.handlers], netstate.level)

        def restore():
            for handler in list(root.handlers):
                if handler not in saved[1]:
                    root.removeHandler(handler)
            for handler, level in zip(saved[1], saved[2], strict=True):
                handler.setLevel(level)
            root.setLevel(saved[0])
            netstate.setLevel(saved[3])

        self.addCleanup(restore)

    def test_the_file_gets_info_and_debug_and_the_terminal_what_it_always_got(self):
        cli._setup_logging(False)
        with tempfile.TemporaryDirectory() as tmp:
            handler = collector._attach_run_log(Path(tmp))
            try:
                collector.log.info("R1: reached over ssh, privilege enabled, after 1 login(s)")
                collector.log.debug("R1: a detail for whoever reads the log later")
            finally:
                logging.getLogger("netstate").removeHandler(handler)
                handler.close()
            written = (Path(tmp) / "collect.log").read_text(encoding="utf-8")
        self.assertIn("reached over ssh", written)
        self.assertIn("a detail for whoever reads the log later", written)
        # Nothing below a warning reaches a terminal handler without -v.
        for terminal in logging.getLogger().handlers:
            self.assertGreaterEqual(terminal.level, logging.WARNING)
        self.assertEqual(logging.getLogger().level, logging.WARNING)

    def test_verbose_is_what_it_was(self):
        root = logging.getLogger()
        for handler in list(root.handlers):
            root.removeHandler(handler)
        cli._setup_logging(True)
        self.assertTrue(root.handlers)
        for terminal in root.handlers:
            self.assertEqual(terminal.level, logging.INFO)

    def test_a_run_writes_which_way_in_was_used(self):
        case = FragileTestCase("test_the_log_line")
        case.setUp()
        # Its own cleanups too: they stop the patches its setUp started, which
        # tearDown alone left in place for every test after this one.
        self.addCleanup(case.doCleanups)
        self.addCleanup(case.tearDown)
        with self.assertLogs("netstate", level="INFO") as logged:
            case.collect(case.device("pe-1#\n"))
        said = [record.getMessage() for record in logged.records]
        self.assertTrue(any("reached over ssh" in line and "after 1 login(s)" in line for line in said), said)


FragileTestCase.test_the_log_line = lambda self: None  # a stand-in method, so the case can be built by name


class TheCommandLinePassesThePolicy(unittest.TestCase):
    def collect(self, *flags):
        with tempfile.TemporaryDirectory() as tmp:
            testbed = Path(tmp) / "testbed.yaml"
            testbed.write_text("devices:\n  R1:\n    os: iosxe\n", encoding="utf-8")
            # The line as the governor itself words it, not one written for this test.
            self.stopped_line = resilience.LoginGovernor(Resilience.collector()).stop_after_canary("1", "R1")
            manifest = {
                "snapshot_id": "20261215T000000Z", "devices": {},
                "summary": {"devices_connected": 0, "devices_total": 0, "commands_failed": 0},
                "logins_stopped": [self.stopped_line],
            }
            with mock.patch("netstate.collector.run_collect", return_value=manifest) as run, \
                    mock.patch("netstate.collector.missing_clients", return_value=[]), \
                    mock.patch.object(cli, "_out") as out:
                cli.cmd_collect(cli.build_parser().parse_args(
                    ["collect", "--testbed", str(testbed), "--base-dir", tmp, "--yes", "--no-finalize", *flags]
                ))
            return run.call_args.kwargs["resilience"], [call.args[0] for call in out.call_args_list if call.args]

    def test_the_collector_runs_with_everything_on(self):
        passed, printed = self.collect()
        self.assertEqual(passed, Resilience.collector())
        self.assertTrue(passed.canary and passed.active and passed.cares)
        self.assertEqual((passed.refusal_limit, passed.connect_retries, passed.relogin_limit), (2, 2, 3))
        self.assertEqual(passed.login_interval, 1.0)
        self.assertGreaterEqual(passed.tcp_probe, 2)
        self.assertLessEqual(passed.tcp_probe, 3)
        self.assertTrue(passed.config_first and passed.recover_in_place and passed.reopen_dead_session)
        self.assertTrue(passed.command_timeouts and passed.classify_rejections)
        # The one line that says why logins stopped is printed.
        self.assertIn(f"  Stopped:  {self.stopped_line}", printed)
        self.assertTrue(self.stopped_line.startswith("R1, the one device logged in to before the others, refused"))
        self.assertIn("No further login was attempted", self.stopped_line)
        # The label is said once: the reason does not carry one of its own.
        for line in printed:
            self.assertNotIn("stopped: logins stopped", line.lower())
        from netstate import runreport

        said: list[str] = []
        runreport.Progress(said.append, total=1)("logins-stopped", {"line": self.stopped_line})
        self.assertEqual(said, [f"Logins stopped: {self.stopped_line}"])

    def test_not_attempted_is_said_apart_from_unreachable(self):
        with tempfile.TemporaryDirectory() as tmp:
            testbed = Path(tmp) / "testbed.yaml"
            testbed.write_text("devices:\n  R1:\n    os: iosxe\n", encoding="utf-8")
            device = {"os": "iosxe", "commands": [], "error": "x", "connect_log": None}
            manifest = {
                "snapshot_id": "20261215T000000Z",
                "devices": {
                    "R1": {**device, "name": "R1", "connected": True, "error": None},
                    "R2": {**device, "name": "R2", "connected": False},
                    "R3": {**device, "name": "R3", "connected": False, "failure_kind": "not-attempted"},
                    "R4": {**device, "name": "R4", "connected": False, "failure_kind": "not-attempted"},
                },
                "summary": {"devices_connected": 1, "devices_total": 4, "commands_failed": 0},
            }
            with mock.patch("netstate.collector.run_collect", return_value=manifest), \
                    mock.patch("netstate.collector.missing_clients", return_value=[]), \
                    mock.patch.object(cli, "_out") as out:
                status = cli.cmd_collect(cli.build_parser().parse_args(
                    ["collect", "--testbed", str(testbed), "--base-dir", tmp, "--yes", "--no-finalize"]))
        printed = [call.args[0] for call in out.call_args_list if call.args]
        self.assertEqual(status, 1)
        self.assertTrue(any("1 of 4 device(s) collected, 1 failed, 2 not attempted" in line for line in printed),
                        printed)
        # Each under its own cause, with the devices to paste.
        self.assertIn("  not-attempted: 2 device(s), no login was tried, to spare the account", printed)
        self.assertIn("    Devices: R3,R4", printed)
        self.assertIn("    Devices: R2", printed)

    def test_the_flags(self):
        passed, _ = self.collect("--login-interval", "0", "--connect-retries", "0", "--jump-host-sessions", "1")
        self.assertEqual((passed.login_interval, passed.connect_retries, passed.jump_host_sessions), (0.0, 0, 1))
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            cli.build_parser().parse_args(["collect", "--testbed", "t.yaml", "--login-interval", "-1"])


# --------------------------------------------------------------------------
# unicon itself, against its own mock device
# --------------------------------------------------------------------------


def _slow_answer(lines: int) -> str:
    return "\n".join(f"        line {number} of a long table" for number in range(lines))


MOCK_DATA = f"""\
privileged:
  prompt: "%N#"
  commands:
    "terminal length 0": ""
    "terminal width 0": ""
    "show version": "Cisco IOS XE Software, Version 16.09.04"
    "show inventory": "NAME: Chassis, DESCR: a chassis"
    "show running-config": |
      hostname Router
      end
    "show interfaces":
      response: |
{_slow_answer(10)}
      timing:
        - "0:,0,0.4"
never_a_prompt:
  prompt: "Press RETURN to get nowhere "
  commands:
    "x": ""
refuses_setup:
  prompt: "%N#"
  commands:
    "terminal length 0": "% Invalid input detected at '^' marker."
    "terminal width 0": ""
"""


def _alive(pid: int) -> bool:
    """Is this process still running? A reaped or zombie child is not."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as handle:
            return handle.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


@unittest.skipUnless(
    HAVE_UNICON and sys.platform.startswith("linux") and _mock_device_cli(),
    "needs pyATS, unicon and its mock devices",
)
class OnARealUniconSession(unittest.TestCase):
    """unicon itself: what it does on a timeout, a dead session and a failed connect."""

    POLICY = CommandPolicy({"iosxe": {
        "parse": ["show version", "show interfaces", "show inventory"], "raw_only": ["show running-config"],
    }})

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        (self.dir / "mock" / "iosxe").mkdir(parents=True)
        (self.dir / "mock" / "iosxe" / "robust.yaml").write_text(MOCK_DATA, encoding="utf-8")
        self.spawned: list = []

    def device(self, state: str):
        from genie.testbed import load

        testbed = load({"devices": {"Router": {
            "os": "iosxe", "type": "router",
            "credentials": {"default": {"username": "netops", "password": "login-secret"}},
            "connections": {
                "defaults": {"class": "unicon.Unicon"},
                "cli": {"command": f"{_mock_device_cli()} --os iosxe --state {state} "
                                   f"--mock_data_dir {self.dir / 'mock'}"},
            },
        }}})
        return testbed.devices["Router"]

    def collect(self, device, **kwargs):
        from unicon.eal.backend import spawn

        original = spawn.Spawn.__init__
        spawned = self.spawned

        def recording(self_, *args, **kw):
            original(self_, *args, **kw)
            spawned.append(self_)

        kwargs.setdefault("connect_timeout", 30)
        with mock.patch.object(spawn.Spawn, "__init__", recording):
            return collector._collect_device(device, self.POLICY, self.dir / "snapshot", **kwargs)

    def test_the_spawn_of_a_login_that_never_reached_a_prompt_is_closed(self):
        outcome = self.collect(self.device("never_a_prompt"), connect_timeout=4)
        self.assertFalse(outcome.connected)
        self.assertTrue(self.spawned, "no spawn was recorded")
        for spawned in self.spawned:
            self.assertFalse(_alive(spawned.pid), f"the login's process {spawned.pid} was left running")

    def test_the_spawn_of_a_login_whose_setup_was_refused_is_closed(self):
        outcome = self.collect(self.device("refuses_setup"), connect_timeout=10)
        self.assertFalse(outcome.connected)
        self.assertTrue(self.spawned, "no spawn was recorded")
        for spawned in self.spawned:
            self.assertFalse(_alive(spawned.pid), f"the login's process {spawned.pid} was left running")

    def test_a_timeout_is_for_the_whole_answer_not_for_silence(self):
        # The fact the allowlist's `timeouts:` rest on: ten lines 0.4 s apart
        # never leave the session silent for a second, and a timeout of two
        # seconds still cuts them.
        device = self.device("privileged")
        device.connect(
            log_stdout=False, learn_hostname=True, init_exec_commands=[], init_config_commands=[],
            **collector.QUIET_CONNECT_ARGUMENTS,
        )
        self.addCleanup(device.destroy)
        started = time.monotonic()
        with self.assertRaises(Exception) as raised:
            device.execute("show interfaces", timeout=2)
        self.assertTrue(collector.is_timeout(raised.exception) or "timeout" in str(raised.exception).lower())
        self.assertLess(time.monotonic() - started, 3.5)

    def test_a_timed_out_session_is_recovered_in_place_and_the_answer_read_again(self):
        care = Resilience(recover_in_place=True, timeout_growth=3.0, relogin_limit=3, reopen_dead_session=True)
        outcome = self.collect(self.device("privileged"), command_timeout=2, resilience=care)

        self.assertTrue(outcome.connected, outcome.error)
        self.assertEqual(len(self.spawned), 1, "a second login was made")
        self.assertEqual(outcome.relogins, 0)
        results = {result.command: result for result in outcome.commands}
        slow = (self.dir / "snapshot" / results["show interfaces"].raw_file).read_text(encoding="utf-8")
        self.assertEqual(slow.split(), _slow_answer(10).split())
        # The command after it reads its own answer, not the tail of that one.
        after = (self.dir / "snapshot" / results["show inventory"].raw_file).read_text(encoding="utf-8")
        self.assertEqual(after.strip(), "NAME: Chassis, DESCR: a chassis")

    def test_a_session_killed_between_commands_is_reopened_by_the_engine_and_counted(self):
        real = collector._execute
        killed = []

        def killing(device, policy, os_name, command, timeout):
            answer = real(device, policy, os_name, command, timeout)
            if command == "show interfaces" and not killed:
                # The line is cleared once the answer is in, as an idle
                # timeout or `clear line` does it: between two commands.
                killed.append(device.default.spawn.pid)
                os.kill(killed[0], signal.SIGKILL)
                deadline = time.monotonic() + 5
                while device.connected and time.monotonic() < deadline:
                    time.sleep(0.05)
            return answer

        care = Resilience(reopen_dead_session=True, relogin_limit=3)
        with mock.patch.object(collector, "_execute", killing):
            outcome = self.collect(self.device("privileged"), command_timeout=20, resilience=care)

        self.assertTrue(killed)
        self.assertEqual(outcome.relogins, 1)
        self.assertEqual(len(self.spawned), 2)
        results = {result.command: result for result in outcome.commands}
        after = (self.dir / "snapshot" / results["show inventory"].raw_file).read_text(encoding="utf-8")
        self.assertEqual(after.strip(), "NAME: Chassis, DESCR: a chassis")
        self.assertFalse([result for result in outcome.commands if result.status == "failed"])


if __name__ == "__main__":
    unittest.main()
