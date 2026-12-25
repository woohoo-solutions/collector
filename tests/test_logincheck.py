"""`init --check`: one login per device, in turn, and no third attempt with a refused password.

The device and pyATS are stand-ins; nothing here opens a session. The fix
tests are DiscoNet's (disconet/tests/test_wizard.py), moved with the code.
"""

from __future__ import annotations

import os
import sys
import types
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from netstate import builder, inventory
from netstate import collector as engine
from netstate.inventory import OPEN, Host
from netstate.logincheck import (
    MAX_PASSWORD_REFUSALS,
    LoginCheck,
    apply_login_fixes,
    check_logins,
    password_refused,
)
from netstate.testbedgen import EstatePlan, JumpHost, render
from tests.test_collector_enable import OwnTempDirectoryTestCase
from tests.test_init import InADirectory, answers

REFUSED_DIALOG = "Password: \nPermission denied, please try again.\nPassword: \n"


class FakeDevice:
    """A pyATS device whose login does what the script for its name says."""

    def __init__(self, name: str, address: str, script: dict, connects: list[str]):
        self.name = name
        self.connections = {"cli": {"ip": address}}
        self.custom: dict = {}
        self._script = script
        self._connects = connects

    def connect(self, **kwargs) -> None:
        self._connects.append(self.name)
        outcome = self._script.get(self.name, "ok")
        if outcome == "refused":
            Path(kwargs["logfile"]).write_text(REFUSED_DIALOG, encoding="utf-8")
            raise ConnectionError(f"failed to connect to {self.name}")
        if outcome == "timeout":
            raise TimeoutError(f"failed to connect to {self.name}: timed out")
        if outcome != "ok":
            Path(kwargs["logfile"]).write_text(outcome, encoding="utf-8")

    def disconnect(self) -> None:
        pass


def logins(names: list[str], script: dict, plan: EstatePlan | None = None, testbed_path="testbed.yaml", **kwargs):
    """check_logins over stand-in devices; returns (report, the names logged in to, in order)."""
    connects: list[str] = []
    devices = {name: FakeDevice(name, f"192.0.2.{index}", script, connects) for index, name in enumerate(names, 1)}
    testbed = SimpleNamespace(devices=devices)
    genie = types.ModuleType("genie")
    genie_testbed = types.ModuleType("genie.testbed")
    genie_testbed.load = lambda path: testbed
    with mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}), \
            mock.patch.dict(os.environ), \
            mock.patch.object(engine, "login_dialog", new=lambda prompts: None):
        report = check_logins(plan or EstatePlan(name="lab"), testbed_path, **kwargs)
    return report, connects


class APasswordRefusedTwiceIsNotTriedAThirdTime(OwnTempDirectoryTestCase):
    NAMES = ["r1", "r2", "r3", "r4", "r5"]

    def test_two_refusals_in_a_row_stop_the_check(self):
        report, connects = logins(self.NAMES, {name: "refused" for name in self.NAMES})
        self.assertEqual(MAX_PASSWORD_REFUSALS, 2)
        self.assertEqual(connects, ["r1", "r2"])
        self.assertEqual([check.refused for check in report.checks], [True, True])
        self.assertEqual(report.not_tried, {"1": ["r3", "r4", "r5"]})
        self.assertTrue(report.stopped)

    def test_the_stop_is_said_in_one_line_naming_the_login(self):
        report, _connects = logins(self.NAMES, {name: "refused" for name in self.NAMES})
        (line,) = report.stop_lines()
        self.assertNotIn("\n", line)
        self.assertIn("Stopped after 2 password refusals in a row for the login in DISCONET_USERNAME", line)
        self.assertIn("3 device(s) were not tried", line)
        self.assertIn("not locked out", line)

    def test_a_login_that_works_in_between_starts_the_count_again(self):
        report, connects = logins(self.NAMES, {"r1": "refused", "r3": "refused"})
        self.assertEqual(connects, self.NAMES)
        self.assertFalse(report.stopped)
        self.assertEqual([check.name for check in report.failed], ["r1", "r3"])

    def test_a_failure_that_is_not_a_refusal_neither_counts_nor_clears(self):
        # r2 times out: no password reached an AAA server. r1 and r3 are still
        # two refusals with no success between them.
        report, connects = logins(self.NAMES, {"r1": "refused", "r2": "timeout", "r3": "refused"})
        self.assertEqual(connects, ["r1", "r2", "r3"])
        self.assertEqual(report.not_tried, {"1": ["r4", "r5"]})
        self.assertFalse(report.checks[1].refused)

    def test_devices_that_all_time_out_are_all_tried(self):
        report, connects = logins(self.NAMES, {name: "timeout" for name in self.NAMES})
        self.assertEqual(connects, self.NAMES)
        self.assertFalse(report.stopped)

    def test_the_logins_are_made_one_at_a_time_in_the_testbed_s_order(self):
        _report, connects = logins(self.NAMES, {})
        self.assertEqual(connects, self.NAMES)

    def test_a_device_on_another_credential_is_still_tried(self):
        testbed = self.tempdir / "testbed.yaml"
        testbed.write_text(
            "devices:\n"
            "  r1:\n    os: iosxe\n"
            "  r2:\n    os: iosxe\n"
            "  r3:\n    os: iosxe\n"
            "  r4:\n    os: iosxe\n    credentials:\n      default:\n"
            "        username: \"%ENV{DISCONET_USERNAME_2}\"\n",
            encoding="utf-8",
        )
        report, connects = logins(["r1", "r2", "r3", "r4"], {"r1": "refused", "r2": "refused"}, testbed_path=testbed)
        self.assertEqual(connects, ["r1", "r2", "r4"])
        self.assertEqual(report.not_tried, {"1": ["r3"]})

    def test_what_a_refused_password_looks_like(self):
        for dialog in (REFUSED_DIALOG, "ops@192.0.2.1: Permission denied (publickey,password).",
                       "% Authentication failed", "% Login invalid", "Login incorrect", "% Bad passwords"):
            self.assertTrue(password_refused("ConnectionError: failed to connect to r1", dialog), dialog)
        self.assertTrue(password_refused("CredentialsExhaustedError: failed to connect to r1"))
        for dialog in ("ssh: connect to host 192.0.2.1 port 22: Connection timed out",
                       "Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found",
                       "Host key verification failed.", "% Invalid input detected at '^' marker."):
            self.assertFalse(password_refused("ConnectionError: failed to connect to r1", dialog), dialog)


class TheCheckLogsInAsTheCollectionDoes(OwnTempDirectoryTestCase):
    def test_unicon_is_kept_from_asking_the_device_anything_itself(self):
        seen: list[dict] = []

        class Device(FakeDevice):
            def connect(self, **kwargs):
                seen.append(kwargs)

        testbed = SimpleNamespace(devices={"r1": Device("r1", "192.0.2.11", {}, [])})
        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = lambda path: testbed
        with mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}), \
                mock.patch.object(engine, "login_dialog", new=lambda prompts: "<dialog>"):
            report = check_logins(EstatePlan(name="lab"), "testbed.yaml")
        self.assertTrue(report.checks[0].ok)
        self.assertIs(seen[0]["operating_mode"], True)
        self.assertIs(seen[0]["learn_os_version"], False)
        self.assertEqual((seen[0]["init_exec_commands"], seen[0]["init_config_commands"]), ([], []))
        self.assertEqual(seen[0]["connect_reply"], "<dialog>")

    def test_the_prompt_names_the_os_and_the_dialog_is_removed(self):
        report, _connects = logins(["r1"], {"r1": "RP/0/RP0/CPU0:r1#\n"})
        self.assertEqual(report.checks[0].detected_os, "iosxr")
        self.assertEqual(list(self.tempdir.iterdir()), [])

    def test_a_failed_login_still_leaves_no_dialog_behind(self):
        report, _connects = logins(["r1"], {"r1": "refused"})
        self.assertFalse(report.checks[0].ok)
        self.assertEqual(list(self.tempdir.iterdir()), [])

    def test_the_jump_host_is_not_a_device_to_check_and_silent_ones_are_skipped(self):
        plan = EstatePlan(name="lab", jump=JumpHost("192.0.2.250"))
        _report, connects = logins(["jump-host", "r1", "r2", "r3"], {}, plan=plan, skip=["r2"])
        self.assertEqual(connects, ["r1", "r3"])

    def test_a_limit_checks_only_the_first_devices(self):
        _report, connects = logins(["r1", "r2", "r3"], {}, limit=2)
        self.assertEqual(connects, ["r1", "r2"])


class LoginFixTests(unittest.TestCase):
    """What a failed login proves, applied where it is true."""

    def plan(self) -> EstatePlan:
        return EstatePlan(
            name="lab",
            hosts=[
                Host("192.0.2.11", os="iosxe"),
                Host("192.0.2.12", os="iosxe"),
                Host("192.0.2.16", os="iosxr"),
            ],
            default_os="iosxe",
            allow_legacy_ssh=True,
        )

    def test_a_crypto_failure_is_not_written_where_init_was_not_told_to(self):
        plan = self.plan()
        plan.allow_legacy_ssh = False
        withheld: list[str] = []
        applied = apply_login_fixes(plan, [
            LoginCheck(name="a", address="192.0.2.11", ok=False, suggests="legacy_ssh"),
            LoginCheck(name="b", address="192.0.2.12", ok=False, suggests="legacy_ssh"),
        ], withheld)
        self.assertEqual(plan.legacy_ssh_os, ())
        self.assertEqual(applied, [])
        self.assertEqual(len(withheld), 1)
        self.assertIn("--allow-legacy-ssh", withheld[0])

    def test_a_crypto_failure_on_one_device_applies_to_that_whole_os(self):
        plan = self.plan()
        applied = apply_login_fixes(plan, [
            LoginCheck(name="a", address="192.0.2.11", ok=False, suggests="legacy_ssh"),
        ])
        self.assertEqual(plan.legacy_ssh_os, ("iosxe",))
        self.assertTrue(plan.wants_legacy_ssh(plan.hosts[1]))
        self.assertFalse(plan.wants_legacy_ssh(plan.hosts[2]))
        self.assertEqual(len(applied), 1)

    def test_a_privilege_failure_applies_to_that_whole_os(self):
        plan = self.plan()
        apply_login_fixes(plan, [
            LoginCheck(name="a", address="192.0.2.16", ok=False, suggests="double_enable"),
        ])
        self.assertEqual(plan.double_enable_os, ("iosxr",))

    def test_a_device_that_logged_in_proves_nothing_to_fix(self):
        plan = self.plan()
        self.assertEqual(apply_login_fixes(plan, [LoginCheck(name="a", address="192.0.2.11", ok=True)]), [])
        self.assertEqual(plan.legacy_ssh_os, ())

    def test_a_failure_that_names_no_fix_changes_nothing(self):
        plan = self.plan()
        self.assertEqual(
            apply_login_fixes(plan, [LoginCheck(name="a", address="192.0.2.11", ok=False, suggests="")]), []
        )

    def test_the_same_fix_is_not_reported_twice(self):
        plan = self.plan()
        applied = apply_login_fixes(plan, [
            LoginCheck(name="a", address="192.0.2.11", ok=False, suggests="legacy_ssh"),
            LoginCheck(name="b", address="192.0.2.12", ok=False, suggests="legacy_ssh"),
        ])
        self.assertEqual(len(applied), 1)

    def test_a_proven_fix_beats_the_fleet_wide_answer(self):
        plan = EstatePlan(hosts=[Host("192.0.2.11", os="iosxr", note="legacy_ssh")])
        self.assertTrue(plan.wants_legacy_ssh(plan.hosts[0]))


class OsFromLoginCheckTests(unittest.TestCase):
    """A login that 'worked' under the wrong plugin is the failure to catch."""

    def plan(self) -> EstatePlan:
        return EstatePlan(
            name="lab",
            hosts=[Host("192.0.2.2", os="iosxe"), Host("192.0.2.12", os="iosxe")],
            default_os="iosxe",
        )

    def test_a_detected_os_is_written_to_that_device_alone(self):
        plan = self.plan()
        applied = apply_login_fixes(plan, [
            LoginCheck(name="a", address="192.0.2.12", ok=True, detected_os="iosxr"),
        ])
        self.assertEqual(plan.hosts[1].os, "iosxr")
        self.assertEqual(plan.hosts[0].os, "iosxe")
        self.assertTrue(any("os: corrected on 1 device" in line for line in applied))

    def test_a_detection_that_agrees_changes_nothing(self):
        plan = self.plan()
        self.assertEqual(
            apply_login_fixes(plan, [LoginCheck(name="a", address="192.0.2.2", ok=True, detected_os="iosxe")]), []
        )

    def test_a_guess_the_prompt_confirms_is_a_guess_no_longer(self):
        plan = EstatePlan(name="lab", hosts=[Host("192.0.2.2")], default_os="iosxe")
        self.assertIn("# guessed —", render(plan))
        apply_login_fixes(plan, [LoginCheck(name="a", address="192.0.2.2", ok=True, detected_os="iosxe")])
        self.assertNotIn("# guessed —", render(plan))

    def test_no_detection_leaves_the_guess_alone(self):
        plan = self.plan()
        apply_login_fixes(plan, [LoginCheck(name="a", address="192.0.2.2", ok=True, detected_os="")])
        self.assertEqual(plan.hosts[0].os, "iosxe")

    def test_a_failed_login_can_still_name_the_os(self):
        plan = self.plan()
        apply_login_fixes(plan, [
            LoginCheck(name="a", address="192.0.2.12", ok=False,
                       error="the second enable failed", detected_os="iosxr"),
        ])
        self.assertEqual(plan.hosts[1].os, "iosxr")
        self.assertEqual(plan.double_enable_os, ())

    def test_the_rendered_testbed_carries_the_corrected_os(self):
        plan = self.plan()
        apply_login_fixes(plan, [LoginCheck(name="x", address="192.0.2.12", ok=True, detected_os="iosxr")])
        text = render(plan)
        block = text[text.index("dev_192_0_2_12:"):]
        self.assertIn("os: iosxr", block.splitlines()[1])


class InitWithCheck(InADirectory):
    """`init --check` end to end: the testbed is written, checked, and written again."""

    def check(self, script: dict, environment: dict, interactive=False, typed=None, telnet=(), **wanted):
        table = {(f"192.0.2.{n}", 23 if n in telnet else 22): OPEN for n in range(1, 6)}
        connects: list[str] = []
        typed = dict(typed or {})
        asked: list[str] = []

        def loader(path):
            import yaml

            names = [name for name in yaml.safe_load(Path(path).read_text())["devices"]]
            return SimpleNamespace(devices={
                name: FakeDevice(name, name.replace("dev_", "").replace("_", "."), script, connects)
                for name in names
            })

        def ask(prompt):
            asked.append(prompt)
            return typed[prompt.split()[0].rstrip(":")]

        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = loader
        terminal = self.terminal(interactive=interactive, ask=ask, ask_secret=ask)
        with mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}), \
                mock.patch.dict(os.environ, environment, clear=False), \
                mock.patch.object(engine, "login_dialog", new=lambda prompts: None), \
                mock.patch.object(inventory, "probe_outcome", answers(table)):
            for name in ("DISCONET_USERNAME", "DISCONET_PASSWORD", "DISCONET_ENABLE_PASSWORD"):
                if name not in environment:
                    os.environ.pop(name, None)
            result = builder.run_init(self.request(subnets=["192.0.2.0/29"], check=True, **wanted), terminal)
        return result, connects, asked

    ENVIRONMENT = {"DISCONET_USERNAME": "ops", "DISCONET_PASSWORD": "x", "DISCONET_ENABLE_PASSWORD": "x"}

    def test_every_device_is_logged_in_to_and_the_os_it_proved_is_written(self):
        result, connects, asked = self.check({"dev_192_0_2_3": "RP/0/RP0/CPU0:pe3#\n"}, self.ENVIRONMENT)
        self.assertEqual(len(connects), 5)
        self.assertEqual(asked, [])
        self.assertEqual(self.devices()["dev_192_0_2_3"]["os"], "iosxr")
        self.assertIn("os: corrected on 1 device(s) from the login prompt", self.printed())
        self.assertIn("Logins:    5 ok, 0 failed", self.printed())
        self.assertTrue(result.complete)

    def test_no_telnet_leaves_a_telnet_only_device_out_of_the_check(self):
        # Without the flag it is logged in to, in clear, as the testbed says.
        result, connects, _ = self.check({}, self.ENVIRONMENT, telnet=(2, 4))
        self.assertEqual(len(connects), 5)
        self.output.unlink()
        result, connects, _ = self.check({}, self.ENVIRONMENT, telnet=(2, 4), no_telnet=True)
        self.assertEqual(connects, ["dev_192_0_2_1", "dev_192_0_2_3", "dev_192_0_2_5"])
        self.assertIn("telnet only and --no-telnet given: dev_192_0_2_2, dev_192_0_2_4", self.printed())
        self.assertIn("Login check: 3 device(s)", self.printed())
        self.assertEqual(self.devices()["dev_192_0_2_2"]["connections"]["cli"]["protocol"], "telnet")
        self.assertTrue(builder.next_steps(result, no_telnet=True)[-1].endswith(" --no-telnet"))
        self.assertFalse(builder.next_steps(result)[-1].endswith("--no-telnet"))

    def test_no_telnet_with_nothing_but_telnet_logs_in_nowhere_and_says_why(self):
        result, connects, _ = self.check({}, self.ENVIRONMENT, telnet=range(1, 6), no_telnet=True)
        self.assertEqual(connects, [])
        self.assertIn("Login check not run: every device that answered is telnet only", self.printed())
        self.assertFalse(result.complete)

    def test_the_stop_after_two_refusals_is_printed_and_the_testbed_stays_written(self):
        result, connects, _asked = self.check(
            {f"dev_192_0_2_{n}": "refused" for n in range(1, 6)}, self.ENVIRONMENT
        )
        self.assertEqual(connects, ["dev_192_0_2_1", "dev_192_0_2_2"])
        self.assertIn("Stopped after 2 password refusals in a row for the login in DISCONET_USERNAME: "
                      "3 device(s) were not tried", self.printed())
        self.assertIn("Logins:    0 ok, 2 failed, 3 not tried", self.printed())
        self.assertEqual(len(self.devices()), 5)
        self.assertFalse(result.complete)

    def test_missing_logins_are_asked_for_at_a_terminal_and_held_for_the_run_only(self):
        _result, connects, asked = self.check(
            {}, {"DISCONET_USERNAME": "ops"}, interactive=True,
            typed={"DISCONET_PASSWORD": "Planted-Secret-77", "DISCONET_ENABLE_PASSWORD": "Planted-Secret-77"},
        )
        self.assertEqual(len(asked), 2)
        self.assertEqual(len(connects), 5)
        self.assertIn("Held for this run only, written nowhere: DISCONET_PASSWORD, DISCONET_ENABLE_PASSWORD",
                      self.printed())
        for path in self.directory.iterdir():
            self.assertNotIn("Planted-Secret-77", path.read_text(encoding="utf-8"), path.name)

    def test_without_a_terminal_missing_logins_skip_the_check_and_name_the_variables(self):
        result, connects, asked = self.check({}, {"DISCONET_USERNAME": "ops"})
        self.assertEqual((connects, asked), ([], []))
        self.assertIn("Login check not run: DISCONET_PASSWORD, DISCONET_ENABLE_PASSWORD are not set", self.printed())
        self.assertTrue(self.output.is_file())
        self.assertFalse(result.complete)


if __name__ == "__main__":
    unittest.main()
