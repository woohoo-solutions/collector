"""What an operator sees and does: the start question, progress, the summary, retry, Ctrl-C, errors.

Every test drives the real command line (`cli.main`) over a real
`run_collect`, with the one function that logs in to a device replaced: no
device, no host binary and no sleep is involved. The terminal is a stand-in
for stdin whose `isatty` says what the test wants.
"""

from __future__ import annotations

import ast
import io
import json
import logging
import os
import re
import signal
import sys
import tarfile
import tempfile
import threading
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from netstate import bundle, cli, collector, merge, runreport, testbedgen
from netstate import export as exports
from netstate.collector import ALL_FEATURES
from netstate.resilience import FAILURE_NO_ANSWER, FAILURE_NOT_ATTEMPTED, LoginsStopped

ROOT = Path(__file__).resolve().parents[1]
AUTH_REFUSED = "connect failed: failed to connect to {name} — Permission denied, please try again."
TIMED_OUT = "connect failed: timeout occurred after 90s waiting for a prompt"
ENVIRONMENT = {"DISCONET_USERNAME": "netops", "DISCONET_PASSWORD": "hunter2-not-a-real-one"}


def answered(name: str, os_name: str = "ios", commands: int = 3, unsupported=(), failed=(), **extra):
    extra.setdefault("access_protocol", "ssh")
    result = collector.DeviceResult(name=name, os=os_name, connected=True, privilege="privileged-exec", **extra)
    for number in range(commands):
        result.commands.append(collector.CommandResult(command=f"show thing {number}", status="parsed"))
    for command in unsupported:
        result.commands.append(collector.CommandResult(
            command=command, status="unsupported", detail="the platform rejected the command as invalid input"))
    for command in failed:
        result.commands.append(collector.CommandResult(command=command, status="failed", detail="timed out after 120s"))
    return result


def unreached(name: str, error: str, kind: str | None = None, os_name: str = "ios"):
    return collector.DeviceResult(name=name, os=os_name, connected=False, error=error.format(name=name),
                                  failure_kind=kind)


class Terminal(io.StringIO):
    """Stdin for a test: what is typed, and whether it is a terminal."""

    def __init__(self, typed: str = "", tty: bool = True):
        super().__init__(typed)
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


class OperatorCase(unittest.TestCase):
    DEVICES = (("R1", "ios"), ("R2", "ios"), ("R3", "iosxe"), ("R4", "ios"))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name).resolve()
        self.base = self.dir / "snapshots"
        self.testbed_path = self.dir / "testbed.yaml"
        self.write_testbed(self.DEVICES)
        previous = os.getcwd()
        os.chdir(self.dir)
        self.addCleanup(os.chdir, previous)
        # What each device does when it is collected, by name; the default answers.
        self.behaviour: dict[str, object] = {}
        self.collected: list[str] = []
        self.hard_exits: list[int] = []
        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = lambda path: self.testbed
        for patcher in (
            mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}),
            mock.patch.object(collector, "_collect_device", side_effect=self.collect_device),
            mock.patch.object(collector.hostkeys, "apply", return_value=[]),
            mock.patch.object(collector, "missing_clients", return_value=[]),
            mock.patch.object(cli, "_hard_exit", side_effect=self.hard_exits.append),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def write_testbed(self, devices) -> None:
        lines = ["testbed:", "  name: lab", "  credentials:", "    default:",
                 '      username: "%ENV{DISCONET_USERNAME}"', '      password: "%ENV{DISCONET_PASSWORD}"',
                 "", "devices:"]
        for number, (name, os_name) in enumerate(devices):
            lines += [f"  {name}:", f"    os: {os_name}", "    type: router", "    connections:", "      cli:",
                      "        protocol: ssh", f"        ip: 192.0.2.{number + 10}", ""]
        self.testbed_path.write_text("\n".join(lines), encoding="utf-8")
        self.testbed = SimpleNamespace(devices={
            name: SimpleNamespace(name=name, os=os_name, connections={}, custom={}, credentials={})
            for name, os_name in devices
        })

    def collect_device(self, device, policy, snapshot_root, _log, _ct, _cmd, _vr, _pl, _chosen, _prompts, gate,
                       *args, **kwargs):
        """Stands in for the login and the commands; the login gate is passed through as a real login does."""
        self.collected.append(device.name)
        gate = gate if gate is not None else mock.MagicMock()   # a run without Resilience has no gate
        try:
            with gate:
                result = self.behaviour.get(device.name, answered)
                result = result(device.name, snapshot_root) if callable(result) and result is not answered else \
                    answered(device.name, device.os) if result is answered else result
                refused = "Permission denied" in (result.error or "")
                gate.verdict(True if refused else False if result.connected else None, "the password")
        except LoginsStopped:
            return collector.DeviceResult(name=device.name, os=device.os, error=collector.NOT_ATTEMPTED_ERROR,
                                          failure_kind=FAILURE_NOT_ATTEMPTED)
        return result

    def main(self, *argv: str, typed: str = "", tty: bool = False, env=None) -> tuple[int, str]:
        out = io.StringIO()
        stdin = Terminal(typed, tty)
        environment = dict(ENVIRONMENT if env is None else env)
        with mock.patch.object(sys, "stdin", stdin), mock.patch.dict(os.environ, environment), \
                redirect_stdout(out), redirect_stderr(out):
            for name in ("DISCONET_USERNAME", "DISCONET_PASSWORD", "DISCONET_ENABLE_PASSWORD"):
                if name not in environment:
                    os.environ.pop(name, None)
            code = cli.main(list(argv))
        return code, out.getvalue()

    def collect(self, *argv: str, **kwargs) -> tuple[int, str]:
        self.collected.clear()
        return self.main("collect", "--testbed", str(self.testbed_path), "--base-dir", str(self.base),
                         "--login-interval", "0", *argv, **kwargs)

    def engine(self):
        """Watch what the command line passes to the engine."""
        patcher = mock.patch("netstate.collector.run_collect", wraps=collector.run_collect)
        watched = patcher.start()
        self.addCleanup(patcher.stop)
        return watched

    def runs(self) -> list[Path]:
        return sorted(path for path in self.base.iterdir() if (path / "manifest.json").is_file())

    def manifest(self, root: Path) -> dict:
        return json.loads((root / "manifest.json").read_text(encoding="utf-8"))

    def fail_some(self) -> None:
        """R2 refuses the password, R3 does not answer, R4 loses two commands."""
        self.behaviour = {
            "R2": lambda name, root: unreached(name, AUTH_REFUSED),
            "R3": lambda name, root: unreached(name, "no answer on TCP/22 or TCP/23", FAILURE_NO_ANSWER, "iosxe"),
            "R4": lambda name, root: answered(name, failed=("show ip route", "show ip arp")),
        }


# --------------------------------------------------------------------------
# 1. One start question
# --------------------------------------------------------------------------


class TheStartQuestion(OperatorCase):
    def test_enter_at_a_terminal_starts_with_everything(self):
        engine = self.engine()
        code, said = self.collect(typed="\n", tty=True)
        self.assertEqual(code, 0, said)
        self.assertIn("Press Enter to start, or type s and Enter for settings", said)
        self.assertEqual(sorted(engine.call_args.kwargs["features"]), sorted(ALL_FEATURES))
        self.assertEqual(self.collected, ["R1", "R2", "R3", "R4"])

    def test_what_will_happen_is_said_before_the_question(self):
        _, said = self.collect(typed="\n", tty=True)
        before = said[:said.index("Press Enter")]
        self.assertIn(f"Devices:    4 in {self.testbed_path} (3 ios, 1 iosxe)", before)
        self.assertIn("Collecting: everything", before)
        self.assertRegex(before, r"Commands:   ios \d+, iosxe \d+ show command\(s\) per device")
        self.assertIn("Access:     ssh, then ssh with legacy algorithms, then the Collector's own ssh client, "
                      "then telnet (in clear)", before)
        self.assertIn("Workers:    5 device(s) at a time", before)

    def test_the_command_counts_are_the_allowlists(self):
        policy = collector.CommandPolicy.load(collector.DEFAULT_COMMANDS_FILE)
        plan = policy.plan_for("ios")
        _, said = self.collect("--features", "none")
        self.assertIn(f"ios {len(plan.selected_parse([])) + len(plan.raw_only)},", said)
        _, said = self.collect()
        self.assertIn(f"ios {len(plan.selected_parse(None)) + len(plan.raw_only)},", said)

    def test_s_opens_the_settings_and_they_reach_the_engine(self):
        engine = self.engine()
        code, said = self.collect(typed="s\nmulticast, 3\n2\nn\n", tty=True)
        self.assertEqual(code, 0, said)
        sent = engine.call_args.kwargs
        left_out = {"multicast", ALL_FEATURES[2]}
        self.assertEqual(set(ALL_FEATURES) - set(sent["features"]), left_out)
        self.assertEqual(sent["workers"], 2)
        self.assertIn("Workers:    2 device(s) at a time", said)
        self.assertFalse(cli.settings_path(self.testbed_path).exists())

    def test_a_wrong_group_is_asked_again_and_a_bad_worker_count_changes_nothing(self):
        engine = self.engine()
        _, said = self.collect(typed="s\nbogus\nlsdb\nmany\nn\n", tty=True)
        self.assertIn("Not a group: bogus", said)
        self.assertEqual(set(ALL_FEATURES) - set(engine.call_args.kwargs["features"]), {"lsdb"})
        self.assertEqual(engine.call_args.kwargs["workers"], collector.DEFAULT_WORKERS)

    def test_remembered_settings_are_a_visible_file_used_next_time_and_removable(self):
        engine = self.engine()
        self.collect(typed="s\nmulticast,lsdb\n3\ny\n", tty=True)
        remembered = cli.settings_path(self.testbed_path)
        self.assertEqual(remembered, self.dir / "testbed.settings.yaml")
        text = remembered.read_text(encoding="utf-8")
        self.assertIn("features: all,-lsdb,-multicast", text)
        self.assertIn("workers: 3", text)
        self.assertIn("Delete this file", text)
        self.assertIn("A flag on the command line always wins", text)
        # The next run, with nobody at a terminal, uses it and says where it came from.
        _, said = self.collect()
        sent = engine.call_args.kwargs
        self.assertEqual(set(ALL_FEATURES) - set(sent["features"]), {"multicast", "lsdb"})
        self.assertEqual(sent["workers"], 3)
        self.assertIn(f"remembered in {remembered}", said)
        # A flag always wins.
        self.collect("--features", "all", "--workers", "7")
        sent = engine.call_args.kwargs
        self.assertEqual(sorted(sent["features"]), sorted(ALL_FEATURES))
        self.assertEqual(sent["workers"], 7)
        # Removed, the defaults are back.
        remembered.unlink()
        self.collect()
        self.assertEqual(sorted(engine.call_args.kwargs["features"]), sorted(ALL_FEATURES))
        self.assertEqual(engine.call_args.kwargs["workers"], collector.DEFAULT_WORKERS)

    def test_a_remembered_file_that_cannot_be_used_is_said_and_ignored(self):
        engine = self.engine()
        cli.settings_path(self.testbed_path).write_text("features: all,-nonsense\n", encoding="utf-8")
        code, said = self.collect()
        self.assertEqual(code, 0, said)
        self.assertIn("is ignored", said)
        self.assertEqual(sorted(engine.call_args.kwargs["features"]), sorted(ALL_FEATURES))

    def test_yes_or_an_explicit_features_skips_the_question(self):
        for argv in (["--yes"], ["-y"], ["--features", "all"], ["--features", "all,-multicast"]):
            with self.subTest(argv=argv), mock.patch("builtins.input", side_effect=AssertionError("asked")):
                code, said = self.collect(*argv, tty=True)
                self.assertEqual(code, 0, said)
                self.assertNotIn("Press Enter", said)

    def test_without_a_terminal_nothing_is_ever_asked(self):
        with mock.patch("builtins.input", side_effect=AssertionError("asked without a terminal")), \
                mock.patch("getpass.getpass", side_effect=AssertionError("asked without a terminal")):
            code, said = self.collect(tty=False)
        self.assertEqual(code, 0, said)
        self.assertNotIn("Press Enter", said)

    def test_q_starts_nothing(self):
        code, said = self.collect(typed="q\n", tty=True)
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("Nothing was started", said)
        self.assertEqual(self.collected, [])

    def test_the_exclude_form_of_features(self):
        everything = list(ALL_FEATURES)
        self.assertEqual(cli._feature_list("all"), everything)
        self.assertEqual(cli._feature_list("none"), [])
        self.assertEqual(cli._feature_list("all,-multicast,-lsdb"),
                         [key for key in everything if key not in ("multicast", "lsdb")])
        self.assertEqual(cli._feature_list("-multicast"), [key for key in everything if key != "multicast"])
        self.assertEqual(cli._feature_list("ospf, bgp, isis, -bgp"), [k for k in everything if k in ("ospf", "isis")])
        self.assertEqual(cli._feature_list("bgp,ospf"), [key for key in everything if key in ("ospf", "bgp")])
        for bad in ("all,-bogus", "bogus", "none,-ospf", "none,ospf", "-all"):
            with self.subTest(bad=bad), self.assertRaises(cli.argparse.ArgumentTypeError):
                cli._feature_list(bad)
        self.assertIn("all,-multicast", cli.build_parser().format_help() + self.collect_help())

    @staticmethod
    def collect_help() -> str:
        parser = cli.build_parser()
        sub = next(action for action in parser._actions if action.dest == "command")
        return " ".join(sub.choices["collect"].format_help().split())


# --------------------------------------------------------------------------
# 2. Credentials
# --------------------------------------------------------------------------


class LoginsThatAreNotSet(OperatorCase):
    def test_at_a_terminal_they_are_asked_for_and_stored_nowhere(self):
        seen = {}

        def remember(name, root):
            seen.update(user=os.environ.get("DISCONET_USERNAME"), password=os.environ.get("DISCONET_PASSWORD"))
            return answered(name)

        self.behaviour = {"R1": remember}
        with mock.patch("getpass.getpass", return_value="typed-pass-9731") as secret:
            code, said = self.collect("--yes", typed="typed-user\n", tty=True, env={})
        self.assertEqual(code, 0, said)
        self.assertEqual(seen, {"user": "typed-user", "password": "typed-pass-9731"})
        secret.assert_called_once()
        self.assertIn("kept in memory for this run and written nowhere", said)
        self.assertNotIn("typed-pass-9731", said)
        for path in self.dir.rglob("*"):
            if path.is_file() and path.suffix not in (".db", ".db-wal", ".db-shm"):
                self.assertNotIn("typed-pass-9731", path.read_text(encoding="utf-8", errors="replace"), path)
            elif path.is_file():
                self.assertNotIn(b"typed-pass-9731", path.read_bytes(), path)

    def test_without_a_terminal_one_line_names_the_variable(self):
        engine = self.engine()
        code, said = self.collect(env={"DISCONET_USERNAME": "netops"})
        self.assertEqual(code, cli.EXIT_REFUSED)
        [line] = [line for line in said.splitlines() if line.startswith("Refused:")]
        self.assertIn("DISCONET_PASSWORD is not set", line)
        self.assertIn("export DISCONET_PASSWORD=", line)
        self.assertNotIn("DISCONET_USERNAME is not set", line)
        engine.assert_not_called()

    def test_a_variable_in_a_comment_or_already_set_is_not_asked_for(self):
        text = self.testbed_path.read_text(encoding="utf-8")
        self.testbed_path.write_text(text + '\n# enable: "%ENV{DISCONET_ENABLE_PASSWORD}"\n', encoding="utf-8")
        with mock.patch("builtins.input", side_effect=AssertionError("asked")):
            code, said = self.collect("--yes", tty=True)
        self.assertEqual(code, 0, said)


# --------------------------------------------------------------------------
# 3. Progress
# --------------------------------------------------------------------------


class Progress(OperatorCase):
    def test_one_line_per_finished_device(self):
        self.fail_some()
        _, said = self.collect("--workers", "1")
        lines = [line for line in said.splitlines() if re.match(r"\[\d+/4\] ", line)]
        self.assertEqual(len(lines), 4, said)
        self.assertRegex(lines[0], r"^\[1/4\] R1 ok — 3 commands, \d+ s$")
        self.assertRegex(lines[1], r"^\[2/4\] R2 FAILED — auth: the device refused the username or password, \d+ s$")
        self.assertRegex(lines[2], r"^\[3/4\] R3 FAILED — no-answer: nothing answered on TCP/22 or TCP/23, \d+ s$")
        self.assertRegex(lines[3], r"^\[4/4\] R4 PARTIAL — 3 of 5 commands, 2 failed, \d+ s$")

    def test_the_waits_are_said(self):
        said: list[str] = []
        progress = runreport.Progress(said.append, total=3, clock=iter(range(0, 1000, 38)).__next__)
        progress("started", {"snapshot_root": "snapshots/x", "devices": ["R1", "R2", "R3"]})
        progress("canary", {"name": "R1", "credential": "the testbed's default credential"})
        progress("device-started", {"name": "R1"})
        progress("device", {"result": answered("R1", commands=42)})
        progress("device", {"result": SimpleNamespace(
            as_dict=lambda: unreached("R2", TIMED_OUT).as_dict(), name="R2", transient="timeout")})
        progress("retry-wait", {"names": ["R2"], "seconds": 10.0})
        progress("device", {"result": answered("R2")})
        progress("logins-stopped", {"line": "R9 refused the login. No further login was attempted."})
        self.assertIn("Logging in to R1 alone first", said[0])
        self.assertEqual(said[1], "[1/3] R1 ok — 42 commands, 38 s")
        self.assertTrue(said[2].startswith("[2/3] R2 FAILED — timeout: the login did not finish in time"), said[2])
        self.assertIn("(will be tried again at the end)", said[2])
        self.assertIn("Waiting 10 s, then trying 1 device(s) again", said[3])
        self.assertTrue(said[4].startswith("[again] R2 ok"), said[4])
        self.assertTrue(said[5].startswith("Logins stopped: R9 refused the login"))
        self.assertEqual(progress.snapshot_root, Path("snapshots/x"))

    def test_the_runs_log_stays_off_the_terminal_unless_verbose(self):
        root = logging.getLogger()
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        kept, root.handlers = root.handlers, [handler]
        level = logging.getLogger("netstate").level

        def restore():
            root.handlers = kept
            logging.getLogger("netstate").setLevel(level)
            cli._QUIET = False

        self.addCleanup(restore)
        cli._setup_logging(False, quiet=True)
        collector.log.warning("R1: last 40 line(s) of the SSH dialog (x):\nPassword: \n% Login invalid")
        collector.log.error("R1: something the summary reports")
        self.assertEqual(stream.getvalue(), "")
        cli._setup_logging(True, quiet=True)
        collector.log.warning("R1: last 40 line(s) of the SSH dialog")
        self.assertIn("SSH dialog", stream.getvalue())
        # Another command is not quiet: a warning reaches its terminal as before.
        cli._setup_logging(False)
        stream.truncate(0)
        collector.log.warning("a warning of another command")
        self.assertIn("a warning of another command", stream.getvalue())

    def test_the_login_dialog_is_in_collect_log(self):
        def refused(name, root):
            collector.log.warning("%s: last 2 line(s) of the SSH dialog (x):\nPassword: \n%% Login invalid", name)
            return unreached(name, AUTH_REFUSED)

        self.behaviour = {"R2": refused}
        _, said = self.collect()
        self.assertNotIn("Login invalid", said)
        [root] = self.runs()
        self.assertIn("Login invalid", (root / "collect.log").read_text(encoding="utf-8"))


class UnsupportedIsNotAWarning(unittest.TestCase):
    def test_unsupported_and_unparsed_are_logged_at_info(self):
        self.assertEqual(collector._status_level("unsupported"), logging.INFO)
        self.assertEqual(collector._status_level("unparsed"), logging.INFO)
        self.assertEqual(collector._status_level("failed"), logging.WARNING)


# --------------------------------------------------------------------------
# 4. The end-of-run summary
# --------------------------------------------------------------------------


class TheSummary(OperatorCase):
    def test_a_compact_table_then_the_failures_by_cause_with_a_fix_and_a_list_to_paste(self):
        self.fail_some()
        self.behaviour["R1"] = lambda name, root: answered(name, unsupported=("show mpls ldp neighbor",))
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        rows = {line.split()[0]: line.split() for line in said.splitlines() if re.match(r"  R\d\s", line)}
        header = next(line for line in said.splitlines() if line.strip().startswith("Device "))
        self.assertEqual(header.split(), ["Device", "OS", "Reached", "Status", "Answered", "Unsupported",
                                          "No", "privilege", "Failed"])
        self.assertEqual(rows["R1"], ["R1", "ios", "ssh", "ok", "3", "1", "-", "-"])
        self.assertEqual(rows["R2"], ["R2", "ios", "-", "FAILED", "auth", "-", "-", "-", "-"])
        self.assertEqual(rows["R4"], ["R4", "ios", "ssh", "partial", "3", "-", "-", "2"])
        self.assertIn("Run ", said)
        self.assertIn("1 of 4 device(s) collected, 1 in part, 2 failed", said)
        groups = said[said.index("Not collected, by cause:"):]
        self.assertIn("  auth: 1 device(s), the device refused the username or password", groups)
        self.assertIn("    Devices: R2", groups)
        self.assertIn("  no-answer: 1 device(s), nothing answered on TCP/22 or TCP/23", groups)
        self.assertIn("  command-timeout: 1 device(s)", groups)
        self.assertEqual(groups.count("    Fix: "), 3)
        self.assertIn("not supported on 1 device(s): show mpls ldp neighbor", said)
        # No line of the table or the groups runs past a terminal's width.
        body = said[said.index("Run "):said.index("  Snapshot:")]
        self.assertLessEqual(max(len(line) for line in body.splitlines()), 100, body)

    def test_the_last_line_is_the_command_to_run_next(self):
        code, said = self.collect()
        self.assertEqual(code, 0)
        self.assertEqual(said.rstrip().splitlines()[-1],
                         f"Next: disconet-collector export --base-dir {self.base}")
        self.fail_some()
        code, said = self.collect()
        self.assertEqual(said.rstrip().splitlines()[-1],
                         f"Next: disconet-collector collect --testbed {self.testbed_path} --retry-failed "
                         f"--base-dir {self.base}")
        self.assertIn(f"To send what there is now instead: disconet-collector export --base-dir {self.base}", said)

    def test_failures_txt_holds_every_message_in_full(self):
        self.fail_some()
        long_error = AUTH_REFUSED + " " + "the dialog said so, " * 30
        self.behaviour["R2"] = lambda name, root: unreached(name, long_error)
        _, said = self.collect()
        [root] = self.runs()
        text = (root / "failures.txt").read_text(encoding="utf-8")
        self.assertIn(f"Details:  {root / 'failures.txt'}", said)
        self.assertIn(long_error.format(name="R2"), text)
        self.assertNotIn("the dialog said so, the dialog said so", said)
        self.assertIn("== auth: the device refused the username or password (1 device(s))", text)
        self.assertIn("Devices: R2", text)
        self.assertIn("show ip route: timed out after 120s", text)
        self.assertEqual(runreport.failures_text(self.manifest(root), root), text)

    def test_unsupported_commands_are_summarised_per_command(self):
        for name in ("R1", "R2", "R3"):
            self.behaviour[name] = lambda name, root: answered(
                name, unsupported=("show mpls ldp neighbor",) + (("show bfd neighbors",) if name == "R1" else ()))
        code, said = self.collect()
        self.assertEqual(code, 0, said)   # unsupported is not a failure
        notes = said[said.index("Normal on old software, not failures:"):]
        self.assertIn("not supported on 3 device(s): show mpls ldp neighbor", notes)
        self.assertIn("not supported on 1 device(s): show bfd neighbors", notes)
        self.assertLess(notes.index("3 device(s)"), notes.index("1 device(s)"))
        self.assertNotIn("Not collected, by cause", said)

    def test_a_large_estate_lists_only_the_devices_that_need_a_look(self):
        devices = {f"R{number}": answered(f"R{number}").as_dict() for number in range(1, 61)}
        devices["R7"] = unreached("R7", TIMED_OUT).as_dict()
        lines = runreport.table_lines({"devices": devices})
        self.assertEqual(len(lines), 3, lines)
        self.assertIn("R7", lines[1])
        self.assertIn("59 more device(s) ok, not listed", lines[2])

    def test_user_exec_and_the_way_in_are_said_without_a_row_of_prose(self):
        gap = answered("R1", access_protocol="telnet")
        gap.privilege = "user-exec"
        gap.host_key_trust = "accepted-new-unconfirmed"
        gap.commands.append(collector.CommandResult(command="show running-config", status="failed", privilege_gap=True))
        self.behaviour = {"R1": lambda name, root: gap}
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        [row] = [line.split() for line in said.splitlines() if line.startswith("  R1 ")]
        self.assertEqual(row, ["R1", "ios", "telnet", "ok,", "user", "EXEC", "3", "-", "1", "-"])
        self.assertIn("1 device(s) collected without privileged mode (user EXEC); 1 command(s) need it: R1", said)
        self.assertIn("Access:   1 over telnet (in clear), 1 host key(s) accepted on first use", said)
        # Nothing to retry: the same login gets the same refusal.
        self.assertTrue(said.rstrip().splitlines()[-1].startswith("Next: disconet-collector export"))


class ReasonCodes(unittest.TestCase):
    CASES = (
        ({"error": "connect failed: x — Permission denied, please try again."}, "auth"),
        ({"error": "connect failed: % Authentication failed"}, "auth"),
        ({"error": collector.NOT_ATTEMPTED_ERROR, "failure_kind": "not-attempted"}, "not-attempted"),
        ({"error": collector.NOT_ATTEMPTED_INTERRUPTED, "failure_kind": "not-attempted"}, "interrupted"),
        ({"error": "no answer on TCP/22 or TCP/23", "failure_kind": "no-answer"}, "no-answer"),
        ({"error": "connect failed: ssh: connect to host 192.0.2.1 port 22: Connection refused"}, "no-answer"),
        ({"error": "connect failed: x — the host key for this address has changed since it was pinned."},
         "host-key-changed"),
        ({"error": "connect failed: x — its host key is not pinned in known_hosts, and under --strict-host-keys"},
         "host-key"),
        ({"error": "connect failed: x — the SSH client and the device share no algorithm, so no login"},
         "negotiation"),
        ({"error": "logged in, but the testbed declares os: ios, but the login prompt is IOS XR"}, "os-mismatch"),
        ({"error": "logged in, but the second enable was refused"}, "enable"),
        ({"error": "connect failed: timeout occurred after 90s"}, "timeout"),
        ({"error": "connect failed: Connection closed by 192.0.2.1 port 22"}, "closed"),
        ({"error": "not logged in: no `ssh` client is installed on this machine (the openssh-client package)"},
         "no-client"),
        ({"error": collector.NO_USERNAME_HINT.format(env="DISCONET_USERNAME")}, "no-credential"),
        ({"error": "device has no 'os' set in the testbed"}, "testbed"),
        ({"error": "collection stopped by an unexpected error: KeyError"}, "internal"),
        ({"error": "connect failed: something nobody has seen before"}, "other"),
    )

    def test_each_failure_has_a_short_code_a_title_and_one_fix(self):
        for entry, code in self.CASES:
            with self.subTest(error=entry["error"][:50]):
                self.assertEqual(runreport.reason_code({"connected": False, **entry}), code)
        for code in {code for _entry, code in self.CASES} | set(runreport.ORDER):
            title, fix = runreport.REASONS[code]
            self.assertTrue(title and fix and "\n" not in fix, code)
        self.assertEqual(set(runreport.ORDER), set(runreport.REASONS))

    def test_the_fix_names_only_flags_that_exist(self):
        parser = cli.build_parser()
        sub = next(action for action in parser._actions if action.dest == "command")
        known = {flag for action in sub.choices["collect"]._actions for flag in action.option_strings}
        for code, (_title, fix) in runreport.REASONS.items():
            for flag in re.findall(r"--[a-z-]+", fix):
                self.assertIn(flag, known, code)


# --------------------------------------------------------------------------
# 5. Retry only what failed, into one result
# --------------------------------------------------------------------------


class RetryIntoOneResult(OperatorCase):
    def first_run(self) -> Path:
        self.fail_some()
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        [root] = self.runs()
        return root

    def test_only_what_failed_is_collected_again_and_one_snapshot_holds_the_estate(self):
        first = self.first_run()
        # R2's password is fixed, R4 answers in full, R3 is still dark.
        self.behaviour = {"R3": self.behaviour["R3"]}
        engine = self.engine()
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.assertEqual(sorted(self.collected), ["R2", "R3", "R4"])
        self.assertEqual(engine.call_args.kwargs["retry_of"], first.name)
        self.assertIn("Retrying:   3 device(s) of run", said)
        self.assertNotIn("Press Enter", said)
        first_again, retry, merged = self.runs()
        self.assertEqual(first_again, first)
        manifest = self.manifest(merged)
        self.assertEqual(sorted(manifest["devices"]), ["R1", "R2", "R3", "R4"])
        self.assertEqual({name: entry["connected"] for name, entry in manifest["devices"].items()},
                         {"R1": True, "R2": True, "R3": False, "R4": True})
        self.assertFalse(any(c["status"] == "failed" for c in manifest["devices"]["R4"]["commands"]))
        self.assertEqual([source["snapshot_id"] for source in manifest["merged_from"]], [first.name, retry.name])
        self.assertEqual(manifest["device_sources"],
                         {"R1": first.name, "R2": retry.name, "R3": retry.name, "R4": retry.name})
        self.assertEqual(manifest["retry_of"], "")
        self.assertEqual(manifest["summary"]["devices_connected"], 3)
        self.assertIn("3 of 4 device(s) collected, 1 failed", said)
        self.assertIn(f"Merged:   {first.name} and this retry ({retry.name}) into {merged.name}", said)
        # The sources are left as they were, and the merge has its own log and failures.
        self.assertEqual(self.manifest(first)["devices"]["R2"]["connected"], False)
        self.assertIn(f"collect.log of run {retry.name}", (merged / "collect.log").read_text(encoding="utf-8"))
        self.assertIn("== no-answer", (merged / "failures.txt").read_text(encoding="utf-8"))

    def test_a_second_retry_goes_back_to_the_merge_and_ends_complete(self):
        first = self.first_run()
        self.behaviour = {"R3": self.behaviour["R3"]}
        self.collect("--retry-failed")
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, 0, said)
        self.assertEqual(self.collected, ["R3"])
        newest = self.runs()[-1]
        manifest = self.manifest(newest)
        self.assertTrue(all(entry["connected"] for entry in manifest["devices"].values()))
        # A merge of a merge names the runs themselves, never the merge in between.
        ids = [source["snapshot_id"] for source in manifest["merged_from"]]
        self.assertEqual(len(ids), 3)
        self.assertEqual(ids[0], first.name)
        self.assertFalse(any(self.manifest(self.base / name).get("merged_from") for name in ids))
        self.assertEqual(said.rstrip().splitlines()[-1], f"Next: disconet-collector export --base-dir {self.base}")
        # And nothing is left to retry.
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, 0, said)
        self.assertIn("Nothing to retry", said)
        self.assertEqual(self.collected, [])

    def test_export_ships_the_merged_estate_and_the_archive_verifies(self):
        def with_files(name, root):
            result = answered(name, commands=0)
            path = Path(root) / name / "raw" / "show_version.txt"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{name} uptime is 1 day\n", encoding="utf-8")
            result.commands.append(collector.CommandResult(
                command="show version", status="raw", raw_file=str(path.relative_to(root))))
            return result

        self.behaviour = {name: with_files for name, _os in self.DEVICES}
        self.behaviour["R2"] = lambda name, root: unreached(name, TIMED_OUT)
        self.collect()
        self.behaviour["R2"] = with_files
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, 0, said)
        merged = self.runs()[-1]
        code, said = self.main("export", "--base-dir", str(self.base))
        self.assertEqual(code, 0, said)
        self.assertIn(f"Snapshot: {merged}, a run of the whole testbed merged with its retries", said)
        self.assertNotIn("WARNING", said)
        [archive] = self.base.glob("*.export.tar.gz")
        report = exports.verify_archive(archive)
        self.assertTrue(report.ok, report.problems)
        with tarfile.open(archive) as tar:
            names = tar.getnames()
            document = json.load(tar.extractfile(f"{merged.name}/export-manifest.json"))
        for name, _os in self.DEVICES:
            self.assertIn(f"{merged.name}/{name}/raw/show_version.txt", names)
        self.assertEqual(document["device_count"], 4)
        self.assertEqual(document["devices_connected"], 4)
        self.assertEqual(len(document["sources"]), 2)
        self.assertEqual(document["allowlist"]["recorded"], "at collection")
        code, said = self.main("verify", str(archive))
        self.assertEqual(code, 0, said)

    def test_export_does_not_take_a_later_run_of_a_few_devices_and_says_it_is_there(self):
        self.collect()
        [whole] = self.runs()
        self.collect("--devices", "R1,R2")
        code, said = self.main("export", "--base-dir", str(self.base))
        self.assertEqual(code, 0, said)
        self.assertIn(f"Snapshot: {whole}, the newest run of the whole testbed", said)
        self.assertIn("WARNING: 1 later run(s) are not in this archive", said)
        self.assertEqual(len(list(self.base.glob(f"{whole.name}*.export.tar.gz"))), 1)

    def test_export_warns_loudly_of_a_subset_and_of_an_interrupted_run(self):
        self.collect("--devices", "R1,R2")
        [subset] = self.runs()
        code, said = self.main("export", "--base-dir", str(self.base))
        self.assertEqual(code, 0, said)
        self.assertEqual(said.count("WARNING: THIS IS NOT THE WHOLE ESTATE."), 2)   # before and after
        self.assertIn("holds 2 device(s) only: 2 device(s) of the testbed were left out with --devices", said)
        code, said = self.main("export", "--snapshot", str(subset), "--output", str(self.dir / "named.tar.gz"))
        self.assertIn("WARNING: THIS IS NOT THE WHOLE ESTATE.", said)
        manifest = self.manifest(subset)
        manifest.update(devices_not_requested=[], interrupted={"reason": "interrupted (Ctrl-C or a signal)",
                                                               "not_collected": ["R3", "R4"]})
        (subset / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        code, said = self.main("export", "--base-dir", str(self.base), "--output", str(self.dir / "cut.tar.gz"))
        self.assertEqual(code, 0, said)
        self.assertIn("was interrupted: 2 device(s) were never collected (R3, R4)", said)

    def test_a_whole_run_with_failures_is_exported_with_a_note_not_a_warning(self):
        self.first_run()
        code, said = self.main("export", "--base-dir", str(self.base))
        self.assertEqual(code, 0, said)
        self.assertNotIn("WARNING", said)
        self.assertIn("Devices:  1 of 4 device(s) collected, 1 in part, 2 failed", said)
        self.assertIn("collect --retry-failed", said)

    def test_an_earlier_reading_is_never_replaced_by_a_failure(self):
        first = self.first_run()
        self.behaviour = {"R4": lambda name, root: unreached(name, TIMED_OUT),
                          "R3": self.behaviour["R3"]}
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        manifest = self.manifest(self.runs()[-1])
        self.assertTrue(manifest["devices"]["R4"]["connected"])
        self.assertEqual(manifest["device_sources"]["R4"], first.name)
        self.assertIn("1 kept as first collected", said)

    def test_retry_follows_a_device_finalize_renamed(self):
        first = self.first_run()
        run = merge.Run(first, merge.read_manifest(first))
        with mock.patch.object(merge, "_hostnames", return_value={"R4": "core-4"}):
            found, gone = merge.current_names(run, ["R2", "R4", "R9"], {"R1", "R2", "R3", "core-4"})
        self.assertEqual(found, {"R2": "R2", "R4": "core-4"})
        self.assertEqual(gone, ["R9"])

    def test_a_device_the_run_renamed_in_the_testbed_is_retried_and_merged_under_its_new_name(self):
        def names_itself(name, root):
            result = answered(name, commands=0, failed=("show ip route",))
            path = Path(root) / name / "raw" / "show_running-config.txt"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("hostname core-4\n!\nend\n", encoding="utf-8")
            result.commands.append(collector.CommandResult(
                command="show running-config", status="raw", raw_file=str(path.relative_to(root))))
            return result

        self.behaviour = {"R4": names_itself}
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        # The run corrected the testbed: R4's block is now called what the device calls itself.
        self.assertIn("renamed    R4 -> core-4", said)
        self.assertIn("\n  core-4:\n", self.testbed_path.read_text(encoding="utf-8"))
        # The list to paste names the device as the testbed now does.
        self.assertIn("    Devices: core-4", said)
        self.testbed.devices["core-4"] = SimpleNamespace(
            name="core-4", os="ios", connections={}, custom={}, credentials={})
        del self.testbed.devices["R4"]
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, 0, said)
        self.assertEqual(self.collected, ["core-4"])
        merged = self.manifest(self.runs()[-1])
        self.assertEqual(sorted(merged["devices"]), ["R1", "R2", "R3", "core-4"])
        self.assertEqual(merged["summary"]["devices_total"], 4)

    def test_devices_no_longer_live_in_the_testbed_are_named_and_not_retried(self):
        self.first_run()
        self.write_testbed([device for device in self.DEVICES if device[0] != "R3"])
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertIn("not retried, no longer live in", said)
        self.assertIn("R3", said)
        self.assertEqual(sorted(self.collected), ["R2", "R4"])
        self.assertEqual(code, cli.EXIT_PARTIAL, said)

    def test_nothing_to_go_back_to_is_refused_in_one_line(self):
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("there is nothing to retry", said)
        code, said = self.collect("--snapshot", str(self.base))
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("--snapshot goes with --retry-failed", said)

    def test_the_run_kinds(self):
        whole = {"devices": {"R1": {}}, "created_at": "2026-12-01T10:00:00+00:00"}
        self.assertEqual(merge.run_kind(whole), merge.WHOLE)
        self.assertEqual(merge.run_kind({**whole, "retry_of": "x"}), merge.SUBSET)
        self.assertEqual(merge.run_kind({**whole, "devices_not_requested": ["R2"]}), merge.SUBSET)
        self.assertEqual(merge.run_kind({**whole, "partial": True}), merge.PARTIAL)
        self.assertEqual(merge.run_kind({**whole, "interrupted": {"reason": "x", "not_collected": ["R2"]}}),
                         merge.CUT_SHORT)
        # A merge that filled in everything a cut-short run missed is whole.
        self.assertEqual(merge.run_kind({**whole, "merged_from": [{"snapshot_id": "a"}]}), merge.WHOLE)


# --------------------------------------------------------------------------
# 6. Finalize automatically
# --------------------------------------------------------------------------


class TheTestbedIsCorrectedAfterTheRun(OperatorCase):
    def wrong_os(self) -> None:
        self.behaviour = {
            "R1": lambda name, root: answered(name, os_name="iosxe", declared_os="ios"),
            "R2": lambda name, root: unreached(name, TIMED_OUT),
        }

    def test_what_the_run_proved_is_written_with_a_backup_and_said(self):
        self.wrong_os()
        before = self.testbed_path.read_text(encoding="utf-8")
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        after = self.testbed_path.read_text(encoding="utf-8")
        self.assertIn("os: iosxe", after.split("  R2:")[0].split("  R1:")[1])
        backup = Path(str(self.testbed_path) + ".bak")
        self.assertEqual(backup.read_text(encoding="utf-8"), before)
        self.assertIn(f"Testbed:  1 correction(s) written to {self.testbed_path} from this run; "
                      f"the file as it was is {backup}", said)
        self.assertIn("os         R1: corrected to iosxe", said)

    def test_a_device_that_failed_is_not_commented_out_so_a_retry_still_finds_it(self):
        self.wrong_os()
        self.collect()
        text = self.testbed_path.read_text(encoding="utf-8")
        self.assertIn("\n  R2:\n", text)
        self.assertNotIn("NOT REACHED", text)
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, 0, said)
        self.assertEqual(self.collected, ["R2"])

    def test_the_finalize_command_still_disables_what_was_not_reached(self):
        self.wrong_os()
        self.collect("--no-finalize")
        code, said = self.main("finalize", "--testbed", str(self.testbed_path), "--base-dir", str(self.base))
        self.assertEqual(code, 0, said)
        self.assertIn("NOT REACHED", self.testbed_path.read_text(encoding="utf-8"))

    def test_no_finalize_leaves_the_testbed_alone(self):
        self.wrong_os()
        before = self.testbed_path.read_text(encoding="utf-8")
        code, said = self.collect("--no-finalize")
        self.assertEqual(self.testbed_path.read_text(encoding="utf-8"), before)
        self.assertFalse(Path(str(self.testbed_path) + ".bak").exists())
        self.assertNotIn("Testbed:", said)

    def test_a_backup_is_never_overwritten_and_nothing_to_correct_writes_nothing(self):
        self.wrong_os()
        self.collect()
        first_backup = Path(str(self.testbed_path) + ".bak").read_text(encoding="utf-8")
        self.behaviour = {"R3": lambda name, root: answered(name, os_name="ios", declared_os="iosxe")}
        self.collect()
        self.assertEqual(Path(str(self.testbed_path) + ".bak").read_text(encoding="utf-8"), first_backup)
        self.assertTrue(Path(str(self.testbed_path) + ".bak.1").exists())
        # The same answers again: the testbed already says all of it.
        self.behaviour = {"R1": lambda name, root: answered(name, os_name="iosxe"),
                          "R3": lambda name, root: answered(name, os_name="ios")}
        self.collect()
        backups = sorted(path.name for path in self.dir.glob("testbed.yaml.bak*"))
        text = self.testbed_path.read_text(encoding="utf-8")
        _, said = self.collect()
        self.assertNotIn("Testbed:", said)
        self.assertEqual(self.testbed_path.read_text(encoding="utf-8"), text)
        self.assertEqual(sorted(path.name for path in self.dir.glob("testbed.yaml.bak*")), backups)

    def test_a_testbed_it_cannot_edit_is_said_and_the_run_stands(self):
        with mock.patch.object(testbedgen, "finalize_run", side_effect=testbedgen.TestbedError("it has no devices section")):
            code, said = self.collect()
        self.assertEqual(code, 0, said)
        self.assertIn("Testbed:  not corrected: it has no devices section", said)

    def test_the_engine_default_of_finalize_is_unchanged(self):
        import inspect

        for function in (testbedgen.finalize, testbedgen.finalize_run):
            self.assertIs(inspect.signature(function).parameters["disable_unreached"].default, True)


# --------------------------------------------------------------------------
# 7. Ctrl-C, SIGTERM, SIGHUP
# --------------------------------------------------------------------------


class Interrupted(OperatorCase):
    def interrupt_while(self, in_session=("R3",), presses: int = 1, by=None):
        """Interrupt at R2's turn while the devices named are in a session; `presses` in all."""
        started, release = threading.Event(), threading.Event()
        self.addCleanup(release.set)

        def stuck(name, root):
            started.set()
            release.wait(10)
            return answered(name)

        def interrupts(name, root):
            started.wait(10)
            if by is not None:
                by()
                release.wait(10)
                return answered(name)
            raise KeyboardInterrupt

        self.behaviour = {"R2": interrupts, **{name: stuck for name in in_session}}
        real_wait = collector.wait
        pending = [presses - 1]

        def wait(futures, *args, **kwargs):
            if pending[0]:
                pending[0] -= 1
                raise KeyboardInterrupt
            release.set()
            return real_wait(futures, *args, **kwargs)

        with mock.patch.object(collector, "wait", side_effect=wait):
            return self.collect("--workers", "4")

    def test_the_first_press_waits_for_the_devices_in_a_session_and_says_so(self):
        code, said = self.interrupt_while()
        self.assertEqual(code, cli.EXIT_INTERRUPTED, said)
        self.assertNotIn("Traceback", said)
        self.assertNotIn("KeyboardInterrupt", said)
        # R4 may be waiting for its turn to log in at that moment; it is then named too.
        self.assertRegex(said, r"Stopping: waiting for R3(, R4)? to finish \(press Ctrl-C again to abandon\)")
        self.assertRegex(said, r"\[\d/4\] R3 ok")
        self.assertIn("Interrupted. ", said)
        [root] = self.runs()
        self.assertIn(f"Snapshot: {root} (partial: the run was interrupted)", said)
        self.assertEqual(said.rstrip().splitlines()[-1],
                         f"Next: disconet-collector collect --testbed {self.testbed_path} --retry-failed "
                         f"--base-dir {self.base}")
        self.assertEqual(self.hard_exits, [])
        self.assertTrue((root / "failures.txt").is_file())
        # The testbed is not corrected from a run that was cut short.
        self.assertFalse(Path(str(self.testbed_path) + ".bak").exists())

    def test_what_finished_is_kept_and_a_retry_completes_it(self):
        self.interrupt_while()
        [root] = self.runs()
        manifest = self.manifest(root)
        self.assertIn("R2", manifest["interrupted"]["not_collected"])
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, 0, said)
        self.assertNotIn("R1", self.collected)
        self.assertIn("R2", self.collected)
        merged = self.manifest(self.runs()[-1])
        self.assertEqual(sorted(merged["devices"]), ["R1", "R2", "R3", "R4"])
        self.assertNotIn("interrupted", merged)
        self.assertEqual(merge.run_kind(merged), merge.WHOLE)

    def test_a_second_press_abandons_and_the_process_ends_with_130(self):
        code, said = self.interrupt_while(presses=2)
        self.assertEqual(code, cli.EXIT_INTERRUPTED, said)
        self.assertRegex(said, r"Stopping: waiting for R3(, R4)? to finish")
        self.assertIn("Abandoned: no longer waiting for R3", said)
        self.assertIn("still in a session when the run stopped waiting: R3", said)
        self.assertEqual(self.hard_exits, [cli.EXIT_INTERRUPTED])
        self.assertNotIn("Traceback", said)

    def test_sigterm_and_sighup_end_the_run_the_same_way(self):
        for name in ("SIGTERM", "SIGHUP"):
            with self.subTest(signal=name):
                for run in self.runs() if self.base.is_dir() else ():
                    (run / "manifest.json").unlink()
                number = getattr(signal, name)
                before = signal.getsignal(number)
                code, said = self.interrupt_while(by=lambda number=number: os.kill(os.getpid(), number))
                self.assertEqual(code, cli.EXIT_INTERRUPTED, said)
                self.assertIn("Stopping: waiting for", said)
                self.assertIn("Interrupted. ", said)
                self.assertIn("--retry-failed", said.rstrip().splitlines()[-1])
                self.assertNotIn("Traceback", said)
                self.assertIs(signal.getsignal(number), before)

    def test_ctrl_c_at_the_start_question_starts_nothing(self):
        with mock.patch("builtins.input", side_effect=KeyboardInterrupt):
            code, said = self.collect(tty=True)
        self.assertEqual(code, cli.EXIT_INTERRUPTED)
        self.assertIn("Interrupted; nothing more was done.", said)
        self.assertNotIn("Traceback", said)
        self.assertEqual(self.collected, [])

    def test_interrupted_before_any_device_finished(self):
        self.behaviour = {name: (lambda name, root: (_ for _ in ()).throw(KeyboardInterrupt())) for name, _ in self.DEVICES}
        code, said = self.collect("--workers", "1")
        self.assertEqual(code, cli.EXIT_INTERRUPTED, said)
        self.assertIn("Interrupted before any device finished; nothing was collected.", said)
        self.assertTrue(said.rstrip().splitlines()[-1].startswith("Next: disconet-collector collect --testbed"))


class TheEngineTellsWhoeverWatches(OperatorCase):
    """`notify` and `drain_patience` are new engine parameters; without them a run is what it was."""

    def test_the_defaults_tell_nobody_and_keep_the_engines_patience(self):
        import inspect

        parameters = inspect.signature(collector.run_collect).parameters
        self.assertIsNone(parameters["notify"].default)
        self.assertIsNone(parameters["drain_patience"].default)
        self.assertEqual(collector.DRAIN_PATIENCE, 1)
        self.assertEqual(list(parameters)[-2:], ["notify", "drain_patience"])

    def test_a_run_reports_its_start_and_each_device_and_survives_an_observer_that_fails(self):
        events: list[tuple[str, dict]] = []

        def notify(event, data):
            events.append((event, data))
            raise RuntimeError("an observer that fails")

        with mock.patch.dict(os.environ, ENVIRONMENT):
            manifest = collector.run_collect(self.testbed_path, base_dir=self.base, workers=1, notify=notify)
        self.assertEqual(manifest["summary"]["devices_connected"], 4)
        kinds = [event for event, _data in events]
        self.assertEqual(kinds[0], "started")
        self.assertEqual(events[0][1]["devices"], ["R1", "R2", "R3", "R4"])
        self.assertEqual(events[0][1]["snapshot_root"].name, manifest["snapshot_id"])
        self.assertEqual(kinds.count("device"), 4)
        self.assertEqual(kinds.count("device-started"), 4)
        self.assertEqual([data["result"].name for event, data in events if event == "device"],
                         ["R1", "R2", "R3", "R4"])


# --------------------------------------------------------------------------
# 8. Every message names only what exists in this product
# --------------------------------------------------------------------------


class MessagesNameOnlyThisProduct(unittest.TestCase):
    FORBIDDEN = re.compile(
        r"disconet [a-z]"            # `disconet finalize`, `disconet collect`, `disconet db list`, `disconet retry`
        r"|DiscoNet"                 # the other product's name
        r"|\.env\b|estates/"         # where the other product keeps its logins
        r"|worked example"           # a testbed this product does not ship
        r"|RUN-GUIDE|docs/"          # documents that are not installed with it
        r"|pip install"              # advice for a host that is often offline
        r"|--db\b|--db-only"         # flags of the other product
    )
    # Read, never written: what files made before 0.5 carry, and a file name `export` refuses.
    ALLOWED = {"pinned by DiscoNet", "`disconet finalize`", ".env", "a credentials file (.env)"}

    @staticmethod
    def literals(path: Path):
        """Every string literal of a module that is not a docstring, with its line."""
        tree = ast.parse(path.read_text(encoding="utf-8"))
        docstrings = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                first = node.body[0] if node.body else None
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) \
                        and isinstance(first.value.value, str):
                    docstrings.add(id(first.value))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings:
                yield node.lineno, node.value

    def test_no_string_literal_names_another_products_commands_files_or_documents(self):
        found = []
        for path in sorted((ROOT / "netstate").glob("*.py")):
            for line, text in self.literals(path):
                match = self.FORBIDDEN.search(text)
                if match and text not in self.ALLOWED:
                    found.append(f"{path.name}:{line}: {match.group(0)!r} in {text[:80]!r}")
        self.assertEqual(found, [])

    def test_the_scan_finds_what_it_is_for(self):
        for text in ("run `disconet finalize`", "see `disconet db list`", "`disconet retry` wrote",
                     "Set it in .env beside the code", "estates/<name>/.env", "DiscoNet never accepts a key",
                     "testbed.yaml carries a worked example on R1", "(docs/RUN-GUIDE.md)",
                     "pip install asyncssh", "Point --db at the database"):
            self.assertRegex(text, self.FORBIDDEN)
        for text in ("disconet-collector finalize", "DISCONET_USERNAME", "<REDACTED BY DISCONET>", "disconet-ssh",
                     "disconet.db", "the environment"):
            self.assertNotRegex(text, self.FORBIDDEN)

    def test_every_command_a_message_names_exists(self):
        parser = cli.build_parser()
        sub = next(action for action in parser._actions if action.dest == "command")
        named = set()
        for path in sorted((ROOT / "netstate").glob("*.py")):
            for _line, text in self.literals(path):
                named.update(re.findall(r"disconet-collector ([a-z][a-z-]+)", text))
        self.assertTrue({"collect", "export", "init", "finalize", "support-bundle"} <= named, named)
        self.assertEqual(named - set(sub.choices), set())

    def test_the_product_is_called_the_collector(self):
        _, description = cli.build_parser().description.split(":", 1) if ":" in cli.build_parser().description \
            else ("", cli.build_parser().description)
        self.assertTrue(cli.build_parser().description.startswith("The Collector"))
        self.assertIn("the Collector", runreport.REASONS["internal"][0])


class FilesWrittenBeforeTheSweepStillRead(unittest.TestCase):
    def test_a_pin_commented_by_an_earlier_release_keeps_its_origin(self):
        from netstate import hostkeys

        key = "AAAAC3NzaC1lZDI1NTE5AAAAIGtq0m4n3p2yq0tq5vX1o0n3m7k4q1x8d7l2c9w0e6r5"
        with tempfile.TemporaryDirectory() as folder:
            pins = Path(folder) / "known_hosts"
            pins.write_text(
                "# R1: pinned by DiscoNet 2026-10-01T10:00:00Z accepted on first use: the fingerprint was "
                f"confirmed by nobody\n192.0.2.10 ssh-ed25519 {key}\n\n"
                "# R2: pinned by the Collector 2026-12-01T10:00:00Z after the fingerprint was confirmed\n"
                f"192.0.2.11 ssh-ed25519 {key}\n\n192.0.2.12 ssh-ed25519 {key}\n", encoding="utf-8")
            self.assertEqual(hostkeys.pin_origin(pins, "192.0.2.10"), hostkeys.PINNED_UNCONFIRMED)
            self.assertEqual(hostkeys.pin_origin(pins, "192.0.2.11"), hostkeys.PINNED_CONFIRMED)
            self.assertEqual(hostkeys.pin_origin(pins, "192.0.2.12"), hostkeys.PINNED_BY_HAND)
        self.assertEqual(hostkeys.PINNED_BY, "pinned by the Collector")


# --------------------------------------------------------------------------
# 9. Errors a non-developer can act on
# --------------------------------------------------------------------------


class PlainErrors(OperatorCase):
    CLASS_NAME = re.compile(r"\b[A-Z]\w+(Error|Exception)\b|Traceback|Errno")

    def refused(self, *argv, **kwargs) -> str:
        engine = self.engine()
        code, said = self.collect(*argv, **kwargs)
        self.assertEqual(code, cli.EXIT_REFUSED, said)
        engine.assert_not_called()
        self.assertNotRegex(said, self.CLASS_NAME)
        lines = [line for line in said.splitlines() if line.startswith("Refused:")]
        self.assertTrue(lines, said)
        return "\n".join(lines)

    def test_a_testbed_that_is_not_there(self):
        self.testbed_path.unlink()
        said = self.refused()
        self.assertEqual(said, f"Refused: the testbed {self.testbed_path} is not there. Pass --testbed PATH, or "
                               f"write one with `disconet-collector init`.")

    def test_a_testbed_that_is_a_directory_or_cannot_be_read(self):
        self.testbed_path.unlink()
        self.testbed_path.mkdir()
        self.assertIn("is a directory, not a testbed file", self.refused())
        self.testbed_path.rmdir()
        self.testbed_path.write_text("devices: {}\n", encoding="utf-8")
        with mock.patch.object(Path, "read_text", side_effect=PermissionError(13, "Permission denied")):
            self.assertIn("cannot be read: this user has no permission to read it", self.refused())
        self.testbed_path.write_bytes(b"\xff\xfe\x00devices")
        self.assertIn("is not a text file", self.refused())

    def test_a_yaml_mistake_names_the_line_and_quotes_nothing(self):
        text = self.testbed_path.read_text(encoding="utf-8")
        broken = text.replace('      password: "%ENV{DISCONET_PASSWORD}"', '      password: "s3cret-typed-here')
        self.testbed_path.write_text(broken, encoding="utf-8")
        said = self.refused()
        self.assertEqual(len(said.splitlines()), 1)
        self.assertRegex(said, r"is not valid YAML: .*at line \d+, column \d+")
        self.assertNotIn("s3cret-typed-here", said)

    def test_an_unknown_os_names_the_device_the_line_and_the_known_ones(self):
        self.write_testbed((("R1", "ios"), ("R2", "iosx"), ("R3", "cisco")))
        said = self.refused()
        first, second = said.splitlines()
        self.assertEqual(first, f"Refused: R2 has os: iosx (line 18 of {self.testbed_path}), which the Collector "
                                f"does not know. Known: {', '.join(collector.CommandPolicy.load().os_names)}.")
        self.assertIn("R3 has os: cisco (line 26", second)

    def test_an_unknown_os_on_a_device_the_run_does_not_touch_stops_nothing(self):
        self.write_testbed((("R1", "ios"), ("R2", "iosx")))
        del self.testbed.devices["R2"]
        code, said = self.collect("--devices", "R1")
        self.assertEqual(code, 0, said)
        self.assertEqual(self.collected, ["R1"])

    def test_a_defect_in_the_middle_of_a_run_keeps_what_finished_and_says_where(self):
        with mock.patch.object(collector, "_build_manifest", wraps=collector._build_manifest) as built:
            built.side_effect = [RuntimeError("the manifest could not be built"), mock.DEFAULT]
            code, said = self.collect("--workers", "1")
        self.assertEqual(code, cli.EXIT_INTERNAL, said)
        self.assertNotIn("Traceback", said)
        self.assertRegex(said, r"Internal error; details written to \S+")
        [root] = self.runs()
        self.assertIn(f"The 4 device(s) that finished before it are kept in {root}.", said)
        self.assertIn("--retry-failed", said.rstrip().splitlines()[-1])

    def test_a_testbed_with_no_devices(self):
        self.testbed_path.write_text("testbed:\n  name: lab\n", encoding="utf-8")
        self.assertIn("defines no devices", self.refused())

    def test_no_testbed_at_a_terminal_points_to_init(self):
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", Terminal(tty=True)), redirect_stdout(out), \
                mock.patch.object(cli, "DEFAULT_TESTBED", str(self.dir / "absent.yaml")):
            code = cli.main(["collect"])
        self.assertEqual(code, cli.EXIT_REFUSED)
        self.assertIn("Refused: no testbed. Pass --testbed PATH, or write one first with "
                      "`disconet-collector init --subnet <your management subnet>`.", out.getvalue())
        self.assertNotRegex(out.getvalue(), self.CLASS_NAME)

    def test_the_testbed_in_this_directory_is_taken_without_the_flag(self):
        code, said = self.main("collect", "--base-dir", str(self.base), "--login-interval", "0")
        self.assertEqual(code, 0, said)
        self.assertIn("Devices:    4 in testbed.yaml", said)

    def test_an_internal_defect_is_one_line_and_its_traceback_is_in_a_file(self):
        with mock.patch("netstate.collector.run_collect",
                        side_effect=RuntimeError("worker failed on 'enable secret 5 $1$abcd$efghijklmnopqrstuv'")):
            code, said = self.collect()
        self.assertEqual(code, cli.EXIT_INTERNAL, said)
        self.assertNotIn("Traceback", said)
        self.assertNotIn("RuntimeError", said)
        [line] = [line for line in said.splitlines() if line.startswith("Internal error")]
        found = re.fullmatch(r"Internal error; details written to (\S+)", line)
        self.assertTrue(found, line)
        report = Path(found.group(1))
        self.assertEqual(report.parent, self.dir)
        text = report.read_text(encoding="utf-8")
        self.assertIn("Traceback (most recent call last):", text)
        self.assertIn("RuntimeError: worker failed on 'enable secret", text)
        self.assertNotIn("$1$abcd$efghijklmnopqrstuv", text)
        self.assertRegex(text, r'File ".*cli\.py", line \d+')

    def test_the_other_commands_refuse_in_plain_words_too(self):
        for argv in (["export", "--snapshot", str(self.dir / "absent")],
                     ["finalize", "--snapshot", str(self.dir / "absent")],
                     ["support-bundle", "--snapshot", str(self.dir / "absent")],
                     ["support-bundle", "--base-dir", str(self.dir / "absent")]):
            with self.subTest(argv=argv):
                code, said = self.main(*argv)
                self.assertEqual(code, cli.EXIT_REFUSED, said)
                self.assertNotRegex(said, self.CLASS_NAME)


# --------------------------------------------------------------------------
# 10. support-bundle
# --------------------------------------------------------------------------


class SupportBundle(OperatorCase):
    SECRET = ENVIRONMENT["DISCONET_PASSWORD"]

    def failed_run(self) -> Path:
        def refused(name, root):
            path = Path(root) / name / "connect.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"Username: netops\nPassword: {self.SECRET}\n% Login invalid\n"
                            f" enable secret 5 $1$abcd$efghijklmnopqrstuv\n", encoding="utf-8")
            result = unreached(name, AUTH_REFUSED)
            result.connect_log = f"{name}/connect.log"
            return result

        def with_output(name, root):
            path = Path(root) / name / "raw" / "show_version.txt"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("device output\n", encoding="utf-8")
            result = answered(name)
            result.connect_log = f"{name}/connect.log"
            (Path(root) / name / "connect.log").write_text("a login that worked\n", encoding="utf-8")
            return result

        self.behaviour = {"R1": with_output, "R2": refused}
        self.collect("--workers", "1")
        [root] = self.runs()
        with (root / "collect.log").open("a", encoding="utf-8") as handle:
            handle.write(f"a line a library logged with {self.SECRET} in it\n"
                         f"snmp-server community s3cr3tcomm RO\n")
        return root

    def members(self, archive: Path) -> dict[str, str]:
        with tarfile.open(archive) as tar:
            return {info.name: tar.extractfile(info).read().decode("utf-8") for info in tar.getmembers()}

    def test_it_packs_the_log_the_failed_dialogs_the_manifest_failures_and_versions(self):
        root = self.failed_run()
        code, said = self.main("support-bundle", "--base-dir", str(self.base))
        self.assertEqual(code, 0, said)
        archive = self.base / f"{root.name}.support.tar.gz"
        files = self.members(archive)
        top = f"support-{root.name}"
        self.assertEqual(set(files), {f"{top}/version.txt", f"{top}/manifest.json", f"{top}/failures.txt",
                                      f"{top}/collect.log", f"{top}/R2/connect.log"})
        # Each file it holds is listed, and nothing was sent.
        for name in ("version.txt", "manifest.json", "failures.txt", "collect.log", "R2/connect.log"):
            self.assertRegex(said, rf"\n    {re.escape(name)}  \(")
        self.assertIn("Holds 5 file(s)", said)
        self.assertIn("Nothing was sent.", said)
        self.assertIn("It holds no device output (raw/, state/) and no testbed.", said)
        from netstate import __version__

        self.assertIn(f"disconet-collector {__version__}", files[f"{top}/version.txt"])
        self.assertIn("python ", files[f"{top}/version.txt"])
        self.assertEqual(json.loads(files[f"{top}/manifest.json"])["snapshot_id"], root.name)
        self.assertIn("== auth", files[f"{top}/failures.txt"])

    def test_everything_in_it_is_redacted_again(self):
        root = self.failed_run()
        with mock.patch.dict(os.environ, ENVIRONMENT):
            packed = bundle.build_bundle(root)
        files = self.members(packed.path)
        everything = "\n".join(files.values())
        self.assertNotIn(self.SECRET, everything)
        self.assertNotIn("$1$abcd$efghijklmnopqrstuv", everything)
        self.assertNotIn("s3cr3tcomm", everything)
        self.assertIn(collector.REDACTION_MARKER, files[f"support-{root.name}/R2/connect.log"])
        self.assertIn("% Login invalid", files[f"support-{root.name}/R2/connect.log"])
        # The same function the run's own logs go through.
        self.assertEqual(bundle.redact_log("x", []), collector.redact_transcript("x", []))
        with tarfile.open(packed.path) as tar:
            self.assertEqual({info.mode for info in tar.getmembers()}, {0o600})

    def test_an_internal_error_report_goes_in_and_a_run_cut_before_its_manifest_still_packs(self):
        root = self.failed_run()
        (self.dir / "disconet-collector-error-20261216T101500Z.log").write_text(
            f"Traceback (most recent call last):\nRuntimeError: {self.SECRET}\n", encoding="utf-8")
        (root / "manifest.json").unlink()
        code, said = self.main("support-bundle", "--snapshot", str(root), "--output", str(self.dir / "b.tar.gz"))
        self.assertEqual(code, 0, said)
        files = self.members(self.dir / "b.tar.gz")
        self.assertIn(f"support-{root.name}/errors/disconet-collector-error-20261216T101500Z.log", files)
        self.assertNotIn(self.SECRET, "\n".join(files.values()))
        self.assertIn("Not there to pack: manifest.json", said)

    def test_everything_the_new_steps_write_is_readable_by_its_owner_only(self):
        import stat

        self.fail_some()
        self.collect(typed="s\n\n\ny\n", tty=True)
        self.behaviour = {}
        self.collect("--retry-failed")
        self.main("support-bundle", "--base-dir", str(self.base))
        merged = self.runs()[-1]
        written = [cli.settings_path(self.testbed_path), merged / "failures.txt", merged / "collect.log",
                   merged / "manifest.json", *self.base.glob("*.support.tar.gz"),
                   *self.dir.glob("testbed.yaml.bak*")]
        self.assertGreaterEqual(len(written), 5)
        for path in written:
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600, path)
        self.assertEqual(stat.S_IMODE(merged.stat().st_mode), 0o700)

    def test_it_never_opens_a_connection(self):
        root = self.failed_run()
        with mock.patch("socket.socket", side_effect=AssertionError("the bundle opened a socket")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("the bundle started a program")):
            code, said = self.main("support-bundle", "--snapshot", str(root))
        self.assertEqual(code, 0, said)


# --------------------------------------------------------------------------
# 11. Exit codes
# --------------------------------------------------------------------------


class ExitCodes(OperatorCase):
    def test_each_outcome_of_collect_has_its_own_code(self):
        code, _ = self.collect()
        self.assertEqual((code, cli.EXIT_COMPLETE), (0, 0))
        self.fail_some()
        code, _ = self.collect()
        self.assertEqual((code, cli.EXIT_PARTIAL), (1, 1))
        self.behaviour = {name: (lambda name, root: unreached(name, TIMED_OUT)) for name, _ in self.DEVICES}
        code, said = self.collect()
        self.assertEqual((code, cli.EXIT_NOTHING), (3, 3), said)
        self.assertIn("No device was reached; nothing was collected.", said)
        self.testbed_path.unlink()
        code, _ = self.collect()
        self.assertEqual((code, cli.EXIT_REFUSED), (2, 2))
        self.assertEqual((cli.EXIT_INTERRUPTED, cli.EXIT_INTERNAL), (130, 70))
        self.assertEqual(len({cli.EXIT_COMPLETE, cli.EXIT_PARTIAL, cli.EXIT_REFUSED, cli.EXIT_NOTHING,
                              cli.EXIT_INTERRUPTED, cli.EXIT_INTERNAL}), 6)

    def test_help_documents_them(self):
        parser = cli.build_parser()
        sub = next(action for action in parser._actions if action.dest == "command")
        for text in (parser.format_help(), sub.choices["collect"].format_help(),
                     sub.choices["export"].format_help(), sub.choices["support-bundle"].format_help()):
            self.assertIn("exit codes:", text)
            for code in ("  0 ", "  1 ", "  2 ", "  3 ", "  70 ", "  130 "):
                self.assertIn(code, text)
        self.assertIn("interrupted", parser.format_help())


if __name__ == "__main__":
    unittest.main()
