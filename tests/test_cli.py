"""netstate's own command line: collect's arguments, exit codes and report, and the README's quick start."""

from __future__ import annotations

import io
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from netstate import cli
from netstate.collector import ALL_FEATURES, CollectionError, CommandNotAllowed

ROOT = Path(__file__).resolve().parents[1]


def manifest(*devices: tuple[str, bool, list[str]], commands_failed: int = 0, **summary) -> dict:
    """A run's manifest: (name, connected, [status of each command])."""
    entries = {
        name: {
            "name": name, "os": "iosxe", "connected": connected,
            "error": None if connected else "connect failed: timeout",
            "connect_log": None if connected else f"{name}/connect.log",
            "commands": [{"command": f"show c{index}", "status": status} for index, status in enumerate(statuses)],
        }
        for name, connected, statuses in devices
    }
    return {
        "snapshot_id": "20261106T120000Z",
        "devices": entries,
        "summary": {
            "devices_total": len(entries),
            "devices_connected": sum(1 for _, connected, _ in devices if connected),
            "commands_failed": commands_failed,
            **summary,
        },
    }


class Collect(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = Path(self._tmp.name)
        (self.base / "testbed.yaml").write_text(
            "devices:\n" + "".join(
                f"  {name}:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n"
                f"        ip: 192.0.2.{number}\n" for number, name in enumerate(("R1", "R2"), 11)),
            encoding="utf-8")

    def run_cli(self, *argv: str, returns=None, raises=None, screen: bool = False) -> tuple[int, str, mock.Mock]:
        """`collect` with the engine replaced: the start question answered by --yes, the testbed left alone.

        ``screen`` makes stdout a terminal: a question is put only where
        there is one to read it on, as well as a keyboard to answer at.
        """
        fake = mock.Mock(return_value=returns, side_effect=raises)
        out = io.StringIO()
        out.isatty = lambda: screen
        with mock.patch("netstate.collector.run_collect", fake), redirect_stdout(out):
            code = cli.main(["collect", "--testbed", str(self.base / "testbed.yaml"),
                             "--base-dir", str(self.base / "snapshots"), "--yes", "--no-finalize", *argv])
        return code, out.getvalue(), fake

    def test_every_device_answering_is_exit_0_with_a_line_per_device(self):
        code, said, fake = self.run_cli(returns=manifest(("R1", True, ["parsed", "parsed", "raw"]),
                                                         ("R2", True, ["parsed", "empty"])))
        self.assertEqual(code, 0, said)
        rows = [line.split() for line in said.splitlines() if line.strip().startswith(("R1", "R2"))]
        # Device, OS, how it was reached, status, then answered / unsupported / no privilege / failed.
        self.assertEqual(rows, [["R1", "iosxe", "ssh", "ok", "3", "-", "-", "-"],
                                ["R2", "iosxe", "ssh", "ok", "2", "-", "-", "-"]])
        self.assertIn(f"Snapshot: {self.base / 'snapshots' / '20261106T120000Z'}", said)

    def test_a_short_key_login_and_a_telnet_login_are_said_on_the_device_s_row_and_in_full_in_failures_txt(self):
        run = manifest(("R1", True, ["parsed"]), ("R2", True, ["parsed"]))
        run["devices"]["R1"].update(ssh_client="disconet-ssh", host_key_bits=512)
        run["devices"]["R2"].update(protocol="telnet", declared_os="ios")
        code, said, _ = self.run_cli(returns=run)
        self.assertEqual(code, 0, said)
        [r1] = [line for line in said.splitlines() if line.strip().startswith("R1 ")]
        self.assertIn("ssh, own client", r1)
        [r2] = [line for line in said.splitlines() if line.strip().startswith("R2 ")]
        self.assertIn("telnet", r2)
        self.assertIn("Access:   1 over telnet (in clear), 1 through the Collector's own ssh client", said)
        # The sentence each row used to carry is in failures.txt, not on the terminal.
        from netstate import runreport

        text = runreport.failures_text(run)
        self.assertIn("R1: logged in through disconet-ssh: OpenSSH refuses this device's RSA host key of 512 bits",
                      text)
        self.assertIn("logged in over telnet", cli.device_note(run["devices"]["R2"]))
        self.assertIn("the testbed declares os: ios", cli.device_note(run["devices"]["R2"]))
        self.assertNotIn("OpenSSH refuses", said)

    def test_a_device_that_did_not_answer_is_exit_1_and_none_answering_is_exit_3(self):
        code, said, _ = self.run_cli(returns=manifest(("R1", True, ["parsed"]), ("R2", False, [])))
        self.assertEqual(code, 1, said)
        self.assertIn("1 of 2 device(s) collected, 1 failed", said)
        self.assertIn("  timeout: 1 device(s), the login did not finish in time", said)
        self.assertIn("    Devices: R2", said)
        code, said, _ = self.run_cli(returns=manifest(("R1", False, [])))
        self.assertEqual(code, 3, said)
        self.assertIn("No device was reached; nothing was collected", said)

    def test_a_refused_command_or_a_failed_collection_is_exit_2(self):
        code, said, _ = self.run_cli(raises=CommandNotAllowed("configure terminal is not a show command"))
        self.assertEqual(code, 2)
        self.assertIn("Refused: configure terminal", said)
        code, said, _ = self.run_cli(raises=CollectionError("testbed not found"))
        self.assertEqual(code, 2)
        self.assertIn("Collection failed: testbed not found", said)

    def test_an_allowlist_that_will_not_load_stops_before_any_collection(self):
        bad = self.base / "commands.yaml"
        bad.write_text("iosxe:\n  parse:\n    - configure terminal\n", encoding="utf-8")
        code, said, fake = self.run_cli("--commands", str(bad))
        self.assertEqual(code, 2, said)
        self.assertIn("Refused: the allowlist did not load", said)
        fake.assert_not_called()
        bad.write_text("iosxe: [unclosed\n", encoding="utf-8")
        code, said, fake = self.run_cli("--commands", str(bad))
        self.assertEqual(code, 2, said)
        self.assertIn("Refused: the allowlist did not load", said)
        fake.assert_not_called()

    def test_the_opt_ins_are_off_unless_given_and_reach_the_engine_as_given(self):
        _, _, fake = self.run_cli(returns=manifest(("R1", True, ["parsed"])))
        sent = fake.call_args.kwargs
        for flag in ("verify_reachability", "crawl", "session_log", "double_enable"):
            self.assertIs(sent[flag], False, flag)
        self.assertEqual(sent["crawl_scope"], [])
        self.assertEqual(sorted(sent["features"]), sorted(ALL_FEATURES))
        _, _, fake = self.run_cli("--verify-reachability", "--crawl",
                                  "--crawl-scope", "192.0.2.0/24,198.51.100.0/24", "--crawl-scope", "203.0.113.0/24",
                                  "--features", "none", "--devices", "R1, R2",
                                  returns=manifest(("R1", True, ["parsed"])))
        sent = fake.call_args.kwargs
        for flag in ("verify_reachability", "crawl"):
            self.assertIs(sent[flag], True, flag)
        self.assertEqual(sent["crawl_scope"], ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"])
        self.assertEqual(sent["features"], [])
        self.assertEqual(sent["devices"], ["R1", "R2"])

    def test_every_way_in_is_on_by_default_and_passed_to_the_engine_explicitly(self):
        # 0.5: the Collector uses the access the customer has. The engine's
        # own defaults stay off for the product that shares it, so the
        # command line says each one out loud.
        code, said, fake = self.run_cli(returns=manifest(("R1", True, ["parsed"])))
        sent = fake.call_args.kwargs
        self.assertEqual(code, 0, said)
        self.assertIs(sent["allow_legacy_ssh"], True)
        self.assertIs(sent["allow_telnet"], True)
        self.assertIs(sent["tolerate_unprivileged"], True)
        self.assertEqual(sent["host_keys"], "accept-new")
        self.assertIn("Access:     ssh, then ssh with legacy algorithms, then the Collector's own "
                      "ssh client, then telnet (in clear)", said)

    def test_the_opt_outs_switch_each_way_in_off(self):
        _, said, fake = self.run_cli("--no-legacy-ssh", "--no-telnet", returns=manifest(("R1", True, ["parsed"])))
        sent = fake.call_args.kwargs
        self.assertIs(sent["allow_legacy_ssh"], False)
        self.assertIs(sent["allow_telnet"], False)
        self.assertIn("Access:     ssh, then the Collector's own ssh client; recorded per device", said)
        self.assertNotIn("telnet (in clear)", said)

    def test_the_old_opt_in_flags_are_still_accepted_and_change_nothing(self):
        code, said, fake = self.run_cli("--allow-legacy-ssh", "--allow-telnet",
                                        returns=manifest(("R1", True, ["parsed"])))
        self.assertEqual(code, 0, said)
        self.assertIs(fake.call_args.kwargs["allow_legacy_ssh"], True)
        self.assertIs(fake.call_args.kwargs["allow_telnet"], True)
        # The opt-out wins over a leftover opt-in on the same line.
        _, _, fake = self.run_cli("--allow-telnet", "--no-telnet", returns=manifest(("R1", True, ["parsed"])))
        self.assertIs(fake.call_args.kwargs["allow_telnet"], False)
        self.assertNotIn("--allow-telnet", cli.build_parser().format_help())

    def test_a_new_host_key_is_accepted_without_a_prompt_with_or_without_a_terminal(self):
        for tty in (False, True):
            with mock.patch("sys.stdin") as stdin:
                stdin.isatty.return_value = tty
                _, said, fake = self.run_cli(returns=manifest(("R1", True, ["parsed"])))
            self.assertIsNone(fake.call_args.kwargs["confirm_host_key"], tty)
            self.assertEqual(fake.call_args.kwargs["host_keys"], "accept-new", tty)
            self.assertIn("a new key is accepted on first use and pinned; a changed key is refused", said)

    def test_strict_host_keys_restores_the_prompt_at_a_terminal_only(self):
        with mock.patch("sys.stdin") as stdin:
            stdin.isatty.return_value = False
            _, said, fake = self.run_cli("--strict-host-keys", returns=manifest(("R1", True, ["parsed"])))
        self.assertIsNone(fake.call_args.kwargs["confirm_host_key"])
        self.assertEqual(fake.call_args.kwargs["host_keys"], "strict")
        self.assertIn("nobody is at a terminal to ask", said)
        with mock.patch("sys.stdin") as stdin:
            stdin.isatty.return_value = True
            _, _, fake = self.run_cli("--strict-host-keys", returns=manifest(("R1", True, ["parsed"])),
                                      screen=True)
        self.assertIs(fake.call_args.kwargs["confirm_host_key"], cli._confirm_host_key)
        self.assertEqual(fake.call_args.kwargs["host_keys"], "strict")
        # A keyboard with the output sent to a file is not a terminal to ask at.
        with mock.patch("sys.stdin") as stdin:
            stdin.isatty.return_value = True
            _, said, fake = self.run_cli("--strict-host-keys", returns=manifest(("R1", True, ["parsed"])))
        self.assertIsNone(fake.call_args.kwargs["confirm_host_key"])
        self.assertIn("nobody is at a terminal to ask", said)

    def test_a_missing_client_program_is_said_before_the_run(self):
        with mock.patch("shutil.which", side_effect=lambda name: None if name == "telnet" else f"/usr/bin/{name}"):
            _, said, _ = self.run_cli(returns=manifest(("R1", True, ["parsed"])))
        self.assertIn("Note:       no `telnet` client is installed on this machine", said)
        self.assertNotIn("no `ssh` client", said)
        with mock.patch("shutil.which", return_value=None):
            _, said, _ = self.run_cli(returns=manifest(("R1", True, ["parsed"])))
        for program in ("ssh", "ssh-keyscan", "telnet"):
            self.assertIn(f"no `{program}`", said)

    def test_a_user_exec_device_is_partial_and_its_refusals_are_not_called_failures(self):
        partial = manifest(("R1", True, ["parsed", "failed", "failed"]), commands_failed=2)
        device = partial["devices"]["R1"]
        device["commands"][1]["privilege_gap"] = True
        device["access"] = {"privilege": "user-exec", "protocol": "ssh", "host_key_trust": "accepted-new",
                            "jump_hosts": [], "setup_refused": ["terminal width 0"]}
        partial["summary"]["commands_privilege_gap"] = 1
        code, said, _ = self.run_cli(returns=partial)
        self.assertEqual(code, 1, said)
        [row] = [line.split() for line in said.splitlines() if line.strip().startswith("R1 ")]
        # One answered, none unsupported, one refused for privilege, one that failed.
        self.assertEqual(row, ["R1", "iosxe", "ssh", "partial", "1", "-", "1", "1"])
        self.assertIn("1 device(s) collected without privileged mode (user EXEC); 1 command(s) need it: R1", said)
        self.assertIn("  command-failed: 1 device(s), logged in, but some commands failed", said)
        self.assertIn("1 host key(s) accepted on first use", said)
        note = cli.device_note(device)
        self.assertIn("collected in user EXEC (enable was refused): 1 command(s) need privilege", note)
        self.assertIn("the device refused terminal width 0", note)
        self.assertIn("host key accepted on first use", note)

    def test_the_host_key_prompt_pins_only_on_an_explicit_yes(self):
        target = mock.Mock(device="R1", pattern="192.0.2.11")
        key = mock.Mock(key_type="ssh-ed25519", fingerprint="SHA256:abc")
        for answer, pinned in (("y\n", True), ("yes\n", True), ("\n", False), ("n\n", False), ("sure\n", False)):
            with mock.patch("sys.stdin", io.StringIO(answer)), redirect_stdout(io.StringIO()) as said:
                self.assertIs(cli._confirm_host_key(target, [key]), pinned, answer)
            self.assertIn("SHA256:abc", said.getvalue())
        with mock.patch("builtins.input", side_effect=EOFError), redirect_stdout(io.StringIO()):
            self.assertFalse(cli._confirm_host_key(target, [key]))

    def test_bad_arguments_are_refused_before_anything_runs(self):
        for argv in (["--features", "isis,bogus"], ["--crawl-scope", "not-a-subnet"], ["--mode", "fuzzy"]):
            with self.subTest(argv=argv), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stop:
                self.run_cli(*argv)
            self.assertEqual(stop.exception.code, 2)
        # No --testbed and no testbed.yaml here: refused in one line, as a bad argument is, with 2.
        import os

        previous = os.getcwd()
        os.chdir(self.base / "..")
        self.addCleanup(os.chdir, previous)
        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()) as said:
            self.assertEqual(cli.main(["collect"]), 2)
        self.assertIn("Refused: no testbed. Pass --testbed PATH", said.getvalue())

    def test_pyats_missing_is_said_plainly_with_exit_2(self):
        missing = ModuleNotFoundError("No module named 'genie'", name="genie")
        code, said, _ = self.run_cli(raises=missing)
        self.assertEqual(code, 2)
        self.assertIn("pyATS is not installed", said)


class ExportWithNoSnapshotGiven(unittest.TestCase):
    def test_the_newest_by_its_manifest_is_taken_and_none_at_all_is_exit_2(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(cli.main(["export", "--base-dir", str(base / "none")]), 2)
            self.assertIn("No snapshot given", out.getvalue())
            for name, created in (("b-copy", "2026-11-01T10:00:00+00:00"), ("a-later", "2026-11-02T10:00:00+00:00")):
                (base / name).mkdir()
                (base / name / "manifest.json").write_text(f'{{"created_at": "{created}"}}', encoding="utf-8")
            self.assertEqual(cli._newest_snapshot(base), base / "a-later")


class TheReadmeQuickStart(unittest.TestCase):
    README = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_its_testbed_loads_in_pyats_and_names_only_documentation_addresses(self):
        block = re.search(r"```yaml\n(.*?)```", self.README, re.DOTALL).group(1)
        self.assertNotRegex(block, r"password: (?!\"%ENV)")
        try:
            from genie.testbed import load
        except ImportError:
            self.skipTest("pyATS is not installed")
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(
                "os.environ", {"DISCONET_USERNAME": "u", "DISCONET_PASSWORD": "p", "DISCONET_ENABLE_PASSWORD": "e"}):
            path = Path(folder) / "testbed.yaml"
            path.write_text(block, encoding="utf-8")
            testbed = load(str(path))
        self.assertEqual(sorted(testbed.devices), ["R1", "R2"])
        self.assertEqual({device.os for device in testbed.devices.values()}, {"iosxe", "junos"})

    # That every subcommand and flag the README names exists is held, for every
    # document, by tests/test_documents.py.


class EveryCommandRunsOwnerOnly(unittest.TestCase):
    def test_main_sets_the_umask_to_077_before_anything_runs(self):
        import os

        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli.main(["--version"])
        self.assertEqual(os.umask(0o022), 0o077)


class TheWaysInAreDisclosed(unittest.TestCase):
    """The README says how devices are reached, in the order the run tries it (0.5.0).

    Up to 0.4.5 the README promised opt-ins, with the short-RSA-key login as
    the one weaker login on by default. From 0.5.0 the Collector uses the
    access the operator's network has, in a fixed order, and records which
    way in each device needed. The README must say each rung, what each of
    the three flags does to it, where the Collector's own client cannot go,
    and name only algorithms that client offers.
    """

    README = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    SECTION = README[README.index("## How devices are reached"):README.index("## Jump host")]

    def test_the_four_rungs_are_named_in_the_order_the_run_tries_them(self):
        rungs = ("1. **SSH**", "2. **SSH with legacy algorithms**", "3. **The Collector's own SSH client**",
                 "4. **Telnet**")
        places = [self.SECTION.index(rung) for rung in rungs]
        self.assertEqual(places, sorted(places))
        # The same order the command line prints before every run.
        # Run with no terminal and no login set, so it stops before anything is contacted.
        import os

        environment = {name: value for name, value in os.environ.items() if not name.startswith("DISCONET_")}
        with tempfile.TemporaryDirectory() as folder:
            ran = subprocess.run(
                [sys.executable, "-m", "netstate", "collect", "--yes", "--base-dir", folder,
                 "--testbed", str(ROOT / "netstate" / "testbed.example.yaml")],
                capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
                env={**environment, "PYTHONPATH": str(ROOT)}, cwd=folder,
            )
        self.assertEqual(ran.returncode, 2, ran.stdout + ran.stderr)
        self.assertIn("are not set", ran.stdout)
        self.assertIn("Access:     ssh, then ssh with legacy algorithms, then the Collector's own ssh client, "
                      "then telnet (in clear); recorded per device", ran.stdout)

    def test_what_each_rung_is_and_what_limits_it_is_said(self):
        for words in ("`disconet-ssh`", "an RSA host key under 1024 bits",
                      "held to the same pinned host key",
                      "only after every SSH route failed before a credential was sent",
                      "Never after a password prompt, a refused login or a refused host key",
                      # The whole rule, not "where SSH is absent": what a reviewer must not be surprised by.
                      "with TCP/23 answering", "That covers more than a device with no SSH at all",
                      "TCP/22 refused or silent", "an SSH-1-only server",
                      "SSH that neither the system's client nor the Collector's own could negotiate",
                      "an SSH connection the device closed before the key exchange",
                      "no `ssh` program on the collecting machine",
                      "never after a failure the Collector does not recognise",
                      "Telnet sends the login in clear",
                      "Which rung reached each device is recorded in the manifest",
                      "Rung 2 is not tried, and rung 3 only for a short RSA host key",
                      "is not sent to Telnet instead",
                      "`--no-legacy-ssh` and `--no-telnet` are final for the run",
                      "A key that differs from the pinned one is refused"):
            self.assertIn(words, self.SECTION)
        self.assertIn("the Collector's own SSH client, cannot run behind a jump host", self.README)
        # The position itself, once, in the README's own words.
        for words in ("The Collector did not introduce any of this and does not restrict it",
                      "**record, per device, how the device was reached**"):
            self.assertIn(words, self.README)

    def test_the_flags_do_what_the_readme_says(self):
        parser = cli.build_parser()
        defaults = parser.parse_args(["collect"])
        # Off unless given: by default every rung is tried and new keys are accepted on first use.
        self.assertEqual((defaults.no_legacy_ssh, defaults.no_telnet, defaults.strict_host_keys),
                         (False, False, False))
        given = parser.parse_args(["collect", "--no-legacy-ssh", "--no-telnet", "--strict-host-keys"])
        self.assertEqual((given.no_legacy_ssh, given.no_telnet, given.strict_host_keys), (True, True, True))

    def test_the_algorithms_it_names_are_the_ones_the_client_offers(self):
        from netstate import legacyssh

        said = self.SECTION[self.SECTION.index("3. **The Collector's own SSH client**"):]
        said = said[:said.index("4. **Telnet**")]
        self.assertIn("SHA-1 key exchange", said)
        self.assertTrue(any("sha1" in kex for kex in legacyssh.LEGACY_KEX))
        self.assertIn("CBC ciphers", said)
        self.assertTrue(all(cipher.endswith("-cbc") for cipher in legacyssh.LEGACY_CIPHERS))
        for name in ("hmac-md5", "ssh-rsa", "ssh-dss"):
            self.assertIn(f"`{name}`", said)
            self.assertIn(name, legacyssh.LEGACY_MACS + legacyssh.LEGACY_HOST_KEY_ALGS)

    def test_notice_names_asyncssh(self):
        self.assertIn("asyncssh", (ROOT / "NOTICE").read_text(encoding="utf-8"))


class TheCommandIsInstalledAndRunsAsAModule(unittest.TestCase):
    def test_python_m_netstate_prints_the_version(self):
        ran = subprocess.run([sys.executable, "-m", "netstate", "--version"], capture_output=True, text=True,
                             cwd=ROOT, timeout=120)
        self.assertEqual(ran.returncode, 0, ran.stderr)
        from netstate import __version__

        self.assertEqual(ran.stdout.strip(), f"disconet-collector {__version__}")


if __name__ == "__main__":
    unittest.main()
