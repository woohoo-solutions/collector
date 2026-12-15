"""`disconet-collector finalize`: what a collect run proved, written back into the testbed.

The edits themselves are held by tests/test_testbedgen.py. Here the command
reads a run from disk, as `collect` leaves it, and the file it corrects is
one `init` wrote.
"""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import yaml

from netstate import cli, testbedgen
from netstate.inventory import Host
from netstate.testbedgen import EstatePlan, TestbedError, finalize_run
from tests.helpers import MONDAY, TUESDAY, write_snapshot

LEGACY = "-o KexAlgorithms=+diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa"


class FromARunOnDisk(unittest.TestCase):
    def setUp(self) -> None:
        own = tempfile.TemporaryDirectory()
        self.addCleanup(own.cleanup)
        self.directory = Path(own.name)
        self.testbed = self.directory / "testbed.yaml"
        self.base = self.directory / "snapshots"
        plan = EstatePlan(
            name="lab",
            hosts=[
                Host("192.0.2.11"),                 # os guessed; proves to be iosxr, gives a hostname
                Host("192.0.2.12", os="iosxe"),     # needed legacy ssh options
                Host("192.0.2.13", os="iosxe"),     # reached over telnet after ssh was refused
                Host("192.0.2.14", os="iosxe"),     # not reached
            ],
            default_os="iosxe",
        )
        testbedgen.write(plan, self.testbed)
        self.before = self.testbed.read_text(encoding="utf-8")

    def run_on_disk(self, name: str = "20260811T180000Z", created: str = MONDAY, **manifest_extra) -> Path:
        answered = {"show version": "parsed", "show running-config": "raw"}
        root = write_snapshot(
            self.base / name,
            {"dev_192_0_2_11": answered, "dev_192_0_2_12": answered, "dev_192_0_2_13": answered,
             "dev_192_0_2_14": {}},
            created, testbed=str(self.testbed), **manifest_extra,
        )
        manifest = json.loads((root / "manifest.json").read_text())
        devices = manifest["devices"]
        devices["dev_192_0_2_11"].update(os="iosxr", declared_os="iosxe")
        devices["dev_192_0_2_12"].update(os="iosxe", ssh_options=LEGACY)
        devices["dev_192_0_2_13"].update(os="iosxe", protocol="telnet")
        devices["dev_192_0_2_14"].update(os="iosxe", detected_os="",
                                         error="connect failed: connection timed out")
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (root / "dev_192_0_2_11" / "raw" / "show-running-config.txt").write_text("hostname pe-north-1\n", encoding="utf-8")
        return root

    def finalize(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cli.main(["finalize", *argv])
        return status, out.getvalue()

    def devices(self) -> dict:
        return yaml.safe_load(self.testbed.read_text(encoding="utf-8"))["devices"]

    def test_what_the_run_proved_is_written_back_and_the_old_file_is_kept(self):
        self.run_on_disk()
        status, printed = self.finalize("--testbed", str(self.testbed), "--base-dir", str(self.base))
        self.assertEqual(status, 0)
        devices = self.devices()
        # The os the device proved, and the name it gave.
        self.assertEqual(devices["pe-north-1"]["os"], "iosxr")
        self.assertNotIn("dev_192_0_2_11", devices)
        # The ssh options the login needed, exactly.
        self.assertEqual(devices["dev_192_0_2_12"]["connections"]["cli"]["ssh_options"], LEGACY)
        # The protocol and port actually used.
        self.assertEqual(devices["dev_192_0_2_13"]["connections"]["cli"],
                         {"protocol": "telnet", "ip": "192.0.2.13", "port": 23})
        # Not reached: commented out with the reason, not deleted.
        self.assertNotIn("dev_192_0_2_14", devices)
        text = self.testbed.read_text()
        self.assertIn("  # dev_192_0_2_14:", text)
        self.assertIn("# reason: connect failed: connection timed out", text)
        self.assertNotIn("guessed", text.split("devices:")[1])
        # The backup is the file as it was.
        backup = Path(f"{self.testbed}.bak")
        self.assertEqual(backup.read_text(encoding="utf-8"), self.before)
        self.assertIn(f"the file as it was is kept as {backup}", printed)
        for said in ("renamed    dev_192_0_2_11 -> pe-north-1", "os         dev_192_0_2_11: corrected to iosxr",
                     "protocol   dev_192_0_2_13: telnet", "ssh        dev_192_0_2_12",
                     "disabled   dev_192_0_2_14"):
            self.assertIn(said, printed)

    def test_the_comments_it_leaves_name_this_command_line_only(self):
        self.run_on_disk()
        self.finalize("--testbed", str(self.testbed), "--base-dir", str(self.base))
        text = self.testbed.read_text()
        self.assertIn("corrected by `disconet-collector finalize`", text)
        self.assertIn("re-run `disconet-collector collect --devices <name>`", text)
        self.assertNotIn("`disconet ", text)
        self.assertNotIn("DiscoNet", text)

    def test_a_run_with_double_enable_writes_it_on_the_devices_that_have_an_enable(self):
        self.run_on_disk(double_enable=True)
        _status, printed = self.finalize("--testbed", str(self.testbed), "--base-dir", str(self.base))
        devices = self.devices()
        self.assertEqual(devices["dev_192_0_2_12"]["custom"], {"double_enable": True})
        self.assertEqual(devices["dev_192_0_2_13"]["custom"], {"double_enable": True})
        self.assertNotIn("custom", devices["pe-north-1"])   # IOS-XR has no enable
        self.assertIn("enable     dev_192_0_2_12: double_enable added", printed)

    def test_the_testbed_defaults_to_the_one_the_run_names_and_the_run_to_the_newest(self):
        self.run_on_disk("20260811T180000Z", MONDAY)
        newer = self.run_on_disk("20260812T090000Z", TUESDAY)
        status, printed = self.finalize("--base-dir", str(self.base))
        self.assertEqual(status, 0)
        self.assertIn(f"Finalizing {self.testbed} from {newer}", printed)
        self.assertIn("pe-north-1", self.devices())

    def test_a_dry_run_says_what_would_change_and_writes_nothing(self):
        root = self.run_on_disk()
        status, printed = self.finalize("--snapshot", str(root), "--dry-run")
        self.assertEqual(status, 0)
        self.assertIn("renamed    dev_192_0_2_11 -> pe-north-1", printed)
        self.assertIn("nothing was written (--dry-run)", printed)
        self.assertEqual(self.testbed.read_text(encoding="utf-8"), self.before)
        self.assertFalse(Path(f"{self.testbed}.bak").exists())

    def test_finalizing_twice_changes_nothing_and_keeps_the_first_backup(self):
        self.run_on_disk()
        self.finalize("--base-dir", str(self.base))
        once = self.testbed.read_text(encoding="utf-8")
        status, printed = self.finalize("--testbed", str(self.testbed), "--base-dir", str(self.base))
        self.assertEqual(status, 0)
        self.assertEqual(self.testbed.read_text(encoding="utf-8"), once)
        self.assertEqual(Path(f"{self.testbed}.bak").read_text(encoding="utf-8"), self.before)
        self.assertIn("nothing was written", printed)

    def test_no_run_is_a_refusal_that_writes_nothing(self):
        status, printed = self.finalize("--testbed", str(self.testbed), "--base-dir", str(self.base))
        self.assertEqual(status, 2)
        self.assertIn("Finalize refused: nothing under", printed)
        self.assertIn("looks like a collect run", printed)
        self.assertEqual(self.testbed.read_text(encoding="utf-8"), self.before)

    def test_a_testbed_that_is_not_there_is_a_refusal(self):
        root = self.run_on_disk()
        status, printed = self.finalize("--snapshot", str(root), "--testbed", str(self.directory / "gone.yaml"))
        self.assertEqual(status, 2)
        self.assertIn("is not there", printed)

    def test_it_is_a_function_for_whatever_runs_the_collection(self):
        root = self.run_on_disk()
        done = finalize_run(testbed_path=self.testbed, snapshot=root)
        self.assertTrue(done.report.written)
        self.assertEqual(done.report.renamed, {"dev_192_0_2_11": "pe-north-1"})
        self.assertEqual(done.report.backup, Path(f"{self.testbed}.bak"))
        self.assertEqual((done.testbed, done.snapshot), (self.testbed, root))
        with self.assertRaises(TestbedError):
            finalize_run(testbed_path=self.testbed, base_dir=self.directory / "nowhere")


if __name__ == "__main__":
    unittest.main()
