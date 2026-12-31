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
from unittest import mock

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
        # A telnet fallback is noted, not made permanent (0.5.1): the block
        # still says ssh, and the next run tries SSH first.
        self.assertEqual(devices["dev_192_0_2_13"]["connections"]["cli"],
                         {"protocol": "ssh", "ip": "192.0.2.13"})
        self.assertIn("reached this device over telnet, in clear", self.testbed.read_text())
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
                     "telnet     dev_192_0_2_13: reached over telnet", "ssh        dev_192_0_2_12",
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
        self.assertIn(f"Finalizing {self.testbed}\n  Run 1 of 1: {newer}", printed)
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

    def test_a_later_run_of_a_few_devices_does_not_hide_what_the_whole_run_proved(self):
        # `collect --devices dev_192_0_2_14` after the whole run: read alone,
        # it left the rename, the os and the ssh options of the rest unapplied.
        whole = self.run_on_disk("20260811T180000Z", MONDAY)
        later = write_snapshot(
            self.base / "20260812T090000Z",
            {"dev_192_0_2_14": {"show version": "parsed", "show running-config": "raw"}},
            TUESDAY, testbed=str(self.testbed),
            devices_not_requested=["dev_192_0_2_11", "dev_192_0_2_12", "dev_192_0_2_13"],
        )
        manifest = json.loads((later / "manifest.json").read_text())
        manifest["devices"]["dev_192_0_2_14"].update(os="iosxe")
        (later / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        status, printed = self.finalize("--base-dir", str(self.base))
        self.assertEqual(status, 0)
        self.assertIn(f"Run 1 of 2: {whole}", printed)
        self.assertIn(f"Run 2 of 2: {later}", printed)
        devices = self.devices()
        self.assertEqual(devices["pe-north-1"]["os"], "iosxr")                  # from the whole run
        self.assertEqual(devices["dev_192_0_2_12"]["connections"]["cli"]["ssh_options"], LEGACY)
        self.assertIn("dev_192_0_2_14", devices)                                # the later run reached it
        self.assertNotIn("NOT REACHED", self.testbed.read_text())
        self.assertEqual([path.name for path in testbedgen.runs_to_finalize(self.base)],
                         ["20260811T180000Z", "20260812T090000Z"])

    def test_a_named_snapshot_is_the_only_run_read_and_a_partial_recollect_is_never_picked(self):
        whole = self.run_on_disk("20260811T180000Z", MONDAY)
        write_snapshot(self.base / "20260812T090000Z", {"dev_192_0_2_11": {"show version": "parsed"}},
                       TUESDAY, testbed=str(self.testbed), partial=True)
        self.assertEqual(testbedgen.runs_to_finalize(self.base), [whole])
        _status, printed = self.finalize("--snapshot", str(whole))
        self.assertIn(f"Run 1 of 1: {whole}", printed)

    def test_a_second_finalize_never_writes_over_the_first_backup(self):
        self.run_on_disk("20260811T180000Z", MONDAY)
        _status, printed = self.finalize("--base-dir", str(self.base))
        after_first = self.testbed.read_text(encoding="utf-8")
        self.assertIn(f"kept as {self.testbed}.bak", printed)
        self.run_on_disk("20260812T090000Z", TUESDAY, double_enable=True)   # proves something new
        _status, printed = self.finalize("--base-dir", str(self.base))
        self.assertEqual(Path(f"{self.testbed}.bak").read_text(encoding="utf-8"), self.before)
        self.assertEqual(Path(f"{self.testbed}.bak.1").read_text(encoding="utf-8"), after_first)
        self.assertIn(f"kept as {self.testbed}.bak.1", printed)

    def test_a_run_that_only_confirms_a_guess_says_it_wrote_the_file(self):
        # The file was rewritten and backed up, and the command said
        # "nothing was written".
        plan = EstatePlan(name="lab", hosts=[Host("192.0.2.21")], default_os="iosxr")
        testbedgen.write(plan, self.testbed, backup=False)
        before = self.testbed.read_text(encoding="utf-8")
        self.assertIn("# guessed —", before)
        write_snapshot(self.base / "20260811T180000Z", {"dev_192_0_2_21": {"show version": "parsed"}},
                       MONDAY, testbed=str(self.testbed))
        status, printed = self.finalize("--base-dir", str(self.base))
        self.assertEqual(status, 0)
        self.assertNotIn("# guessed —", self.testbed.read_text(encoding="utf-8"))
        self.assertIn("os         dev_192_0_2_21: the guess was right; its marker is removed", printed)
        self.assertIn(f"written to {self.testbed}", printed)
        self.assertIn(f"kept as {self.testbed}.bak", printed)
        self.assertNotIn("nothing was written", printed)
        self.assertEqual(Path(f"{self.testbed}.bak").read_text(encoding="utf-8"), before)
        # And once it is confirmed, a second finalize does write nothing, and says that.
        _status, printed = self.finalize("--base-dir", str(self.base))
        self.assertIn("nothing was written", printed)
        self.assertFalse(Path(f"{self.testbed}.bak.1").exists())

    def test_a_directory_that_is_no_run_is_refused_in_this_command_s_words(self):
        empty = self.directory / "not-a-run"
        empty.mkdir()
        status, printed = self.finalize("--snapshot", str(empty), "--testbed", str(self.testbed))
        self.assertEqual(status, 2)
        self.assertIn("is not a collect run (it has no manifest.json)", printed)
        self.assertIn("`disconet-collector collect`", printed)
        self.assertNotIn("DiscoNet", printed)
        self.assertNotIn("`disconet collect`", printed)

    def test_the_engine_s_own_refusal_names_this_product_s_commands(self):
        # The engine's refusals are worded for the Collector at the source now
        # (the operator tests scan every string of the package), so finalize
        # prints one as it is.
        from netstate import collector, store

        root = self.run_on_disk()
        with mock.patch.object(collector.Snapshot, "attach", return_value=False), \
                mock.patch.object(store, "files_pruned", return_value=True):
            status, printed = self.finalize("--snapshot", str(root), "--testbed", str(self.testbed))
        self.assertEqual(status, 2)
        self.assertIn("holds no device output of its own", printed)
        self.assertNotIn("DiscoNet", printed)
        self.assertNotIn("`disconet ", printed)
        self.assertNotIn("--db", printed)
        with self.assertRaises(collector.CollectionError) as caught:
            collector.Snapshot.load(root / "absent")
        self.assertIn("is not a collect run (no manifest.json). Point --snapshot at a directory "
                      "`disconet-collector collect` wrote.", str(caught.exception))

    def test_the_note_that_a_listed_device_was_silent_goes_once_it_has_answered(self):
        plan = EstatePlan(name="lab", hosts=[
            Host("192.0.2.31", os="iosxe",
                 note="listed; did not answer on TCP/22 or TCP/23 from this machine when this file was written (timed out)"),
            Host("192.0.2.32", os="iosxe"),
        ])
        testbedgen.write(plan, self.testbed, backup=False)
        text = self.testbed.read_text(encoding="utf-8")
        # Inside its own block, straight under the name: after the last key
        # it was read as the heading of the device below.
        lines = text.splitlines()
        self.assertTrue(lines[lines.index("  dev_192_0_2_31:") + 1].startswith("    # listed; did not answer"))
        _preamble, blocks, _trailer = testbedgen._split_blocks(text)
        by_name = {name: block for name, block, _disabled in blocks}
        self.assertTrue(any("listed; did not answer" in line for line in by_name["dev_192_0_2_31"]))
        self.assertFalse(any("listed; did not answer" in line for line in by_name["dev_192_0_2_32"]))
        write_snapshot(self.base / "20260811T180000Z",
                       {"dev_192_0_2_31": {"show version": "parsed"}, "dev_192_0_2_32": {"show version": "parsed"}},
                       MONDAY, testbed=str(self.testbed))
        manifest = json.loads((self.base / "20260811T180000Z" / "manifest.json").read_text())
        for entry in manifest["devices"].values():
            entry["os"] = "iosxe"
        (self.base / "20260811T180000Z" / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        self.finalize("--base-dir", str(self.base))
        self.assertNotIn("listed; did not answer", self.testbed.read_text(encoding="utf-8"))
        self.assertEqual(sorted(self.devices()), ["dev_192_0_2_31", "dev_192_0_2_32"])

    def test_a_name_yaml_would_read_as_a_number_is_quoted(self):
        for name in ("2026", "true", "1e3", "~"):
            text = testbedgen.render(EstatePlan(name=name, hosts=[Host("192.0.2.41", os="iosxe")]))
            self.assertEqual(yaml.safe_load(text)["testbed"]["name"], name, name)
        self.assertIn("  name: lab\n", testbedgen.render(EstatePlan(name="lab", hosts=[Host("192.0.2.41")])))

    def test_it_is_a_function_for_whatever_runs_the_collection(self):
        root = self.run_on_disk()
        done = finalize_run(testbed_path=self.testbed, snapshot=root)
        self.assertTrue(done.report.written)
        self.assertEqual(done.report.renamed, {"dev_192_0_2_11": "pe-north-1"})
        self.assertEqual(done.report.backup, Path(f"{self.testbed}.bak"))
        self.assertEqual((done.testbed, done.snapshot), (self.testbed, root))
        with self.assertRaises(TestbedError):
            finalize_run(testbed_path=self.testbed, base_dir=self.directory / "nowhere")


def _pyats_names(path: Path) -> list:
    """The device names pyATS's own loader reads from a testbed, as it reads them."""
    try:
        from genie.testbed import load
    except ImportError:
        raise unittest.SkipTest("pyATS is not installed") from None
    with mock.patch.dict("os.environ", {"DISCONET_USERNAME": "u", "DISCONET_PASSWORD": "p",
                                        "DISCONET_ENABLE_PASSWORD": "e"}):
        return sorted(load(str(path)).devices)


class ADeviceNameYamlWouldNotReadAsText(unittest.TestCase):
    """A switch whose hostname is `2960` is a device like any other.

    YAML reads `2960:` as a number, `true:` as a boolean and `2026-12-16:` as
    a date, and pyATS takes a device's key as YAML gives it. The writer puts
    such a name in quotes, and the block reader, which `finalize` edits the
    file through, reads a quoted name line as the device it is. Each case is
    held to pyATS's own loader, not to a YAML read alone.
    """

    NAMES = ("2960", "true", "2026-12-16", "1.5", "null", "007", "0x1F", "12_000", ".inf", "-")

    def setUp(self) -> None:
        own = tempfile.TemporaryDirectory()
        self.addCleanup(own.cleanup)
        self.directory = Path(own.name)
        self.testbed = self.directory / "testbed.yaml"
        self.base = self.directory / "snapshots"

    def write(self, *names: str) -> None:
        hosts = [Host(f"192.0.2.{50 + index}", name=name, os="ios") for index, name in enumerate(names)]
        testbedgen.write(EstatePlan(name="lab", hosts=hosts, default_os="ios"), self.testbed)

    def finalize(self, *argv: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = cli.main(["finalize", "--testbed", str(self.testbed), "--base-dir", str(self.base), *argv])
        return status, out.getvalue()

    def run_on_disk(self, name: str, created: str, devices: dict[str, dict], **entries: dict) -> Path:
        root = write_snapshot(self.base / name, devices, created, testbed=str(self.testbed))
        manifest = json.loads((root / "manifest.json").read_text())
        for device, entry in manifest["devices"].items():
            entry["os"] = "ios"
            entry.update(entries.get(device, {}))
        (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return root

    def test_the_writer_quotes_it_and_pyats_loads_every_name_as_text(self):
        self.write(*self.NAMES, "sw-1")
        text = self.testbed.read_text(encoding="utf-8")
        self.assertIn('  "2960":\n', text)
        self.assertIn("  sw-1:\n", text)            # a name that is text already is written as it was
        loaded = _pyats_names(self.testbed)
        self.assertEqual(loaded, sorted([*self.NAMES, "sw-1"]))
        self.assertTrue(all(isinstance(name, str) for name in loaded), loaded)

    def test_the_block_reader_reads_a_quoted_name_as_the_device_it_is(self):
        self.write(*self.NAMES, "sw-1")
        _preamble, blocks, _trailer = testbedgen._split_blocks(self.testbed.read_text(encoding="utf-8"))
        self.assertEqual([name for name, _lines, _disabled in blocks], [*self.NAMES, "sw-1"])
        # One block each: no device's lines joined the one above it.
        for name, lines, _disabled in blocks:
            self.assertEqual(sum("ip: " in line for line in lines), 1, name)
        for quoted in ("  '2960':", '  "2960": &old   # the access switch'):
            self.assertEqual(testbedgen._DEVICE_LINE.match(quoted)["name"], "2960")
        for not_a_name in ("  \"2960':", '  "29 60":', '  "2960:'):
            self.assertIsNone(testbedgen._DEVICE_LINE.match(not_a_name))

    def test_finalize_edits_disables_and_revives_it_and_the_file_still_loads(self):
        self.write("2960", "true", "sw-1")
        answered = {"show version": "parsed", "show running-config": "raw"}
        self.run_on_disk("20260811T180000Z", MONDAY, {"2960": {}, "true": answered, "sw-1": answered},
                         **{"2960": {"error": "connect failed: connection timed out"},
                            "true": {"protocol": "telnet"}})
        status, printed = self.finalize()
        self.assertEqual(status, 0)
        text = self.testbed.read_text(encoding="utf-8")
        self.assertIn('  # "2960":', text)
        self.assertIn("disabled   2960", printed)
        self.assertEqual(testbedgen.disabled_devices(text), {"2960": "192.0.2.50"})
        self.assertEqual(yaml.safe_load(text)["devices"]["true"]["connections"]["cli"]["protocol"], "ssh")
        self.assertIn("reached this device over telnet", text)
        self.assertEqual(_pyats_names(self.testbed), ["sw-1", "true"])
        # It answers on the next run: brought back, under the name it had, as text.
        self.run_on_disk("20260812T090000Z", TUESDAY, {"2960": answered, "true": answered, "sw-1": answered})
        _status, printed = self.finalize()
        self.assertIn("revived    2960", printed)
        self.assertIn('  "2960":\n', self.testbed.read_text(encoding="utf-8"))
        self.assertEqual(_pyats_names(self.testbed), ["2960", "sw-1", "true"])

    def test_a_device_renamed_to_the_hostname_it_gave_is_quoted_where_that_is_a_number(self):
        testbedgen.write(EstatePlan(name="lab", hosts=[Host("192.0.2.61"), Host("192.0.2.62", os="ios")],
                                    default_os="ios"), self.testbed)
        answered = {"show version": "parsed", "show running-config": "raw"}
        root = self.run_on_disk("20260811T180000Z", MONDAY,
                                {"dev_192_0_2_61": answered, "dev_192_0_2_62": answered})
        (root / "dev_192_0_2_61" / "raw" / "show-running-config.txt").write_text("hostname 2960\n", encoding="utf-8")
        _status, printed = self.finalize()
        self.assertIn("renamed    dev_192_0_2_61 -> 2960", printed)
        text = self.testbed.read_text(encoding="utf-8")
        self.assertIn('  "2960":\n    # was dev_192_0_2_61 before the device gave its own hostname\n', text)
        self.assertEqual(_pyats_names(self.testbed), ["2960", "dev_192_0_2_62"])
        # And the file it wrote is one it can edit again.
        self.run_on_disk("20260812T090000Z", TUESDAY, {"2960": answered, "dev_192_0_2_62": {}},
                         dev_192_0_2_62={"error": "connect failed: connection timed out"})
        status, printed = self.finalize()
        self.assertEqual(status, 0, printed)
        self.assertEqual(_pyats_names(self.testbed), ["2960"])

    def test_a_crawled_switch_with_such_a_name_is_added_quoted(self):
        self.write("sw-1")
        added = testbedgen.append_crawled(self.testbed, [
            {"name": "2950", "os": "ios", "address": "192.0.2.70", "via": "sw-1", "via_interface": "Fa0/1", "depth": 1},
        ])
        self.assertEqual(added, ["2950"])
        self.assertEqual(_pyats_names(self.testbed), ["2950", "sw-1"])
        # Asked again, it is already there: not appended a second time.
        self.assertEqual(testbedgen.append_crawled(self.testbed, [
            {"name": "2950", "os": "ios", "address": "192.0.2.70", "via": "sw-1", "via_interface": "Fa0/1", "depth": 1},
        ]), [])

    def test_collect_refuses_a_hand_written_name_that_is_a_number_and_says_how_to_write_it(self):
        self.testbed.write_text(
            "testbed:\n  name: lab\ndevices:\n  2960:\n    os: ios\n    connections:\n      cli:\n"
            "        protocol: ssh\n        ip: 192.0.2.50\n", encoding="utf-8")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(["collect", "--testbed", str(self.testbed), "--base-dir", str(self.base), "--yes"])
        said = out.getvalue() + err.getvalue()
        self.assertEqual(status, 2, said)
        self.assertIn("the device name 2960 (line 4 of", said)
        self.assertIn('Write it in quotes: "2960":', said)
        self.assertFalse(self.base.exists())


if __name__ == "__main__":
    unittest.main()
