"""0.5.1: what a retry, a merge and finalize report.

Each class is one defect of 0.5.0, reproduced with the command line over
the stand-in devices of the operator tests; its test failed on 0.5.0.
"""

from __future__ import annotations

import os
import unittest
from unittest import mock

from netstate import cli, collector, merge
from tests.test_operator_ux import AUTH_REFUSED, OperatorCase, unreached


class ADeviceNoRunCollectedIsNotForgotten(OperatorCase):
    """A device added to the testbed after the whole run is named, and the retry is not complete."""

    def test_the_merge_names_it_and_the_retry_exits_1(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.write_testbed((*self.DEVICES, ("R5", "ios")))
        self.behaviour = {}
        # Only R2 asked for: R5, added since, is collected by no run behind
        # the merge. (A plain retry collects it as well; see below.)
        code, said = self.collect("--retry-failed", "--devices", "R2")
        self.assertEqual(self.collected, ["R2"])
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.assertIn("4 of 5 device(s) collected", said)
        self.assertIn("R5", said)
        merged = self.runs()[-1]
        manifest = self.manifest(merged)
        self.assertEqual(manifest["devices_never_collected"], ["R5"])
        self.assertEqual(
            collector.Snapshot.load(merged).gaps()[-1], "R5: in the testbed, never collected by any run",
        )
        # And the next retry collects it.
        code, said = self.collect("--retry-failed")
        self.assertEqual(self.collected, ["R5"])
        self.assertEqual(code, cli.EXIT_COMPLETE, said)
        self.assertNotIn("devices_never_collected", self.manifest(self.runs()[-1]))


class ADeviceAddedAfterACleanRunIsRetried(OperatorCase):
    """The review's C5: a complete run, then a device added: the retry names it and collects it."""

    def test_it_is_named_collected_and_merged(self):
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_COMPLETE, said)
        self.write_testbed((*self.DEVICES, ("R5", "ios")))
        code, said = self.collect("--retry-failed")
        self.assertNotIn("Nothing to retry", said)
        self.assertIn("added to", said)
        self.assertEqual(self.collected, ["R5"])
        self.assertEqual(code, cli.EXIT_COMPLETE, said)
        self.assertIn("R5", self.manifest(self.runs()[-1])["devices"])

    def test_a_never_collected_device_removed_since_is_not_asked_for(self):
        # The review's C4: it stayed in the record for ever, and the retry exited 2.
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        self.collect()
        self.write_testbed((*self.DEVICES, ("R5", "ios")))
        # R2 only: R5 is collected by no run, and named never-collected.
        self.collect("--retry-failed", "--devices", "R2")
        self.assertEqual(self.manifest(self.runs()[-1])["devices_never_collected"], ["R5"])
        self.write_testbed(self.DEVICES)
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertNotEqual(code, 2, said)
        self.assertNotIn("R5", self.collected)
        # Round 3: R2 recovered, R5 gone from the testbed: nothing is left,
        # in the merged record either, and the run is complete.
        self.assertEqual(code, cli.EXIT_COMPLETE, said)
        manifest = self.manifest(self.runs()[-1])
        self.assertNotIn("R5", manifest.get("devices_never_collected", []))
        self.assertNotIn("R5", manifest["devices"])

    def test_a_device_filter_is_applied_before_the_note_of_added_devices(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        self.collect()
        self.write_testbed((*self.DEVICES, ("R5", "ios")))
        self.behaviour = {}
        _code, said = self.collect("--retry-failed", "--devices", "R2")
        self.assertNotIn("added to", said)
        self.assertEqual(self.collected, ["R2"])


class ARemovedNeverCollectedDeviceIsNoGap(OperatorCase):
    """Round 4, item 5: R2 recovered first, then R5 removed: the retry has nothing to do and the run is complete."""

    def test_in_this_order(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        self.collect()
        self.write_testbed((*self.DEVICES, ("R5", "ios")))
        self.behaviour = {}
        self.collect("--retry-failed", "--devices", "R2")       # R2 recovered; R5 never collected
        self.assertEqual(self.manifest(self.runs()[-1])["devices_never_collected"], ["R5"])
        self.write_testbed(self.DEVICES)                         # R5 removed
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_COMPLETE, said)
        self.assertEqual(self.collected, [])
        # Round 5: and the newest run's own reports no longer call it a gap.
        self.assertIn("has left", said)
        newest = self.runs()[-1]
        self.assertFalse([gap for gap in collector.Snapshot.load(newest).gaps() if "R5" in gap])
        from netstate import runreport
        self.assertEqual(runreport.never_collected(self.manifest(newest)), [])
        self.assertEqual(runreport.exit_state(self.manifest(newest)), "complete")
        # Round 6: the record on disk says so, read from any directory.
        self.assertNotIn("devices_never_collected", self.manifest(newest))
        self.assertNotIn("R5", (newest / runreport.FAILURES_NAME).read_text())
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "testbed.yaml").write_text("devices:\n  R5:\n    os: ios\n")
        previous = os.getcwd()
        os.chdir(elsewhere)
        try:
            self.assertFalse([gap for gap in collector.Snapshot.load(newest).gaps() if "R5" in gap])
        finally:
            os.chdir(previous)

    def test_a_real_gap_stays_a_gap_from_any_directory(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        self.collect()
        self.write_testbed((*self.DEVICES, ("R5", "ios")))
        self.behaviour = {}
        self.collect("--retry-failed", "--devices", "R2")
        merged = self.runs()[-1]
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "testbed.yaml").write_text("devices:\n  R1:\n    os: ios\n")
        previous = os.getcwd()
        os.chdir(elsewhere)
        try:
            self.assertTrue([gap for gap in collector.Snapshot.load(merged).gaps() if "R5" in gap])
        finally:
            os.chdir(previous)


class ARetryOfSomeDevicesDoesNotSayTheRunIsComplete(OperatorCase):
    def test_a_device_filter_that_leaves_nothing_names_what_does_need_a_retry(self):
        self.fail_some()
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        code, said = self.collect("--retry-failed", "--devices", "R1")
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.assertNotIn("every device of", said)
        self.assertIn("R2, R3, R4", said)

    def test_a_run_whose_only_gaps_are_privilege_is_partial(self):
        def unprivileged(name, root):
            from tests.test_operator_ux import answered
            result = answered(name)
            result.commands[0].privilege_gap = True
            result.commands[0].status = "unsupported"
            return result

        self.behaviour = {"R1": unprivileged}
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_PARTIAL, said)


class ARetryThatCouldNotBeMergedIsNotComplete(OperatorCase):
    def test_a_failed_merge_never_exits_0_or_points_at_export(self):
        self.fail_some()
        self.collect()
        self.behaviour = {}
        with mock.patch.object(merge, "merge_runs", side_effect=OSError(28, "No space left on device")):
            code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.assertIn("Not merged", said)
        self.assertNotIn("Next: disconet-collector export", said)
        self.assertIn("--retry-failed", said.rstrip().splitlines()[-1])

    def test_a_retry_that_reached_nobody_does_not_say_nothing_was_collected(self):
        self.fail_some()
        self.collect()
        self.behaviour = {name: (lambda name, root: unreached(name, AUTH_REFUSED)) for name in ("R2", "R3", "R4")}
        with mock.patch.object(merge, "merge_runs", side_effect=OSError(28, "No space left on device")):
            code, said = self.collect("--retry-failed")
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.assertNotIn("No device was reached", said)


class FinalizeDisablesOnlyWhatTheDeviceItselfFailed(unittest.TestCase):
    """Standalone finalize comments out a device for its own failure, not this machine's or the run's."""

    def snapshot(self, cause):
        from tests.test_testbedgen import FakeSnapshot
        snapshot = FakeSnapshot(devices={
            "dev_192_0_2_11": {"os": "iosxe", "connected": True},
            "dev_192_0_2_16": {"os": "iosxr", "connected": False, "error": "not logged in", "failure_cause": cause},
        }, raws={("dev_192_0_2_11", "show running-config"): "hostname core-pe-1\n"})
        snapshot.manifest = {}
        return snapshot

    def test_a_machine_or_run_cause_leaves_the_block_live(self):
        import tempfile
        from pathlib import Path

        from netstate.testbedgen import finalize, learn_outcomes, write
        from tests.test_testbedgen import simple_plan
        for cause in ("no-client", "no-credential", "host-key", "telnet-off", "internal", "interrupted", "testbed",
                      "host-key-unpinned", "host-key-jump", "jump-host"):
            with self.subTest(cause=cause):
                path = Path(tempfile.mkdtemp()) / "testbed.yaml"
                write(simple_plan(), path)
                self.assertNotIn("dev_192_0_2_16", learn_outcomes(self.snapshot(cause)))
                report = finalize(path, self.snapshot(cause))
                self.assertNotIn("dev_192_0_2_16", report.disabled)

    def test_a_device_that_did_not_answer_is_still_disabled(self):
        import tempfile
        from pathlib import Path

        from netstate.testbedgen import finalize, write
        from tests.test_testbedgen import simple_plan
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        write(simple_plan(), path)
        self.assertIn("dev_192_0_2_16", finalize(path, self.snapshot("no-answer")).disabled)


class AMergeSaysWhichRunReadEachDeviceHow(unittest.TestCase):
    def test_double_enable_is_read_from_the_run_that_read_the_device(self):
        from netstate.testbedgen import _read_with
        manifest = {
            "double_enable": True,
            "device_sources": {"R1": "run-1", "R2": "run-2"},
            "merged_from": [
                {"snapshot_id": "run-1", "double_enable": True},
                {"snapshot_id": "run-2", "double_enable": False},
            ],
        }
        self.assertTrue(_read_with(manifest, "R1", "double_enable"))
        self.assertFalse(_read_with(manifest, "R2", "double_enable"))

    def test_the_retry_command_carries_double_enable(self):
        import argparse
        args = argparse.Namespace(no_legacy_ssh=False, no_telnet=False, strict_host_keys=False, double_enable=True)
        self.assertIn("--double-enable", cli._access_flags(args))


class AMergeOfRunsUnderOtherSettingsNamesThem(OperatorCase):
    def test_settings_differ_and_each_source_keeps_its_own(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        _code, said = self.collect("--double-enable")
        # The retry it prints logs in the same way.
        self.assertIn("--retry-failed --double-enable", said.rstrip().splitlines()[-1])
        self.behaviour = {}
        # Run without it all the same: the merge says the two runs differ.
        self.collect("--retry-failed")
        manifest = self.manifest(self.runs()[-1])
        self.assertEqual([source.get("double_enable") for source in manifest["merged_from"]], [True, False])
        self.assertIn("double_enable", manifest["settings_differ"])
        self.assertTrue(manifest["double_enable"])  # the type and the key are as in 0.5.0


class TheBundleHoldsNoAnswerOfADeviceThatDidNotLogInInFull(OperatorCase):
    """support-bundle: a device recorded as not connected may still have answered `show version`."""

    def test_a_show_answer_before_a_failed_second_enable_is_not_packed(self):
        import tarfile
        from pathlib import Path

        from netstate import bundle

        def second_enable_timed_out(name, root):
            path = Path(root) / name / "connect.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                "Username: netops\nPassword: \nR1>\n"
                "2026-12-30 10:00:01,000: %UNICON-INFO: +++ R1 with via 'cli': executing command 'show version' +++\n"
                "Cisco IOS Software, C1800 Software, Version 12.4(15)T6, SERIAL-NUMBER-FTX0000A0AA\n"
                "R1>enable\nPassword: \n% timeout\n",
                encoding="utf-8",
            )
            result = unreached(name, "logged in, but the second enable timed out", cause="enable")
            result.connect_log = f"{name}/connect.log"
            return result

        self.behaviour = {"R1": second_enable_timed_out}
        self.collect("--workers", "1")
        [root] = self.runs()
        packed = bundle.build_bundle(root)
        with tarfile.open(packed.path) as tar:
            texts = {info.name: tar.extractfile(info).read().decode() for info in tar.getmembers()}
        dialog = next(text for name, text in texts.items() if name.endswith("R1/connect.log"))
        self.assertNotIn("SERIAL-NUMBER-FTX0000A0AA", dialog)
        self.assertIn("Username: netops", dialog)


if __name__ == "__main__":
    unittest.main()
