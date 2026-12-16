"""Writing the testbed, and correcting it once the devices have answered.

The rules under test, every one of them taken from a real testbed that had the
fault: no credential ever reaches the file, the legacy SSH option string is
defined once rather than pasted, both jump-host spellings render correctly, a
device is renamed only by its own hostname, and a device that did not answer is
commented out rather than deleted.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import yaml

from netstate import testbedgen
from netstate.inventory import Host
from netstate.testbedgen import (
    EstatePlan,
    JumpHost,
    Outcome,
    TestbedError,
    finalize,
    render,
    write,
)


class FakeSnapshot:
    """Just enough Snapshot for finalize, without pyATS in the way."""

    def __init__(self, devices, raws=None, states=None):
        self.devices = devices
        self._raws = raws or {}
        self._states = states or {}

    def produced_data(self, device):
        return bool(self.devices.get(device, {}).get("connected"))

    def raw(self, device, command):
        return self._raws.get((device, command))

    def config(self, device):
        return self.raw(device, "show running-config") or ""

    def state(self, device, command):
        return self._states.get((device, command))


def simple_plan(**kwargs) -> EstatePlan:
    defaults = dict(
        name="lab",
        hosts=[Host("192.0.2.11", "", "iosxe"), Host("192.0.2.16", "", "iosxr")],
        default_os="iosxe",
    )
    defaults.update(kwargs)
    return EstatePlan(**defaults)


class RenderTests(unittest.TestCase):
    def test_the_file_is_valid_yaml(self):
        document = yaml.safe_load(render(simple_plan()))
        self.assertEqual(sorted(document), ["devices", "testbed"])

    def test_no_credential_ever_reaches_the_file(self):
        # Every one of the five real testbeds this was written against carried
        # a working password. The generated file carries %ENV{} and nothing else.
        text = render(simple_plan())
        self.assertIn("%ENV{DISCONET_USERNAME}", text)
        self.assertIn("%ENV{DISCONET_PASSWORD}", text)
        self.assertIn("%ENV{DISCONET_ENABLE_PASSWORD}", text)

    def test_devices_with_no_name_are_named_for_their_address(self):
        # Not R1/R2: a placeholder that survives into a document describes a
        # network nobody runs, and an address at least says which device it is.
        document = yaml.safe_load(render(simple_plan()))
        self.assertEqual(
            sorted(document["devices"]), ["dev_192_0_2_11", "dev_192_0_2_16"]
        )

    def test_a_guessed_os_says_it_is_a_guess(self):
        plan = simple_plan(hosts=[Host("192.0.2.11")], default_os="iosxr")
        text = render(plan)
        self.assertIn("os: iosxr   # guessed", text)

    def test_a_known_os_carries_no_guess_marker(self):
        text = render(simple_plan(hosts=[Host("192.0.2.11", os="iosxe")]))
        self.assertIn("\n    os: iosxe\n", text)

    def test_the_legacy_ssh_string_is_defined_once_and_aliased(self):
        # The fault this exists to prevent: one real file had the same
        # 300-character string inline 27 times and behind an anchor 11 times.
        plan = simple_plan(legacy_ssh_os=("iosxe", "iosxr"))
        text = render(plan)
        self.assertEqual(text.count("KexAlgorithms"), 1)
        self.assertEqual(text.count("ssh_options: *legacy_ssh"), 2)

    def test_the_anchor_resolves_when_the_file_is_loaded(self):
        plan = simple_plan(legacy_ssh_os=("iosxe",))
        document = yaml.safe_load(render(plan))
        options = document["devices"]["dev_192_0_2_11"]["connections"]["cli"]["ssh_options"]
        self.assertIn("KexAlgorithms", options)
        self.assertTrue(options.startswith("-o "))

    def test_a_device_that_does_not_need_legacy_options_has_none(self):
        plan = simple_plan(legacy_ssh_os=("iosxe",))
        document = yaml.safe_load(render(plan))
        self.assertNotIn(
            "ssh_options", document["devices"]["dev_192_0_2_16"]["connections"]["cli"]
        )

    def test_double_enable_is_applied_by_os_not_per_device(self):
        plan = simple_plan(double_enable_os=("iosxe",))
        document = yaml.safe_load(render(plan))
        self.assertTrue(document["devices"]["dev_192_0_2_11"]["custom"]["double_enable"])
        self.assertNotIn("custom", document["devices"]["dev_192_0_2_16"])

    def test_servers_is_written_inside_the_testbed_block(self):
        # At the top level pyATS fails with SchemaUnsupportedKeyError, which is
        # the single most common hand-editing mistake.
        plan = simple_plan(jump=JumpHost("240.15.1.100"))
        document = yaml.safe_load(render(plan))
        self.assertIn("servers", document["testbed"])
        self.assertNotIn("servers", document)

    def test_the_plain_proxy_form(self):
        plan = simple_plan(jump=JumpHost("240.15.1.100"))
        document = yaml.safe_load(render(plan))
        self.assertEqual(
            document["devices"]["dev_192_0_2_11"]["connections"]["cli"]["proxy"],
            "jump-host",
        )

    def test_the_explicit_command_form_keeps_its_leading_space(self):
        # The leading space is load-bearing: it stops unicon prefixing the
        # command with `-l <user>`, which is what the explicit form exists for.
        plan = simple_plan(
            jump=JumpHost("203.0.113.100", "jumphost", explicit_command=True,
                          device_username="ops.user")
        )
        document = yaml.safe_load(render(plan))
        proxy = document["devices"]["dev_192_0_2_11"]["connections"]["cli"]["proxy"]
        self.assertEqual(proxy[0]["device"], "jumphost")
        self.assertEqual(proxy[0]["command"], " ssh 192.0.2.11 ops.user")

    def test_a_jump_host_login_prompt_survives_as_a_usable_regex(self):
        plan = simple_plan(
            jump=JumpHost(
                "203.0.113.100", "jumphost",
                login_prompts=[{"pattern": r"continue\s*\[Yes/No\]\s*\?\s*:\s*$",
                                "response": "Yes"}],
            )
        )
        document = yaml.safe_load(render(plan))
        prompt = document["devices"]["jumphost"]["custom"]["login_prompts"][0]
        self.assertEqual(prompt["pattern"], r"continue\s*\[Yes/No\]\s*\?\s*:\s*$")
        self.assertEqual(prompt["response"], "Yes")

    def test_two_devices_with_the_same_name_do_not_collide(self):
        # pyATS drops one of them silently, and a device disappears from the
        # collection with nothing saying so.
        plan = simple_plan(hosts=[Host("192.0.2.11", "PE1"), Host("192.0.2.12", "PE1")])
        document = yaml.safe_load(render(plan))
        self.assertEqual(sorted(document["devices"]), ["PE1", "PE1_2"])

    def device_keys(self, text: str) -> list[str]:
        """Every key under `devices:` as written, duplicates and all: YAML would keep only the last."""
        return re.findall(r"^  ([^\s#][^:]*):\s*$", text.split("\ndevices:\n", 1)[1], re.MULTILINE)

    def test_an_address_listed_twice_is_one_device(self):
        """BUG-288: names were keyed by address, so both entries took the second's name.

        Two blocks under one name, and pyATS silently kept one of them.
        """
        plan = simple_plan(hosts=[Host("192.0.2.11", "PE1"), Host("192.0.2.11", "PE1-B"), Host("192.0.2.12", "PE2")])
        text = render(plan)

        self.assertEqual(self.device_keys(text), ["PE1", "PE2"])
        self.assertEqual(text.count("ip: 192.0.2.11"), 1)

    def test_a_device_named_as_the_jump_host_does_not_replace_it(self):
        """BUG-288: a device called what the jump host is called wrote the jump host's key twice."""
        plan = simple_plan(jump=JumpHost("203.0.113.1", "jump-host"), hosts=[Host("192.0.2.11", "jump-host")])
        text = render(plan)

        self.assertEqual(self.device_keys(text), ["jump-host", "jump-host_2"])
        devices = yaml.safe_load(text)["devices"]
        self.assertEqual(devices["jump-host"]["connections"]["cli"]["ip"], "203.0.113.1")
        self.assertEqual(devices["jump-host_2"]["connections"]["cli"]["ip"], "192.0.2.11")

    def test_a_name_with_spaces_in_it_is_made_safe(self):
        plan = simple_plan(hosts=[Host("192.0.2.11", "core pe 1")])
        self.assertIn("core_pe_1:", render(plan))

    def test_an_empty_plan_is_refused_with_what_to_do(self):
        with self.assertRaises(TestbedError) as caught:
            render(simple_plan(hosts=[]))
        self.assertIn("subnet", str(caught.exception))

    def test_writing_keeps_the_previous_file(self):
        directory = Path(tempfile.mkdtemp())
        path = directory / "testbed.yaml"
        path.write_text("# hand written\n")
        write(simple_plan(), path)
        self.assertEqual(
            (directory / "testbed.yaml.bak").read_text(), "# hand written\n"
        )


class FinalizeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.path = self.directory / "testbed.yaml"
        write(
            simple_plan(hosts=[
                Host("192.0.2.11", "", "iosxe"),
                Host("192.0.2.12", "", "iosxe"),
                Host("192.0.2.16", "", "iosxr"),
            ]),
            self.path,
        )

    def answered(self, hostname="core-pe-1"):
        return FakeSnapshot(
            devices={
                "dev_192_0_2_11": {"os": "iosxe", "connected": True},
                "dev_192_0_2_12": {"os": "iosxe", "connected": False,
                                  "error": "connect failed: no matching key exchange method found"},
                "dev_192_0_2_16": {"os": "iosxr", "connected": False,
                                  "error": "logged in, but Authorization failed"},
            },
            raws={("dev_192_0_2_11", "show running-config"): f"!\nhostname {hostname}\n!\n"},
            states={("dev_192_0_2_11", "show version"):
                    {"version": {"version": "17.09.04a", "platform": "CSR1000V"}}},
        )

    def test_a_device_is_renamed_to_the_hostname_it_gave(self):
        report = finalize(self.path, self.answered())
        self.assertEqual(report.renamed, {"dev_192_0_2_11": "core-pe-1"})
        self.assertIn("core-pe-1:", self.path.read_text())

    def test_the_old_name_is_recorded_beside_the_new_one(self):
        finalize(self.path, self.answered())
        self.assertIn("# was dev_192_0_2_11", self.path.read_text())

    def test_the_platform_comes_from_show_version(self):
        report = finalize(self.path, self.answered())
        self.assertEqual(report.platform_set, {"dev_192_0_2_11": "CSR1000V"})
        document = yaml.safe_load(self.path.read_text())
        self.assertEqual(document["devices"]["core-pe-1"]["platform"], "CSR1000V")

    def test_the_software_version_is_recorded_as_a_comment_not_a_key(self):
        # It is a fact about the run, not a thing pyATS should read back.
        finalize(self.path, self.answered())
        self.assertIn("# software: 17.09.04a", self.path.read_text())

    def test_finalising_twice_does_not_stack_up_software_comments(self):
        finalize(self.path, self.answered())
        snapshot = self.answered()
        snapshot.devices["core-pe-1"] = snapshot.devices.pop("dev_192_0_2_11")
        snapshot._raws[("core-pe-1", "show running-config")] = "hostname core-pe-1\n"
        snapshot._states[("core-pe-1", "show version")] = {
            "version": {"version": "17.09.04a", "platform": "CSR1000V"}
        }
        finalize(self.path, snapshot)
        self.assertEqual(self.path.read_text().count("# software:"), 1)

    def test_a_platform_the_file_already_says_is_not_reported_as_set(self):
        """S4-06: the second finalize wrote nothing and still printed a platform correction."""
        self.path.write_text(
            "testbed:\n  name: lab\ndevices:\n  pe-1:\n    os: iosxe\n    type: router\n"
            "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.1\n",
            encoding="utf-8",
        )
        snapshot = FakeSnapshot(
            devices={"pe-1": {"os": "iosxe", "connected": True}},
            raws={("pe-1", "show running-config"): "hostname pe-1\n"},
            states={("pe-1", "show version"): {"version": {"version": "17.09.04a", "platform": "CSR1000V"}}},
        )
        self.assertEqual(finalize(self.path, snapshot).platform_set, {"pe-1": "CSR1000V"})
        before = self.path.read_text(encoding="utf-8")

        report = finalize(self.path, snapshot)

        self.assertEqual(self.path.read_text(encoding="utf-8"), before)
        self.assertEqual(report.platform_set, {})
        self.assertEqual(report.changed, 0)
        self.assertEqual(report.unchanged, ["pe-1"])

    def test_a_platform_that_changed_is_still_reported(self):
        self.path.write_text(
            "testbed:\n  name: lab\ndevices:\n  pe-1:\n    os: iosxe\n    type: router\n"
            "    platform: CSR1000V   # from an earlier run\n"
            "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.1\n",
            encoding="utf-8",
        )
        snapshot = FakeSnapshot(
            devices={"pe-1": {"os": "iosxe", "connected": True}},
            raws={("pe-1", "show running-config"): "hostname pe-1\n"},
            states={("pe-1", "show version"): {"version": {"version": "17.09.04a", "platform": "C8000V"}}},
        )
        report = finalize(self.path, snapshot)
        self.assertEqual(report.platform_set, {"pe-1": "C8000V"})
        self.assertEqual(yaml.safe_load(self.path.read_text())["devices"]["pe-1"]["platform"], "C8000V")

    def test_a_device_that_did_not_answer_is_commented_out_not_deleted(self):
        report = finalize(self.path, self.answered())
        self.assertEqual(sorted(report.disabled), ["dev_192_0_2_12", "dev_192_0_2_16"])
        text = self.path.read_text()
        self.assertIn("# dev_192_0_2_12:", text)
        self.assertIn("192.0.2.12", text)  # the address is still there to uncomment
        document = yaml.safe_load(text)
        self.assertEqual(list(document["devices"]), ["core-pe-1"])

    def test_the_reason_is_written_above_the_commented_block(self):
        finalize(self.path, self.answered())
        self.assertIn("# reason: connect failed: no matching key exchange", self.path.read_text())

    def test_a_crypto_failure_writes_its_own_fix_into_the_dead_block(self):
        report = finalize(self.path, self.answered())
        self.assertEqual(report.ssh_options_added, ["dev_192_0_2_12"])
        self.assertIn("#       ssh_options: *legacy_ssh", self.path.read_text())

    def test_a_privilege_failure_writes_its_own_fix_into_the_dead_block(self):
        report = finalize(self.path, self.answered())
        self.assertEqual(report.double_enable_added, ["dev_192_0_2_16"])
        self.assertIn("#     double_enable: true", self.path.read_text())

    def test_uncommenting_a_repaired_device_gives_a_file_that_still_loads(self):
        # The repair is only worth writing if uncommenting it is the whole job.
        # An alias with no anchor is a YAML parse error rather than a warning,
        # so a file that gains *legacy_ssh must gain &legacy_ssh in the same
        # edit — and the only honest test of that is to uncomment and load.
        finalize(self.path, self.answered())
        restored = []
        inside = False
        for line in self.path.read_text().splitlines():
            stripped = line.strip()
            if stripped.startswith("# --- NOT REACHED"):
                inside = True
                continue
            if inside and (stripped.startswith("# reason:")
                           or stripped.startswith("# Uncomment")):
                continue
            if inside and stripped.startswith("# "):
                restored.append("  " + line.split("# ", 1)[1])
                continue
            if inside and stripped and not stripped.startswith("#"):
                inside = False
            restored.append(line)
        document = yaml.safe_load("\n".join(restored))
        self.assertIn("dev_192_0_2_12", document["devices"])
        options = document["devices"]["dev_192_0_2_12"]["connections"]["cli"]["ssh_options"]
        self.assertIn("KexAlgorithms", options)
        self.assertTrue(
            document["devices"]["dev_192_0_2_16"]["custom"]["double_enable"]
        )

    def with_ssh_options(self, name, connected, error=None):
        options = "-o KexAlgorithms=+diffie-hellman-group1-sha1 -o HostKeyAlgorithms=+ssh-rsa"
        snapshot = self.answered()
        # The second device's own crypto failure would earn it the anchor form
        # and muddy what these tests look for; it is silenced.
        snapshot.devices["dev_192_0_2_12"]["error"] = "connect failed: timed out"
        snapshot.devices[name] = {
            "os": "iosxe", "connected": connected, "error": error, "ssh_options": options,
        }
        return snapshot, options

    def test_the_exact_ssh_options_the_login_needed_are_written_live_on_that_device(self):
        snapshot, options = self.with_ssh_options("dev_192_0_2_11", True)
        report = finalize(self.path, snapshot)
        self.assertEqual(report.ssh_options_set, {"dev_192_0_2_11": options})
        text = self.path.read_text()
        document = yaml.safe_load(text)
        self.assertEqual(document["devices"]["core-pe-1"]["connections"]["cli"]["ssh_options"], options)
        # This device's line, not the fleet anchor: no other device gains it.
        self.assertNotIn("&legacy_ssh", text)

    def test_a_login_refused_after_the_negotiation_keeps_the_options_inside_the_dead_block(self):
        snapshot, options = self.with_ssh_options(
            "dev_192_0_2_12", False, "connect failed: Permission denied, please try again."
        )
        report = finalize(self.path, snapshot)
        self.assertEqual(report.ssh_options_set, {"dev_192_0_2_12": options})
        self.assertEqual(report.ssh_options_added, [])
        self.assertIn("dev_192_0_2_12", report.disabled)
        self.assertIn(f'#       ssh_options: "{options}"', self.path.read_text())

    def test_finalising_twice_writes_the_options_once(self):
        snapshot, options = self.with_ssh_options("dev_192_0_2_11", True)
        finalize(self.path, snapshot)
        snapshot.devices["core-pe-1"] = snapshot.devices.pop("dev_192_0_2_11")
        snapshot._raws[("core-pe-1", "show running-config")] = "hostname core-pe-1\n"
        snapshot._states[("core-pe-1", "show version")] = {
            "version": {"version": "17.09.04a", "platform": "CSR1000V"}
        }
        report = finalize(self.path, snapshot)
        self.assertEqual(report.ssh_options_set, {})
        self.assertEqual(self.path.read_text().count("ssh_options:"), 1)

    def test_what_the_device_accepted_replaces_the_fleet_anchor_on_that_device(self):
        text = self.path.read_text().replace(
            "        ip: 192.0.2.11\n", "        ip: 192.0.2.11\n        ssh_options: *legacy_ssh\n"
        )
        self.path.write_text(text)
        snapshot, options = self.with_ssh_options("dev_192_0_2_11", True)
        finalize(self.path, snapshot)
        text = self.path.read_text()
        self.assertNotIn("ssh_options: *legacy_ssh", text)
        self.assertIn(f'ssh_options: "{options}"', text)

    def test_a_commented_out_device_that_answered_in_the_run_read_is_brought_back_live(self):
        # The sequence of a bad afternoon: a run that failed every login,
        # --finalize commenting everything out, then a retry that got in.
        nobody = FakeSnapshot(devices={
            name: {"os": "iosxe", "connected": False, "error": "connect failed: Permission denied"}
            for name in ("dev_192_0_2_11", "dev_192_0_2_12", "dev_192_0_2_16")
        })
        finalize(self.path, nobody)
        self.assertEqual(list(yaml.safe_load(self.path.read_text())["devices"] or {}), [])

        report = finalize(self.path, self.answered())
        self.assertEqual(report.revived, ["dev_192_0_2_11"])
        devices = yaml.safe_load(self.path.read_text())["devices"]
        self.assertEqual(list(devices), ["core-pe-1"])
        self.assertEqual(devices["core-pe-1"]["platform"], "CSR1000V")
        self.assertIn("# dev_192_0_2_12:", self.path.read_text())

    def test_a_block_renamed_by_an_earlier_finalize_is_found_under_its_hostname_after_a_merge(self):
        finalize(self.path, self.answered())
        # A merged snapshot keys the device by its hostname and keeps the
        # placeholder beside it, exactly as merge.py writes it.
        merged = self.answered()
        entry = merged.devices.pop("dev_192_0_2_11")
        merged.devices["core-pe-1"] = {**entry, "testbed_name": "dev_192_0_2_11"}
        merged._raws[("core-pe-1", "show running-config")] = "hostname core-pe-1\n"
        # A new platform, so the edit shows the block was found: the one
        # the file already says is no correction (S4-06).
        merged._states[("core-pe-1", "show version")] = {
            "version": {"version": "17.09.05", "platform": "C8000V"}
        }
        report = finalize(self.path, merged)

        self.assertEqual(report.renamed, {})
        self.assertEqual(report.platform_set, {"dev_192_0_2_11": "C8000V"})
        self.assertIn("# software: 17.09.05", self.path.read_text())
        self.assertEqual(self.path.read_text().count("core-pe-1:"), 1)

    def over_telnet(self, name="dev_192_0_2_11", connected=True):
        snapshot = self.answered()
        snapshot.devices["dev_192_0_2_12"]["error"] = "connect failed: timed out"
        snapshot.devices[name] = {"os": "iosxe", "connected": connected, "protocol": "telnet"}
        return snapshot

    def test_a_device_reached_over_telnet_gets_that_protocol_and_the_port_in_its_block(self):
        report = finalize(self.path, self.over_telnet())
        self.assertEqual(report.protocol_set, {"dev_192_0_2_11": "telnet"})
        text = self.path.read_text()
        cli = yaml.safe_load(text)["devices"]["core-pe-1"]["connections"]["cli"]
        self.assertEqual((cli["protocol"], cli["port"]), ("telnet", 23))
        self.assertIn("crosses the network in clear", text)

    def test_the_ssh_options_an_earlier_run_wrote_go_when_telnet_is_the_way_in(self):
        text = self.path.read_text().replace(
            "        ip: 192.0.2.11\n",
            "        ip: 192.0.2.11\n        # added by `disconet-collector finalize`: the login needed these algorithms, and no others were re-enabled\n"
            '        ssh_options: "-o KexAlgorithms=+diffie-hellman-group1-sha1"\n',
        )
        self.path.write_text(text)
        finalize(self.path, self.over_telnet())
        cli = yaml.safe_load(self.path.read_text())["devices"]["core-pe-1"]["connections"]["cli"]
        self.assertNotIn("ssh_options", cli)
        self.assertNotIn("needed these algorithms", self.path.read_text())
        self.assertEqual(cli["protocol"], "telnet")

    def test_an_explicit_ssh_port_becomes_the_telnet_port(self):
        """BUG-083: a block with `port: 22` was switched to telnet on port 22.

        The run reached the device on TCP/23, and a block that names 22 fails
        the next collection exactly as this one did over ssh.
        """
        self.path.write_text(self.path.read_text().replace(
            "        ip: 192.0.2.11\n", "        ip: 192.0.2.11\n        port: 22\n"
        ))
        report = finalize(self.path, self.over_telnet())
        self.assertEqual(report.protocol_set, {"dev_192_0_2_11": "telnet"})
        text = self.path.read_text()
        cli = yaml.safe_load(text)["devices"]["core-pe-1"]["connections"]["cli"]
        self.assertEqual((cli["protocol"], cli["port"]), ("telnet", 23))
        self.assertNotIn("port: 22", text)

    def test_finalising_twice_leaves_a_telnet_block_alone(self):
        finalize(self.path, self.over_telnet())
        snapshot = self.over_telnet()
        snapshot.devices["core-pe-1"] = snapshot.devices.pop("dev_192_0_2_11")
        snapshot._raws[("core-pe-1", "show running-config")] = "hostname core-pe-1\n"
        report = finalize(self.path, snapshot)
        self.assertEqual(report.protocol_set, {})
        self.assertEqual(self.path.read_text().count("port: 23"), 1)

    def test_suggestions_can_be_declined(self):
        report = finalize(self.path, self.answered(), apply_suggestions=False)
        self.assertEqual(report.ssh_options_added, [])
        self.assertEqual(sorted(report.disabled), ["dev_192_0_2_12", "dev_192_0_2_16"])

    def test_the_previous_testbed_is_kept(self):
        before = self.path.read_text()
        report = finalize(self.path, self.answered())
        self.assertEqual(report.backup.read_text(), before)

    def test_a_device_not_in_the_run_is_left_alone(self):
        # A jump host, or a device excluded with --devices. Neither is evidence.
        snapshot = FakeSnapshot(devices={"dev_192_0_2_11": {"os": "iosxe", "connected": True}},
                                raws={("dev_192_0_2_11", "show running-config"): "hostname R1\n"})
        finalize(self.path, snapshot)
        document = yaml.safe_load(self.path.read_text())
        self.assertIn("dev_192_0_2_12", document["devices"])
        self.assertIn("dev_192_0_2_16", document["devices"])

    def test_a_rename_that_would_collide_is_refused(self):
        snapshot = self.answered(hostname="dev_192_0_2_12")
        report = finalize(self.path, snapshot)
        self.assertEqual(report.renamed, {})

    def test_a_device_that_answered_nothing_useful_is_not_renamed(self):
        snapshot = FakeSnapshot(
            devices={"dev_192_0_2_11": {"os": "iosxe", "connected": True}}
        )
        report = finalize(self.path, snapshot)
        self.assertEqual(report.renamed, {})
        self.assertIn("dev_192_0_2_11", self.path.read_text())

    def test_a_testbed_with_no_devices_section_says_so(self):
        path = self.directory / "broken.yaml"
        path.write_text("testbed:\n  name: nothing\n")
        with self.assertRaises(TestbedError) as caught:
            finalize(path, self.answered())
        self.assertIn("devices:", str(caught.exception))


class OutcomeTests(unittest.TestCase):
    def test_a_device_that_did_not_answer_is_never_renamed(self):
        self.assertEqual(Outcome(name="R1", hostname="real", answered=False).renames_to, "")

    def test_a_device_already_correctly_named_is_not_renamed(self):
        self.assertEqual(Outcome(name="R1", hostname="R1", answered=True).renames_to, "")

    def test_the_hostname_comes_from_the_configuration_first(self):
        # Both platforms state it the same way there and neither abbreviates it.
        snapshot = FakeSnapshot(
            devices={"R1": {"os": "iosxe", "connected": True}},
            raws={("R1", "show running-config"): "!\nhostname from-config\n!\n"},
            states={("R1", "show version"): {"version": {"hostname": "from-version"}}},
        )
        outcomes = testbedgen.learn_outcomes(snapshot)
        self.assertEqual(outcomes["R1"].hostname, "from-config")

    def test_show_version_answers_when_the_configuration_did_not(self):
        snapshot = FakeSnapshot(
            devices={"R1": {"os": "iosxe", "connected": True}},
            states={("R1", "show version"): {"version": {"hostname": "from-version"}}},
        )
        self.assertEqual(testbedgen.learn_outcomes(snapshot)["R1"].hostname, "from-version")


class DryRunTests(unittest.TestCase):
    """A dry run touches nothing.

    Not written as write-then-restore: a process that dies in between has
    modified the file it promised not to touch, and a testbed is exactly the
    file somebody has been hand-editing for an hour.
    """

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.path = self.directory / "testbed.yaml"
        write(simple_plan(), self.path)
        self.before = self.path.read_text()

    def test_the_file_is_untouched(self):
        snapshot = FakeSnapshot(
            devices={
                "dev_192_0_2_11": {"os": "iosxe", "connected": True},
                "dev_192_0_2_16": {"os": "iosxr", "connected": False, "error": "nope"},
            },
            raws={("dev_192_0_2_11", "show running-config"): "hostname real-name\n"},
        )
        finalize(self.path, snapshot, write_file=False)
        self.assertEqual(self.path.read_text(), self.before)
        self.assertFalse((self.directory / "testbed.yaml.bak").exists())

    def test_the_changes_are_still_worked_out_and_reported(self):
        snapshot = FakeSnapshot(
            devices={"dev_192_0_2_11": {"os": "iosxe", "connected": True}},
            raws={("dev_192_0_2_11", "show running-config"): "hostname real-name\n"},
        )
        report = finalize(self.path, snapshot, write_file=False)
        self.assertEqual(report.renamed, {"dev_192_0_2_11": "real-name"})
        self.assertIsNone(report.backup)


class OsDetectionTests(unittest.TestCase):
    """The login prompt is the one piece of evidence that needs no command.

    Taken from a real run: fourteen devices written as IOS-XE, three of them
    IOS-XR. The XE plugin logged into the XR boxes, sent `enable`, XR said
    `% Invalid input`, and the old finalize read that as evidence FOR a second
    enable — the symptom taken as the cause.
    """

    XR_DIALOG = (
        "Password: \n\nRP/0/RP0/CPU0:XR1#\nRP/0/RP0/CPU0:XR1#enable\n"
        "                ^\n% Invalid input detected at '^' marker.\n\nRP/0/RP0/CPU0:XR1#\n"
    )
    SECOND_ENABLE_ERROR = (
        "logged in, but SecondEnableError: the second enable failed: "
        "SubCommandFailure: ('Command execution failed', SubCommandFa"
    )

    def test_the_xr_prompt_is_recognised_in_every_shape_it_takes(self):
        from netstate.collector import detect_os

        self.assertEqual(detect_os("RP/0/RP0/CPU0:XR1#"), "iosxr")
        self.assertEqual(detect_os("RP/0/RSP0/CPU0:asr9k-pe1#"), "iosxr")
        self.assertEqual(detect_os("sysadmin-vm:0_RP0# "), "iosxr")

    def test_a_bare_hostname_prompt_proves_nothing(self):
        # `R1#` is IOS-XE, or NX-OS, or half a dozen other things. A wrong
        # detection would rewrite a correct testbed, which is worse than the
        # guess it replaced.
        from netstate.collector import detect_os

        self.assertEqual(detect_os("R1>\nR1>enable\nPassword:\nR1#\n"), "")
        self.assertEqual(detect_os(""), "")

    def test_show_version_settles_it_when_the_dialog_carries_one(self):
        from netstate.collector import detect_os

        self.assertEqual(detect_os("Cisco IOS XE Software, Version 17.09.04a"), "iosxe")
        self.assertEqual(detect_os("Cisco IOS XR Software, Version 7.9.2"), "iosxr")

    def test_a_second_enable_failure_no_longer_suggests_a_second_enable(self):
        # The circle: the error was caused by double_enable, and used to be
        # read as evidence for it.
        self.assertEqual(testbedgen._suggestion(self.SECOND_ENABLE_ERROR), "")

    def test_an_os_mismatch_outranks_every_other_hint(self):
        error = self.SECOND_ENABLE_ERROR + " — the testbed declares os: iosxe, but the login prompt is IOS-XR"
        self.assertEqual(testbedgen._suggestion(error), "os")

    def test_the_word_legacy_alone_is_not_a_crypto_mismatch(self):
        """BUG-286: any error with 'legacy' in it, a device name included, was read as one.

        Finalize then wrote ssh_options for a device that never negotiated,
        and the setup check set them for every device of its platform.
        """
        error = "connect failed: failed to connect to legacy-sw-1: Failed while bringing device to any state"
        self.assertEqual(testbedgen._suggestion(error), "")

    def test_the_collector_s_crypto_hint_still_suggests_the_legacy_options(self):
        # The hint as the collector words it, read from a dialog the exception
        # says nothing about: the phrase is what finalize has to go on.
        from netstate.collector import connect_failure_hint

        hint = connect_failure_hint(
            Exception("failed to connect to sw-1"), False,
            "Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found.",
        )
        self.assertEqual(testbedgen._suggestion(f"connect failed: failed to connect to sw-1 — {hint}"), "legacy_ssh")

    def test_a_genuinely_unprivileged_session_still_suggests_a_second_enable(self):
        # The hint that IS about privilege must survive the fix.
        self.assertEqual(
            testbedgen._suggestion("connect failed: % Invalid input detected — not privileged"),
            "double_enable",
        )

    def _testbed_with_double_enable(self):
        directory = Path(tempfile.mkdtemp())
        path = directory / "testbed.yaml"
        write(
            simple_plan(
                hosts=[Host("203.0.113.2", "", "iosxe"), Host("203.0.113.12", "", "iosxe")],
                double_enable_os=("iosxe",),
            ),
            path,
        )
        return directory, path

    def test_a_recorded_detected_os_corrects_the_declaration(self):
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_2": {"os": "iosxe", "connected": True},
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.SECOND_ENABLE_ERROR, "detected_os": "iosxr"},
        })
        report = finalize(path, snapshot)
        self.assertEqual(report.os_corrected, {"dev_203_0_113_12": "iosxr"})
        document = yaml.safe_load(path.read_text())
        self.assertEqual(document["devices"]["dev_203_0_113_12"]["os"], "iosxr")

    def test_the_corrected_device_is_left_live_not_commented_out(self):
        # Commenting it out would make the engineer undo the one edit that
        # makes it work.
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.SECOND_ENABLE_ERROR, "detected_os": "iosxr"},
        })
        report = finalize(path, snapshot)
        self.assertNotIn("dev_203_0_113_12", report.disabled)
        self.assertIn("dev_203_0_113_12", yaml.safe_load(path.read_text())["devices"])
        self.assertIn("collect again", path.read_text())

    def test_double_enable_is_stripped_when_the_platform_becomes_xr(self):
        # IOS-XR has no `enable`. Left in place it fails the next run the same way.
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.SECOND_ENABLE_ERROR, "detected_os": "iosxr"},
        })
        finalize(path, snapshot)
        device = yaml.safe_load(path.read_text())["devices"]["dev_203_0_113_12"]
        self.assertNotIn("custom", device)
        # And the XE device that was not corrected keeps its double_enable.
        self.assertTrue(
            yaml.safe_load(path.read_text())["devices"]["dev_203_0_113_2"]["custom"]["double_enable"]
        )

    def test_a_device_collected_under_a_reconnect_has_its_os_corrected_from_the_declaration_it_kept(self):
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxr", "declared_os": "iosxe",
                                  "detected_os": "iosxr", "connected": True},
        })
        report = finalize(path, snapshot)

        self.assertEqual(report.os_corrected, {"dev_203_0_113_12": "iosxr"})
        self.assertEqual(report.collected_as_corrected, ["dev_203_0_113_12"])
        self.assertNotIn("dev_203_0_113_12", report.unchanged)
        device = yaml.safe_load(path.read_text())["devices"]["dev_203_0_113_12"]
        self.assertEqual(device["os"], "iosxr")
        # XR has no enable: the double_enable written for the declaration goes.
        self.assertNotIn("custom", device)
        # It answered, so it is neither disabled nor sent to be collected again.
        self.assertNotIn("dev_203_0_113_12", report.disabled)
        self.assertNotIn("collect again", path.read_text())

    def test_a_reconnected_device_is_read_through_the_platform_it_was_collected_as(self):
        # Its `show version` is an XR parse; read as the IOS-XE it was
        # declared, it would name no platform and no hostname.
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(
            devices={"dev_203_0_113_12": {"os": "iosxr", "declared_os": "iosxe", "connected": True}},
            states={("dev_203_0_113_12", "show version"): {
                "software_version": "7.5.2", "device_family": "NCS540", "hostname": "pe-9",
            }},
        )
        report = finalize(path, snapshot)

        self.assertEqual(report.platform_set, {"dev_203_0_113_12": "NCS540"})
        self.assertEqual(report.renamed, {"dev_203_0_113_12": "pe-9"})
        self.assertEqual(yaml.safe_load(path.read_text())["devices"]["pe-9"]["os"], "iosxr")

    def test_the_report_says_a_reconnected_device_needs_no_second_collection(self):
        report = testbedgen.FinalizeReport(
            os_corrected={"dev_203_0_113_12": "iosxr", "dev_203_0_113_13": "nxos"},
            collected_as_corrected=["dev_203_0_113_12"],
        )
        printed = "\n".join(testbedgen.report_lines(report))
        self.assertIn("dev_203_0_113_12: corrected to iosxr (the run already collected it as that)", printed)
        self.assertIn("dev_203_0_113_13: corrected to nxos; collect it again", printed)

    def test_the_dialog_on_disk_is_read_when_the_manifest_predates_the_field(self):
        # The snapshot in the screenshot was taken before detected_os existed,
        # and the unicon log it points at was still in /tmp.
        directory, path = self._testbed_with_double_enable()
        dialog = directory / "dev_203_0_113_12-cli-20260916T000532205.log"
        dialog.write_text(self.XR_DIALOG)
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.SECOND_ENABLE_ERROR, "connect_log": str(dialog)},
        })
        report = finalize(path, snapshot)
        self.assertEqual(report.os_corrected, {"dev_203_0_113_12": "iosxr"})

    def test_when_the_evidence_is_gone_nothing_is_guessed(self):
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.SECOND_ENABLE_ERROR,
                                  "connect_log": str(directory / "gone.log")},
        })
        report = finalize(path, snapshot)
        self.assertEqual(report.os_corrected, {})
        self.assertIn("dev_203_0_113_12", report.disabled)
        # And, the other half of the circle: it does not claim to have added
        # a double_enable that was already there.
        self.assertEqual(report.double_enable_added, [])

    def test_the_report_only_counts_a_repair_that_changed_something(self):
        directory, path = self._testbed_with_double_enable()
        snapshot = FakeSnapshot(devices={
            "dev_203_0_113_2": {"os": "iosxe", "connected": False,
                                 "error": "connect failed: Authorization failed"},
        })
        report = finalize(path, snapshot)
        # The block already carried double_enable, so nothing was added.
        self.assertEqual(report.double_enable_added, [])
        self.assertIn("dev_203_0_113_2", report.disabled)


class RevivalTests(unittest.TestCase):
    """A device finalize disabled earlier comes back when the cause is found.

    The first real run: finalize commented three XR boxes out for a failure
    whose cause was the declared OS. The next finalize, with the prompt as
    evidence, could see nothing — a commented-out block was not a block.
    """

    ERROR = "logged in, but SecondEnableError: the second enable failed"

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.path = self.directory / "testbed.yaml"
        write(
            simple_plan(
                hosts=[Host("203.0.113.2", "", "iosxe"), Host("203.0.113.12", "", "iosxe")],
                double_enable_os=("iosxe",),
            ),
            self.path,
        )
        # Run one: no OS evidence, the XR box is disabled.
        finalize(self.path, FakeSnapshot(devices={
            "dev_203_0_113_2": {"os": "iosxe", "connected": True},
            "dev_203_0_113_12": {"os": "iosxe", "connected": False, "error": self.ERROR},
        }))
        self.assertNotIn("dev_203_0_113_12", yaml.safe_load(self.path.read_text())["devices"])

    def test_a_disabled_device_is_revived_when_the_os_is_found(self):
        report = finalize(self.path, FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.ERROR, "detected_os": "iosxr"},
        }))
        self.assertEqual(report.revived, ["dev_203_0_113_12"])
        device = yaml.safe_load(self.path.read_text())["devices"]["dev_203_0_113_12"]
        self.assertEqual(device["os"], "iosxr")
        self.assertNotIn("custom", device)
        self.assertNotIn("NOT REACHED", self.path.read_text().split("dev_203_0_113_12:")[0][-400:])

    def test_a_disabled_device_with_no_new_evidence_stays_disabled_with_its_reason(self):
        before = self.path.read_text()
        report = finalize(self.path, FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False, "error": self.ERROR},
        }))
        self.assertEqual(report.revived, [])
        text = self.path.read_text()
        self.assertNotIn("dev_203_0_113_12", yaml.safe_load(text)["devices"])
        self.assertIn("# reason: " + self.ERROR, text)
        # And it did not grow a second banner.
        self.assertEqual(text.count("NOT REACHED"), before.count("NOT REACHED"))

    def test_revival_is_idempotent(self):
        evidence = FakeSnapshot(devices={
            "dev_203_0_113_12": {"os": "iosxe", "connected": False,
                                  "error": self.ERROR, "detected_os": "iosxr"},
        })
        finalize(self.path, evidence)
        once = self.path.read_text()
        report = finalize(self.path, evidence)
        self.assertEqual(report.revived, [])
        self.assertEqual(report.changed, 0)
        self.assertEqual(self.path.read_text(), once)
        self.assertEqual(yaml.safe_load(once)["devices"]["dev_203_0_113_12"]["os"], "iosxr")

    def test_a_disabled_block_not_in_the_run_is_untouched(self):
        before = self.path.read_text()
        finalize(self.path, FakeSnapshot(devices={"dev_203_0_113_2": {"os": "iosxe", "connected": True}}))
        self.assertEqual(self.path.read_text().count("dev_203_0_113_12"), before.count("dev_203_0_113_12"))
        self.assertNotIn("dev_203_0_113_12", yaml.safe_load(self.path.read_text())["devices"])


class WhatTheReviewFoundInFinalize(unittest.TestCase):
    """C1 and C2: finalize never writes a testbed that will not load again."""

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.path = self.directory / "testbed.yaml"

    def not_answered(self):
        return FakeSnapshot(devices={
            "dev_192_0_2_11": {"os": "iosxe", "connected": True},
            "dev_192_0_2_12": {"os": "iosxe", "connected": False,
                              "error": "connect failed: no matching key exchange method found"},
        }, raws={("dev_192_0_2_11", "show running-config"): "hostname core-pe-1\n"})

    def test_the_legacy_anchor_goes_under_the_testbed_not_under_a_device(self):
        self.path.write_text(
            "testbed:\n  name: lab\n"
            "devices:\n"
            "  dev_192_0_2_11:\n    os: iosxe\n    custom:\n      double_enable: true\n"
            "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
            "  dev_192_0_2_12:\n    os: iosxe\n"
            "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.12\n"
        )
        report = finalize(self.path, self.not_answered())
        self.assertEqual(report.ssh_options_added, ["dev_192_0_2_12"])
        text = self.path.read_text()
        document = yaml.safe_load(text)  # the file the next collect loads
        self.assertEqual(document["devices"]["core-pe-1"]["custom"], {"double_enable": True})
        self.assertIn("&legacy_ssh", text)
        self.assertNotIn("      legacy_ssh: &legacy_ssh", text)

    def test_a_topology_section_after_the_devices_is_re_emitted_untouched(self):
        self.path.write_text(
            "testbed:\n  name: lab\n"
            "devices:\n"
            "  dev_192_0_2_11:\n    os: iosxe\n"
            "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
            "  dev_192_0_2_12:\n    os: iosxe\n"
            "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.12\n"
            "\n"
            "topology:\n  dev_192_0_2_11:\n    interfaces:\n      GigabitEthernet2:\n        link: l1\n        type: ethernet\n"
        )
        report = finalize(self.path, self.not_answered())
        self.assertEqual(sorted(report.disabled), ["dev_192_0_2_12"])
        document = yaml.safe_load(self.path.read_text())
        self.assertEqual(list(document["devices"]), ["core-pe-1"])
        self.assertIn("GigabitEthernet2", document["topology"]["dev_192_0_2_11"]["interfaces"])
        self.assertEqual(document["devices"]["core-pe-1"]["os"], "iosxe")


def uncommented(text: str) -> str:
    """The file after an engineer uncomments every block finalize disabled."""
    restored = []
    inside = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("# --- NOT REACHED"):
            inside = True
            continue
        if inside and (stripped.startswith("# reason:") or stripped.startswith("# Uncomment")):
            continue
        if inside and stripped.startswith("# "):
            restored.append("  " + line.split("# ", 1)[1])
            continue
        if inside and stripped and not stripped.startswith("#"):
            inside = False
        restored.append(line)
    return "\n".join(restored)


class TheLegacyAnchorIsReadFromLiveLinesOnly(unittest.TestCase):
    """BUG-081: an anchor inside a comment is not an anchor YAML can resolve.

    testbed.example.yaml ships `&legacy_ssh` commented out, and finalize took
    that as the anchor being defined: the alias it wrote stopped the file
    loading the moment the device was uncommented.
    """

    COMMENTED_ANCHOR = (
        "testbed:\n  name: lab\n"
        "  # custom:\n"
        f'  #   legacy_ssh: &legacy_ssh "{testbedgen.LEGACY_SSH_OPTIONS}"\n'
        "devices:\n"
    )
    DEVICES = (
        "  dev_192_0_2_11:\n    os: iosxe\n"
        "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
        "  dev_192_0_2_12:\n    os: iosxe\n"
        "    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.12\n"
    )

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"

    def snapshot(self, second_answered=False):
        second = (
            {"os": "iosxe", "connected": True} if second_answered else
            {"os": "iosxe", "connected": False,
             "error": "connect failed: no matching key exchange method found"}
        )
        return FakeSnapshot(
            devices={"dev_192_0_2_11": {"os": "iosxe", "connected": True}, "dev_192_0_2_12": second},
            raws={("dev_192_0_2_11", "show running-config"): "hostname core-pe-1\n"},
        )

    def test_the_alias_written_into_a_dead_block_resolves_once_uncommented(self):
        self.path.write_text(self.COMMENTED_ANCHOR + self.DEVICES)
        report = finalize(self.path, self.snapshot())
        self.assertEqual(report.ssh_options_added, ["dev_192_0_2_12"])
        document = yaml.safe_load(uncommented(self.path.read_text()))
        options = document["devices"]["dev_192_0_2_12"]["connections"]["cli"]["ssh_options"]
        self.assertIn("KexAlgorithms", options)

    def test_a_revived_block_that_carries_the_alias_gets_the_anchor_too(self):
        # A dead block an earlier finalize gave the alias, in a file whose
        # anchor was only ever a comment: the device answering brings the
        # alias back live, and the file must still load.
        dead = testbedgen._comment_out(
            ["  dev_192_0_2_12:", "    os: iosxe", "    connections:", "      cli:",
             "        protocol: ssh", "        ip: 192.0.2.12",
             "        ssh_options: *legacy_ssh"],
            "connect failed: no matching key exchange method found",
        )
        self.path.write_text(
            self.COMMENTED_ANCHOR + self.DEVICES.split("  dev_192_0_2_12:")[0]
            + "\n".join(dead) + "\n"
        )
        report = finalize(self.path, self.snapshot(second_answered=True))
        self.assertEqual(report.revived, ["dev_192_0_2_12"])
        document = yaml.safe_load(self.path.read_text())
        options = document["devices"]["dev_192_0_2_12"]["connections"]["cli"]["ssh_options"]
        self.assertIn("KexAlgorithms", options)

    def test_a_live_anchor_is_not_defined_a_second_time(self):
        # PyYAML refuses a duplicate anchor as firmly as a missing one.
        self.path.write_text(
            "testbed:\n  name: lab\n  custom:\n"
            f'    legacy_ssh: &legacy_ssh "{testbedgen.LEGACY_SSH_OPTIONS}"\n'
            "devices:\n" + self.DEVICES
        )
        finalize(self.path, self.snapshot())
        text = self.path.read_text()
        self.assertEqual(text.count("&legacy_ssh"), 1)
        yaml.safe_load(uncommented(text))


class WhichCredentialSetABlockNames(unittest.TestCase):
    """A run records the set a device was tried under, by number and never by value."""

    def test_a_block_with_no_credentials_of_its_own_logs_in_with_the_testbeds_set_one(self):
        self.assertEqual(testbedgen.credential_set_of(["  pe-1:", "    os: iosxe"]), "1")

    def test_the_testbeds_own_name_is_set_one_and_a_suffix_is_its_number(self):
        self.assertEqual(
            testbedgen.credential_set_of(['        username: "%ENV{DISCONET_USERNAME}"']), "1"
        )
        self.assertEqual(
            testbedgen.credential_set_of(['        username: "%ENV{DISCONET_USERNAME_12}"']), "12"
        )

    def test_a_jump_host_username_is_not_a_device_set(self):
        self.assertEqual(
            testbedgen.credential_set_of(['        username: "%ENV{DISCONET_JUMP_USERNAME}"']), "1"
        )

    def test_every_block_is_read_commented_out_or_not(self):
        text = (
            "testbed:\n  name: lab\ndevices:\n"
            "  pe-1:\n    os: iosxe\n    credentials:\n      default:\n"
            '        username: "%ENV{DISCONET_USERNAME_2}"\n'
            "  pe-2:\n    os: iosxe\n"
        )
        text += "\n".join(testbedgen._comment_out(
            ["  pe-3:", "    os: iosxe", "    credentials:", "      default:",
             '        username: "%ENV{DISCONET_USERNAME_3}"'], "timed out",
        )) + "\n"
        self.assertEqual(testbedgen.credential_sets(text), {"pe-1": "2", "pe-2": "1", "pe-3": "3"})


class OnlyWhatFinalizeCommentedOutBelongsToADisabledBlock(unittest.TestCase):
    """BUG-145: an engineer's comment after a disabled block is not part of it.

    `  # --- Site B ---` under a disabled device was read as one of its lines,
    and reviving the device uncommented it into `  --- Site B ---`: a testbed
    that no longer loads.
    """

    TESTBED = (
        "testbed:\n  name: lab\n"
        "devices:\n"
        "  pe-1:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
        "  pe-2:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.12\n"
        "\n"
        "  # --- Site B ---\n"
        "  # the core routers\n"
        "  pe-3:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.13\n"
        "  pe-4:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.14\n"
    )
    UP = {"os": "iosxe", "connected": True}
    DOWN = {"os": "iosxe", "connected": False, "error": "connect failed: timed out"}

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        self.path.write_text(self.TESTBED)

    def run_with(self, **state):
        devices = {name: self.UP for name in ("pe-1", "pe-2", "pe-3", "pe-4")}
        devices.update({name.replace("_", "-"): value for name, value in state.items()})
        return finalize(self.path, FakeSnapshot(devices=devices))

    def test_a_comment_after_a_disabled_block_stays_a_comment_when_the_device_is_revived(self):
        self.run_with(pe_2=self.DOWN)
        self.run_with(pe_2=self.DOWN)  # the comment now sits under the disabled block
        report = self.run_with()
        self.assertEqual(report.revived, ["pe-2"])
        text = self.path.read_text()
        self.assertEqual(list(yaml.safe_load(text)["devices"]), ["pe-1", "pe-2", "pe-3", "pe-4"])
        self.assertNotIn("  --- Site B ---", text)
        self.assertIn("  # --- Site B ---\n  # the core routers\n  pe-3:", text)

    def test_a_comment_above_a_disabled_device_comes_back_above_it(self):
        # Commented out with the device it was written above, and restored
        # there, rather than moved to the top of the devices.
        self.run_with(pe_3=self.DOWN)
        self.run_with(pe_3=self.DOWN)
        self.run_with()
        text = self.path.read_text()
        self.assertEqual(list(yaml.safe_load(text)["devices"]), ["pe-1", "pe-2", "pe-3", "pe-4"])
        self.assertIn("  # --- Site B ---\n  # the core routers\n  pe-3:", text)
        self.assertEqual(text.count("Site B"), 1)

    def test_a_disabled_block_left_alone_leaves_the_file_as_it_was(self):
        self.run_with(pe_2=self.DOWN, pe_3=self.DOWN)
        once = self.path.read_text()
        self.run_with(pe_2=self.DOWN, pe_3=self.DOWN)
        self.assertEqual(self.path.read_text(), once)

    def test_a_comment_after_the_last_disabled_device_is_kept_as_written(self):
        dead = testbedgen._comment_out(
            ["  pe-2:", "    os: iosxe", "    connections:", "      cli:",
             "        protocol: ssh", "        ip: 192.0.2.12"], "connect failed: timed out",
        )
        self.path.write_text(self.TESTBED.split("  pe-2:")[0] + "\n".join(dead) + "\n  # --- end of site A ---\n")
        self.assertEqual(finalize(self.path, FakeSnapshot(devices={"pe-2": self.UP})).revived, ["pe-2"])
        text = self.path.read_text()
        self.assertEqual(list(yaml.safe_load(text)["devices"]), ["pe-1", "pe-2"])
        self.assertTrue(text.endswith("  # --- end of site A ---\n"))

    def test_disabling_and_reviving_again_does_not_grow_the_file(self):
        self.run_with(pe_2=self.DOWN, pe_3=self.DOWN)
        self.run_with()
        once = self.path.read_text()
        self.run_with(pe_2=self.DOWN, pe_3=self.DOWN)
        self.run_with()
        self.assertEqual(self.path.read_text(), once)


class ADisabledDeviceWithACommentOnItsNameLine(unittest.TestCase):
    """BUG-146: `  # pe-2:  # core` was not read as a disabled device.

    The pattern wanted the line to end at the colon, so the block fell to the
    comments around it: never revived, and never retried.
    """

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        self.path.write_text(
            "testbed:\n  name: lab\n"
            "devices:\n"
            "  pe-1:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
            "  pe-2:  # core, rack 4\n    os: iosxe\n    connections:\n      cli:\n"
            "        protocol: ssh\n        ip: 192.0.2.12\n"
            "  pe-3:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.13\n"
        )

    def test_it_is_read_as_a_disabled_block_and_revived_when_it_answers(self):
        up = {"os": "iosxe", "connected": True}
        finalize(self.path, FakeSnapshot(devices={
            "pe-1": up, "pe-3": up,
            "pe-2": {"os": "iosxe", "connected": False, "error": "connect failed: timed out"},
        }))
        _preamble, blocks, _trailer = testbedgen._split_blocks(self.path.read_text())
        self.assertEqual([(name, disabled) for name, _, disabled in blocks],
                         [("pe-1", False), ("pe-2", True), ("pe-3", False)])
        report = finalize(self.path, FakeSnapshot(devices={"pe-1": up, "pe-2": up, "pe-3": up}))
        self.assertEqual(report.revived, ["pe-2"])
        text = self.path.read_text()
        self.assertEqual(list(yaml.safe_load(text)["devices"]), ["pe-1", "pe-2", "pe-3"])
        self.assertIn("  pe-2:  # core, rack 4\n", text)


class ADeviceIsWrittenLiveUnderOneNameOnly(unittest.TestCase):
    """BUG-147: a device with a disabled block and a live one was revived and renamed twice.

    The crawl visited a switch finalize had disabled and appended it again
    under the same placeholder; once it answered, both blocks came back live
    as the hostname it gave, and pyATS kept one of them without saying which.
    """

    def test_the_disabled_twin_of_a_live_block_stays_disabled(self):
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        block = ["  dev_240_1_0_11:", "    os: ios", "    connections:", "      cli:",
                 "        protocol: ssh", "        ip: 240.1.0.11"]
        path.write_text(
            "testbed:\n  name: lab\ndevices:\n"
            + "\n".join(testbedgen._comment_out(block, "connect failed: timed out")) + "\n"
            + "\n".join(block) + "\n"
        )
        report = finalize(path, FakeSnapshot(
            devices={"SW1": {"os": "ios", "connected": True, "testbed_name": "dev_240_1_0_11"}},
            raws={("SW1", "show running-config"): "hostname SW1\n"},
        ))
        text = path.read_text()
        self.assertEqual(report.revived, [])
        self.assertEqual(report.renamed, {"dev_240_1_0_11": "SW1"})
        self.assertEqual([line for line in text.splitlines() if line.startswith("  SW1:")], ["  SW1:"])
        self.assertIn("  # dev_240_1_0_11:", text)
        self.assertEqual(list(yaml.safe_load(text)["devices"]), ["SW1"])


class TheLegacyAnchorGoesUnderTheTestbedSection(unittest.TestCase):
    """BUG-148: the anchor went in front of `devices:`, under whatever came before it.

    With no `testbed:` section that was the top of the file, and the indented
    `  custom:` there stopped YAML reading it; with an `extends:` line in
    between, it was read as part of that line's value.
    """

    DEVICES = (
        "devices:\n"
        "  pe-1:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
        "  pe-2:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.12\n"
    )

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"

    def finalize(self):
        return finalize(self.path, FakeSnapshot(devices={
            "pe-1": {"os": "iosxe", "connected": True},
            "pe-2": {"os": "iosxe", "connected": False,
                     "error": "connect failed: no matching key exchange method found"},
        }))

    def assert_the_alias_resolves(self):
        text = self.path.read_text()
        self.assertEqual(list(yaml.safe_load(text)["devices"]), ["pe-1"])
        document = yaml.safe_load(uncommented(text))
        self.assertEqual(document["testbed"]["custom"]["legacy_ssh"], testbedgen.LEGACY_SSH_OPTIONS)
        self.assertEqual(
            document["devices"]["pe-2"]["connections"]["cli"]["ssh_options"], testbedgen.LEGACY_SSH_OPTIONS
        )
        return document

    def test_a_testbed_with_no_testbed_section_gains_one(self):
        self.path.write_text(self.DEVICES)
        self.assertEqual(self.finalize().ssh_options_added, ["pe-2"])
        self.assertEqual(set(self.assert_the_alias_resolves()["testbed"]), {"custom"})

    def test_the_anchor_is_not_put_under_the_section_before_devices(self):
        self.path.write_text("testbed:\n  name: lab\n\nextends: common.yaml\n\n" + self.DEVICES)
        self.finalize()
        document = self.assert_the_alias_resolves()
        self.assertEqual(document["testbed"]["name"], "lab")
        self.assertEqual(document["extends"], "common.yaml")

    def test_a_testbed_finalize_cannot_keep_loadable_is_left_as_it_was(self):
        # A flow mapping has no block to put the anchor under.
        before = "testbed: {name: lab}\n" + self.DEVICES
        self.path.write_text(before)
        with self.assertRaises(TestbedError):
            self.finalize()
        self.assertEqual(self.path.read_text(), before)


class TheTestbedLevelCustomIsExtendedNotRepeated(unittest.TestCase):
    """F-07 (BUG-081, BUG-148): a second testbed-level `custom:` was appended for the anchor.

    Only a key written exactly `  custom:` was recognised. With a comment
    after it, or its mapping written inline, the anchor went under a new
    `custom:` of its own; YAML keeps the last of two equal keys, so every
    fleet-wide setting under the first vanished, and nothing said so,
    because the loader that checks finalize's work accepted a key given
    twice.
    """

    DEVICES = TheLegacyAnchorGoesUnderTheTestbedSection.DEVICES

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"

    def finalize(self, head: str):
        self.path.write_text(head + self.DEVICES)
        return finalize(self.path, FakeSnapshot(devices={
            "pe-1": {"os": "iosxe", "connected": True},
            "pe-2": {"os": "iosxe", "connected": False,
                     "error": "connect failed: no matching key exchange method found"},
        }))

    def assert_one_custom_holding(self, expected: dict):
        text = self.path.read_text()
        testbed_section = text.split("devices:")[0]
        self.assertEqual(sum(line.strip().startswith("custom:") for line in testbed_section.splitlines()), 1)
        for document in (yaml.safe_load(text), yaml.safe_load(uncommented(text))):
            self.assertEqual(document["testbed"]["custom"], expected)
        options = yaml.safe_load(uncommented(text))["devices"]["pe-2"]["connections"]["cli"]["ssh_options"]
        self.assertEqual(options, testbedgen.LEGACY_SSH_OPTIONS)
        return text

    def test_a_custom_key_with_a_comment_after_it_gains_the_anchor_under_it(self):
        report = self.finalize("testbed:\n  name: lab\n  custom:   # whole-testbed settings\n    double_enable: true\n\n")
        self.assertEqual(report.ssh_options_added, ["pe-2"])
        text = self.assert_one_custom_holding(
            {"double_enable": True, "legacy_ssh": testbedgen.LEGACY_SSH_OPTIONS}
        )
        self.assertIn("  custom:   # whole-testbed settings\n", text)

    def test_a_custom_mapping_written_inline_is_rewritten_as_a_block(self):
        report = self.finalize(
            "testbed:\n  name: lab\n"
            "  custom: {double_enable: true, order: [os, platform], site: 'rack 3, row 2'}  # fleet\n\n"
        )
        self.assertEqual(report.ssh_options_added, ["pe-2"])
        text = self.assert_one_custom_holding({
            "double_enable": True, "order": ["os", "platform"], "site": "rack 3, row 2",
            "legacy_ssh": testbedgen.LEGACY_SSH_OPTIONS,
        })
        self.assertIn("# fleet", text)

    def test_an_empty_inline_mapping_becomes_the_anchor_alone(self):
        self.finalize("testbed:\n  name: lab\n  custom: {}\n\n")
        self.assert_one_custom_holding({"legacy_ssh": testbedgen.LEGACY_SSH_OPTIONS})

    def test_a_custom_written_in_a_form_finalize_cannot_extend_is_refused_and_kept(self):
        for head in (
            "testbed:\n  name: lab\n  custom: &fleet\n    double_enable: true\n\n",
            "testbed:\n  name: lab\n  custom: {double_enable: true,\n    site: rack-3}\n\n",
        ):
            with self.subTest(head=head):
                with self.assertRaises(TestbedError) as caught:
                    self.finalize(head)
                self.assertIn("custom:", str(caught.exception))
                self.assertIn(str(self.path), str(caught.exception))
                self.assertEqual(self.path.read_text(), head + self.DEVICES)

    def test_a_key_given_twice_at_any_depth_is_a_problem_yaml_would_hide(self):
        for text in (
            "testbed:\n  custom:\n    a: 1\n  custom:\n    b: 2\n",
            "devices:\n  pe-1:\n    os: iosxe\n    os: iosxr\n",
        ):
            with self.subTest(text=text):
                problem = testbedgen._yaml_problem(text)
                self.assertIn("twice", problem)
                self.assertIn("line", problem)

    def test_a_merge_key_overriding_what_it_merges_is_not_a_duplicate(self):
        self.assertEqual(testbedgen._yaml_problem(
            "testbed:\n  custom:\n    site: &site {location: rack-3, double_enable: false}\n"
            "devices:\n  pe-1:\n    custom: {<<: *site, double_enable: true}\n"
            "  pe-2:\n    custom:\n      <<: *site\n      location: rack-4\n"
        ), "")


class ACommentNamingSshOptionsIsNotTheOption(unittest.TestCase):
    """BUG-214: a block whose text mentioned ssh_options anywhere was taken to carry it.

    A comment did it too, such as the previous device's trailing note, so the
    device that needed the alias never got it.
    """

    DEVICES = TheLegacyAnchorGoesUnderTheTestbedSection.DEVICES

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"

    def finalize(self, devices: str):
        self.path.write_text("testbed:\n  name: lab\n" + devices)
        return finalize(self.path, FakeSnapshot(devices={
            "pe-1": {"os": "iosxe", "connected": True},
            "pe-2": {"os": "iosxe", "connected": False,
                     "error": "connect failed: no matching key exchange method found"},
        }))

    def options_of_pe_2(self):
        document = yaml.safe_load(uncommented(self.path.read_text()))
        return document["devices"]["pe-2"]["connections"]["cli"]["ssh_options"]

    def test_a_comment_above_the_device_does_not_stand_for_the_option(self):
        report = self.finalize(self.DEVICES.replace(
            "  pe-2:\n", "        # with legacy devices set ssh_options: *legacy_ssh here\n\n  pe-2:\n",
        ))
        self.assertEqual(report.ssh_options_added, ["pe-2"])
        self.assertEqual(self.options_of_pe_2(), testbedgen.LEGACY_SSH_OPTIONS)

    def test_a_comment_inside_the_block_does_not_either(self):
        report = self.finalize(self.DEVICES.replace(
            "        ip: 192.0.2.12\n", "        ip: 192.0.2.12\n        # ssh_options: left out until needed\n",
        ))
        self.assertEqual(report.ssh_options_added, ["pe-2"])
        self.assertEqual(self.options_of_pe_2(), testbedgen.LEGACY_SSH_OPTIONS)

    def test_a_block_that_carries_the_option_is_still_left_alone(self):
        report = self.finalize(self.DEVICES.replace(
            "        ip: 192.0.2.12\n", '        ip: 192.0.2.12\n        ssh_options: "-o Ciphers=+aes128-cbc"\n',
        ))
        self.assertEqual(report.ssh_options_added, [])
        self.assertEqual(self.options_of_pe_2(), "-o Ciphers=+aes128-cbc")


class ADeviceKeepsItsOwnCustomSettings(unittest.TestCase):
    """BUG-287: finalize wrote a second `custom:` key for double_enable.

    YAML keeps only the last of two equal keys, so the device's own custom
    settings were lost the moment its block was uncommented.
    """

    DEVICES = (
        "devices:\n"
        "  pe-1:\n    os: iosxe\n    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.11\n"
        "  pe-2:\n    os: iosxe\n{custom}    connections:\n      cli:\n        protocol: ssh\n        ip: 192.0.2.12\n"
    )

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"

    def finalize(self, custom: str):
        self.path.write_text("testbed:\n  name: lab\n" + self.DEVICES.format(custom=custom))
        return finalize(self.path, FakeSnapshot(devices={
            "pe-1": {"os": "iosxe", "connected": True},
            "pe-2": {"os": "iosxe", "connected": False,
                     "error": "connect failed: % Invalid input detected — not privileged"},
        }))

    def custom_of_pe_2(self):
        return yaml.safe_load(uncommented(self.path.read_text()))["devices"]["pe-2"]["custom"]

    def test_double_enable_goes_under_the_custom_key_already_there(self):
        report = self.finalize("    custom:\n      abstraction:\n        order: [os]\n")

        self.assertEqual(report.double_enable_added, ["pe-2"])
        self.assertEqual(
            self.custom_of_pe_2(), {"abstraction": {"order": ["os"]}, "double_enable": True}
        )
        self.assertEqual(uncommented(self.path.read_text()).count("custom:"), 1)

    def test_a_custom_mapping_written_inline_gains_it_too(self):
        report = self.finalize("    custom: {site: rack-3}   # where it lives\n")

        self.assertEqual(report.double_enable_added, ["pe-2"])
        self.assertEqual(self.custom_of_pe_2(), {"site": "rack-3", "double_enable": True})
        self.assertIn("# where it lives", self.path.read_text())

    def test_a_device_with_no_custom_key_still_gets_one(self):
        report = self.finalize("")

        self.assertEqual(report.double_enable_added, ["pe-2"])
        self.assertEqual(self.custom_of_pe_2(), {"double_enable": True})


class AWithheldDoubleEnableIsSaid(unittest.TestCase):
    """F-27: a disabled device whose `custom:` is an alias or an anchor got no word.

    Its block is left alone, rightly: an alias is shared with every device
    that names it, and a key added under an anchor reaches all of them. But
    the device was commented out with the fix found and not written, and
    nothing told the engineer it had been found. The suggestion is now kept
    in the report and printed, and the block is not rewritten as a merge.
    """

    DEVICES = ADeviceKeepsItsOwnCustomSettings.DEVICES

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"

    def finalize(self, head: str, custom: str):
        self.before = head + self.DEVICES.format(custom=custom)
        self.path.write_text(self.before)
        return finalize(self.path, FakeSnapshot(devices={
            "pe-1": {"os": "iosxe", "connected": True},
            "pe-2": {"os": "iosxe", "connected": False,
                     "error": "connect failed: % Invalid input detected — not privileged"},
        }))

    def test_a_custom_that_is_an_alias_is_left_alone_and_the_suggestion_kept(self):
        report = self.finalize(
            "testbed:\n  name: lab\n  custom:\n    site: &site {location: rack-3}\n\n", "    custom: *site\n"
        )
        self.assertEqual(report.double_enable_added, [])
        self.assertEqual(report.double_enable_withheld, {"pe-2": "an alias"})
        self.assertEqual(list(report.disabled), ["pe-2"])
        text = self.path.read_text()
        self.assertNotIn("<<", text)
        self.assertNotIn("double_enable", text)
        self.assertEqual(yaml.safe_load(uncommented(text))["devices"]["pe-2"]["custom"], {"location": "rack-3"})

    def test_a_custom_that_is_an_anchor_is_left_alone_and_the_suggestion_kept(self):
        report = self.finalize("testbed:\n  name: lab\n", "    custom: &shared\n      abstraction:\n        order: [os]\n")
        self.assertEqual(report.double_enable_withheld, {"pe-2": "an anchor"})
        self.assertNotIn("double_enable", self.path.read_text())

    def test_the_report_prints_the_withheld_suggestion(self):
        report = testbedgen.FinalizeReport(
            disabled={"pe-2": "connect failed: not privileged"},
            double_enable_withheld={"pe-2": "an alias"},
        )
        self.assertIn(
            "pe-2: needs double_enable, not written: its custom: is an alias. Add it by hand",
            "\n".join(testbedgen.report_lines(report)),
        )


class TheOsOfADeviceThatAnsweredIsNotReadFromItsSession(unittest.TestCase):
    """BUG-150: a device collected as declared had its os: rewritten from the session's tail.

    With no `detected_os` recorded, finalize read the last lines of the
    unicon log, which for a device that answered is the whole session; a
    prompt there (the jump host's, say) rewrote a declaration the run had
    just proven right.
    """

    JUMP_TAIL = "RP/0/RP0/CPU0:jump-1#exit\nConnection to 192.0.2.12 closed.\nRP/0/RP0/CPU0:jump-1#\n"

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())
        self.path = self.directory / "testbed.yaml"
        write(simple_plan(hosts=[Host("192.0.2.12", "", "iosxe")]), self.path)
        self.dialog = self.directory / "dev_192_0_2_12-cli-20260916T000532205.log"
        self.dialog.write_text("R1#show version\nCisco IOS XE Software, Version 17.09.04a\n" + self.JUMP_TAIL)

    def test_a_device_that_answered_keeps_the_os_it_was_collected_as(self):
        report = finalize(self.path, FakeSnapshot(devices={
            "dev_192_0_2_12": {"os": "iosxe", "connected": True, "connect_log": str(self.dialog)},
        }))
        self.assertEqual(report.os_corrected, {})
        self.assertEqual(yaml.safe_load(self.path.read_text())["devices"]["dev_192_0_2_12"]["os"], "iosxe")

    def test_nor_from_a_detection_recorded_against_it(self):
        report = finalize(self.path, FakeSnapshot(devices={
            "dev_192_0_2_12": {"os": "iosxe", "connected": True, "detected_os": "iosxr"},
        }))
        self.assertEqual(report.os_corrected, {})
        self.assertEqual(yaml.safe_load(self.path.read_text())["devices"]["dev_192_0_2_12"]["os"], "iosxe")

    def test_a_run_that_recorded_no_detection_is_not_second_guessed_from_the_log(self):
        # The collector read this dialog itself and found nothing; the field
        # is there, empty, and the tail is only for runs that predate it.
        report = finalize(self.path, FakeSnapshot(devices={
            "dev_192_0_2_12": {"os": "iosxe", "connected": False, "error": "connect failed: timed out",
                              "detected_os": None, "connect_log": str(self.dialog)},
        }))
        self.assertEqual(report.os_corrected, {})
        self.assertEqual(report.disabled, {"dev_192_0_2_12": "connect failed: timed out"})


class OneCommandKeepsOneBackup(unittest.TestCase):
    """S-08: each write kept the file it replaced, so a second write lost the operator's file."""

    def test_within_one_command_the_first_backup_stands(self):
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        path.write_text("# by hand\n", encoding="utf-8")
        with testbedgen.one_backup_each():
            write(simple_plan(), path)
            first = path.read_text(encoding="utf-8")
            with testbedgen.one_backup_each():
                report = finalize(path, FakeSnapshot(devices={
                    "dev_192_0_2_11": {"os": "iosxe", "connected": False, "error": "connect failed: timed out"},
                }))
        self.assertNotEqual(path.read_text(encoding="utf-8"), first)
        self.assertEqual(report.backup.read_text(encoding="utf-8"), "# by hand\n")

    def test_outside_a_command_each_write_keeps_the_file_it_replaced_and_no_backup_is_written_over(self):
        # DiscoNet had one .bak: the second write replaced the only copy of
        # the operator's own file with the first write's output.
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        path.write_text("# by hand\n", encoding="utf-8")
        write(simple_plan(), path)
        first = path.read_text(encoding="utf-8")
        write(simple_plan(name="lab2"), path)
        second = path.read_text(encoding="utf-8")
        write(simple_plan(name="lab3"), path)
        self.assertEqual(path.with_suffix(".yaml.bak").read_text(encoding="utf-8"), "# by hand\n")
        self.assertEqual(Path(f"{path}.bak.1").read_text(encoding="utf-8"), first)
        self.assertEqual(Path(f"{path}.bak.2").read_text(encoding="utf-8"), second)

    def test_a_backup_that_already_holds_the_file_is_the_backup(self):
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        path.write_text("# by hand\n", encoding="utf-8")
        self.assertEqual(testbedgen.keep_backup(path, "# by hand\n").name, "testbed.yaml.bak")
        self.assertEqual(testbedgen.keep_backup(path, "# by hand\n").name, "testbed.yaml.bak")
        self.assertEqual(testbedgen.keep_backup(path, "# changed\n").name, "testbed.yaml.bak.1")
        self.assertEqual(sorted(p.name for p in path.parent.iterdir()),
                         ["testbed.yaml", "testbed.yaml.bak", "testbed.yaml.bak.1"])


class ADeviceLineWithAnAnchorIsADevice(unittest.TestCase):
    """S-02: `  R1: &xr` was not read as a device, and its lines joined the block above.

    When that block was disabled, R1 — which had answered — was commented out
    with it, silently, and left every later run.
    """

    BLOCK = "    os: iosxr\n    type: router\n    connections:\n      cli:\n        protocol: ssh\n        ip: {}\n"

    def write(self, *names: str) -> Path:
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        path.write_text(
            "testbed:\n  name: lab\ndevices:\n"
            + "".join(f"  {name}\n" + self.BLOCK.format(f"192.0.2.{10 + n}") for n, name in enumerate(names))
        )
        return path

    def test_the_anchored_device_is_its_own_block_and_stays_live(self):
        path = self.write("R0:", "R1: &xr  # core")
        self.assertEqual(
            [name for name, _, _ in testbedgen._split_blocks(path.read_text())[1]], ["R0", "R1"]
        )
        report = finalize(path, FakeSnapshot(devices={
            "R0": {"os": "iosxr", "connected": False, "error": "connect failed: timed out"},
            "R1": {"os": "iosxr", "connected": True},
        }))
        self.assertEqual(report.disabled, {"R0": "connect failed: timed out"})
        self.assertEqual(list(yaml.safe_load(path.read_text())["devices"]), ["R1"])

    def test_a_rename_keeps_the_anchor(self):
        path = self.write("dev_192_0_2_10: &xr")
        path.write_text(path.read_text() + "  R2: *xr\n")
        with self.assertRaises(TestbedError) as caught:
            # R2 is an alias on its name line: not a block this edits.
            finalize(path, FakeSnapshot(devices={}))
        self.assertIn("R2", str(caught.exception))
        path = self.write("dev_192_0_2_10: &xr")
        finalize(path, FakeSnapshot(
            devices={"PE1": {"os": "iosxr", "connected": True, "testbed_name": "dev_192_0_2_10"}},
            raws={("PE1", "show running-config"): "hostname PE1\n"},
        ))
        self.assertIn("  PE1: &xr\n", path.read_text())

    def test_a_device_written_in_another_form_is_refused_not_folded_into_its_neighbour(self):
        # Flow style, an alias: a device the name line does not match. Its lines
        # would join the device above and be commented out with it.
        for other_form in ("  R1: {os: iosxr, type: router}\n", '  ? "R1"\n  : {os: iosxr, type: router}\n'):
            with self.subTest(form=other_form):
                path = Path(tempfile.mkdtemp()) / "testbed.yaml"
                text = (
                    "testbed:\n  name: lab\ndevices:\n"
                    "  R0:\n" + self.BLOCK.format("192.0.2.10") + other_form
                )
                path.write_text(text)
                with self.assertRaises(TestbedError) as caught:
                    finalize(path, FakeSnapshot(devices={
                        "R0": {"os": "iosxr", "connected": False, "error": "connect failed: timed out"},
                        "R1": {"os": "iosxr", "connected": True},
                    }))
                self.assertIn("R1", str(caught.exception))
                self.assertEqual(path.read_text(), text)

    def test_a_quoted_name_is_a_device_of_its_own_and_is_not_folded_into_its_neighbour(self):
        """Up to 0.4.5 a quoted name line was refused as "another form". A name YAML would read as a
        number has to be quoted, so from 0.5.0 it is read: its block is its own, and disabling the
        device above leaves it live, line for line."""
        path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        quoted = '  "R1":\n' + self.BLOCK.format("192.0.2.11")
        text = "testbed:\n  name: lab\ndevices:\n" + "  R0:\n" + self.BLOCK.format("192.0.2.10") + quoted
        path.write_text(text)
        finalize(path, FakeSnapshot(devices={
            "R0": {"os": "iosxr", "connected": False, "error": "connect failed: timed out"},
            "R1": {"os": "iosxr", "connected": True},
        }))
        after = path.read_text()
        self.assertEqual(list(yaml.safe_load(after)["devices"]), ["R1"])
        self.assertIn("  # R0:", after)
        self.assertIn(quoted, after)
        self.assertEqual(testbedgen.disabled_devices(after), {"R0": "192.0.2.10"})


class ADeviceWhoseAnchorOthersUseStaysLive(unittest.TestCase):
    """S4-07: a failed `  R1: &xr` was commented out with its anchor, and finalize refused the whole file.

    The devices merging `<<: *xr` no longer loaded, so no device in the
    testbed was renamed, revived or corrected for as long as R1 was down.
    """

    TEXT = (
        "testbed:\n  name: lab\ndevices:\n"
        "  R1: &xr\n    os: iosxr\n    type: router\n    connections:\n      cli:\n"
        "        protocol: ssh\n        ip: 192.0.2.1\n"
        "  dev_192_0_2_2:\n    <<: *xr\n    connections:\n      cli:\n"
        "        protocol: ssh\n        ip: 192.0.2.2\n"
    )

    def setUp(self) -> None:
        self.path = Path(tempfile.mkdtemp()) / "testbed.yaml"
        self.path.write_text(self.TEXT, encoding="utf-8")

    def snapshot(self) -> FakeSnapshot:
        return FakeSnapshot(
            devices={
                "R1": {"os": "iosxr", "connected": False, "error": "connect failed: timed out"},
                "dev_192_0_2_2": {"os": "iosxr", "connected": True},
            },
            raws={("dev_192_0_2_2", "show running-config"): "hostname pe-2\n"},
        )

    def test_the_rest_is_corrected_and_the_anchor_kept(self):
        report = finalize(self.path, self.snapshot())

        self.assertEqual(report.renamed, {"dev_192_0_2_2": "pe-2"})
        self.assertNotIn("R1", report.disabled)
        self.assertEqual(report.kept_for_anchor, {"R1": "connect failed: timed out"})
        text = self.path.read_text(encoding="utf-8")
        devices = yaml.safe_load(text)["devices"]
        self.assertEqual(sorted(devices), ["R1", "pe-2"])
        self.assertEqual(devices["pe-2"]["os"], "iosxr")
        self.assertIn("  R1: &xr\n    # not collected — connect failed: timed out", text)
        self.assertIn("&xr", text.split("\n")[3])

    def test_finalizing_again_does_not_stack_the_note(self):
        finalize(self.path, self.snapshot())
        report = finalize(self.path, self.snapshot())

        self.assertEqual(self.path.read_text(encoding="utf-8").count("# not collected —"), 1)
        self.assertEqual(report.kept_for_anchor, {})

    def test_an_anchor_no_device_uses_is_commented_out_as_any_failed_device_is(self):
        self.path.write_text(self.TEXT.replace("    <<: *xr\n", "    os: iosxr\n"), encoding="utf-8")
        report = finalize(self.path, self.snapshot())

        self.assertEqual(report.disabled, {"R1": "connect failed: timed out"})
        self.assertEqual(report.kept_for_anchor, {})
        self.assertEqual(list(yaml.safe_load(self.path.read_text())["devices"]), ["pe-2"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
