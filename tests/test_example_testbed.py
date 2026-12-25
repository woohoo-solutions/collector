"""The annotated example testbed shipped with the package (netstate/testbed.example.yaml).

The README, `init --help` and every testbed `init` writes point at it, so it
has to be there on an installed copy, and it has to be true: it must load in
pyATS and in the Collector's own readers, hold no password and no address
outside the documentation ranges, and show each form it says it shows.

Public scope: no device, no address beyond the documentation ranges.
"""

from __future__ import annotations

import io
import re
import tomllib
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

import yaml

from netstate import cli, collector, credentials, platforms, testbedgen
from netstate import testbed as testbed_text
from tools import check_wheel

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "netstate" / "testbed.example.yaml"
VARIABLES = (
    "DISCONET_USERNAME", "DISCONET_PASSWORD", "DISCONET_ENABLE_PASSWORD", "DISCONET_LINE_PASSWORD",
    "DISCONET_USERNAME_2", "DISCONET_PASSWORD_2", "DISCONET_ENABLE_PASSWORD_2",
    "DISCONET_JUMP_USERNAME", "DISCONET_JUMP_PASSWORD",
)


def load_in_pyats():
    try:
        from genie.testbed import load
    except ImportError:
        raise unittest.SkipTest("pyATS is not installed") from None
    with mock.patch.dict("os.environ", {name: f"value-of-{name.lower()}" for name in VARIABLES}):
        return load(str(EXAMPLE))


class TheExampleIsShipped(unittest.TestCase):
    def test_it_is_package_data_and_the_wheel_check_asks_for_it(self):
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn(EXAMPLE.name, project["tool"]["setuptools"]["package-data"]["netstate"])
        self.assertEqual(cli.EXAMPLE_TESTBED, EXAMPLE)
        self.assertTrue(EXAMPLE.is_file())

        def wheel(*names: str) -> io.BytesIO:
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                for name in names:
                    archive.writestr(name, "")
            data.seek(0)
            return data

        whole = ("netstate/commands.yaml", "netstate/cli.py", "netstate/testbed.example.yaml")
        self.assertEqual(check_wheel.wheel_problems(wheel(*whole)), [])
        self.assertEqual(check_wheel.wheel_problems(wheel(*whole[:2])),
                         ["the example testbed netstate/testbed.example.yaml is missing"])

    def test_the_offline_bundle_carries_it_beside_the_readme(self):
        conf = (ROOT / "tools" / "bundle.conf").read_text(encoding="utf-8")
        listed = re.search(r"^BUNDLE_DOCS=\((.*?)\)", conf, re.MULTILINE | re.DOTALL).group(1).split()
        self.assertIn("netstate/testbed.example.yaml", listed)
        # The build copies each document under its own name: none may hide another.
        self.assertEqual(len({Path(name).name for name in listed}), len(listed))

    def test_init_s_help_the_readme_and_a_generated_testbed_point_at_it(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["init", "--help"])
        self.assertIn("testbed.example.yaml", out.getvalue())
        self.assertIn("netstate/testbed.example.yaml", (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertIn("netstate/testbed.example.yaml", testbedgen.HEADER)


class TheExampleIsTrue(unittest.TestCase):
    TEXT = EXAMPLE.read_text(encoding="utf-8")
    DATA = yaml.safe_load(TEXT)

    def test_it_holds_no_password_and_only_documentation_addresses(self):
        for match in re.finditer(r"^\s*(?:password|username):\s*(.*)$", self.TEXT, re.MULTILINE):
            self.assertRegex(match.group(1), r'^"%ENV\{DISCONET_[A-Z0-9_]+\}"$')
        addresses = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", self.TEXT)
        self.assertTrue(addresses)
        for address in addresses:
            self.assertTrue(address.startswith("192.0.2."), address)

    def test_pyats_loads_it_and_every_name_is_text(self):
        testbed = load_in_pyats()
        self.assertEqual(sorted(testbed.devices), sorted(self.DATA["devices"]))
        self.assertTrue(all(isinstance(name, str) for name in testbed.devices))
        self.assertIn("2960", testbed.devices)

    def test_the_collector_s_own_readers_take_it(self):
        found = cli._inspect_testbed(EXAMPLE, list(platforms.platform_keys()))
        self.assertEqual(found.jump_hosts, {"jump-host"})
        # Every device that is collected has an os the Collector knows; only the jump host does not.
        self.assertEqual(set(found.unknown_os), {"jump-host"})
        targets = found.targets()
        self.assertEqual(sorted(targets), sorted(set(self.DATA["devices"]) - {"jump-host"}))
        self.assertEqual(found.needed_variables(targets), list(VARIABLES))
        self.assertEqual(credentials.referenced(self.TEXT), list(VARIABLES))
        # The block reader `finalize` edits the file through reads one block per device.
        _preamble, blocks, _trailer = testbed_text._split_blocks(self.TEXT)
        self.assertEqual([name for name, _lines, _disabled in blocks], list(self.DATA["devices"]))
        testbedgen.check_blocks(self.TEXT, blocks, EXAMPLE)

    def test_it_shows_each_form_it_says_it_shows(self):
        testbed = load_in_pyats()
        devices = testbed.devices
        cli_of = {name: collector._cli_connection(device) for name, device in devices.items()}
        # Direct SSH, Telnet, and a device behind the jump host.
        self.assertEqual((cli_of["r-edge-1"]["protocol"], collector.proxy_names(devices["r-edge-1"])), ("ssh", ()))
        self.assertEqual((cli_of["sw-access-1"]["protocol"], cli_of["sw-access-1"]["port"]), ("telnet", 23))
        self.assertEqual(collector.proxy_names(devices["sw-core-1"]), ("jump-host",))
        self.assertEqual(devices["jump-host"].os, "linux")
        # Enable twice, on the one device that says so and on no other.
        self.assertEqual([name for name, device in devices.items() if collector.wants_double_enable(device)],
                         ["sw-dist-1"])
        # A second credential set, by the name the run reports it under.
        sets = testbed_text.credential_sets(self.TEXT)
        self.assertEqual({name for name, number in sets.items() if number == "2"}, {"sw-dist-1"})
        self.assertEqual(collector.login_username(devices["sw-dist-1"]), "value-of-disconet_username_2")
        # A line password: a password and no username at all, over telnet.
        line = devices["sw-access-2"].credentials["default"]
        self.assertNotIn("username", line)
        self.assertTrue(collector._plaintext(line.get("password")))
        self.assertIsNone(collector.login_username(devices["sw-access-2"]))
        self.assertEqual(cli_of["sw-access-2"]["protocol"], "telnet")
        # The jump host's question, validated as the run validates it.
        prompts = collector._declared_prompts(devices["jump-host"])
        self.assertEqual([(prompt.pattern, prompt.response) for prompt in prompts], [("Press ENTER to continue", "")])

    def test_the_line_password_device_is_known_as_one_on_a_real_pyats_device(self):
        """Up to d9d77f8 this was False for every device pyATS loads: a connection's
        `credentials` is a chain that also reads the device's and the testbed's, never
        empty, and it was taken for credentials of the connection's own. Only fakes
        said True, so the note for a line password declared as ssh was never given."""
        testbed = load_in_pyats()
        self.assertEqual(
            {name: collector.line_password_only(device) for name, device in testbed.devices.items()},
            {name: name == "sw-access-2" for name in testbed.devices},
        )
        # Credentials written on the connection itself are a login of its own: not this case.
        connection = collector._cli_connection(testbed.devices["sw-access-2"])
        connection["credentials"] = {"default": {"username": "netops", "password": "x"}}
        self.assertFalse(collector.line_password_only(testbed.devices["sw-access-2"]))

    def test_what_such_a_device_is_told_when_it_is_declared_as_ssh(self):
        from netstate import runreport

        for words in ("a line password and no username", "SSH needs a username", "`protocol: telnet`",
                      "give its credential a username"):
            self.assertIn(words, collector.LINE_PASSWORD_OVER_SSH)
        title, fix = runreport.REASONS[collector.CAUSE_LINE_PASSWORD]
        self.assertIn("line password and no username", title)
        self.assertIn("Write `protocol: telnet`", fix)
        self.assertIn("or give its credential a username", fix)
        self.assertNotIn("DISCONET_USERNAME", fix)      # there is no username to check
        self.assertEqual(runreport.reason_code({"connected": False, "error": "x",
                                                "failure_cause": collector.CAUSE_LINE_PASSWORD}), "line-password")

    def test_the_custom_keys_it_lists_are_the_ones_the_collector_reads(self):
        said = set(self.DATA["testbed"]["custom"])
        for device in self.DATA["devices"].values():
            said |= set(device.get("custom") or {})
        self.assertEqual(said, {collector.DOUBLE_ENABLE_KEY, collector.ALLOW_LEGACY_SSH_KEY,
                                collector.ALLOW_TELNET_KEY, collector.LOGIN_PROMPTS_KEY})
        testbed = load_in_pyats()
        device = testbed.devices["r-edge-1"]
        # As written, both ways in are on for every device, and a run's explicit no is final.
        for key in (collector.ALLOW_LEGACY_SSH_KEY, collector.ALLOW_TELNET_KEY):
            self.assertTrue(collector.opted_in(device, key))
            self.assertFalse(collector.opted_in(device, key, never=True))


if __name__ == "__main__":
    unittest.main()
