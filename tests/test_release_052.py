"""0.5.2: the 0.5.1 known issues, the sheet reader, the header rule and the DiscoNet contract.

Each class is one item of the 0.5.2 scope; each of its tests failed on
0.5.1. Addresses are documentation ranges; nothing here opens a connection.
"""

from __future__ import annotations

import getpass
import inspect
import logging
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

from netstate import cli, collector, inventory, testbedgen
from tests.test_access_policy import ADDRESS, LadderTestCase
from tests.test_operator_ux import AUTH_REFUSED, OperatorCase, unreached
from tests.test_release_051_init import SheetTestCase

PASSWORDS = ("Zg7pass01", "Ri8pass02")


# --------------------------------------------------------------------------
# A1. An API block's host and port are checked in every run
# --------------------------------------------------------------------------


class A1ApiBlockFieldsInEveryRun(LadderTestCase):
    CRAFTED = (
        {"protocol": "http", "host": "-a netops 127.0.0.6"},
        {"protocol": "https", "ip": "127.0.0.6", "port": "443 -a netops"},
        {"protocol": "netconf", "ip": "127.0.0.6 --auth x"},
        {"protocol": "restconf", "ip": "127.0.0.6", "port": "443\n--verbose"},
        {"protocol": "gnmi", "host": "127.0.0.6\t-x"},
    )

    def test_a_crafted_api_block_is_refused_in_a_default_run(self):
        for block in self.CRAFTED:
            with self.subTest(block=block):
                device = self.device("sw-1#\n")
                device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS}, "b": block}
                outcome = self.collect(device)
                self.assertEqual(device.commands, [])
                self.assertFalse(outcome.connected)
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TESTBED, outcome.error)
                self.assertIn("API connection 'b'", outcome.error)
                # The crafted words are not repeated in the message.
                self.assertNotIn("netops", outcome.error)
                self.assertNotIn("--auth", outcome.error)

    def test_a_crafted_api_block_on_a_jump_host_is_refused_in_a_default_run(self):
        for block in self.CRAFTED:
            with self.subTest(block=block):
                hop = SimpleNamespace(name="jh", credentials={}, connections={
                    "cli": {"protocol": "ssh", "ip": "192.0.2.9"}, "rest": block})
                device = self.device("sw-1#\n", connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jh"},
                                     testbed=SimpleNamespace(devices={"jh": hop}, custom={}))
                outcome = self.collect(device)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TESTBED, outcome.error)
                self.assertIn("jump host jh", outcome.error)

    def test_a_well_formed_api_block_is_still_no_reason_to_refuse(self):
        for block in ({"protocol": "https", "ip": ADDRESS, "port": 443},
                      {"protocol": "netconf", "host": "pe-1.example.net", "port": "830"},
                      {"protocol": "grpc", "ip": "2001:db8::1", "port": 57400}):
            with self.subTest(block=block):
                device = self.device("sw-1#\n")
                device.connections = {"a": {"protocol": "ssh", "ip": ADDRESS}, "rest": block}
                self.assertIsNone(collector.api_block_field_problem(device))
                outcome = self.collect(device)
                self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TESTBED, outcome.error)
                self.assertNotIn("API connection", outcome.error or "")

    def test_the_check_reads_every_api_block_on_the_path(self):
        # Every block where the run passes no `via=`; where it passes one, that
        # block alone, as under --no-telnet (unicon spawns no other).
        device = SimpleNamespace(name="r1", connections={
            "a": {"protocol": "ssh", "ip": ADDRESS},
            "rest": {"protocol": "http", "host": "-o /tmp/x 127.0.0.6"}})
        self.assertIsNotNone(collector.api_block_field_problem(device))
        device.connections["rest"] = {"protocol": "http", "host": "127.0.0.6", "port": 8080}
        self.assertIsNone(collector.api_block_field_problem(device))


# --------------------------------------------------------------------------
# A2. A connection's own credentials with no username exempt nothing
# --------------------------------------------------------------------------


class A2ConnectionCredentialsWithNoUsername(LadderTestCase):
    # A local name that is a name (the check on it passes) but not a plain
    # username: refused unless exempt, so each test here is the exemption's.
    LOCAL = "CORP\\jdoe"

    def collect_with(self, connection: dict, credentials: Any = None, local: str | None = None,
                     testbed_credentials: Any = None):
        local = self.LOCAL if local is None else local
        testbed = SimpleNamespace(devices={}, custom={}, tacacs={"username": local},
                                  credentials=testbed_credentials or {})
        with mock.patch.object(getpass, "getuser", return_value=local):
            device = self.device("sw-1#\n", testbed=testbed, connection=connection, credentials=credentials if
                                 credentials is not None else {
                "default": {"username": "netops", "password": "login-secret"},
                "enable": {"password": "enable-secret"},
            })
            return device, self.collect(device, no_telnet=True)

    def test_a_connection_level_set_with_no_username_exempts_nothing(self):
        for sets in ({"default": {"password": "x"}}, {"alt": {"password": "x"}},
                     {"default": {"username": "", "password": "x"}}):
            with self.subTest(sets=sets):
                device, outcome = self.collect_with({"protocol": "ssh", "ip": ADDRESS, "credentials": sets})
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)

    def test_a_connection_level_set_with_a_username_keeps_the_exemption(self):
        device, outcome = self.collect_with({"protocol": "ssh", "ip": ADDRESS, "credentials": {
            "default": {"username": "netops", "password": "x"}}})
        self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        self.assertTrue(device.commands)

    def test_login_creds_naming_a_connections_enable_set_exempts_nothing(self):
        # The PM's review of the first cut: `login_creds: [enable]` and an enable
        # set of the connection's own, under a testbed default with a username.
        # pyATS's Credentials hands back `default` for a name it does not hold.
        from pyats.topology.credentials import Credentials
        for form in ({"login_creds": ["enable"]}, {"login_creds": "enable"},
                     {"arguments": {"login_creds": "enable"}}, {"arguments": {"login_creds": ["enable"]}}):
            with self.subTest(form=form, where="device"):
                connection = {"protocol": "ssh", "ip": ADDRESS,
                              "credentials": Credentials({"enable": {"password": "x"}}), **form}
                device, outcome = self.collect_with(connection, Credentials({
                    "default": {"username": "netops", "password": "login-secret"}}))
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
            with self.subTest(form=form, where="jump host"):
                hop = SimpleNamespace(
                    name="jh", credentials=Credentials({"default": {"username": "netops", "password": "x"}}),
                    tacacs={"username": self.LOCAL},
                    connections={"cli": {"protocol": "ssh", "ip": "192.0.2.9",
                                         "credentials": Credentials({"enable": {"password": "x"}}), **form}})
                testbed = SimpleNamespace(devices={"jh": hop}, custom={}, tacacs={"username": self.LOCAL},
                                          credentials={})
                hop.testbed = testbed
                with mock.patch.object(getpass, "getuser", return_value=self.LOCAL):
                    device = self.device("sw-1#\n", testbed=testbed,
                                         connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jh"})
                    outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
                self.assertIn("jump host jh", outcome.error)

    def test_an_implied_default_that_no_one_holds_exempts_nothing(self):
        # The PM's second review: with no login_creds unicon logs in with
        # `default`, and where no set of that name is held, with the local name.
        alt = {"alt": {"username": "netops", "password": "x"}}
        for label, connection, credentials, shared in (
            ("connection only", {"protocol": "ssh", "ip": ADDRESS, "credentials": alt}, {}, None),
            ("device only", None, alt, None),
            ("testbed only", None, {}, alt),
        ):
            with self.subTest(case=label, where="device"):
                device, outcome = self.collect_with(connection or {"protocol": "ssh", "ip": ADDRESS},
                                                    credentials or {}, testbed_credentials=shared)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        for label, hop_connection, hop_credentials in (
            ("jump host's connection only", {"protocol": "ssh", "ip": "192.0.2.9", "credentials": alt}, {}),
            ("jump host's own only", {"protocol": "ssh", "ip": "192.0.2.9"}, alt),
        ):
            with self.subTest(case=label, where="jump host"):
                hop = SimpleNamespace(name="jh", credentials=hop_credentials, tacacs={"username": self.LOCAL},
                                      connections={"cli": hop_connection})
                testbed = SimpleNamespace(devices={"jh": hop}, custom={}, tacacs={"username": self.LOCAL},
                                          credentials={})
                hop.testbed = testbed
                with mock.patch.object(getpass, "getuser", return_value=self.LOCAL):
                    device = self.device("sw-1#\n", testbed=testbed,
                                         connection={"protocol": "ssh", "ip": ADDRESS, "proxy": "jh"})
                    outcome = self.collect(device, no_telnet=True)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
                self.assertIn("jump host jh", outcome.error)

    def test_the_local_name_itself_is_checked_under_no_telnet(self):
        # Defense in depth: a shape the exemption model would let through, with
        # a local name that is an option, is refused; a real one is not.
        user = {"default": {"username": "netops", "password": "login-secret"}}
        for local in ("-oX", "-oProxyCommand=x", "jdoe -W 127.0.0.6:23", "jdoe\t-x", "jdoe\x1b"):
            with self.subTest(local=local):
                device, outcome = self.collect_with({"protocol": "ssh", "ip": ADDRESS}, user, local=local)
                self.assertEqual(device.commands, [])
                self.assertEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
        for local in ("CORP\\jdoe", "netops"):
            with self.subTest(local=local):
                device, outcome = self.collect_with({"protocol": "ssh", "ip": ADDRESS}, user, local=local)
                self.assertNotEqual(outcome.failure_cause, collector.CAUSE_TELNET_OFF, outcome.error)
                self.assertTrue(device.commands)

    def test_a_name_credentials_do_not_hold_is_not_taken_for_default(self):
        from pyats.topology.credentials import Credentials
        holder = SimpleNamespace(
            name="r1", testbed=None, credentials=Credentials({"default": {"username": "netops", "password": "x"}}),
            connections={"cli": {"protocol": "ssh", "ip": ADDRESS, "login_creds": ["alt"]}})
        self.assertFalse(collector._login_gives_username(holder))
        holder.connections["cli"]["credentials"] = Credentials({"alt": {"username": "netops", "password": "y"}})
        self.assertTrue(collector._login_gives_username(holder))

    def test_the_rule_itself(self):
        holder = SimpleNamespace(
            name="r1", credentials={"default": {"username": "netops", "password": "x"}}, testbed=None,
            connections={"cli": {"protocol": "ssh", "ip": ADDRESS, "credentials": {"default": {"password": "x"}}}},
        )
        self.assertFalse(collector._login_gives_username(holder))
        holder.connections["cli"]["credentials"] = {"enable": {"password": "x"}}
        self.assertTrue(collector._login_gives_username(holder))


# --------------------------------------------------------------------------
# A3. --retry-failed skips a device that has left the testbed
# --------------------------------------------------------------------------


class A3RetrySkipsDevicesNoLongerInTheTestbed(OperatorCase):
    def test_the_only_failed_device_removed_is_skipped_not_exit_2(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED)}
        code, said = self.collect()
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.write_testbed(tuple(device for device in self.DEVICES if device[0] != "R2"))
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        self.assertNotEqual(code, cli.EXIT_REFUSED, said)
        self.assertEqual(code, cli.EXIT_PARTIAL, said)
        self.assertEqual(self.collected, [])
        self.assertIn("R2", said)
        self.assertIn("skipped", said)

    def test_a_removed_device_beside_a_live_one_is_named_in_the_run_log(self):
        self.behaviour = {"R2": lambda name, root: unreached(name, AUTH_REFUSED),
                          "R3": lambda name, root: unreached(name, AUTH_REFUSED, os_name="iosxe")}
        self.collect()
        self.write_testbed(tuple(device for device in self.DEVICES if device[0] != "R2"))
        self.behaviour = {}
        code, said = self.collect("--retry-failed")
        # R4 was spared when logins stopped at R2 and R3, and is retried too.
        self.assertIn("R3", self.collected)
        self.assertNotIn("R2", self.collected)
        self.assertNotEqual(code, cli.EXIT_REFUSED, said)
        logs = "\n".join(path.read_text(encoding="utf-8") for path in self.base.rglob("collect.log"))
        self.assertRegex(logs, r"not retried from \S+, no longer in the testbed \(commented out or removed\): R2")


# --------------------------------------------------------------------------
# B4-B7. The sheet reader
# --------------------------------------------------------------------------


class B4ByteOrderMark(SheetTestCase):
    def test_a_txt_with_a_bom_reads_its_first_line(self):
        path = self.directory / "list.txt"
        path.write_bytes(b"\xef\xbb\xbf192.0.2.11 pe-1\n192.0.2.12 pe-2\n")
        self.assertEqual([(h.address, h.name) for h in inventory.read_hosts(path)],
                         [("192.0.2.11", "pe-1"), ("192.0.2.12", "pe-2")])

    def test_a_txt_with_a_bom_reads_its_first_subnet(self):
        path = self.directory / "ranges.txt"
        path.write_bytes(b"\xef\xbb\xbf192.0.2.0/28\n")
        self.assertEqual([str(network) for network in inventory.read_address_file(path).networks], ["192.0.2.0/28"])

    def test_a_csv_with_a_bom_reads_its_first_header_word(self):
        path = self.directory / "list.csv"
        path.write_bytes(b"\xef\xbb\xbfHostname,Mgmt IP\npe-1,192.0.2.11\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["pe-1"])


class B5ZeroWidthCharacters(SheetTestCase):
    MARKS = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")

    def test_a_zero_width_character_in_a_header_or_an_address_is_taken_out(self):
        for mark in self.MARKS:
            with self.subTest(mark=repr(mark)):
                path = self.write("list.csv", f"{mark}Hostname{mark},Mgmt IP\npe-1,{mark}192.0.2.11\n")
                self.assertEqual([(h.address, h.name) for h in inventory.read_hosts(path)],
                                 [("192.0.2.11", "pe-1")])

    def test_in_a_txt_list_and_its_subnet_check(self):
        for mark in self.MARKS:
            with self.subTest(mark=repr(mark)):
                path = self.write("list.txt", f"{mark}192.0.2.11 pe-1\n192.0.2.0/28{mark}\n")
                found = inventory.read_address_file(path)
                self.assertEqual([(h.address, h.name) for h in found.hosts], [("192.0.2.11", "pe-1")])
                self.assertEqual([str(network) for network in found.networks], ["192.0.2.0/28"])
                self.assertEqual(found.unread, [])

    def test_in_a_workbook(self):
        path = self.xlsx("c.xlsx", [["\u200bHostname", "Mgmt IP"], ["pe-1\u2060", "\ufeff192.0.2.11"]])
        self.assertEqual([(h.address, h.name) for h in inventory.read_hosts(path)], [("192.0.2.11", "pe-1")])

    def test_rows_handed_in_are_cleaned_too(self):
        rows = [(["\u200bhostname", "ip"], "a.csv", 1), (["pe-1", "192.0.2.11\u200d"], "a.csv", 2)]
        self.assertEqual([(h.address, h.name) for h in inventory._rows_to_hosts(rows)], [("192.0.2.11", "pe-1")])


class B6Utf16IsRefusedWithWhatToDo(SheetTestCase):
    def test_a_utf16_file_says_save_it_as_utf8(self):
        for suffix in ("txt", "csv", "tsv"):
            for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
                with self.subTest(suffix=suffix, encoding=encoding):
                    path = self.directory / f"list.{suffix}"
                    path.write_bytes("Hostname,Mgmt IP\npe-1,192.0.2.11\n".encode(encoding))
                    with self.assertRaises(inventory.InventoryError) as caught:
                        inventory.read_address_file(path)
                    self.assertIn("save the file as UTF-8", str(caught.exception))
                    self.assertNotIn("no IPv4 addresses", str(caught.exception))


class B6AStrayNulInUtf8IsOneUnreadableCharacter(SheetTestCase):
    def test_a_utf8_file_with_a_trailing_nul_reads_every_address(self):
        for name, text in (("list.txt", "192.0.2.11 pe-1\n192.0.2.12 pe-2\n"),
                           ("list.csv", "Hostname,Mgmt IP\npe-1,192.0.2.11\npe-2,192.0.2.12\n")):
            with self.subTest(name=name):
                path = self.directory / name
                path.write_bytes(text.encode("utf-8") + b"\x00")
                self.assertEqual([(h.address, h.name) for h in inventory.read_address_file(path).hosts],
                                 [("192.0.2.11", "pe-1"), ("192.0.2.12", "pe-2")])

    def test_a_utf8_head_with_a_utf16_tail_is_read_as_utf8(self):
        path = self.directory / "mixed.txt"
        path.write_bytes(b"192.0.2.11 pe-1\n192.0.2.12 pe-2\n" + "192.0.2.13 pe-3\n".encode("utf-16-le") * 40)
        hosts = inventory.read_address_file(path).hosts
        self.assertEqual([h.address for h in hosts][:2], ["192.0.2.11", "192.0.2.12"])

    def test_a_file_with_no_address_and_nul_bytes_says_save_as_utf8(self):
        path = self.directory / "cyrillic.txt"
        path.write_bytes("адреса\n".encode("utf-16-le"))
        with self.assertRaises(inventory.InventoryError) as caught:
            inventory.read_address_file(path)
        self.assertIn("save the file as UTF-8", str(caught.exception))

    def test_a_csv_field_over_the_limit_is_refused_as_unreadable(self):
        path = self.directory / "huge.csv"
        path.write_text("Hostname,Mgmt IP\npe-1,\"" + "x" * 200_000 + "\"\n", encoding="utf-8")
        with self.assertRaises(inventory.InventoryError) as caught:
            inventory.read_address_file(path)
        self.assertIn("is not a CSV this can read", str(caught.exception))

    def test_utf16_without_a_mark_is_still_told_apart(self):
        path = self.directory / "list.csv"
        path.write_bytes(("Hostname,Mgmt IP\n" + "pe-1,192.0.2.11\n" * 20).encode("utf-16-le"))
        with self.assertRaises(inventory.InventoryError) as caught:
            inventory.read_address_file(path)
        self.assertIn("save the file as UTF-8", str(caught.exception))


class B7LeftOutWarningQuotesNoCellText(SheetTestCase):
    def left_out(self, rows) -> str:
        with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
            inventory._rows_to_hosts(rows)
        lines = [line for line in logged.output if "so the row is left out" in line]
        self.assertEqual(len(lines), 1, logged.output)
        return lines[0]

    def test_a_data_row_read_as_the_header_is_named_by_column_number(self):
        line = self.left_out([(["core-1", "Zg7pass01"], "t.txt", 1), (["192.0.2.10", "pe-1"], "t.txt", 2),
                              (["255.255.255.0", "pe-3"], "t.txt", 3)])
        self.assertNotIn("Zg7pass01", line)
        self.assertNotIn("core-1", line)
        self.assertIn("column 1", line)
        self.assertIn("column 2", line)

    def test_a_sheet_header_with_an_unknown_title_is_named_by_number(self):
        line = self.left_out([(["Mgmt IP", "Hostname", "Tajna Zg7pass01"], "s.csv", 1),
                              (["192.0.2.10", "pe-1", "x"], "s.csv", 2),
                              (["255.255.255.0", "pe-3", "y"], "s.csv", 3)])
        self.assertNotIn("Zg7pass01", line)
        self.assertNotIn("Tajna", line)
        self.assertIn("Mgmt IP", line)
        self.assertIn("Hostname", line)
        self.assertIn("column 3", line)

    def test_a_credential_title_is_never_quoted(self):
        line = self.left_out([(["IP", "Password"], "s.csv", 1), (["192.0.2.10", "x"], "s.csv", 2),
                              (["255.255.255.0", "y"], "s.csv", 3)])
        self.assertNotIn("Password", line)
        self.assertIn("column 2", line)

    def test_a_title_in_another_script_is_named_by_number(self):
        for title in ("Mgmt network (лозинка: тајна)", "Mgmt IP 密码", "Шифра", "лозинка"):
            with self.subTest(title=title):
                line = self.left_out([(["Hostname", title], "s.csv", 1), (["pe-1", "192.0.2.10"], "s.csv", 2),
                                      (["pe-3", "255.255.255.0"], "s.csv", 3)])
                self.assertNotIn(title, line)
                self.assertIn("column 2", line)
        for word in ("лозинка", "шифра", "Lozinka", "šifra", "sifra"):
            self.assertTrue(inventory._names_a_credential(word), word)

    def test_the_dedupe_warning_quotes_no_second_name(self):
        path = self.write("list.txt", "192.0.2.11 pe-1\n192.0.2.11 WinterPw1\n")
        with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual(len(hosts), 1)
        self.assertNotIn("WinterPw1", "\n".join(logged.output))
        self.assertTrue(any("192.0.2.11 is listed twice with different names; the first is kept" in line
                            for line in logged.output), logged.output)

    def test_an_unread_line_quotes_only_its_address_like_cells(self):
        path = self.write("list.txt", "core-1 hunter2x\n192.0.2.300 Zg7pass01\n192.0.2.11 pe-1\n")
        found = inventory.read_address_file(path)
        said = [(line, text) for _where, line, text, _why in found.unread]
        self.assertEqual(said, [(1, "2 cells not shown"), (2, "'192.0.2.300' and 1 other cell not shown")])
        for secret in ("hunter2x", "Zg7pass01", "core-1"):
            self.assertNotIn(secret, repr(found.unread))

    def test_an_unread_line_never_quotes_a_control_or_bidi_character(self):
        path = self.write("list.txt", "ip\x1bIP\nip\u202eip\nfe80::1%eth0\n192.0.2.11 pe-1\n")
        found = inventory.read_address_file(path)
        self.assertEqual([text for _where, _line, text, _why in found.unread], ["1 cell not shown"] * 3)
        line = self.left_out([(["Hostname", "Mgmt\x1b[2JIP"], "s.csv", 1), (["pe-1", "192.0.2.10"], "s.csv", 2),
                              (["pe-3", "255.255.255.0"], "s.csv", 3)])
        self.assertNotIn("\x1b", line)
        self.assertIn("column 2", line)

    def test_no_warning_of_the_reader_quotes_a_cell_that_is_no_header_word(self):
        # The warnings that name columns: the left-out row, the network-only
        # header, the rows with several addresses, and a text list refused.
        cases = [
            [(["Gateway Zg7pass01"], "g.csv", 1), (["192.0.2.10"], "g.csv", 2)],
            [(["Mgmt Zg7pass01", "Gateway"], "m.csv", 1), (["192.0.2.10", "192.0.2.1"], "m.csv", 2),
             (["192.0.2.11", "192.0.2.1"], "m.csv", 3)],
        ]
        for rows in cases:
            with self.subTest(rows=rows[0]):
                with self.assertLogs("netstate.inventory", logging.DEBUG) as logged:
                    inventory._rows_to_hosts(rows)
                self.assertNotIn("Zg7pass01", "\n".join(logged.output))
        with self.assertRaises(inventory.AmbiguousNameColumn) as caught:
            inventory._rows_to_hosts([(["name", "host", "Zg7pass01"], "l.txt", 1),
                                     (["192.0.2.10", "pe-1", "zg"], "l.txt", 2)])
        self.assertNotIn("Zg7pass01", str(caught.exception))


# --------------------------------------------------------------------------
# C. The header rule, as DiscoNet 1.6.3
# --------------------------------------------------------------------------


class CTheHeaderRule(SheetTestCase):
    def names(self, header: str, *rows: str, name: str = "s.csv") -> list[str]:
        path = self.write(name, "\n".join((header, *rows)) + "\n")
        return [host.name for host in inventory.read_hosts(path)]

    def test_each_accepted_header_names_the_devices(self):
        for title in ("hostname", "Host name", " SYSNAME ", "Name", "device name", "Naziv", "IME",
                      "Naziv uređaja", "ime uređaja", "naziv uredjaja", "Ime uredjaja", "Gerätename", "geraetename"):
            with self.subTest(title=title):
                self.assertEqual(self.names(f"Mgmt IP,{title}", "192.0.2.11,pe-1", "192.0.2.12,pe-2"),
                                 ["pe-1", "pe-2"])

    def test_an_equipment_word_never_names_devices_and_it_is_said(self):
        for title in ("Router", "switch", "Device", "NODE", "Host", "Uređaj", "uredjaj", "Gerät", "Geraet", "Ruter",
                      "Svič"):
            with self.subTest(title=title):
                path = self.write("s.csv", f"Mgmt IP,{title},Secret\n192.0.2.11,pe-1,Zg7pass01\n"
                                           "192.0.2.12,pe-2,Ri8pass02\n")
                with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
                    hosts = inventory.read_hosts(path)
                self.assertEqual([host.name for host in hosts], ["", ""])
                warned = [line for line in logged.output if "no column is headed as the device name" in line]
                self.assertEqual(len(warned), 1, logged.output)
                self.assertIn("column 2", warned[0])
                self.assertNotIn("Zg7pass01", "\n".join(logged.output))

    def test_the_same_in_a_workbook(self):
        path = self.xlsx("c.xlsx", [["Mgmt IP", "Router", "Password"], ["192.0.2.11", "pe-1", "Zg7pass01"]])
        self.assertEqual([host.name for host in inventory.read_hosts(path)], [""])
        path = self.xlsx("c.xlsx", [["Mgmt IP", "Router", "Hostname"], ["192.0.2.11", "x-1", "pe-1"]])
        self.assertEqual([host.name for host in inventory.read_hosts(path)], ["pe-1"])

    def test_no_accepted_header_gives_placeholders_and_one_warning(self):
        path = self.write("s.csv", "Mgmt IP,Label,Site\n192.0.2.11,pe-1,zg\n192.0.2.12,pe-2,ri\n")
        with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["", ""])
        self.assertEqual(sum("no column is headed as the device name" in line for line in logged.output), 1)

    def test_a_hostname_outranks_a_name(self):
        self.assertEqual(self.names("Name,Mgmt IP,Hostname", "x-1,192.0.2.11,pe-1"), ["pe-1"])
        self.assertEqual(self.names("Naziv,Mgmt IP,sysname", "x-1,192.0.2.11,pe-1"), ["pe-1"])

    def test_a_tie_gives_placeholders_and_names_columns_by_number(self):
        for header in ("Hostname,Mgmt IP,Sysname", "Name,Mgmt IP,Naziv", "Name,Mgmt IP,Name"):
            with self.subTest(header=header):
                path = self.write("s.csv", f"{header}\nZg7pass01,192.0.2.11,pe-1\n")
                with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
                    hosts = inventory.read_hosts(path)
                self.assertEqual([host.name for host in hosts], [""])
                warned = [line for line in logged.output if "each headed as the device name" in line]
                self.assertEqual(len(warned), 1, logged.output)
                self.assertIn("column 1 and column 3", warned[0])
                self.assertNotIn("Zg7pass01", "\n".join(logged.output))

    def test_no_fuzzy_spelling_names_devices(self):
        for title in ("Host-name", "Hostname (FQDN)", "Device_Name", "Hostnames", "Router name", "Name1"):
            with self.subTest(title=title):
                self.assertEqual(self.names(f"Mgmt IP,{title}", "192.0.2.11,pe-1"), [""])

    def test_headerless_sheets_and_text_lists_keep_0_5_1s_rule(self):
        self.assertEqual(self.names("pe-1,192.0.2.11", "pe-2,192.0.2.12"), ["", ""])
        # A text list still reads `Router` (0.5.1's reader, unchanged).
        self.assertEqual(self.names("Router IP", "pe-1 192.0.2.11", name="l.txt"), ["pe-1"])
        self.assertEqual(self.names("192.0.2.11 pe-1", "192.0.2.12 pe-2", name="l.txt"), ["pe-1", "pe-2"])

    def test_a_bom_saved_txt_headed_router_ip_names_devices_by_that_column(self):
        # An owner decision, pinned: a .txt list keeps 0.5.1's reader, and with
        # its mark now read, a BOM-saved list reads as its clean twin did.
        path = self.directory / "b_bom_router.txt"
        path.write_bytes(b"\xef\xbb\xbfRouter IP\npe-1 192.0.2.11\npe-2 192.0.2.12\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["pe-1", "pe-2"])

    def test_a_zero_width_txt_reads_like_its_clean_twin(self):
        # The same owner decision, pinned: a cleaned .txt list reads as the
        # same list without the marks did in 0.5.1, word for word.
        marked = self.directory / "z200b_txt_sep.txt"
        marked.write_text("192.0.2.2 \u200bS3cr3tB\n", encoding="utf-8")
        clean = self.write("clean.txt", "192.0.2.2 S3cr3tB\n")
        self.assertEqual([h.name for h in inventory.read_hosts(marked)], [h.name for h in inventory.read_hosts(clean)])


# --------------------------------------------------------------------------
# D. The public names DiscoNet imports
# --------------------------------------------------------------------------


class DTheDiscoNetContract(unittest.TestCase):
    """What DiscoNet may rely on from 0.5.2 on (README, "For DiscoNet")."""

    def test_rows_to_hosts_takes_rows_and_returns_the_fields_disconet_maps(self):
        self.assertEqual(list(inspect.signature(inventory.rows_to_hosts).parameters), ["rows"])
        hosts = inventory.rows_to_hosts([(["name", "ip", "os"], "inventory.csv", 1),
                                         (["pe-1", "192.0.2.10", "iosxr"], "inventory.csv", 2)])
        self.assertEqual([(h.address, h.name, h.os, h.source) for h in hosts],
                         [("192.0.2.10", "pe-1", "iosxr", "inventory.csv")])
        for field in ("address", "name", "os", "source"):
            self.assertIsInstance(getattr(hosts[0], field), str)

    def test_name_headers_is_the_ranked_list(self):
        self.assertEqual(dict(inventory.NAME_HEADERS), {
            "hostname": 0, "host name": 0, "sysname": 0,
            "name": 1, "device name": 1, "naziv": 1, "ime": 1, "naziv uređaja": 1, "ime uređaja": 1,
            "naziv uredjaja": 1, "ime uredjaja": 1, "gerätename": 1, "geraetename": 1,
        })
        with self.assertRaises(TypeError):
            inventory.NAME_HEADERS["router"] = 1  # type: ignore[index]  # read-only by design
        self.assertFalse(set(inventory.NAME_HEADERS) & inventory.EQUIPMENT_HEADERS)
        self.assertEqual(inventory.EQUIPMENT_HEADERS, frozenset({
            "router", "switch", "device", "node", "host", "uređaj", "uredjaj", "gerät", "geraet", "ruter", "svič",
        }))

    def test_the_telnet_note_helper(self):
        self.assertEqual(list(inspect.signature(testbedgen.with_telnet_note).parameters), ["lines", "protocol"])
        block = ["  pe-1:", "    os: iosxe", "    connections:", "      cli:", "        protocol: ssh",
                 "        ip: 192.0.2.10"]
        out, changed = testbedgen.with_telnet_note(list(block), "telnet")
        self.assertTrue(changed)
        self.assertEqual(sum(testbedgen.TELNET_FALLBACK_NOTE in line for line in out), 1)
        self.assertIn("        protocol: ssh", out)
        self.assertEqual(testbedgen.with_telnet_note(out, "telnet"), (out, False))
        self.assertEqual(testbedgen.with_telnet_note(list(block), "ssh"), (block, False))

    def test_the_private_names_are_aliases_for_one_minor_release(self):
        self.assertIs(inventory._rows_to_hosts, inventory.rows_to_hosts)
        self.assertIs(testbedgen._with_telnet_note, testbedgen.with_telnet_note)
        # 0.5.1's set, with the new spellings: every header read as a name anywhere.
        for word in ("hostname", "host name", "sysname", "host", "name", "device", "node", "router", "switch",
                     "naziv uređaja"):
            self.assertIn(word, inventory._NAME_HEADERS)

    def test_the_readme_documents_the_contract(self):
        from pathlib import Path
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
        for name in ("netstate.inventory.rows_to_hosts", "netstate.inventory.NAME_HEADERS",
                     "netstate.inventory.EQUIPMENT_HEADERS", "netstate.testbedgen.with_telnet_note"):
            self.assertIn(name, readme)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
