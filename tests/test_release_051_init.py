"""0.5.1: what `init` writes and prints, and what leaves a message.

Each class is one defect of 0.5.0; its test failed on 0.5.0. Addresses are
documentation ranges; nothing here opens a connection.
"""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from netstate import collector, credentials, inventory


class SheetTestCase(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory, True)

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def xlsx(self, name: str, rows: list[list[str | None]]) -> Path:
        def cell(ref: str, text: str) -> str:
            return f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>'

        xml = "".join(
            f'<row r="{number}">'
            + "".join(cell(f"{'ABCD'[column]}{number}", text) for column, text in enumerate(row) if text)
            + "</row>"
            for number, row in enumerate(rows, 1)
        )
        path = self.directory / name
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(
                "xl/worksheets/sheet1.xml",
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f"<sheetData>{xml}</sheetData></worksheet>",
            )
        return path


class APasswordColumnNeverNamesADevice(SheetTestCase):
    """`init --addresses`: a sheet's password column was taken for the devices' names."""

    PASSWORDS = ("Zg7pass01", "Ri8pass02")

    def assertNoPassword(self, hosts):
        for host in hosts:
            self.assertNotIn(host.name, self.PASSWORDS)

    def test_names_with_spaces_do_not_hand_the_name_to_the_password(self):
        # 0.5.2: `Router` names no device (test_release_052.py); the
        # same sheet under `Hostname`.
        path = self.write("c.csv", "Mgmt IP,Hostname,Password\n192.0.2.11,PE Zagreb 1,Zg7pass01\n192.0.2.12,PE Rijeka 1,Ri8pass02\n")
        hosts = inventory.read_hosts(path)
        self.assertEqual([host.address for host in hosts], ["192.0.2.11", "192.0.2.12"])
        self.assertNoPassword(hosts)
        # `Hostname` is a name header: its cells are the names, spaces and all
        # (testbedgen.safe_name makes keys of them).
        self.assertEqual([host.name for host in hosts], ["PE Zagreb 1", "PE Rijeka 1"])

    def test_an_empty_name_cell_is_named_by_its_address(self):
        path = self.write("c.csv", "Mgmt IP,Hostname,Password\n192.0.2.11,pe-zagreb-1,Zg7pass01\n192.0.2.12,,Ri8pass02\n")
        with self.assertLogs("netstate.inventory", logging.INFO) as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["pe-zagreb-1", ""])
        # The log names the column the names were taken from (0.5.2: by number).
        self.assertTrue(any("read from column 2" in line for line in logged.output), logged.output)
        self.assertFalse(any("Zg7pass01" in line or "Ri8pass02" in line for line in logged.output))

    def test_the_same_from_a_workbook(self):
        path = self.xlsx("c.xlsx", [
            ["Mgmt IP", "Hostname", "Username", "Password"],
            ["192.0.2.11", "pe-zagreb-1", "netops", "Zg7pass01"],
            ["192.0.2.12", None, "netops", "Ri8pass02"],
        ])
        hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["pe-zagreb-1", ""])

    def test_every_spelling_of_a_credential_header(self):
        for title in ("Password", "PWD", "enable secret", "SNMP community", "Login", "PSK", "Pass", "user name"):
            with self.subTest(title=title):
                path = self.write("c.csv", f"IP,{title}\n192.0.2.11,Zg7pass01\n192.0.2.12,Ri8pass02\n")
                self.assertNoPassword(inventory.read_hosts(path))

    def test_the_credential_headers_the_review_found_on_the_c_csv_shape(self):
        for title in ("PW", "Passwords", "AuthKey", "TACACS", "Passwort", "Kennwort", "Lozinka", "Šifra",
                      "Sifra", "Korisnik", "RADIUS secret", "Login password", "SNMP community"):
            with self.subTest(title=title):
                path = self.write("c.csv", f"Mgmt IP,Router,{title}\n192.0.2.11,PE Zagreb 1,Zg7pass01\n"
                                           "192.0.2.12,PE Rijeka 1,Ri8pass02\n")
                self.assertNoPassword(inventory.read_hosts(path))

    def test_a_name_header_that_mentions_snmp_is_still_a_name(self):
        # Round 4: not a whole name header, so it names nothing; `Name` does
        # (0.5.2: `Node` is an equipment word and names nothing either).
        path = self.write("c.csv", "Mgmt IP,Node (SNMP sysName),Site\n192.0.2.11,pe-1,zg\n192.0.2.12,pe-2,zg\n")
        self.assertEqual([host.name for host in inventory.read_hosts(path)], ["", ""])
        path = self.write("c.csv", "Mgmt IP,Node,Site\n192.0.2.11,pe-1,zg\n192.0.2.12,pe-2,zg\n")
        self.assertEqual([host.name for host in inventory.read_hosts(path)], ["", ""])
        path = self.write("c.csv", "Mgmt IP,Name,Site\n192.0.2.11,pe-1,zg\n192.0.2.12,pe-2,zg\n")
        self.assertEqual([host.name for host in inventory.read_hosts(path)], ["pe-1", "pe-2"])

    def test_columns_under_no_name_header_name_nothing_and_it_is_said(self):
        path = self.write("c.csv", "Mgmt IP,Code,Tajna\n192.0.2.11,pe-1,Zg7pass01\n192.0.2.12,pe-2,Ri8pass02\n")
        with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["", ""])
        self.assertTrue(any("add a header named `name`" in line for line in logged.output), logged.output)

    def test_round_4_unlisted_headers_beside_a_router_column_with_spaces(self):
        for title in ("Geslo", "Hasło", "Lozinka_SSH", "PW_SSH", "Access code", "Kod pristupa", "Xyz"):
            for first in ("Router", "Label", "Xyz2"):
                with self.subTest(first=first, title=title):
                    path = self.write("c.csv", f"Mgmt IP,{first},{title}\n192.0.2.11,PE Zagreb 1,Zg7pass01\n"
                                               "192.0.2.12,PE Rijeka 1,Ri8pass02\n")
                    self.assertNoPassword(inventory.read_hosts(path))

    def test_two_unique_columns_under_headers_in_no_list_name_nothing(self):
        path = self.write("c.csv", "Mgmt IP,Xyz,Tajna\n192.0.2.11,pe-1,Zg7pass01\n192.0.2.12,pe-2,Ri8pass02\n")
        self.assertEqual([host.name for host in inventory.read_hosts(path)], ["", ""])

    def test_round_3_underscore_digit_and_unlisted_credential_headers(self):
        for title in ("ssh_password", "enable_secret", "snmp_community", "Device_Password", "pwd1", "api_key",
                      "Geslo", "Hasło", "Lozinka_SSH", "PW_SSH"):
            with self.subTest(title=title):
                path = self.write("c.csv", f"Mgmt IP,Router,{title}\n192.0.2.11,PE Zagreb 1,Zg7pass01\n"
                                           "192.0.2.12,PE Rijeka 1,Ri8pass02\n")
                self.assertNoPassword(inventory.read_hosts(path))
                path = self.write("c.csv", f"Mgmt IP,Hostname,{title}\n192.0.2.11,pe-1,Zg7pass01\n"
                                           "192.0.2.12,,Ri8pass02\n")
                self.assertNoPassword(inventory.read_hosts(path))

    def test_round_3_a_repeating_name_like_column_never_beats_a_unique_one(self):
        for other in ("Site name", "Device type", "Switch model", "Host group"):
            for first in ("Label", "Equipment"):
                with self.subTest(first=first, other=other):
                    path = self.write("c.csv", f"Mgmt IP,{first},{other}\n"
                                               "240.10.0.1,zg-core-01,Zagreb\n240.10.0.2,zg-core-02,Zagreb\n"
                                               "240.10.0.3,bg-edge-01,Beograd\n240.10.0.4,bg-edge-02,Beograd\n")
                    # Round 4: no whole name header, so no names, and never the site's.
                    self.assertEqual([host.name for host in inventory.read_hosts(path)], [""] * 4)

    def test_a_headerless_sheet_with_two_unique_columns_names_nothing(self):
        # Round 10: no refusal; every device by its address, and one warning.
        path = self.write("c.csv", "192.0.2.11,pe-1,Zg7pass01\n192.0.2.12,pe-2,Ri8pass02\n192.0.2.13,pe-3,Pu9pass03\n")
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([h.name for h in hosts], ["", "", ""])
        self.assertTrue(any("add a header named `name` above the device-name column" in line
                            for line in logged.output))
        self.assertFalse(any("Zg7pass01" in line for line in logged.output))

    def test_a_named_header_settles_it(self):
        path = self.write("c.csv", "IP,name,x\n192.0.2.11,pe-1,Zg7pass01\n192.0.2.12,pe-2,Ri8pass02\n")
        self.assertEqual([host.name for host in inventory.read_hosts(path)], ["pe-1", "pe-2"])


class RefuseWhenUnsure(SheetTestCase):
    """The owner's rule for a sheet's name column: an exact name header, or the one certain column, or refuse.

    Every sheet of rounds 1 to 3: each gets the right names or is refused,
    and none ever names a device with a password, a site or a model.
    """

    NAMES = ["zg-core-01", "zg-core-02", "bg-edge-01", "bg-edge-02"]
    WRONG = {"zagreb", "beograd", "c9300", "core", "Zg7pass01", "Ri8pass02", "Bg1pass03", "Bg2pass04",
             "c9300-48p", "router"}

    def sheet(self, first, second, second_values):
        rows = "".join(f"240.10.0.{n},{name},{value}\n"
                       for n, (name, value) in enumerate(zip(self.NAMES, second_values, strict=True), 1))
        return self.write("s.csv", f"Mgmt IP,{first},{second}\n{rows}")

    def assertRightOrRefused(self, path):
        try:
            hosts = inventory.read_hosts(path)
        except inventory.InventoryError:
            return "refused"
        names = [host.name for host in hosts]
        self.assertFalse({name.lower() for name in names} & {value.lower() for value in self.WRONG}, names)
        self.assertTrue(all(name in self.NAMES or name == "" for name in names), names)
        return names

    def test_the_grid(self):
        values = {
            "Site": ["Zagreb", "Zagreb", "Beograd", "Beograd"],
            "Location": ["Zagreb", "Zagreb", "Beograd", "Beograd"],
            "Model": ["c9300-48p", "c9300-48p", "c9300-48p", "c9300-48p"],
            "Type": ["router", "router", "core", "core"],
            "Site name": ["Zagreb", "Zagreb", "Beograd", "Beograd"],
            "Device type": ["router", "router", "core", "core"],
            "Switch model": ["c9300-48p"] * 4,
            "Host group": ["core", "core", "core", "core"],
        }
        for first in ("Label", "Element", "CI", "System", "FQDN", "Equipment"):
            for second, cells in values.items():
                with self.subTest(first=first, second=second):
                    # Neither header is a name header: every device is named
                    # by its address (round 4: a headed column that is not
                    # headed as the name never names devices).
                    self.assertEqual(self.assertRightOrRefused(self.sheet(first, second, cells)), [""] * 4)

    def test_passwords_beside_a_name_column_in_every_spelling(self):
        passwords = ["Zg7pass01", "Ri8pass02", "Bg1pass03", "Bg2pass04"]
        for first in ("Router", "Hostname", "Label", "Name"):
            for second in ("Password", "PW", "Passwort", "Kennwort", "Lozinka", "Šifra", "Sifra", "TACACS",
                           "AuthKey", "Korisnik", "ssh_password", "enable_secret", "snmp_community",
                           "Device_Password", "pwd1", "api_key", "Geslo", "Hasło", "Lozinka_SSH", "PW_SSH",
                           "Access code", "Kod pristupa", "Tajna"):
                with self.subTest(first=first, second=second):
                    self.assertRightOrRefused(self.sheet(first, second, passwords))

    def test_an_exact_name_header_is_never_beside_another(self):
        # 0.5.2, as DiscoNet 1.6.3: a hostname header outranks a name header;
        # two of the same rank name nothing (test_release_052.py).
        path = self.write("s.csv", "Mgmt IP,Hostname,Name\n240.10.0.1,a-1,b-1\n240.10.0.2,a-2,b-2\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["a-1", "a-2"])
        path = self.write("s.csv", "Mgmt IP,Name,Device name\n240.10.0.1,a-1,b-1\n240.10.0.2,a-2,b-2\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", ""])

    def test_ordinary_sheets_still_work(self):
        path = self.write("s.csv", "Hostname,Mgmt IP,Site\npe-1,240.10.0.1,zg\npe-2,240.10.0.2,zg\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["pe-1", "pe-2"])
        # Round 11: a sheet with no header row gives no names.
        path = self.write("s.csv", "pe-1,240.10.0.1\npe-2,240.10.0.2\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", ""])
        path = self.write("s.csv", "Mgmt IP,Name\n240.10.0.1,PE Zagreb 1\n240.10.0.2,PE Rijeka 1\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["PE Zagreb 1", "PE Rijeka 1"])
        path = self.write("s.csv", "Mgmt IP,Site\n240.10.0.1,zg\n240.10.0.2,zg\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", ""])

    def test_an_empty_name_cell_takes_no_other_cell(self):
        path = self.write("s.csv", "Mgmt IP,Hostname,Site\n240.10.0.1,pe-1,zg\n240.10.0.2,,zg-dc\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["pe-1", ""])


class NoRowTakesAnotherColumnsCell(SheetTestCase):
    """Round 5: a headerless sheet whose rows put a name in different columns is refused."""

    def test_the_password_beside_an_empty_name_is_not_a_name(self):
        path = self.write("h.csv", "240.10.0.1,zg-core-01,\n240.10.0.2,,Secr3tPw\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", ""])

    def test_a_hand_kept_text_list_keeps_each_rows_one_name(self):
        path = self.write("hosts.txt", "R1;240.10.0.11\n240.10.0.12;R2\n;R3;240.10.0.13\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["R1", "R2", "R3"])

    def test_a_headerless_sheet_with_its_names_in_one_column(self):
        # Round 11: no names from a sheet with no header row, one column or not.
        path = self.write("h.csv", "240.10.0.1,zg-core-01\n240.10.0.2,zg-core-02\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", ""])


class ACellThatSaysNoNameIsNoName(SheetTestCase):
    """Round 5: under a name header, N/A, '-', an address, a subnet or an OS word is the address placeholder."""

    def test_placeholder_cells(self):
        for cell in ("N/A", "n/a", "na", "none", "null", "-", "--", "?", "TBD", "unknown", "2001:db8::1",
                     "240.10.1.0/24", "ios", "ssh", "-x"):
            with self.subTest(cell=cell):
                path = self.write("p.csv", f"Hostname,IP\n{cell},240.10.0.1\npe-2,240.10.0.2\n")
                self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", "pe-2"])

    def test_a_name_with_spaces_is_kept(self):
        path = self.write("p.csv", "Hostname,IP\nPE Zagreb 1,240.10.0.1\n")
        self.assertEqual([h.name for h in inventory.read_hosts(path)], ["PE Zagreb 1"])


class AnUnheadedColumnInAHeadedSheetNamesNothing(SheetTestCase):
    """Round 6: a blank header cell over a password column, in a sheet that has a header row."""

    def test_blank_titles(self):
        for header, rows in (
            ("Mgmt IP,Site,", ["240.10.0.11,Zagreb,Zg7pass01", "240.10.0.12,Zagreb,Ri8pass02"]),
            ("Mgmt IP,,Site", ["240.10.0.11,Zg7pass01,Zagreb", "240.10.0.12,Ri8pass02,Zagreb"]),
            ("Mgmt IP,Lokacija,Model,", ["240.10.0.11,Zagreb,c9300,Zg7pass01", "240.10.0.12,Zagreb,c9300,Ri8pass02"]),
            ("Mgmt IP,Label,", ["240.10.0.11,PE Zagreb 1,Zg7pass01", "240.10.0.12,PE Rijeka 1,Ri8pass02"]),
            ("Device,,Access\nMgmt IP,Site,", ["240.10.0.11,Zagreb,Zg7pass01", "240.10.0.12,Zagreb,Ri8pass02"]),
            (",,Credentials\nMgmt IP,Site,", ["240.10.0.11,Zagreb,Zg7pass01", "240.10.0.12,Zagreb,Ri8pass02"]),
        ):
            with self.subTest(header=header):
                path = self.write("b.csv", header + "\n" + "\n".join(rows) + "\n")
                names = [h.name for h in inventory.read_hosts(path)]
                self.assertFalse({"Zg7pass01", "Ri8pass02", "Zagreb"} & set(names), names)
                path = self.xlsx("b.xlsx", [line.split(",") for line in (header.split("\n") + rows)])
                names = [h.name for h in inventory.read_hosts(path)]
                self.assertFalse({"Zg7pass01", "Ri8pass02", "Zagreb"} & set(names), names)

    def test_a_ragged_csv_names_nothing_and_says_so(self):
        # Round 10: no refusal, no advice to save it as .txt.
        path = self.write("r.csv", "R1;240.10.0.11\n240.10.0.12;R2\n;R3;240.10.0.13\n")
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([h.name for h in hosts], ["", "", ""])
        self.assertTrue(any("add a header named `name` above the device-name column" in line
                            for line in logged.output))


class SheetErrorsAndFillerAreNoNames(SheetTestCase):
    def test_under_a_name_header(self):
        for cell in ("#N/A", "#REF!", "#VALUE!", "#NAME?", "#DIV/0!", "#NULL!", "(blank)", "—-", "0", "1", "...", "***",
                     # Round 7: what pandas and people write for an empty cell.
                     "nan", "TBA", "x", "(empty)", "empty", "<blank>", "[blank]", "( blank )", "N/A.",
                     "#GETTING_DATA", "pending", "2960"):
            with self.subTest(cell=cell):
                path = self.write("e.csv", f"Hostname,IP\n{cell},240.10.0.1\npe-2,240.10.0.2\n")
                self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", "pe-2"])


class ARowLeftOutIsNotPrintedWhole(SheetTestCase):
    def test_the_password_cell_is_not_in_the_warning(self):
        path = self.write("d.csv", "Mgmt IP,Gateway,Hostname,Password\n192.0.2.11,192.0.2.1,pe-1,Zg7pass01\n,192.0.2.1,pe-2,Ri8pass02\n")
        with self.assertLogs("netstate.inventory", logging.WARNING) as logged:
            inventory.read_hosts(path)
        said = "\n".join(logged.output)
        self.assertIn("line 3", said)
        self.assertNotIn("Ri8pass02", said)


class AnAddressWithItsMaskIsNotASubnetToSweep(unittest.TestCase):
    def test_host_bits_are_refused_and_both_readings_named(self):
        with self.assertRaises(inventory.InventoryError) as raised:
            inventory.parse_subnets("240.20.30.1/8")
        said = str(raised.exception)
        self.assertIn("240.0.0.0/8", said)
        self.assertIn("240.20.30.1/32", said)

    def test_a_subnet_written_as_one_is_read(self):
        self.assertEqual([str(n) for n in inventory.parse_subnets("192.0.2.0/24 198.51.100.7/32")],
                         ["192.0.2.0/24", "198.51.100.7/32"])


class ASweepWiderThanASlash16IsAskedFor(unittest.TestCase):
    """`init --subnet 240.0.0.0/8` swept 16.7 million addresses with no question in 0.5.0."""

    def run_init(self, subnets, **kwargs):
        from netstate.builder import InitRequest, Terminal, run_init
        terminal_kwargs = {key: kwargs.pop(key) for key in ("interactive", "ask") if key in kwargs}
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory, True)
        return run_init(InitRequest(subnets=subnets, output=str(directory / "t.yaml"), **kwargs),
                        Terminal(say=lambda line: None, **terminal_kwargs))

    def test_without_a_terminal_it_is_refused_and_nothing_is_probed(self):
        from netstate.builder import InitRefused
        with mock.patch.object(inventory, "probe_outcome", side_effect=AssertionError("probed")):
            with self.assertRaises(InitRefused) as raised:
                self.run_init(["240.0.0.0/15"])
        self.assertIn("--yes", str(raised.exception))
        self.assertIn("131,070", str(raised.exception))

    def test_at_a_terminal_no_is_no(self):
        from netstate.builder import InitRefused
        with mock.patch.object(inventory, "probe_outcome", side_effect=AssertionError("probed")):
            with self.assertRaises(InitRefused):
                self.run_init(["240.0.0.0/15"], interactive=True, ask=lambda prompt: "n")

    def test_a_slash_16_needs_no_question(self):
        from netstate.builder import LARGE_SWEEP
        self.assertEqual(LARGE_SWEEP, 65534)

    def test_the_flag_is_on_the_command_line(self):
        from netstate import cli
        args = cli.build_parser().parse_args(["init", "--subnet", "240.0.0.0/15", "--yes"])
        self.assertTrue(cli._init_request(args, False).large_sweep)


class TheLoginHoldIsAboveZero(unittest.TestCase):
    def test_zero_is_refused(self):
        from contextlib import redirect_stderr
        from io import StringIO

        from netstate import cli
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["collect", "--login-hold", "0"])
        self.assertEqual(cli.build_parser().parse_args(["collect", "--login-hold", "45"]).login_hold, 45.0)


class TheCrawlFenceIsReadAsStrictlyAsASweep(unittest.TestCase):
    def test_a_wide_address_with_its_mask_is_refused(self):
        from netstate.crawl import parse_fence
        with self.assertRaises(ValueError):
            parse_fence(["240.20.30.1/8"])
        self.assertEqual([str(n) for n in parse_fence(["240.15.1.33/24"])], ["240.15.1.0/24"])

    def test_init_subnet_names_both_readings_in_init_words(self):
        from contextlib import redirect_stderr
        from io import StringIO

        from netstate import cli
        said = StringIO()
        with redirect_stderr(said), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["init", "--subnet", "240.20.30.1/8"])
        self.assertIn("240.0.0.0/8", said.getvalue())
        self.assertIn("240.20.30.1/32", said.getvalue())
        self.assertNotIn("crawl", said.getvalue())

    def test_the_command_line_refuses_it_before_anything_runs(self):
        from contextlib import redirect_stderr
        from io import StringIO

        from netstate import cli
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            cli.build_parser().parse_args(["collect", "--crawl", "--crawl-scope", "240.20.30.1/8"])


class EveryVariableButAUsernameIsTypedUnseen(unittest.TestCase):
    def test_any_name_for_a_password_is_a_secret(self):
        for name in ("DISCONET_PASSWORD", "DISCONET_PW", "DISCONET_TACACS", "DISCONET_OTP",
                     "DISCONET_ENABLE_PASSWORD_2", "DISCONET_JUMP_PASSWORD",
                     # A username word beside a secret's word is still a secret.
                     "DISCONET_USER_PASSWORD", "DISCONET_JUMP_USER_PASSWORD", "DISCONET_USERNAME_PASSWORD",
                     "DISCONET_PASSWORD_USER", "DISCONET_SNMP_USER_SECRET", "DISCONET_USER_KEY",
                     "DISCONET_USER_TOKEN", "DISCONET_USER_OTP", "DISCONET_USER_PW"):
            with self.subTest(name=name):
                self.assertTrue(credentials.is_secret(name))

    def test_a_username_is_not(self):
        for name in ("DISCONET_USERNAME", "DISCONET_USERNAME_2", "DISCONET_JUMP_USERNAME", "DISCONET_RO_USER"):
            with self.subTest(name=name):
                self.assertFalse(credentials.is_secret(name))

    def test_it_is_asked_without_echo(self):
        asked: list[str] = []
        environ: dict[str, str] = {}
        credentials.ensure(
            ["DISCONET_OTP"], interactive=True, environ=environ,
            ask=lambda prompt: asked.append("echoed") or "123456",
            ask_secret=lambda prompt: asked.append("unseen") or "123456",
        )
        self.assertEqual(asked, ["unseen"])


class APasswordVariableNeverLeavesAMessage(unittest.TestCase):
    """Outside a run (init, its check, the jump host's sweep) the secret variables are still taken out."""

    def test_the_jump_password_is_not_in_a_summarised_error(self):
        with mock.patch.dict(os.environ, {"DISCONET_JUMP_PASSWORD": "Jp4ss-77Qx"}):
            said = collector.summarise_error(TimeoutError("timeout occurred: Got: 'jump$ Jp4ss-77Qx\\r\\n'"), 300)
        self.assertNotIn("Jp4ss-77Qx", said)

    def test_a_username_is_left_as_it_is(self):
        with mock.patch.dict(os.environ, {"DISCONET_USERNAME": "netops"}):
            said = collector.summarise_error(RuntimeError("login as netops refused"), 300)
        self.assertIn("netops", said)


class FillerIsEmptyInEverySheet(SheetTestCase):
    """Round 8: filler counts as an empty cell with no header and in a hand-kept list too."""

    FILLER = ("N/A", "#N/A", "-", "TBA", "TBC", "x", "xxx", "nan", "pending", "unknown", "none", "null",
              "tbd", "empty", "blank", "n/k", "spare")

    def test_a_headerless_csv_and_a_text_list(self):
        for cell in self.FILLER:
            for name, names in (("h.csv", ["", "", ""]), ("h.txt", ["zg-core-01", "", "zg-core-03"])):
                # Round 11: a .csv with no header row gives no names at all.
                with self.subTest(cell=cell, file=name):
                    path = self.write(name, f"127.0.0.1,zg-core-01\n127.0.0.2,{cell}\n127.0.0.3,zg-core-03\n")
                    self.assertEqual([h.name for h in inventory.read_hosts(path)], names)

    def test_a_single_filler_cell_is_no_name(self):
        for cell in self.FILLER:
            for name in ("one.csv", "one.txt"):
                with self.subTest(cell=cell, file=name):
                    path = self.write(name, f"127.0.0.1,{cell}\n")
                    self.assertEqual([h.name for h in inventory.read_hosts(path)], [""])


class Round11AHeaderlessSheetGivesNoNames(SheetTestCase):
    """Round 11: a .csv, .tsv or .xlsx with no header row never gives device names.

    Every device is named by its address (finalize renames it to the
    hostname it reports), with one warning. Every rule that guessed a column
    regressed something. A hand-kept text list keeps 0.5.1's ninth reading.
    """

    WARNING = "this sheet has no header row, so no names are read from it"

    def read(self, name: str, text: str) -> tuple[list[str], bool]:
        path = self.write(name, text)
        with self.assertLogs("netstate.inventory", "INFO") as logged:
            hosts = inventory.read_hosts(path)
            logging.getLogger("netstate.inventory").info("read")
        return [h.name for h in hosts], any(self.WARNING in line for line in logged.output)

    def test_every_headerless_case_of_the_review(self):
        for rows, count in (
            ("127.0.0.1,Zg7pass01,N/A\n127.0.0.2,Ri8pass02,N/A\n127.0.0.3,Bg9pass03,zg-core-03\n", 3),
            ("127.0.0.1,zg-core-01,\n127.0.0.2,N/A,Zg7pass01\n127.0.0.3,zg-core-03,\n", 3),
            ("127.0.0.1,Zg7pass01\n127.0.0.2,Ri8pass02\n127.0.0.3,N/A\n", 3),
            ("127.0.0.1,N/A,Zg7pass01\n127.0.0.2,N/A,N/A\n", 2),
            ("127.0.0.1,zg-core-01\n127.0.0.2,N/A\n127.0.0.3,zg-core-03\n", 3),
            ("127.0.0.1,N/A\n127.0.0.2,N/A\n127.0.0.3,Secr3tPw\n", 3),
            ("127.0.0.1,unknown\n127.0.0.2,unknown\n127.0.0.3,active\n", 3),
            ("127.0.0.1,zg-core-01,pending\n127.0.0.2,zg-core-02,pending\n127.0.0.3,zg-core-03,active\n", 3),
            ("127.0.0.1,zg-core-01,\n127.0.0.2,,Secr3tPw\n", 2),
            ("127.0.0.1,pe-1,Zg7pass01\n127.0.0.2,pe-2,Ri8pass02\n", 2),
            ("R1;127.0.0.11\n127.0.0.12;R2\n;R3;127.0.0.13\n", 3),
            ("127.0.0.1,pe-1\n127.0.0.2,pe-1\n", 2),
            ("127.0.0.1,iosxe,pe-1\n127.0.0.2,iosxe,pe-2\n", 2),
            ("127.0.0.1,ssh,pe-1\n127.0.0.2,telnet,pe-2\n", 2),
            ("127.0.0.1,zg-core-01\n127.0.0.2,zg-core-02\n", 2),
            # A model, a site, a port, a VLAN, a row number, a serial beside the names.
            ("127.0.0.1,zg-core-01,C9300\n127.0.0.2,zg-core-02,C9300\n", 2),
            ("127.0.0.1,zg-core-01,Zagreb\n127.0.0.2,zg-core-02,Rijeka\n", 2),
            ("127.0.0.1,zg-core-01,22\n127.0.0.2,zg-core-02,22\n", 2),
            ("1,127.0.0.1,zg-core-01\n2,127.0.0.2,zg-core-02\n", 2),
            ("127.0.0.1,zg-core-01,FOC1234X1\n127.0.0.2,zg-core-02,FOC1234X2\n", 2),
            # A one-row list.
            ("127.0.0.1,zg-core-01\n", 1),
        ):
            for name in ("s.csv", "s.tsv"):
                text = rows.replace(",", "\t") if name.endswith(".tsv") else rows
                with self.subTest(rows=rows, file=name):
                    self.assertEqual(self.read(name, text), ([""] * count, True))

    def test_an_address_only_sheet_says_nothing(self):
        self.assertEqual(self.read("s.csv", "127.0.0.1\n127.0.0.2\n"), (["", ""], False))

    def test_a_text_list_reads_as_0_5_1s_ninth_cut_did(self):
        for rows, names in (
            ("127.0.0.1;admin;N/A\n127.0.0.2;admin;Secr3tPw\n", ["", ""]),
            ("127.0.0.1;zg-core-01;pending\n127.0.0.2;zg-core-02;pending\n127.0.0.3;zg-core-03;active\n",
             ["zg-core-01", "zg-core-02", "zg-core-03"]),
            ("127.0.0.1;zg-core-01;enable\n127.0.0.2;zg-core-02;enable\n", ["zg-core-01", "zg-core-02"]),
            ("127.0.0.1;zg-core-01;12345\n127.0.0.2;zg-core-02;12346\n", ["zg-core-01", "zg-core-02"]),
            ("127.0.0.1,N/A\n127.0.0.2,N/A\n127.0.0.3,Secr3tPw\n", ["", "", ""]),
            ("R1;127.0.0.11\n127.0.0.12;R2\n;R3;127.0.0.13\n", ["R1", "R2", "R3"]),
            ("127.0.0.1,zg-core-01\n127.0.0.2,N/A\n127.0.0.3,zg-core-03\n", ["zg-core-01", "", "zg-core-03"]),
            ("127.0.0.1,zg-core-01\n", ["zg-core-01"]),
        ):
            for name in ("s.txt", "hosts"):
                with self.subTest(rows=rows, file=name):
                    path = self.write(name, rows)
                    self.assertEqual([h.name for h in inventory.read_hosts(path)], names)

    def test_a_note_after_filler_under_a_name_header(self):
        for cell in ("n/a (old)", "TBA - new site", "unassigned", "[blank]"):
            with self.subTest(cell=cell):
                path = self.write("e.csv", f"Hostname,IP\n{cell},240.10.0.1\npe-2,240.10.0.2\n")
                self.assertEqual([h.name for h in inventory.read_hosts(path)], ["", "pe-2"])


if __name__ == "__main__":
    unittest.main()
