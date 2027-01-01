"""Where the management addresses come from.

The rules under test: every file format reaches the same answer, a messy file
is read rather than refused, a subnet too large to sweep politely is refused
with the reason, and an SSH banner is a hint that is never mistaken for a fact.
"""

from __future__ import annotations

import ipaddress
import tempfile
import unittest
import zipfile
from pathlib import Path

from netstate import inventory
from netstate.inventory import Host, InventoryError

SHARED_STRINGS = (
    '<?xml version="1.0"?>'
    '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    "<si><t>Hostname</t></si><si><t>Mgmt IP</t></si>"
    "<si><t>zz-xc_site_ncs540x_pe_1</t></si><si><t>203.0.113.140</t></si>"
    "<si><t>iosxr</t></si>"
    "</sst>"
)

SHEET = (
    '<?xml version="1.0"?>'
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
    "<sheetData>"
    '<row r="1"><c t="s"><v>0</v></c><c t="s"><v>1</v></c></row>'
    '<row r="2"><c t="s"><v>2</v></c><c t="s"><v>3</v></c><c t="s"><v>4</v></c></row>'
    "</sheetData></worksheet>"
)


class FileReadingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_plain_list_of_addresses(self):
        path = self.write("ips.txt", "192.0.2.11\n192.0.2.12\n")
        self.assertEqual(
            [host.address for host in inventory.read_hosts(path)],
            ["192.0.2.11", "192.0.2.12"],
        )

    def test_a_name_after_the_address_is_taken_as_the_name(self):
        path = self.write("ips.txt", "192.0.2.11 core-pe-1\n")
        host = inventory.read_hosts(path)[0]
        self.assertEqual((host.address, host.name), ("192.0.2.11", "core-pe-1"))

    def test_comments_and_rubbish_lines_are_skipped_not_fatal(self):
        # An operations file has a header, a note and a blank line in it. None
        # of that is a reason to refuse the whole list.
        path = self.write(
            "ips.txt",
            "# management addresses, updated 2024\n\nnot an address at all\n192.0.2.11\n",
        )
        self.assertEqual(
            [host.address for host in inventory.read_hosts(path)], ["192.0.2.11"]
        )

    def test_a_semicolon_csv_from_a_european_excel_reads(self):
        path = self.write("ips.csv", "name;mgmt;os\nCSR1;240.1.1.1;iosxe\nXR1;240.1.1.2;iosxr\n")
        hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["CSR1", "XR1"])
        self.assertEqual([host.os for host in hosts], ["iosxe", "iosxr"])

    def test_a_spreadsheet_reads_without_openpyxl(self):
        # An .xlsx is a zip of XML. Forty lines of stdlib beats a dependency
        # that would have to be carried into a packaged build.
        path = self.directory / "ips.xlsx"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("xl/sharedStrings.xml", SHARED_STRINGS)
            archive.writestr("xl/worksheets/sheet1.xml", SHEET)
        hosts = inventory.read_hosts(path)
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].address, "203.0.113.140")
        self.assertEqual(hosts[0].name, "zz-xc_site_ncs540x_pe_1")
        self.assertEqual(hosts[0].os, "iosxr")

    def test_a_spreadsheet_cell_is_read_in_the_column_it_names(self):
        # C-03: Excel and LibreOffice write no cell for an empty one, so a
        # cell read by its position after an empty one slid left: the
        # gateway became the address of a device whose own was not filled in.
        def cell(ref: str, text: str) -> str:
            return f'<c r="{ref}" t="inlineStr"><is><t>{text}</t></is></c>'

        rows = [
            ["Hostname", "Mgmt IP", "Gateway"],
            ["pe1", "240.20.0.11", "240.20.0.1"],
            ["pe2", "240.20.0.12", "240.20.0.1"],
            ["pe3", None, "240.20.0.1"],
            [None, "240.20.0.14", "240.20.0.1"],
        ]
        xml = "".join(
            f'<row r="{number}">'
            + "".join(cell(f"{'ABC'[column]}{number}", text) for column, text in enumerate(row) if text)
            + "</row>"
            for number, row in enumerate(rows, 1)
        )
        path = self.directory / "sparse.xlsx"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f"<sheetData>{xml}</sheetData></worksheet>",
            )
        with self.assertLogs("netstate.inventory", level="WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts], [("240.20.0.11", "pe1"), ("240.20.0.12", "pe2"), ("240.20.0.14", "")])
        self.assertTrue(any("line 4" in line and "left out" in line for line in logged.output))

    def test_a_spreadsheet_cell_with_no_reference_follows_the_one_before(self):
        # A writer may leave the reference out; the cells are then in order.
        path = self.directory / "plain.xlsx"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("xl/sharedStrings.xml", SHARED_STRINGS)
            archive.writestr("xl/worksheets/sheet1.xml", SHEET.replace(' r="1"', "").replace(' r="2"', ""))
        self.assertEqual([(h.address, h.name) for h in inventory.read_hosts(path)], [("203.0.113.140", "zz-xc_site_ncs540x_pe_1")])

    def test_a_header_row_contributes_no_device(self):
        path = self.write("ips.csv", "Device,Management address\nR1,192.0.2.11\n")
        self.assertEqual(len(inventory.read_hosts(path)), 1)

    def test_the_old_binary_xls_says_what_to_do_about_it(self):
        path = self.write("ips.xls", "not really an xls")
        with self.assertRaises(InventoryError) as caught:
            inventory.read_hosts(path)
        self.assertIn("Save As", str(caught.exception))

    def test_a_file_with_no_addresses_is_refused_with_the_reason(self):
        path = self.write("ips.txt", "nothing here\n")
        with self.assertRaises(InventoryError) as caught:
            inventory.read_hosts(path)
        self.assertIn("no IPv4 addresses", str(caught.exception))

    def test_a_missing_file_says_so(self):
        with self.assertRaises(InventoryError):
            inventory.read_hosts(self.directory / "absent.txt")

    def test_a_duplicate_address_is_kept_once(self):
        # A testbed with one address under two names loses a device silently.
        path = self.write("ips.txt", "192.0.2.11 R1\n192.0.2.11 R1-again\n")
        hosts = inventory.read_hosts(path)
        self.assertEqual(len(hosts), 1)
        self.assertEqual(hosts[0].name, "R1")

    def test_a_second_mention_supplies_a_name_the_first_lacked(self):
        hosts = inventory.dedupe([Host("192.0.2.11"), Host("192.0.2.11", "R1")])
        self.assertEqual(hosts[0].name, "R1")


class AManagementAddressIsIPv4(unittest.TestCase):
    """BUG-345: an IPv6 address was read as a device, though the sweep and every message are IPv4.

    Bare it was a device and with a prefix it was nothing; beside the IPv4
    one on a dual-stack row it was a second address competing for the
    column. A row that gives only IPv6 is left out, and that is said.
    """

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_row_with_only_an_ipv6_address_is_left_out_and_said(self):
        path = self.write("ips.txt", "192.0.2.11 pe-1\n2001:db8::6 pe-6\n2001:db8::7/128 pe-7\n")
        with self.assertLogs("netstate.inventory", level="WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts], [("192.0.2.11", "pe-1")])
        self.assertIn("2 row(s)", "\n".join(logged.output))
        self.assertIn("IPv6", "\n".join(logged.output))

    def test_a_dual_stack_row_is_its_ipv4_address_with_no_second_address_to_choose_from(self):
        path = self.write("ips.csv", "name,ipv6,ipv4\npe-1,2001:db8::1,192.0.2.11\npe-2,2001:db8::2,192.0.2.12\n")
        with self.assertNoLogs("netstate.inventory", level="WARNING"):
            hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts], [("192.0.2.11", "pe-1"), ("192.0.2.12", "pe-2")])

    def test_a_row_of_ipv6_under_the_header_does_not_take_the_headers_place(self):
        # Both columns differ on every row: only the header says which is the gateway.
        path = self.write(
            "ips.csv",
            "gateway,address,name\n,2001:db8::6,pe-6\n192.0.2.1,192.0.2.11,pe-1\n192.0.2.5,192.0.2.12,pe-2\n",
        )
        with self.assertLogs("netstate.inventory", level="WARNING"):
            hosts = inventory.read_hosts(path)
        self.assertEqual([h.address for h in hosts], ["192.0.2.11", "192.0.2.12"])

    def test_a_file_of_ipv6_addresses_is_refused_as_holding_no_ipv4_ones(self):
        path = self.write("ips.txt", "2001:db8::6 pe-6\n")
        with self.assertRaises(InventoryError) as caught:
            inventory.read_hosts(path)
        self.assertIn("no IPv4 addresses", str(caught.exception))


class TheColumnsAreChosenPerTable(unittest.TestCase):
    """BUG-075: each row was read by position, its first address and first name taken.

    A network;mask;gateway;device sheet gave every row its network address,
    and dedupe folded the estate into one host without a word; a Site or
    Status column before Hostname named every device after the site.
    """

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_the_device_address_is_not_the_network_mask_or_gateway_beside_it(self):
        path = self.write("ipam.csv", (
            "network;mask;gateway;device\n"
            "240.15.1.0;255.255.255.0;240.15.1.1;240.15.1.11\n"
            "240.15.1.0;255.255.255.0;240.15.1.1;240.15.1.12\n"
            "240.15.2.0;255.255.255.0;240.15.2.1;240.15.2.11\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.address for host in hosts], ["240.15.1.11", "240.15.1.12", "240.15.2.11"])
        self.assertTrue(any("more than one address" in line for line in logged.output))

    def test_without_a_header_the_column_that_differs_on_every_row_is_the_device(self):
        path = self.write("ipam.csv", (
            "240.15.1.0;255.255.255.0;240.15.1.1;240.15.1.11\n"
            "240.15.1.0;255.255.255.0;240.15.1.1;240.15.1.12\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING"):
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.address for host in hosts], ["240.15.1.11", "240.15.1.12"])

    def test_a_one_row_sheet_takes_the_device_column_its_header_leaves(self):
        path = self.write("ipam.csv", "subnet;gateway;mgmt ip\n240.15.1.0;240.15.1.1;240.15.1.11\n")
        with self.assertLogs("netstate.inventory", "WARNING"):
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.address for host in hosts], ["240.15.1.11"])

    def test_the_hostname_column_names_the_device_not_the_site_before_it(self):
        path = self.write("inventory.csv", (
            "site;status;hostname;ip\n"
            "SiteA;active;pe-1;192.0.2.1\n"
            "SiteA;active;pe-2;192.0.2.2\n"
            "SiteA;active;;192.0.2.3\n"
        ))
        hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["pe-1", "pe-2", ""])

    def test_without_a_header_several_columns_of_words_name_nothing(self):
        # 0.5.1: a sheet with no header row takes names only from the one
        # column that holds words; with a site and a status beside the
        # names, every device is named by its address, and the log says why.
        path = self.write("inventory.csv", (
            "SiteA;active;pe-1;192.0.2.1\n"
            "SiteA;active;pe-2;192.0.2.2\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([host.name for host in hosts], ["", ""])
        self.assertTrue(any("this sheet has no header row, so no names are read from it" in line
                            for line in logged.output))

    def test_a_line_with_its_name_first_still_reads_in_a_text_list(self):
        # A hand-kept list is not a table; a row with one address and one
        # name is read as it always was, wherever they sit.
        path = self.write("ips.txt", "192.0.2.11 pe-1\nsw-1 192.0.2.12\n")
        hosts = inventory.read_hosts(path)
        self.assertEqual([(host.address, host.name) for host in hosts],
                         [("192.0.2.11", "pe-1"), ("192.0.2.12", "sw-1")])

    def test_two_names_folded_into_one_address_are_reported(self):
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.dedupe([Host("192.0.2.11", "pe-1"), Host("192.0.2.11", "pe-2")])
        self.assertEqual([(host.address, host.name) for host in hosts], [("192.0.2.11", "pe-1")])
        # 0.5.2: said with the address, neither name quoted (the second may be a password).
        self.assertTrue(any("192.0.2.11 is listed twice with different names; the first is kept" in line
                            for line in logged.output), logged.output)
        self.assertFalse(any("pe-2" in line for line in logged.output))


class EachRowGivesItsDeviceAddressOrIsLeftOutAloud(unittest.TestCase):
    """F-20, a regression of BUG-075: the table's column was trusted on rows it did not fit.

    A row whose chosen cell was empty took whatever address came first in
    it: the network address, or a netmask that collect would then have tried
    to log in to. A header-less list of ragged rows, one address in each but
    never in the same place, was refused as holding no address at all. A row
    with one device address is read wherever that address sits; a mask, a
    network or broadcast address, or a cell under a network, mask or gateway
    header is never a device; and a row with nothing else is left out, with
    its file and line said.
    """

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_headerless_list_of_ragged_rows_reads_the_one_address_in_each(self):
        # A hand-kept text list (0.5.1: a CSV or a sheet like it is refused,
        # as the release tests for init show).
        path = self.write("ips.txt", "R1;192.0.2.11\n192.0.2.12;R2\n;R3;192.0.2.13\n")
        hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts],
                         [("192.0.2.11", "R1"), ("192.0.2.12", "R2"), ("192.0.2.13", "R3")])

    def test_ragged_rows_mixing_devices_and_subnets_keep_both(self):
        path = self.write("mgmt.csv", "R1;240.15.1.5/24\n240.15.2.0/28\nR3;240.15.1.7/32\n")
        found = inventory.read_address_file(path)
        self.assertEqual([str(n) for n in found.networks], ["240.15.2.0/28"])
        # 0.5.1: a sheet with no header row gives no names.
        self.assertEqual([(h.address, h.name) for h in found.hosts], [("240.15.1.5", ""), ("240.15.1.7", "")])

    def test_a_sheet_whose_only_address_column_is_headed_network_is_still_read_and_said(self):
        # The header word decides between columns, not against the only one:
        # every row of this sheet was left out when it did. The masks and the
        # network address are still never read as a device.
        path = self.write("mgmt.csv", (
            "Name;Mgmt network IP;Mask\n"
            "R1;192.0.2.11;255.255.255.0\n"
            "R2;192.0.2.12;255.255.255.0\n"
            "LAN;192.0.2.0;255.255.255.0\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts], [("192.0.2.11", "R1"), ("192.0.2.12", "R2")])
        said = [line for line in logged.output if "'Mgmt network IP', a header that names" in line]
        self.assertEqual(len(said), 1, logged.output)
        self.assertIn(str(path), said[0])
        self.assertTrue(any("line 4" in line and "left out" in line for line in logged.output), logged.output)

    def test_a_netmask_is_never_the_device_address_and_the_row_is_named(self):
        path = self.write("ipam.csv", (
            "Hostname;IP;Mask;Gateway\n"
            "R1;192.0.2.11;255.255.255.0;192.0.2.1\n"
            "R2;;255.255.255.0;192.0.2.1\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts], [("192.0.2.11", "R1")])
        skipped = [line for line in logged.output if "left out" in line and "line 3" in line]
        self.assertEqual(len(skipped), 1, logged.output)
        # 0.5.1: the line, its addresses and the column titles, no other cell.
        self.assertIn("255.255.255.0", skipped[0])
        self.assertNotIn("R2", skipped[0].replace("Hostname", ""))
        self.assertIn(str(path), skipped[0])

    def test_an_empty_device_cell_does_not_fall_back_to_the_network_address(self):
        path = self.write("ipam.csv", (
            "Network;Mask;Gateway;Device IP;Hostname\n"
            "192.0.2.0;255.255.255.0;192.0.2.1;192.0.2.11;R1\n"
            "192.0.2.0;255.255.255.0;192.0.2.1;;R2\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts], [("192.0.2.11", "R1")])
        self.assertTrue(any("line 3" in line and "left out" in line for line in logged.output), logged.output)

    def test_one_device_address_outside_the_chosen_column_is_taken(self):
        path = self.write("ipam.csv", (
            "Hostname;IP;Backup IP\n"
            "R1;192.0.2.11;\n"
            "R2;192.0.2.12;198.51.100.12\n"
            "R3;;198.51.100.13\n"
        ))
        hosts = inventory.read_hosts(path)
        self.assertEqual([(h.address, h.name) for h in hosts],
                         [("192.0.2.11", "R1"), ("192.0.2.12", "R2"), ("198.51.100.13", "R3")])

    def test_a_mask_before_the_address_on_a_one_row_list_is_not_the_device(self):
        path = self.write("ipam.csv", "255.255.255.0;192.0.2.11;R1\n")
        # 0.5.1: no names from a sheet with no header row; the address holds.
        self.assertEqual([(h.address, h.name) for h in inventory.read_hosts(path)], [("192.0.2.11", "")])

    def test_a_network_or_broadcast_address_given_with_its_mask_is_not_a_device(self):
        path = self.write("ipam.csv", (
            "Hostname;IP;Mask\n"
            "pe-1;240.15.1.255;255.255.255.0\n"
            "pe-2;240.15.1.12;255.255.255.0\n"
            "pe-3;240.15.3.0;255.255.255.0\n"
        ))
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([h.address for h in hosts], ["240.15.1.12"])
        self.assertEqual(len([line for line in logged.output if ", line " in line]), 2, logged.output)
        broadcast = self.write("ipam.txt", "240.15.1.255/24 pe-1\n240.15.1.12/24 pe-2\n")
        with self.assertLogs("netstate.inventory", "WARNING"):
            self.assertEqual([h.address for h in inventory.read_hosts(broadcast)], ["240.15.1.12"])

    def test_a_network_element_ip_column_is_the_device_not_a_network(self):
        # "Network Element" is what a telecom sheet calls the device itself.
        path = self.write("ne.csv", "Network Element IP;Peer IP;Name\n192.0.2.11;240.9.0.1;R1\n192.0.2.12;240.9.0.2;R2\n")
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            hosts = inventory.read_hosts(path)
        self.assertEqual([h.address for h in hosts], ["192.0.2.11", "192.0.2.12"])
        self.assertTrue(any("Network Element IP" in line for line in logged.output))


class SubnetTests(unittest.TestCase):
    def test_a_normal_subnet_parses(self):
        self.assertEqual(
            inventory.parse_subnet("240.15.1.0/24"),
            ipaddress.ip_network("240.15.1.0/24"),
        )

    def test_a_host_bit_set_is_tolerated(self):
        # `240.15.1.33/24` is what someone types when they mean the subnet their
        # own address is in, and refusing it teaches nothing.
        self.assertEqual(
            inventory.parse_subnet("240.15.1.33/24"),
            ipaddress.ip_network("240.15.1.0/24"),
        )

    def test_no_subnet_is_too_large(self):
        # DiscoNet stopped at a /22. The Collector refuses no size: the caller
        # prints how many addresses will be asked, and asks them.
        network = inventory.parse_subnet("240.0.0.0/16")
        self.assertEqual(inventory.sweep_count(network), 65534)
        self.assertEqual(inventory.sweep_count(inventory.parse_subnet("240.0.0.0/8")), 2 ** 24 - 2)
        for removed in ("MAX_SWEEP_PREFIX", "MAX_SWEEP_SUBNETS", "MAX_SWEEP_ADDRESSES"):
            self.assertFalse(hasattr(inventory, removed), removed)

    def test_a_large_range_is_walked_without_being_listed(self):
        # A generator: a /8 gives its first addresses without holding sixteen million.
        walk = inventory.iter_sweep_addresses(inventory.parse_subnet("240.0.0.0/8"))
        self.assertEqual([next(walk), next(walk)], ["240.0.0.1", "240.0.0.2"])

    def test_the_count_agrees_with_the_list_at_every_size(self):
        for text in ("192.0.2.0/24", "192.0.2.0/30", "192.0.2.0/31", "192.0.2.9/32"):
            network = ipaddress.ip_network(text)
            self.assertEqual(inventory.sweep_count(network), len(inventory.sweep_addresses(network)), text)

    def test_an_ipv6_subnet_is_refused_and_said_to_be_ipv6(self):
        with self.assertRaises(InventoryError) as caught:
            inventory.parse_subnet("2001:db8::/64")
        self.assertIn("IPv6", str(caught.exception))
        self.assertIn("IPv4 management addresses only", str(caught.exception))

    def test_several_subnets_are_read_from_one_line_or_several(self):
        one_line = inventory.parse_subnets("240.15.1.0/24, 240.16.1.0/24 240.17.1.0/25")
        several = inventory.parse_subnets(["240.15.1.0/24", "240.16.1.0/24", "240.17.1.0/25"])
        self.assertEqual(one_line, several)
        self.assertEqual([str(n) for n in one_line],
                         ["240.15.1.0/24", "240.16.1.0/24", "240.17.1.0/25"])

    def test_subnets_come_back_in_address_order_with_duplicates_folded(self):
        # A /25 inside a /24 that is also named would be swept twice; it is
        # folded into the /24 instead.
        found = inventory.parse_subnets("240.16.1.0/24, 240.15.1.0/24, 240.16.1.128/25")
        self.assertEqual([str(n) for n in found], ["240.15.1.0/24", "240.16.1.0/24"])

    def test_any_number_of_subnets_of_any_total_is_accepted(self):
        # Four subnets and two thousand addresses were DiscoNet's ceilings.
        five = inventory.parse_subnets(
            "240.1.0.0/24, 240.2.0.0/24, 240.3.0.0/24, 240.4.0.0/24, 240.5.0.0/24"
        )
        self.assertEqual(len(five), 5)
        wide = inventory.parse_subnets("240.0.0.0/22, 240.0.4.0/22, 240.8.0.0/21")
        self.assertEqual(sum(inventory.sweep_count(n) for n in wide), 1022 + 1022 + 2046)

    def test_an_empty_answer_is_refused_with_an_example(self):
        with self.assertRaises(InventoryError) as caught:
            inventory.parse_subnets("  ,  ")
        self.assertIn("192.0.2.0/24", str(caught.exception))

    def test_nonsense_is_refused_with_an_example(self):
        with self.assertRaises(InventoryError) as caught:
            inventory.parse_subnet("the management range")
        self.assertIn("192.0.2.0/24", str(caught.exception))

    def test_network_and_broadcast_are_not_swept(self):
        addresses = inventory.sweep_addresses(ipaddress.ip_network("192.0.2.0/29"))
        self.assertEqual(len(addresses), 6)
        self.assertNotIn("192.0.2.0", addresses)
        self.assertNotIn("192.0.2.7", addresses)

    def test_a_slash_31_has_no_network_or_broadcast_to_skip(self):
        addresses = inventory.sweep_addresses(ipaddress.ip_network("192.0.2.0/31"))
        self.assertEqual(addresses, ["192.0.2.0", "192.0.2.1"])

    def test_addresses_sort_numerically_not_as_strings(self):
        hosts = inventory.sort_hosts(
            [Host("192.0.2.10"), Host("192.0.2.9"), Host("192.0.2.100")]
        )
        self.assertEqual(
            [host.address for host in hosts], ["192.0.2.9", "192.0.2.10", "192.0.2.100"]
        )


class BannerTests(unittest.TestCase):
    """An SSH banner is a hint. It is never allowed to become a fact."""

    def test_the_two_banners_that_do_say_something(self):
        self.assertEqual(inventory.os_hint("SSH-2.0-Cisco-1.25"), "iosxe")
        self.assertEqual(inventory.os_hint("SSH-2.0-Cisco-2.0"), "iosxr")

    def test_a_modern_xr_answers_like_a_linux_host_and_is_not_guessed_at(self):
        self.assertEqual(inventory.os_hint("SSH-2.0-OpenSSH_8.0"), "")
        self.assertEqual(inventory.os_hint(""), "")


class JumpSweepTests(unittest.TestCase):
    """The sweep run from the jump host, which is the normal case."""

    class FakeJump:
        name = "jumphost"

        def __init__(self, answers: dict[str, str]):
            self.answers = answers
            self.sent: list[str] = []

        def execute(self, command: str, timeout: int = 0) -> str:
            self.sent.append(command)
            return self.answers.get(command, "")

    def test_open_addresses_are_read_out_of_the_shell_output(self):
        jump = self.FakeJump({})
        jump.answers = {}

        def execute(command, timeout=0):
            jump.sent.append(command)
            return "OPEN 192.0.2.1\nbash: connect: Connection refused\nOPEN 192.0.2.3\n"

        jump.execute = execute
        found = inventory.sweep_via_jump("192.0.2.0/29", jump)
        self.assertEqual(
            [host.address for host in found], ["192.0.2.1", "192.0.2.3"]
        )

    def test_only_the_address_list_varies_in_what_is_sent(self):
        # The probe the Collector sends to a jump host's shell. Every address in
        # it is generated by `ipaddress` from a subnet that was typed, never
        # passed through from a file — the same discipline the ping probe keeps.
        jump = self.FakeJump({})
        inventory.sweep_via_jump("192.0.2.0/30", jump)
        self.assertEqual(len(jump.sent), 1)
        sent = jump.sent[0]
        self.assertTrue(sent.startswith("for a in 192.0.2.1 192.0.2.2;"))
        self.assertIn("/dev/tcp/$a/22", sent)

    def test_several_subnets_are_swept_in_turn_and_attributed_to_their_own(self):
        jump = self.FakeJump({})

        def execute(command, timeout=0):
            jump.sent.append(command)
            return "OPEN 192.0.2.1\n" if "192.0.2.1" in command else "OPEN 198.51.100.2\n"

        jump.execute = execute
        found = inventory.sweep_via_jump(["192.0.2.0/30", "198.51.100.0/30"], jump)
        self.assertEqual([host.address for host in found], ["192.0.2.1", "198.51.100.2"])
        self.assertEqual(len(jump.sent), 2)
        self.assertIn("sweep 192.0.2.0/30 via", found[0].source)
        self.assertIn("sweep 198.51.100.0/30 via", found[1].source)

    def test_a_batch_never_straddles_two_subnets(self):
        # An OPEN line is attributed to the subnet its batch swept, which only
        # holds if no batch mixes two of them.
        jump = self.FakeJump({})
        inventory.sweep_via_jump(["192.0.2.0/29", "198.51.100.0/29"], jump, batch=64)
        self.assertEqual(len(jump.sent), 2)
        self.assertNotIn("198.51.100.", jump.sent[0])

    def test_a_batch_that_fails_does_not_end_the_sweep(self):
        class Broken:
            name = "jumphost"

            def __init__(self):
                self.calls = 0

            def execute(self, command, timeout=0):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("session dropped")
                return "OPEN 192.0.2.65\n"

        found = inventory.sweep_via_jump("192.0.2.0/25", Broken(), batch=64)
        self.assertEqual([host.address for host in found], ["192.0.2.65"])


class AddressFileTests(unittest.TestCase):
    """One file may name devices, subnets to sweep, or both."""

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_a_subnet_line_is_a_range_to_sweep_and_a_bare_address_is_a_device(self):
        path = self.write("mgmt.txt", "# per-city management ranges\n240.15.1.0/28\n240.15.2.0/29 Zagreb\n240.15.9.5 core-1\n240.15.9.6/32\n")
        found = inventory.read_address_file(path)
        self.assertEqual([str(n) for n in found.networks], ["240.15.1.0/28", "240.15.2.0/29"])
        self.assertEqual([(h.address, h.name) for h in found.hosts], [("240.15.9.5", "core-1"), ("240.15.9.6", "")])
        self.assertEqual(found.sweep_total, 14 + 6)
        self.assertEqual(found.describe(), "2 address(es) and 2 subnet(s) holding 20 host addresses")

    def test_a_csv_with_a_city_column_reads_the_same_and_ignores_the_city(self):
        path = self.write("mgmt.csv", "subnet;city\n240.15.1.0/28;Zagreb\n240.15.2.0/28;Split\n")
        found = inventory.read_address_file(path)
        self.assertEqual([str(n) for n in found.networks], ["240.15.1.0/28", "240.15.2.0/28"])
        self.assertEqual(found.hosts, [])

    def test_seventy_small_subnets_are_accepted_because_the_total_is_what_matters(self):
        path = self.write("cities.txt", "".join(f"240.15.{n}.0/28\n" for n in range(1, 71)))
        found = inventory.read_address_file(path)
        self.assertEqual(len(found.networks), 70)
        self.assertEqual(found.sweep_total, 70 * 14)

    def test_a_file_of_many_subnets_or_of_a_wide_one_is_read_whole(self):
        path = self.write("many.txt", "".join(f"240.{n // 256}.{n % 256}.0/28\n" for n in range(150)))
        found = inventory.read_address_file(path)
        self.assertEqual((len(found.networks), found.sweep_total), (150, 2100))
        wide = inventory.read_address_file(self.write("wide.txt", "240.15.0.0/21\n"))
        self.assertEqual(wide.sweep_total, 2046)

    def test_a_slash_31_is_a_range_and_a_slash_32_is_an_address(self):
        path = self.write("mgmt.txt", "240.15.1.0/31\n240.15.1.9/32\n")
        found = inventory.read_address_file(path)
        self.assertEqual(([str(n) for n in found.networks], [h.address for h in found.hosts]), (["240.15.1.0/31"], ["240.15.1.9"]))

    def test_a_file_with_nothing_usable_says_both_forms(self):
        path = self.write("empty.txt", "# nothing here\nhostname-only\n")
        with self.assertRaises(inventory.InventoryError) as caught:
            inventory.read_address_file(path)
        self.assertIn("192.0.2.0/28", str(caught.exception))

    def test_a_device_row_with_its_subnet_in_a_column_is_a_device(self):
        # C-05: any CIDR cell made the whole row a range to sweep, so a sheet
        # giving each device's subnet beside its address lost every name.
        path = self.write(
            "inventory.csv",
            "Hostname,Mgmt IP,Mgmt subnet\npe1,240.20.0.11,240.20.0.0/24\npe2,240.20.0.12,240.20.0.0/24\np1,240.20.1.21,240.20.1.0/24\n",
        )
        found = inventory.read_address_file(path)
        self.assertEqual(found.networks, [])
        self.assertEqual([(h.address, h.name) for h in found.hosts], [("240.20.0.11", "pe1"), ("240.20.0.12", "pe2"), ("240.20.1.21", "p1")])

    def test_a_subnet_row_with_its_gateway_in_a_column_is_still_a_range(self):
        # The gateway is no device to log in to, which the header says.
        path = self.write("ranges.csv", "City;Subnet;Gateway\nZagreb;240.15.1.0/28;240.15.1.1\nSplit;240.15.2.0/28;240.15.2.1\n")
        found = inventory.read_address_file(path)
        self.assertEqual([str(n) for n in found.networks], ["240.15.1.0/28", "240.15.2.0/28"])
        self.assertEqual(found.hosts, [])

    def test_read_hosts_still_returns_addresses_only(self):
        path = self.write("mixed.txt", "240.15.1.0/28\n240.15.9.5\n")
        self.assertEqual([h.address for h in inventory.read_hosts(path)], ["240.15.9.5"])




class AnAddressWithItsMaskIsADevice(unittest.TestCase):
    """BUG-154: an IPAM export's `240.15.1.5/24` was read as the /24 to sweep.

    The device's name was dropped with it, and a sheet of such rows was
    refused outright for holding more than the sweep's total. Host bits set
    say the cell is one device in that subnet; only a CIDR with none set is
    a range.
    """

    def setUp(self) -> None:
        self.directory = Path(tempfile.mkdtemp())

    def write(self, name: str, text: str) -> Path:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_an_address_with_its_mask_is_the_device_and_keeps_its_name(self):
        path = self.write("ipam.csv", "Hostname;IP address\npe-1;240.15.1.5/24\npe-2;240.15.2.6/24\n")
        found = inventory.read_address_file(path)
        self.assertEqual(found.networks, [])
        self.assertEqual([(h.address, h.name) for h in found.hosts], [("240.15.1.5", "pe-1"), ("240.15.2.6", "pe-2")])

    def test_a_sheet_of_them_is_not_refused_as_too_much_to_sweep(self):
        path = self.write("ipam.txt", "".join(f"240.15.{n}.5/24 pe-{n}\n" for n in range(1, 21)))
        found = inventory.read_address_file(path)
        self.assertEqual((len(found.hosts), found.networks), (20, []))

    def test_a_subnet_with_no_host_bits_set_is_still_a_range(self):
        path = self.write("mgmt.txt", "240.15.1.0/28\n240.15.1.21/28\n240.15.1.1/31\n")
        found = inventory.read_address_file(path)
        self.assertEqual([str(n) for n in found.networks], ["240.15.1.0/28"])
        self.assertEqual([h.address for h in found.hosts], ["240.15.1.21", "240.15.1.1"])

    def test_read_hosts_reads_the_address_out_of_it_too(self):
        path = self.write("ipam.txt", "240.15.1.5/24 pe-1\n")
        self.assertEqual([(h.address, h.name) for h in inventory.read_hosts(path)], [("240.15.1.5", "pe-1")])

    def test_a_typed_subnet_with_a_host_bit_set_is_still_the_subnet(self):
        # Typed at the subnet question it is the subnet the engineer's own
        # address is in, as before; only a file mixes devices and ranges.
        self.assertEqual(inventory.parse_subnet("240.15.1.33/24"), ipaddress.ip_network("240.15.1.0/24"))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
