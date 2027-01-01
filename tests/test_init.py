"""`disconet-collector init`: a testbed built from a sweep, with nothing asked that a flag gave.

Every address is documentation space and every answer is a stand-in for the
socket: no test here opens a connection.
"""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

from netstate import builder, cli, inventory, logincheck
from netstate.builder import InitRefused, InitRequest, Terminal, run_init
from netstate.inventory import (
    NOT_PROBED,
    OPEN,
    REFUSED,
    TIMED_OUT,
    Host,
    JumpProber,
    survey,
)

XE_BANNER = "SSH-2.0-Cisco-1.25"


def answers(table: dict[tuple[str, int], tuple[str, str] | str]):
    """A stand-in for one TCP connect: what each (address, port) comes to; silence is a timeout."""
    asked: list[tuple[str, int]] = []

    def probe(address: str, port: int = 22, timeout: float = 0) -> tuple[str, str]:
        asked.append((address, port))
        found = table.get((address, port), TIMED_OUT)
        return found if isinstance(found, tuple) else (found, "")

    probe.asked = asked
    return probe


class FakeJump:
    """A jump host's shell: answers the check, and each probe batch from a table of states."""

    name = "jump-host"

    def __init__(self, states: dict[tuple[str, int], str] | None = None, ready: bool = True):
        self.states = states or {}
        self.ready = ready
        self.sent: list[str] = []
        self.disconnected = False

    def execute(self, command: str, timeout: int = 0) -> str:
        self.sent.append(command)
        if command == inventory.JUMP_CHECK_COMMAND:
            return inventory.JUMP_CHECK_ANSWER if self.ready else "bash: command not found"
        port = int(command.split("/dev/tcp/$a/")[1].split('"')[0])
        lines = []
        for address in command.split(" in ", 1)[1].split(";", 1)[0].split():
            state = self.states.get((address, port), TIMED_OUT)
            if state == OPEN:
                lines.append(f"OPEN {address}")
            elif state == REFUSED:
                lines.append(f"SHUT {address} 1")
            elif state == TIMED_OUT:
                lines.append(f"SHUT {address} 124")
        return "\n".join(lines) + "\n"

    def disconnect(self) -> None:
        self.disconnected = True


class InADirectory(unittest.TestCase):
    def setUp(self) -> None:
        own = tempfile.TemporaryDirectory()
        self.addCleanup(own.cleanup)
        self.directory = Path(own.name)
        self.output = self.directory / "testbed.yaml"
        self.said: list[str] = []

    def write(self, name: str, text: str) -> str:
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def terminal(self, **kwargs) -> Terminal:
        return Terminal(say=self.said.append, **kwargs)

    def request(self, **kwargs) -> InitRequest:
        return InitRequest(output=str(self.output), **kwargs)

    def devices(self) -> dict:
        return yaml.safe_load(self.output.read_text(encoding="utf-8"))["devices"]

    def printed(self) -> str:
        return "\n".join(self.said)


class EveryAddressIsAskedOnBothPorts(unittest.TestCase):
    def test_an_address_from_a_file_is_probed_like_a_swept_one(self):
        # DiscoNet wrote a listed address as ssh without asking it.
        probe = answers({("192.0.2.10", 22): (OPEN, XE_BANNER), ("192.0.2.11", 23): OPEN})
        with mock.patch.object(inventory, "probe_outcome", probe):
            found = survey(listed=[Host("192.0.2.10", "edge-1"), Host("192.0.2.11", "old-2")])
        self.assertIn(("192.0.2.10", 22), probe.asked)
        self.assertIn(("192.0.2.11", 22), probe.asked)
        self.assertIn(("192.0.2.11", 23), probe.asked)
        self.assertNotIn(("192.0.2.10", 23), probe.asked)   # ssh answered: telnet is not asked
        by_address = {host.address: host for host in found.hosts}
        self.assertEqual((by_address["192.0.2.10"].protocol, by_address["192.0.2.10"].port), ("", 22))
        self.assertEqual((by_address["192.0.2.11"].protocol, by_address["192.0.2.11"].port), ("telnet", 23))
        self.assertEqual(by_address["192.0.2.10"].os, "iosxe")   # from the banner
        self.assertEqual(by_address["192.0.2.10"].name, "edge-1")   # the list's name is kept
        self.assertEqual((found.probed, found.ssh, found.telnet), (2, 1, 1))

    def test_an_address_that_answers_both_is_an_ssh_device(self):
        probe = answers({("192.0.2.1", 22): OPEN, ("192.0.2.1", 23): OPEN})
        with mock.patch.object(inventory, "probe_outcome", probe):
            (host,) = survey(["192.0.2.0/30"]).hosts
        self.assertEqual((host.address, host.protocol, host.port), ("192.0.2.1", "", 22))
        self.assertEqual(host.source, "sweep 192.0.2.0/30")

    def test_refused_and_timed_out_are_told_apart(self):
        probe = answers({
            ("192.0.2.1", 22): REFUSED, ("192.0.2.1", 23): REFUSED,
            ("192.0.2.2", 22): REFUSED,                              # 23 times out: still a live host
            ("192.0.2.5", 22): OPEN,
        })
        with mock.patch.object(inventory, "probe_outcome", probe):
            found = survey(["192.0.2.0/29"])
        self.assertEqual(found.addresses(REFUSED), ["192.0.2.1", "192.0.2.2"])
        self.assertEqual(found.addresses(TIMED_OUT), ["192.0.2.3", "192.0.2.4", "192.0.2.6"])
        self.assertEqual((found.count(REFUSED), found.count(TIMED_OUT), found.answered), (2, 3, 1))

    def test_a_listed_address_that_is_silent_is_kept_and_marked(self):
        with mock.patch.object(inventory, "probe_outcome", answers({("192.0.2.9", 22): REFUSED})):
            found = survey(listed=[Host("192.0.2.9", "core-1", "iosxr")])
        (host,) = found.hosts
        self.assertEqual((host.name, host.os, host.reachable, host.port), ("core-1", "iosxr", False, 0))
        self.assertEqual(found.listed_silent, {"192.0.2.9": REFUSED})

    def test_a_swept_address_that_is_silent_is_not_a_device(self):
        with mock.patch.object(inventory, "probe_outcome", answers({})):
            found = survey(["192.0.2.0/30"])
        self.assertEqual((found.hosts, found.probed, found.count(TIMED_OUT)), ([], 2, 2))

    def test_a_device_listed_as_telnet_that_answers_ssh_is_written_as_ssh(self):
        # 0.5.1: SSH is asked first for every address. 0.5.0 asked a listed
        # telnet device TCP/23 first and wrote it as telnet with SSH answering.
        probe = answers({("192.0.2.7", 22): OPEN, ("192.0.2.7", 23): OPEN})
        with mock.patch.object(inventory, "probe_outcome", probe):
            found = survey(listed=[Host("192.0.2.7", protocol="telnet", listed_protocol="telnet")])
        (host,) = found.hosts
        self.assertEqual((host.protocol, host.port), ("", 22))
        self.assertEqual(probe.asked, [("192.0.2.7", 22)])
        self.assertIn("listed as telnet and answered on TCP/22; it is written as ssh", found.disagreements[0])

    def test_a_device_listed_as_telnet_with_no_ssh_is_written_as_telnet(self):
        probe = answers({("192.0.2.7", 23): OPEN})
        with mock.patch.object(inventory, "probe_outcome", probe):
            (host,) = survey(listed=[Host("192.0.2.7", protocol="telnet", listed_protocol="telnet")]).hosts
        self.assertEqual((host.protocol, host.port), ("telnet", 23))

    def test_a_list_that_names_the_wrong_protocol_loses_to_what_answered(self):
        probe = answers({("192.0.2.7", 22): OPEN, ("192.0.2.8", 23): OPEN})
        listed = [
            Host("192.0.2.7", protocol="telnet", listed_protocol="telnet"),
            Host("192.0.2.8", listed_protocol="ssh"),
        ]
        with mock.patch.object(inventory, "probe_outcome", probe):
            found = survey(listed=listed)
        self.assertEqual([(h.address, h.protocol, h.port) for h in found.hosts],
                         [("192.0.2.7", "", 22), ("192.0.2.8", "telnet", 23)])
        self.assertEqual(len(found.disagreements), 2)
        self.assertIn("192.0.2.7 is listed as telnet and answered on TCP/22", found.disagreements[0])

    def test_an_address_both_listed_and_in_a_swept_subnet_is_asked_once(self):
        probe = answers({("192.0.2.1", 22): OPEN})
        with mock.patch.object(inventory, "probe_outcome", probe):
            found = survey(["192.0.2.0/30"], [Host("192.0.2.1", "edge-1")])
        self.assertEqual(probe.asked.count(("192.0.2.1", 22)), 1)
        self.assertEqual((found.probed, inventory.survey_total(["192.0.2.0/30"], [Host("192.0.2.1")])), (2, 2))
        self.assertEqual(found.hosts[0].name, "edge-1")

    def test_the_jump_host_s_own_address_is_not_asked(self):
        probe = answers({("192.0.2.1", 22): OPEN, ("192.0.2.2", 22): OPEN})
        with mock.patch.object(inventory, "probe_outcome", probe):
            found = survey(["192.0.2.0/30"], exclude={"192.0.2.1"})
        self.assertEqual([host.address for host in found.hosts], ["192.0.2.2"])
        self.assertEqual(inventory.survey_total(["192.0.2.0/30"], exclude={"192.0.2.1"}), 1)

    def test_the_file_s_columns_are_name_os_and_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hosts.txt"
            path.write_text("192.0.2.10 edge-1 iosxr\n192.0.2.11,old-2,ios,telnet\n192.0.2.12 ssh\n", encoding="utf-8")
            hosts = inventory.read_address_file(path).hosts
        self.assertEqual(
            [(h.address, h.name, h.os, h.listed_protocol) for h in hosts],
            [("192.0.2.10", "edge-1", "iosxr", ""), ("192.0.2.11", "old-2", "ios", "telnet"),
             ("192.0.2.12", "", "", "ssh")],
        )


class NoEstateIsTooLarge(unittest.TestCase):
    """DiscoNet stopped at a /22, four subnets and two thousand addresses. Nothing stops here."""

    class EveryHundredth:
        """A prober that answers without a socket: one address in a hundred has ssh."""

        where = "this machine"

        def states(self, addresses, port):
            return {
                address: ((OPEN, "") if port == 22 and address.endswith(".100") else (TIMED_OUT, ""))
                for address in addresses
            }

    def test_a_slash_16_and_six_more_subnets_are_surveyed_whole(self):
        networks = ["240.20.0.0/16", *(f"240.30.{n}.0/24" for n in range(6))]
        seen: list[tuple[int, int]] = []
        found = survey(networks, prober=self.EveryHundredth(), progress=lambda done, total: seen.append((done, total)))
        total = 65534 + 6 * 254
        self.assertEqual(found.probed, total)
        self.assertEqual(inventory.survey_total(networks), total)
        self.assertEqual(found.ssh, 256 + 6)
        self.assertEqual(found.count(TIMED_OUT), total - 262)
        self.assertEqual(seen[-1], (total, total))
        # The count is whole; the names of the silent stop being kept, not counted.
        self.assertEqual(len(found.addresses(TIMED_OUT)), inventory.SILENT_KEPT)

    def test_init_says_how_many_it_will_probe_and_proceeds(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "big.yaml"
            said: list[str] = []
            with mock.patch.object(inventory, "LocalProber", lambda **kwargs: self.EveryHundredth()):
                result = run_init(
                    # More than a /16: made only when asked for (0.5.1).
                    InitRequest(subnets=["240.20.0.0/16", "240.40.0.0/20", "240.41.0.0/20", "240.42.0.0/20",
                                         "240.43.0.0/20"], output=str(output), large_sweep=True),
                    Terminal(say=said.append),
                )
            total = 65534 + 4 * 4094
            self.assertIn(f"Probing {total} address(es)", said[0])
            self.assertEqual(result.survey.probed, total)
            self.assertEqual(len(yaml.safe_load(output.read_text())["devices"]), 256 + 4 * 16)


class TheTestbedSaysWhatAnswered(InADirectory):
    def build(self, table, **kwargs):
        with mock.patch.object(inventory, "probe_outcome", answers(table)):
            return run_init(self.request(**kwargs), self.terminal())

    def test_a_telnet_only_device_is_written_as_telnet_on_23(self):
        self.build({("192.0.2.1", 22): (OPEN, XE_BANNER), ("192.0.2.2", 22): REFUSED, ("192.0.2.2", 23): OPEN},
                   subnets=["192.0.2.0/29"])
        devices = self.devices()
        self.assertEqual(devices["dev_192_0_2_1"]["connections"]["cli"],
                         {"protocol": "ssh", "ip": "192.0.2.1", "port": 22})
        self.assertEqual(devices["dev_192_0_2_2"]["connections"]["cli"],
                         {"protocol": "telnet", "ip": "192.0.2.2", "port": 23})
        self.assertEqual(devices["dev_192_0_2_1"]["os"], "iosxe")
        self.assertIn("1 device(s) are written as telnet", self.printed())

    def test_a_file_address_is_written_from_the_probe_not_assumed_ssh(self):
        hosts = self.write("hosts.txt", "192.0.2.21 old-sw\n192.0.2.22 new-sw\n")
        self.build({("192.0.2.21", 23): OPEN, ("192.0.2.22", 22): OPEN}, addresses_file=hosts)
        devices = self.devices()
        self.assertEqual(devices["old-sw"]["connections"]["cli"]["protocol"], "telnet")
        self.assertEqual(devices["new-sw"]["connections"]["cli"], {"protocol": "ssh", "ip": "192.0.2.22", "port": 22})

    def test_the_os_is_the_banner_s_or_a_default_marked_as_a_guess(self):
        self.build({("192.0.2.1", 22): (OPEN, XE_BANNER), ("192.0.2.2", 22): (OPEN, "SSH-2.0-OpenSSH_9.6")},
                   subnets=["192.0.2.0/30"], default_os="iosxr")
        text = self.output.read_text()
        self.assertEqual(self.devices()["dev_192_0_2_2"]["os"], "iosxr")
        self.assertIn("os: iosxr   # guessed — `disconet-collector finalize` corrects it", text)
        self.assertIn("os: iosxe\n", text)

    def test_what_did_not_answer_is_reported_refused_apart_from_timed_out(self):
        hosts = self.write("hosts.txt", "192.0.2.21\n192.0.2.22\n192.0.2.23\n")
        result = self.build({("192.0.2.21", 22): OPEN, ("192.0.2.22", 22): REFUSED}, addresses_file=hosts)
        printed = self.printed()
        self.assertIn("Refused:   1 (a host is there", printed)
        self.assertIn("192.0.2.22", printed.split("Refused:")[1].split("Timed out:")[0])
        self.assertIn("Timed out: 1 (no answer at all", printed)
        self.assertIn("192.0.2.22: refused", printed)
        self.assertIn("192.0.2.23: timed out", printed)
        # Listed, so written all the same, and saying so in the block.
        self.assertEqual(len(self.devices()), 3)
        self.assertIn("listed; did not answer on TCP/22 or TCP/23 from this machine", self.output.read_text())
        self.assertFalse(result.complete)

    def test_nothing_answering_writes_nothing(self):
        with self.assertRaises(InitRefused) as caught:
            self.build({}, subnets=["192.0.2.0/29"])
        self.assertIn("nothing answered on TCP/22 or TCP/23", str(caught.exception))
        self.assertFalse(self.output.exists())

    def test_no_credential_and_no_other_command_s_name_is_in_the_file(self):
        self.build({("192.0.2.1", 22): OPEN}, subnets=["192.0.2.0/30"])
        text = self.output.read_text()
        self.assertIn('username: "%ENV{DISCONET_USERNAME}"', text)
        self.assertNotIn("disconet setup", text)
        self.assertNotIn("`disconet ", text)
        self.assertNotIn("DiscoNet", text)
        self.assertIn("Written by `disconet-collector init`", text)

    def test_an_existing_file_is_refused_without_force_and_kept_as_bak_with_it(self):
        self.output.write_text("# written by hand\n", encoding="utf-8")
        with self.assertRaises(InitRefused) as caught:
            self.build({("192.0.2.1", 22): OPEN}, subnets=["192.0.2.0/30"])
        self.assertIn("--force", str(caught.exception))
        self.assertEqual(self.output.read_text(), "# written by hand\n")
        result = self.build({("192.0.2.1", 22): OPEN}, subnets=["192.0.2.0/30"], replace=True)
        self.assertEqual(result.backup.read_text(), "# written by hand\n")
        self.assertIn("dev_192_0_2_1", self.devices())

    def test_an_ipv6_subnet_is_refused_as_ipv6(self):
        with self.assertRaises(InitRefused) as caught:
            self.build({}, subnets=["2001:db8::/64"])
        self.assertIn("IPv6", str(caught.exception))
        self.assertIn("IPv4 management addresses only", str(caught.exception))

    def test_an_ipv6_row_in_a_file_is_left_out_and_said(self):
        hosts = self.write("hosts.txt", "192.0.2.21 a-1\n2001:db8::21 b-1\n")
        with self.assertLogs("netstate.inventory", "WARNING") as logged:
            self.build({("192.0.2.21", 22): OPEN}, addresses_file=hosts)
        self.assertTrue(any("only an IPv6 address" in line and "IPv4 only" in line for line in logged.output))
        self.assertEqual(list(self.devices()), ["a-1"])


class TheSweepRunsFromTheJumpHostOrSaysItCannot(InADirectory):
    def build(self, jump, **kwargs):
        refuse = mock.Mock(side_effect=AssertionError("probed from this machine"))
        with mock.patch.dict(os.environ, {"DISCONET_JUMP_PASSWORD": "x"}), \
                mock.patch.object(inventory, "probe_outcome", refuse), \
                mock.patch.object(logincheck, "connect_jump_host", jump):
            return run_init(self.request(jump_address="192.0.2.250", jump_user="ops", **kwargs), self.terminal())

    def test_the_probe_is_sent_from_the_jump_host_and_both_ports_are_read(self):
        jump = FakeJump({("192.0.2.1", 22): OPEN, ("192.0.2.2", 22): REFUSED, ("192.0.2.2", 23): OPEN,
                         ("192.0.2.3", 22): REFUSED, ("192.0.2.3", 23): REFUSED})
        result = self.build(lambda *args, **kwargs: jump, subnets=["192.0.2.0/29"])
        devices = self.devices()
        self.assertEqual(devices["dev_192_0_2_1"]["connections"]["cli"],
                         {"protocol": "ssh", "ip": "192.0.2.1", "port": 22, "proxy": "jump-host"})
        self.assertEqual(devices["dev_192_0_2_2"]["connections"]["cli"]["protocol"], "telnet")
        self.assertEqual(result.survey.addresses(REFUSED), ["192.0.2.3"])
        self.assertEqual(result.survey.count(TIMED_OUT), 3)
        self.assertTrue(jump.disconnected)
        self.assertEqual(jump.sent[0], inventory.JUMP_CHECK_COMMAND)
        self.assertIn("from the jump host 192.0.2.250", self.said[0])
        # The account's name was given, so it is written; its password never is.
        self.assertEqual(devices["jump-host"]["credentials"]["default"],
                         {"username": "ops", "password": "%ENV{DISCONET_JUMP_PASSWORD}"})

    def test_a_jump_host_that_will_not_log_in_stops_the_command(self):
        # DiscoNet swept from this machine instead, and said so in a note.
        def refuse(*args, **kwargs):
            raise ConnectionError("failed to connect to jump-host")

        with self.assertRaises(InitRefused) as caught:
            self.build(refuse, subnets=["192.0.2.0/29"])
        message = str(caught.exception)
        self.assertIn("the sweep from the jump host is unavailable: could not log in to 192.0.2.250", message)
        self.assertIn("Nothing was probed and no testbed was written", message)
        self.assertIn("--sweep-from local", message)
        self.assertFalse(self.output.exists())

    def test_a_jump_host_without_bash_stops_the_command(self):
        jump = FakeJump(ready=False)
        with self.assertRaises(InitRefused) as caught:
            self.build(lambda *args, **kwargs: jump, subnets=["192.0.2.0/29"])
        self.assertIn("unavailable", str(caught.exception))
        self.assertIn("no bash, or no `timeout` command", str(caught.exception))
        self.assertEqual(jump.sent, [inventory.JUMP_CHECK_COMMAND])   # no probe was sent
        self.assertTrue(jump.disconnected)
        self.assertFalse(self.output.exists())

    def test_local_is_used_only_when_asked_for_and_said(self):
        connect = mock.Mock(side_effect=AssertionError("logged in to the jump host"))
        with mock.patch.object(inventory, "probe_outcome", answers({("192.0.2.1", 22): OPEN})), \
                mock.patch.object(logincheck, "connect_jump_host", connect):
            run_init(self.request(subnets=["192.0.2.0/30"], jump_address="192.0.2.250",
                                  sweep_from=builder.SWEEP_FROM_LOCAL), self.terminal())
        self.assertIn("Probing from this machine, as asked (--sweep-from local)", self.printed())
        self.assertEqual(self.devices()["dev_192_0_2_1"]["connections"]["cli"]["proxy"], "jump-host")

    def test_without_a_terminal_a_missing_jump_password_is_named(self):
        with mock.patch.dict(os.environ), \
                mock.patch.object(logincheck, "connect_jump_host", mock.Mock(side_effect=AssertionError)):
            os.environ.pop("DISCONET_JUMP_PASSWORD", None)
            with self.assertRaises(InitRefused) as caught:
                run_init(self.request(subnets=["192.0.2.0/30"], jump_address="192.0.2.250", jump_user="ops"),
                         self.terminal())
        self.assertIn("DISCONET_JUMP_PASSWORD", str(caught.exception))

    def test_a_batch_the_shell_did_not_answer_is_not_probed_not_silent(self):
        class Dropping(FakeJump):
            def execute(self, command, timeout=0):
                if "192.0.2.65 " in command and "/dev/tcp/$a/22" in command:
                    raise RuntimeError("session dropped")
                return super().execute(command, timeout)

        jump = Dropping({("192.0.2.1", 22): OPEN})
        with self.assertLogs("netstate.inventory", "WARNING"):
            found = survey(["192.0.2.0/25"], prober=JumpProber(jump))
        self.assertEqual(found.count(NOT_PROBED), 62)
        self.assertEqual(found.count(TIMED_OUT), 63)
        self.assertEqual(found.ssh, 1)

    def test_only_checked_addresses_reach_the_shell(self):
        with self.assertRaises(inventory.InventoryError):
            inventory._jump_states(FakeJump(), ["192.0.2.1; rm -rf /"], 22, 1)
        jump = FakeJump()
        inventory._jump_states(jump, ["192.0.2.1", "192.0.2.2"], 22, 1.5)
        self.assertTrue(jump.sent[0].startswith("for a in 192.0.2.1 192.0.2.2; do (timeout 2 bash -c"))


class OnlyNoRouteIsCalledNoRoute(InADirectory):
    """A failed connect is "unreachable" for two error numbers and no other."""

    def outcome(self, error: OSError):
        from netstate import probe

        with mock.patch.object(probe.socket, "create_connection", side_effect=error):
            return probe.probe_outcome("192.0.2.1", 22, 0.1)

    def test_the_error_numbers(self):
        import errno

        from netstate import probe

        self.assertEqual(self.outcome(OSError(errno.ENETUNREACH, "Network is unreachable")), (probe.UNREACHABLE, ""))
        self.assertEqual(self.outcome(OSError(errno.EHOSTUNREACH, "No route to host")), (probe.UNREACHABLE, ""))
        self.assertEqual(self.outcome(ConnectionRefusedError(errno.ECONNREFUSED, "refused")), (probe.REFUSED, ""))
        self.assertEqual(self.outcome(TimeoutError()), (probe.TIMED_OUT, ""))
        self.assertEqual(self.outcome(OSError(errno.EACCES, "Permission denied")), (probe.ERROR, "Permission denied"))
        with self.assertRaises(probe.ProbeError) as caught:
            self.outcome(OSError(errno.EMFILE, "Too many open files"))
        self.assertIn("Too many open files", str(caught.exception))
        self.assertIn("--sweep-workers", str(caught.exception))

    def test_running_out_of_sockets_stops_init_with_its_own_message_and_no_file(self):
        from netstate import probe

        def exhausted(address, port=22, timeout=0):
            raise probe.ProbeError("this machine ran out of file descriptors while probing "
                                   "(Too many open files); run it again with fewer --sweep-workers")

        with mock.patch.object(inventory, "probe_outcome", exhausted), self.assertRaises(InitRefused) as caught:
            run_init(self.request(subnets=["192.0.2.0/30"]), self.terminal())
        self.assertIn("the sweep stopped and no testbed was written", str(caught.exception))
        self.assertIn("fewer --sweep-workers", str(caught.exception))
        self.assertFalse(self.output.exists())

    def test_a_probe_that_failed_here_is_reported_as_that_and_not_as_no_route(self):
        table = {("192.0.2.1", 22): OPEN, ("192.0.2.2", 22): (inventory.ERROR, "Permission denied"),
                 ("192.0.2.2", 23): (inventory.ERROR, "Permission denied")}
        with mock.patch.object(inventory, "probe_outcome", answers(table)):
            result = run_init(self.request(subnets=["192.0.2.0/30"]), self.terminal())
        printed = self.printed()
        self.assertIn("Failed:    1 (the probe itself failed on this machine", printed)
        self.assertIn("192.0.2.2: Permission denied", printed)
        self.assertNotIn("No route", printed)
        self.assertFalse(result.complete)


class TheJumpHostIsNeverADevice(InADirectory):
    def build(self, jump_address: str, resolves_to, **kwargs):
        table = {("192.0.2.1", 22): OPEN, ("192.0.2.2", 22): OPEN}
        looked_up: list[str] = []

        def resolve(name):
            looked_up.append(name)
            return list(resolves_to)

        with mock.patch.object(inventory, "probe_outcome", answers(table)) as probe, \
                mock.patch.object(builder, "resolve_ipv4", resolve):
            result = run_init(
                self.request(subnets=["192.0.2.0/30"], jump_address=jump_address,
                             sweep_from=builder.SWEEP_FROM_LOCAL, **kwargs),
                self.terminal(),
            )
        return result, probe.asked, looked_up

    def test_a_jump_host_given_by_name_is_resolved_once_and_left_out(self):
        # By name it was swept, answered on 22 like any device, and was
        # written as a device reached through itself.
        _result, asked, looked_up = self.build("jump.example.net", ["192.0.2.1"])
        self.assertEqual(looked_up, ["jump.example.net"])
        self.assertNotIn(("192.0.2.1", 22), asked)
        devices = self.devices()
        self.assertEqual(sorted(devices), ["dev_192_0_2_2", "jump-host"])
        self.assertEqual(devices["jump-host"]["connections"]["cli"]["ip"], "jump.example.net")
        self.assertIn("Not probed and not written as a device: 192.0.2.1, the jump host itself", self.printed())
        self.assertIn("Probing 1 address(es)", self.printed())

    def test_a_listed_address_that_is_the_jump_host_is_left_out_too(self):
        hosts = self.write("hosts.txt", "192.0.2.1 jumpbox\n192.0.2.2 edge-2\n")
        table = {("192.0.2.1", 22): OPEN, ("192.0.2.2", 22): OPEN}
        with mock.patch.object(inventory, "probe_outcome", answers(table)):
            run_init(self.request(addresses_file=hosts, jump_address="192.0.2.1",
                                  sweep_from=builder.SWEEP_FROM_LOCAL), self.terminal())
        self.assertEqual(sorted(self.devices()), ["edge-2", "jump-host"])

    def test_a_name_that_does_not_resolve_is_said(self):
        _result, asked, _looked_up = self.build("jump.example.net", [])
        self.assertIn("the jump host's name jump.example.net does not resolve from this machine", self.printed())
        self.assertIn("cannot be left out of the sweep", self.printed())
        self.assertIn(("192.0.2.1", 22), asked)

    def test_with_check_no_login_is_sent_to_the_jump_host_as_a_device(self):
        import sys
        import types

        from netstate import collector as engine

        connects: list[str] = []

        def loader(path):
            names = list(yaml.safe_load(Path(path).read_text())["devices"])

            def device(name):
                return SimpleNamespace(
                    name=name, connections={"cli": {"ip": name}}, custom={},
                    connect=lambda **kwargs: connects.append(name), disconnect=lambda: None,
                )
            return SimpleNamespace(devices={name: device(name) for name in names})

        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = loader
        environment = {"DISCONET_USERNAME": "ops", "DISCONET_PASSWORD": "x", "DISCONET_ENABLE_PASSWORD": "x",
                       "DISCONET_JUMP_USERNAME": "j", "DISCONET_JUMP_PASSWORD": "x"}
        with mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}), \
                mock.patch.dict(os.environ, environment), \
                mock.patch.object(engine, "login_dialog", new=lambda prompts: None):
            self.build("jump.example.net", ["192.0.2.1"], check=True)
        self.assertEqual(connects, ["dev_192_0_2_2"])


class TheLoginsAreAskedForBeforeTheSweep(InADirectory):
    def build(self, table, environment, interactive=True, **kwargs):
        order: list[str] = []
        probe = answers(table)

        def probing(address, port=22, timeout=0):
            order.append("probe")
            return probe(address, port, timeout)

        def ask(prompt):
            order.append(f"ask {prompt.split()[0].rstrip(':')}")
            return "typed"

        check = mock.Mock(side_effect=AssertionError("a login was tried"))
        with mock.patch.dict(os.environ, environment), \
                mock.patch.object(inventory, "probe_outcome", probing), \
                mock.patch.object(logincheck, "check_logins", check):
            for name in ("DISCONET_USERNAME", "DISCONET_PASSWORD", "DISCONET_ENABLE_PASSWORD"):
                if name not in environment:
                    os.environ.pop(name, None)
            result = run_init(self.request(check=True, **kwargs),
                              self.terminal(interactive=interactive, ask=ask, ask_secret=ask))
        return result, order

    def test_the_prompts_come_before_the_first_probe(self):
        hosts = self.write("hosts.txt", "192.0.2.9\n")
        _result, order = self.build({}, {"DISCONET_USERNAME": "ops"}, addresses_file=hosts)
        self.assertEqual(order[:2], ["ask DISCONET_PASSWORD", "ask DISCONET_ENABLE_PASSWORD"])
        self.assertTrue(all(step == "probe" for step in order[2:]))

    def test_with_no_device_to_try_nothing_more_is_asked_and_that_is_said(self):
        hosts = self.write("hosts.txt", "192.0.2.9\n")
        environment = {"DISCONET_USERNAME": "ops", "DISCONET_PASSWORD": "x", "DISCONET_ENABLE_PASSWORD": "x"}
        result, order = self.build({}, environment, addresses_file=hosts)
        self.assertFalse(any(step.startswith("ask") for step in order))
        self.assertIn("Login check not run: no device answered the probe", self.printed())
        self.assertEqual(result.logins.not_run, "no device answered the probe")
        self.assertTrue(self.output.is_file())

    def test_without_a_terminal_the_missing_logins_are_named_before_the_sweep_and_the_testbed_is_still_built(self):
        _result, order = self.build({("192.0.2.1", 22): OPEN}, {}, interactive=False, subnets=["192.0.2.0/30"])
        self.assertFalse(any(step.startswith("ask") for step in order))
        said = self.printed()
        self.assertLess(said.index("The login check (--check) will not run"), said.index("Answered:"))
        self.assertIn("DISCONET_USERNAME, DISCONET_PASSWORD, DISCONET_ENABLE_PASSWORD are not set", said)
        self.assertTrue(self.output.is_file())


class ManySubnetsAreFoldedInOnePass(unittest.TestCase):
    def test_three_thousand_subnets_are_parsed_at_once(self):
        import time

        named = [f"240.{a}.{b}.0/28" for a in range(12) for b in range(250)]
        started = time.monotonic()
        found = inventory.parse_subnets(named)
        self.assertEqual(len(found), 3000)
        # Comparing every pair took about twenty seconds; one pass takes a
        # few hundredths. The bound is loose so a slow machine still passes.
        self.assertLess(time.monotonic() - started, 3.0)

    def test_what_is_inside_another_is_still_folded_whatever_the_order(self):
        found = inventory.parse_subnets(
            "192.0.2.128/25 198.51.100.0/24 192.0.2.0/24 198.51.100.64/26 192.0.2.0/24 203.0.113.8/30 203.0.113.0/28"
        )
        self.assertEqual([str(n) for n in found], ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/28"])
        self.assertEqual(inventory.parse_subnets(found), found)   # networks pass through as they are

    def test_init_does_not_parse_the_subnets_again_and_again(self):
        calls: list[int] = []
        real = inventory.parse_subnet

        def counting(text):
            calls.append(1)
            return real(text)

        with tempfile.TemporaryDirectory() as directory, \
                mock.patch.object(inventory, "parse_subnet", counting), \
                mock.patch.object(inventory, "probe_outcome", answers({("192.0.2.1", 22): OPEN})):
            listed = Path(directory) / "ranges.txt"
            listed.write_text("192.0.2.0/30\n198.51.100.0/30\n", encoding="utf-8")
            run_init(InitRequest(addresses_file=str(listed), output=str(Path(directory) / "t.yaml")),
                     Terminal(say=lambda text: None))
        self.assertEqual(len(calls), 2)   # each subnet's text, once


class TheCommandLineAsksOnlyForWhatIsMissing(InADirectory):
    def run_cli(self, argv, tty=False, typed=(), table=None):
        typed = list(typed)
        asked: list[str] = []

        def answer(prompt=""):
            asked.append(prompt)
            if not typed:
                raise AssertionError(f"asked more than was scripted: {prompt}")
            return typed.pop(0)

        out = io.StringIO()
        with mock.patch.object(inventory, "probe_outcome", answers(table or {("192.0.2.1", 22): OPEN})), \
                mock.patch.object(cli.sys, "stdin", SimpleNamespace(isatty=lambda: tty)), \
                mock.patch("builtins.input", answer), \
                mock.patch("getpass.getpass", mock.Mock(side_effect=AssertionError("asked for a password"))), \
                contextlib.redirect_stdout(out):
            status = cli.main(argv)
        return status, out.getvalue(), asked

    def test_with_every_input_a_flag_nothing_is_asked_even_at_a_terminal(self):
        hosts = self.write("hosts.txt", "192.0.2.1 edge-1\n")
        status, printed, asked = self.run_cli(
            ["init", "--subnet", "192.0.2.0/30", "--addresses", hosts, "--output", str(self.output)], tty=True,
        )
        self.assertEqual((status, asked), (0, []))
        self.assertIn("edge-1", self.devices())
        self.assertIn("Probing 2 address(es)", printed)
        self.assertIn(f"Next: disconet-collector collect --testbed {self.output}", printed)
        # collect asks for the logins and corrects the testbed by itself (0.5), and the last line is the command.
        self.assertIn("are asked for at the terminal when collect starts", printed)
        self.assertEqual(printed.rstrip().splitlines()[-1].strip(),
                         f"Next: disconet-collector collect --testbed {self.output}")
        self.assertIn("The logins (DISCONET_USERNAME, DISCONET_PASSWORD, DISCONET_ENABLE_PASSWORD)", printed)

    def test_one_flag_is_enough_and_the_output_has_a_default(self):
        with contextlib.chdir(self.directory):
            status, _printed, asked = self.run_cli(["init", "--subnet", "192.0.2.0/30"], tty=True)
        self.assertEqual((status, asked), (0, []))
        self.assertTrue((self.directory / "testbed.yaml").is_file())

    def test_without_a_terminal_the_missing_flag_is_named_in_one_line(self):
        status, printed, asked = self.run_cli(["init", "--output", str(self.output)])
        self.assertEqual((status, asked), (2, []))
        self.assertEqual(
            printed.strip(),
            "Refused: give --subnet CIDR (repeatable) or --addresses FILE; there is no terminal to ask at.",
        )
        self.assertFalse(self.output.exists())

    def test_at_a_terminal_only_the_range_is_asked_and_enter_takes_every_default(self):
        status, _printed, asked = self.run_cli(
            ["init", "--output", str(self.output)], tty=True, typed=["192.0.2.0/30", ""],
        )
        self.assertEqual(status, 0)
        self.assertEqual(len(asked), 2)
        self.assertIn("subnet(s) to sweep, or a file of addresses", asked[0])
        self.assertTrue(asked[1].endswith("(y/N) "))
        self.assertIn("dev_192_0_2_1", self.devices())

    def test_the_answer_may_be_a_file(self):
        hosts = self.write("hosts.txt", "192.0.2.1 edge-1\n")
        status, _printed, _asked = self.run_cli(["init", "--output", str(self.output)], tty=True, typed=[hosts, "n"])
        self.assertEqual(status, 0)
        self.assertIn("edge-1", self.devices())

    def test_the_other_settings_are_behind_one_explicit_yes(self):
        other = self.directory / "other.yaml"
        status, _printed, asked = self.run_cli(
            ["init"], tty=True, typed=["192.0.2.0/30", "y", str(other), "", "n"],
        )
        self.assertEqual(status, 0)
        self.assertEqual(len(asked), 5)   # range, the yes, output, jump host (none), login check (no)
        self.assertTrue(other.is_file())

    def test_an_existing_output_is_a_refusal_without_a_terminal_and_a_question_with_one(self):
        self.output.write_text("# by hand\n", encoding="utf-8")
        argv = ["init", "--subnet", "192.0.2.0/30", "--output", str(self.output)]
        status, printed, asked = self.run_cli(argv)
        self.assertEqual((status, asked), (2, []))
        self.assertIn("is already there. Pass --force", printed)
        # With the inputs given as flags a terminal changes nothing: the
        # same one-line refusal, and no question.
        status, printed, asked = self.run_cli(argv, tty=True)
        self.assertEqual((status, asked), (2, []))
        self.assertIn("is already there. Pass --force", printed)
        self.assertEqual(self.output.read_text(), "# by hand\n")
        status, _printed, asked = self.run_cli([*argv, "--force"], tty=True)
        self.assertEqual((status, asked), (0, []))
        self.assertEqual(Path(f"{self.output}.bak").read_text(), "# by hand\n")

    def test_the_replace_question_is_asked_only_where_questions_already_are(self):
        self.output.write_text("# by hand\n", encoding="utf-8")
        with contextlib.chdir(self.directory):
            status, _printed, asked = self.run_cli(["init"], tty=True, typed=["192.0.2.0/30", "", ""])
            self.assertEqual(status, 2)   # Enter is no
            self.assertIn("is already there. Replace it", asked[-1])
            self.assertEqual(self.output.read_text(), "# by hand\n")
            status, _printed, _asked = self.run_cli(["init"], tty=True, typed=["192.0.2.0/30", "", "y"])
        self.assertEqual(status, 0)
        self.assertEqual(Path(f"{self.output}.bak").read_text(), "# by hand\n")

    def test_a_second_force_keeps_the_operator_s_file_and_names_the_backup_it_wrote(self):
        self.output.write_text("# by hand\n", encoding="utf-8")
        argv = ["init", "--subnet", "192.0.2.0/30", "--output", str(self.output), "--force"]
        _status, printed, _asked = self.run_cli(argv)
        self.assertIn(f"is kept as {self.output}.bak)", printed)
        first = self.output.read_text()
        _status, printed, _asked = self.run_cli(argv, table={("192.0.2.2", 22): OPEN})
        self.assertEqual(Path(f"{self.output}.bak").read_text(), "# by hand\n")
        self.assertEqual(Path(f"{self.output}.bak.1").read_text(), first)
        self.assertIn(f"is kept as {self.output}.bak.1)", printed)

    def test_a_line_that_names_no_device_is_said_with_its_number_and_the_exit_is_not_zero(self):
        hosts = self.write(
            "hosts.txt",
            "192.0.2.1 edge-1\n"        # 1
            "core-9\n"                  # 2: a hostname alone
            "192.0.2.300 bad-octet\n"   # 3
            "# a comment\n"             # 4
            "192.0.2.0/33\n"            # 5
            "2001:db8::7 v6\n",         # 6
        )
        status, printed, _asked = self.run_cli(["init", "--addresses", hosts, "--output", str(self.output)])
        self.assertEqual(status, 1)
        self.assertIn("Not read: 4 line(s)", printed)
        # 0.5.2: only the address-like cells are quoted; any other word is counted.
        self.assertIn(f"{hosts}, line 2: 1 cell not shown", printed)
        self.assertIn("a hostname is not resolved", printed)
        self.assertIn(f"{hosts}, line 3: '192.0.2.300' and 1 other cell not shown — not an IPv4 address "
                      "(an octet above 255)", printed)
        self.assertIn(f"{hosts}, line 5: '192.0.2.0/33'", printed)
        self.assertIn("the prefix length or an octet is out of range", printed)
        self.assertIn(f"{hosts}, line 6: '2001:db8::7' and 1 other cell not shown — an IPv6 address", printed)
        for cells in ("core-9", "bad-octet", "2001:db8::7 v6"):
            self.assertNotIn(cells, printed)
        self.assertEqual(list(self.devices()), ["edge-1"])

    def test_a_sheet_s_header_and_title_are_not_unread_lines_but_a_row_below_them_is(self):
        sheet = self.write("hosts.csv", "Management list\nHostname,Mgmt IP\nedge-1,192.0.2.1\ncore-9,tbd\n")
        found = inventory.read_address_file(sheet)
        self.assertEqual([(line, text) for _where, line, text, _why in found.unread], [(4, "2 cells not shown")])

    def test_a_timeout_or_worker_count_that_cannot_be_is_an_argument_error(self):
        for bad in (["--probe-timeout", "0"], ["--probe-timeout", "-1"], ["--probe-timeout", "soon"],
                    ["--sweep-workers", "0"], ["--sweep-workers", "-4"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as stopped:
                cli.main(["init", "--subnet", "192.0.2.0/30", "--output", str(self.output), *bad])
            self.assertEqual(stopped.exception.code, 2, bad)
            self.assertIn(bad[0], err.getvalue())
            self.assertNotIn("Traceback", err.getvalue())
        self.assertFalse(self.output.exists())

    def test_a_silent_listed_address_makes_the_exit_status_one(self):
        hosts = self.write("hosts.txt", "192.0.2.1\n192.0.2.9\n")
        status, printed, _asked = self.run_cli(["init", "--addresses", hosts, "--output", str(self.output)])
        self.assertEqual(status, 1)
        self.assertIn("192.0.2.9: timed out", printed)

    def test_the_help_names_only_this_command_line(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit):
            cli.main(["init", "--help"])
        self.assertNotIn("disconet setup", out.getvalue())
        for flag in ("--subnet", "--addresses", "--output", "--jump-host", "--jump-user", "--sweep-workers",
                     "--probe-timeout", "--check"):
            self.assertIn(flag, out.getvalue())


if __name__ == "__main__":
    unittest.main()
