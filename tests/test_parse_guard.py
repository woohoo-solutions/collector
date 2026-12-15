"""No parser reaches the device: parse-time commands are refused and recorded.

The collector sends each allowlisted command once and parses the text it
captured. Some Genie parsers send commands of their own while parsing, even
when handed the output: IOS-XR `show bgp l2vpn evpn summary` sends itself
again, IOS-XE `show ip ospf neighbor detail` reads the running configuration.
Those commands never passed through CommandPolicy. `guarded_parse` closes
every route to the session while a parser runs, so such a command is refused,
recorded, and the parse with it.

Three layers of proof, from the narrowest to the widest:

* a fake device and connection, no pyATS needed, for the guard itself;
* unicon's own mock IOS-XR device, a real session, where nothing but the
  collector's own command goes on the wire;
* an audit of every parse command in commands.yaml, for every OS, against the
  installed Genie: each parser is run through the guard, and the source of
  each is read for a route to the device that the output does not close.
"""

from __future__ import annotations

import ast
import importlib
import json
import logging
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netstate import collector
from netstate.collector import CommandPolicy, ParseRefused, guarded_parse, parse_guard

POLICY = CommandPolicy.load(collector.DEFAULT_COMMANDS_FILE)


# --------------------------------------------------------------------------
# The guard, on a fake
# --------------------------------------------------------------------------


class FakeSpawn:
    def __init__(self, wire: list[str]):
        self.wire = wire

    def send(self, data):
        self.wire.append(f"send:{data}")

    def sendline(self, data=""):
        self.wire.append(f"sendline:{data}")

    def write(self, data):
        self.wire.append(f"write:{data}")


class FakeConnection:
    """What unicon puts behind a device: every method writes to the wire."""

    def __init__(self, wire: list[str]):
        self.wire = wire
        self.spawn = FakeSpawn(wire)
        self.answer = ""

    def execute(self, command, **kwargs):
        self.wire.append(f"execute:{command}")
        return self.answer

    def sendline(self, data=""):
        self.wire.append(f"sendline:{data}")

    def send(self, data):
        self.wire.append(f"send:{data}")

    def transmit(self, data):
        self.wire.append(f"transmit:{data}")

    def expect(self, *patterns, **kwargs):
        self.wire.append("expect")

    def configure(self, *lines, **kwargs):
        self.wire.append(f"configure:{lines}")

    def is_connected(self):
        # unicon's liveness check: a write of nothing.
        self.spawn.send("")
        return True


class FakeDualRpConnection:
    """unicon's dual-RP connection: no spawn of its own, two subconnections."""

    def __init__(self, wire: list[str]):
        self.a = FakeConnection(wire)
        self.b = FakeConnection(wire)
        self._subconnections = {"a": self.a, "b": self.b}

    @property
    def active(self):
        return self.a

    @property
    def standby(self):
        return self.b

    @property
    def spawn(self):
        return self.a.spawn

    def execute(self, command, **kwargs):
        return self.active.execute(command, **kwargs)

    def is_connected(self):
        return self.active.is_connected()


class FakeManager:
    def __init__(self, connection):
        self.connections = {"cli": connection}

    def __getattr__(self, name):
        # pyATS hands the manager whatever the device lacks, and the manager
        # hands it to the default connection.
        return getattr(self.connections["cli"], name)


class FakeGenieDevice:
    """A device laid out as pyATS lays one out, with a parser that is told what to do.

    ``parser`` is called as a Genie parser's `cli` would be: with the device
    and the output it was handed.
    """

    def __init__(self, parser, dual_rp: bool = False):
        self.wire: list[str] = []
        self.connection = FakeDualRpConnection(self.wire) if dual_rp else FakeConnection(self.wire)
        self.connectionmgr = FakeManager(self.connection)
        self.parser = parser

    def __getattr__(self, name):
        if name.startswith("__") or name in ("connectionmgr", "parser", "wire", "connection"):
            raise AttributeError(name)
        return getattr(self.connectionmgr, name)

    def parse(self, command, output=None):
        self.is_connected()
        return self.parser(self, output)


SAMPLE = "Neighbor        Spk    AS  Up/Down  St/PfxRcd\n192.0.2.2         0 65000 01:52:10          4\n"


class TheGuardRefusesAndRecords(unittest.TestCase):
    def test_a_parser_that_executes_is_refused_and_nothing_reaches_the_connection(self):
        device = FakeGenieDevice(lambda dev, out: dev.execute("show bgp l2vpn evpn summary"))
        with self.assertRaises(ParseRefused) as caught:
            guarded_parse(device, "iosxr", "show version", SAMPLE)
        self.assertEqual(caught.exception.commands, ("show bgp l2vpn evpn summary",))
        self.assertEqual(caught.exception.detail, "refused: parser tried to send 'show bgp l2vpn evpn summary'")
        self.assertEqual(device.wire, ["send:"], "only the zero-byte liveness write may pass")

    def test_the_real_routes_are_back_afterwards(self):
        device = FakeGenieDevice(lambda dev, out: dev.execute("show running-config"))
        with self.assertRaises(ParseRefused):
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        device.execute("show clock")
        device.connection.spawn.sendline("x")
        self.assertEqual(device.wire[-2:], ["execute:show clock", "sendline:x"])
        self.assertNothingLeftOver(device)

    def test_the_real_routes_are_back_on_a_dual_rp_device_too(self):
        device = FakeGenieDevice(lambda dev, out: dev.connection.standby.execute("show running-config"), dual_rp=True)
        with self.assertRaises(ParseRefused):
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        device.connection.b.execute("show clock")
        device.connection.b.spawn.sendline("x")
        self.assertEqual(device.wire[-2:], ["execute:show clock", "sendline:x"])
        self.assertNothingLeftOver(device)

    def assertNothingLeftOver(self, device):
        connection = device.connection
        objects = [device, device.connectionmgr, connection, *vars(connection).get("_subconnections", {}).values()]
        objects += [vars(obj)["spawn"] for obj in objects if "spawn" in vars(obj)]
        self.assertGreaterEqual(len(objects), 4)
        for obj in objects:
            for name, value in vars(obj).items():
                self.assertNotIsInstance(value, collector._Refuser, f"{type(obj).__name__}.{name}")

    def test_the_routes_are_back_after_the_parser_raises_its_own_error(self):
        def broken(dev, out):
            raise KeyError("instance")

        device = FakeGenieDevice(broken)
        with self.assertRaises(KeyError):
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        device.execute("show clock")
        self.assertEqual(device.wire[-1], "execute:show clock")

    def test_the_refusal_is_not_an_exception_a_parser_catches(self):
        self.assertFalse(issubclass(collector._ParserSent, Exception))

    def test_a_parser_that_catches_exception_stops_at_the_refusal(self):
        carried_on: list[str] = []

        def swallows_exception(dev, out):
            try:
                dev.execute("show ip ospf interface GigabitEthernet1")
            except Exception:  # noqa: BLE001 - the parser's own habit, under test
                pass
            carried_on.append("parsed on")
            return {"looks": "parsed"}

        device = FakeGenieDevice(swallows_exception)
        with self.assertRaises(ParseRefused):
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        self.assertEqual(carried_on, [], "the parser went on past its refused send")
        self.assertEqual(device.wire, ["send:"])

    def test_a_parser_cannot_swallow_the_refusal_and_carry_on(self):
        def swallows_exception(dev, out):
            try:
                dev.execute("show ip ospf interface GigabitEthernet1")
            except Exception:  # noqa: BLE001 - the parser's own habit, under test
                pass
            return {"looks": "parsed"}

        def swallows_everything(dev, out):
            try:
                dev.execute("show running-config | section router ospf 1")
            except BaseException:  # noqa: BLE001 - the worst a parser could do
                pass
            return {"looks": "parsed"}

        def swallows_then_fails(dev, out):
            try:
                dev.execute("show running-config | section router ospf 1")
            except BaseException:  # noqa: BLE001 - the worst a parser could do
                pass
            raise SchemaEmptyParserError("Parser Output is empty")

        for parser in (swallows_exception, swallows_everything, swallows_then_fails):
            device = FakeGenieDevice(parser)
            with self.subTest(parser.__name__), self.assertRaises(ParseRefused):
                guarded_parse(device, "iosxe", "show version", SAMPLE)
            self.assertEqual(device.wire, ["send:"])

    def test_every_route_a_parser_uses_is_closed(self):
        routes = {
            "execute": lambda dev: dev.execute("show a"),
            "sendline": lambda dev: dev.sendline("show b"),
            "send": lambda dev: dev.send("show c\r"),
            "transmit": lambda dev: dev.transmit("show d\r"),
            "expect": lambda dev: dev.expect(r"#"),
            "configure": lambda dev: dev.configure("hostname R2"),
            "get": lambda dev: dev.get(("subtree", "<x/>")),
            "handle": lambda dev: dev.handle.execute("show e"),
            "bash_console": lambda dev: dev.bash_console().__enter__(),
            "connection": lambda dev: dev.connectionmgr.connections["cli"].execute("show f"),
            "manager": lambda dev: dev.connectionmgr.sendline("show g"),
            "spawn": lambda dev: dev.connection.spawn.sendline("show h"),
            "spawn newline": lambda dev: dev.connection.spawn.send("\r"),
            "spawn write": lambda dev: dev.connection.spawn.write("show i\r"),
            "device connect": lambda dev: dev.connect(init_config_commands=["hostname R2"]),
            "device disconnect": lambda dev: dev.disconnect(),
            "device reconnect": lambda dev: dev.reconnect(),
            "device destroy": lambda dev: dev.destroy(),
            "connection connect": lambda dev: dev.connection.connect(),
            "connection provider": lambda dev: dev.connection.connection_provider.connect(),
        }
        for name, route in routes.items():
            device = FakeGenieDevice(lambda dev, out, route=route: route(dev))
            with self.subTest(name), self.assertRaises(ParseRefused):
                guarded_parse(device, "iosxe", "show version", SAMPLE)
            self.assertEqual(device.wire, ["send:"], name)

    def test_every_route_of_a_dual_rp_device_is_closed(self):
        routes = {
            "active": lambda dev: dev.connection.active.execute("show a"),
            "standby": lambda dev: dev.connection.standby.execute("show b"),
            "a": lambda dev: dev.connection._subconnections["a"].sendline("show c"),
            "b spawn": lambda dev: dev.connection.b.spawn.sendline("show d"),
            "the connection's spawn": lambda dev: dev.connection.spawn.write("show e\r"),
            "the connection": lambda dev: dev.connection.execute("show f"),
        }
        for name, route in routes.items():
            device = FakeGenieDevice(lambda dev, out, route=route: route(dev), dual_rp=True)
            with self.subTest(name), self.assertRaises(ParseRefused):
                guarded_parse(device, "iosxe", "show version", SAMPLE)
            self.assertEqual(device.wire, ["send:"], name)

    def test_a_session_opened_past_the_guard_is_itself_a_refusal(self):
        def opens_a_session(dev, out):
            dev.connectionmgr.connections["vty"] = FakeConnection(dev.wire)
            return {"looks": "parsed"}

        device = FakeGenieDevice(opens_a_session)
        with self.assertRaises(ParseRefused) as caught:
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        self.assertEqual(caught.exception.commands, ("<a session opened or replaced while parsing>",))

    def test_a_spawn_the_walk_cannot_reach_stops_the_parse(self):
        class Hidden:
            def __init__(self, wire):
                self._behind = FakeConnection(wire)

            @property
            def spawn(self):
                return self._behind.spawn

        device = FakeGenieDevice(lambda dev, out: {"parsed": True})
        device.connectionmgr.connections["hidden"] = Hidden(device.wire)
        with self.assertRaises(collector.CollectionError):
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        self.assertNothingLeftOver(device)

    def test_a_list_or_bytes_sent_is_recorded_as_its_commands(self):
        sends = {
            "list": (lambda dev: dev.execute(["show clock", "show users"]), ("show clock; show users",)),
            "tuple": (lambda dev: dev.connection.execute(("show clock",)), ("show clock",)),
            "bytes": (lambda dev: dev.connection.spawn.sendline(b"show clock"), ("show clock",)),
            "nothing to name": (lambda dev: dev.expect(), ("<expect>",)),
        }
        for name, (send, recorded) in sends.items():
            device = FakeGenieDevice(lambda dev, out, send=send: send(dev))
            with self.subTest(name), self.assertRaises(ParseRefused) as caught:
                guarded_parse(device, "iosxe", "show version", SAMPLE)
            self.assertEqual(caught.exception.commands, recorded, name)
            self.assertEqual(device.wire, ["send:"], name)

    def test_a_parser_that_only_reads_its_output_is_untouched(self):
        device = FakeGenieDevice(lambda dev, out: {"lines": len(out.splitlines())})
        self.assertEqual(guarded_parse(device, "iosxe", "show version", SAMPLE), {"lines": 2})

    def test_an_empty_answer_is_not_handed_to_a_parser(self):
        # A Genie parser takes "" for no output at all and sends the command
        # itself; an empty answer is `empty` without asking it.
        device = FakeGenieDevice(lambda dev, out: dev.execute("show ip ospf database router"))
        for output in ("", "\n", "  \r\n"):
            self.assertEqual(guarded_parse(device, "iosxe", "show ip ospf database router", output), {})
        self.assertEqual(device.wire, [])

    def test_an_object_that_cannot_be_closed_stops_the_parse_and_undoes_the_rest(self):
        class Slotted:
            __slots__ = ("execute",)

        device = FakeGenieDevice(lambda dev, out: {"parsed": True})
        device.connectionmgr.connections["console"] = Slotted()
        with self.assertRaises(collector.CollectionError):
            guarded_parse(device, "iosxe", "show version", SAMPLE)
        self.assertNotIn("execute", vars(device))
        self.assertNotIn("execute", vars(device.connection))

    def test_the_guard_yields_what_was_attempted(self):
        device = FakeGenieDevice(lambda dev, out: None)
        with parse_guard(device) as attempts:
            for command in ("show a", "show b"):
                try:
                    device.execute(command)
                except BaseException:  # noqa: BLE001 - _ParserSent is a BaseException by design
                    pass
        self.assertEqual(attempts, ["show a", "show b"])
        with self.assertRaises(ParseRefused) as caught:
            raise ParseRefused(["show a", "show b", "show c", "show d"])
        self.assertEqual(
            str(caught.exception),
            "refused: parser tried to send 'show a'; refused: parser tried to send 'show b'; "
            "refused: parser tried to send 'show c'; and 1 more",
        )


class SchemaEmptyParserError(Exception):
    """Stand-in for Genie's, which the collector matches by class name."""


class ARefusedParseInTheSnapshot(unittest.TestCase):
    """What a refusal leaves behind: the raw text, no state, and why."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_the_raw_file_is_kept_the_state_is_not_and_the_detail_names_the_command(self):
        device = FakeGenieDevice(lambda dev, out: dev.execute("show running-config | section router ospf 1"))
        device.connection.answer = SAMPLE
        with self.assertLogs("netstate.collector", logging.WARNING):
            result = collector._collect_command(
                device, "iosxe", "show ip ospf neighbor", POLICY, self.root, "R1", True, 120,
            )
        # The collector's own command went out; the parser's did not.
        self.assertEqual(device.wire, ["execute:show ip ospf neighbor", "send:"])
        self.assertEqual(result.status, "unparsed")
        self.assertEqual(result.detail, "refused: parser tried to send 'show running-config | section router ospf 1'")
        self.assertIsNone(result.state_file)
        self.assertEqual(result.raw_file, "R1/raw/show_ip_ospf_neighbor.txt")
        self.assertIn("192.0.2.2", (self.root / result.raw_file).read_text(encoding="utf-8"))
        self.assertFalse((self.root / "R1" / "state").exists())

    def test_a_refusal_swallowed_before_an_empty_result_is_still_the_refusal(self):
        def swallows_then_finds_nothing(dev, out):
            try:
                dev.execute("show running-config | section router ospf 1")
            except BaseException:  # noqa: BLE001 - the worst a parser could do
                pass
            raise SchemaEmptyParserError("Parser Output is empty")

        device = FakeGenieDevice(swallows_then_finds_nothing)
        device.connection.answer = SAMPLE
        with self.assertLogs("netstate.collector", logging.WARNING):
            result = collector._collect_command(
                device, "iosxe", "show ip ospf neighbor", POLICY, self.root, "R1", True, 120,
            )
        self.assertEqual(result.status, "unparsed")
        self.assertEqual(result.detail, "refused: parser tried to send 'show running-config | section router ospf 1'")
        self.assertIsNone(result.state_file)
        self.assertFalse((self.root / "R1" / "state").exists())


class AnEmptyAnswerOnEveryPath(unittest.TestCase):
    """The allowlist, the per-VRF tables and the probes read an empty answer alike."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.asked: list[str] = []

    def tearDown(self):
        self._tmp.cleanup()

    def device(self):
        # A parser asked anything at all would fail the test: an empty answer
        # is not handed to one.
        device = FakeGenieDevice(lambda dev, out: self.asked.append(out))
        device.connection.answer = ""
        return device

    def assertEmpty(self, result):
        self.assertEqual(self.asked, [])
        self.assertEqual(result.status, "empty")
        self.assertEqual(result.detail, "parser returned no data")
        self.assertEqual(json.loads((self.root / result.state_file).read_text(encoding="utf-8")), {})

    def test_an_allowlisted_command(self):
        self.assertEmpty(collector._collect_command(
            self.device(), "iosxe", "show ip ospf neighbor", POLICY, self.root, "R1", True, 120,
        ))

    def test_a_per_vrf_table(self):
        plan = POLICY.plan_for("iosxe")
        self.assertEqual(plan.per_vrf, ("show ip arp vrf {vrf}",))
        collected = [collector.CommandResult(command="show vrf detail", status="parsed")]
        with mock.patch.object(collector, "_collected_vrf_names", return_value=["BLUE"]):
            [result] = collector._collect_per_vrf(
                self.device(), "iosxe", POLICY, self.root, "R1", collected, 120,
            )
        self.assertEqual(result.command, "show ip arp vrf BLUE")
        self.assertEmpty(result)

    def test_a_probe(self):
        # The neighbour table this device's ARP answer would have given.
        with mock.patch.object(collector, "_read_state", return_value={"learned": True}), \
                mock.patch.object(collector, "neighbour_addresses", return_value=["192.0.2.9"]):
            results = collector._probe_device(
                self.device(), "iosxe", POLICY, self.root, "R1", [], 5, 30,
            )
        [result] = results
        self.assertEqual(result.command, "ping 192.0.2.9")
        self.assertEmpty(result)


# --------------------------------------------------------------------------
# A real session: unicon's mock IOS-XR device
# --------------------------------------------------------------------------


def _have(module: str) -> bool:
    try:
        importlib.import_module(module)
    except ImportError:
        return False
    return True


HAVE_GENIE = _have("genie.libs.parser") and _have("genie.testbed")


def _mock_device_cli() -> str | None:
    beside = Path(sys.executable).parent / "mock_device_cli"
    return str(beside) if beside.exists() else shutil.which("mock_device_cli")


# Hand-written in the IOS-XR format, documentation addresses only.
XR_EVPN_SUMMARY = """BGP router identifier 192.0.2.1, local AS number 65000
BGP generic scan interval 60 secs
Non-stop routing is enabled
BGP table state: Active
Table ID: 0x0   RD version: 0
BGP main routing table version 12
BGP NSR Initial initsync version 2 (Reached)
BGP NSR/ISSU Sync-Group versions 0/0
BGP scan interval 60 secs

BGP is operating in STANDALONE mode.


Process       RcvTblVer   bRIB/RIB   LabelVer  ImportVer  SendTblVer  StandbyVer
Speaker              12         12         12         12          12           0

Neighbor        Spk    AS MsgRcvd MsgSent   TblVer  InQ OutQ  Up/Down  St/PfxRcd
192.0.2.2         0 65000     120     118       12    0    0 01:52:10          4
192.0.2.3         0 65000     119     118       12    0    0 01:51:58          2
"""

# Hand-written in the IOS format, which is IOS-XE's. IOS prints an area as it
# was configured, decimal or dotted.
IOS_OSPF_BRIEF = """Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C
Lo0          1     0.0.0.0         192.0.2.1/32       1     LOOP  0/0
Gi0/1        1     0               198.51.100.1/30    1     P2P   1/1
"""


@unittest.skipUnless(
    HAVE_GENIE and sys.platform != "win32" and _mock_device_cli(), "needs Genie, unicon and its mock devices",
)
class OnARealSessionNothingButTheCollectorsCommandIsSent(unittest.TestCase):
    """unicon's mock IOS-XR device, every byte written to its pty recorded."""

    @classmethod
    def setUpClass(cls):
        from genie.testbed import load

        cls._tmp = tempfile.TemporaryDirectory()
        testbed = load({"devices": {"R1": {
            "os": "iosxr", "type": "router",
            "credentials": {"default": {"username": "operator", "password": "not-a-secret"}},
            "connections": {
                "defaults": {"class": "unicon.Unicon"},
                "cli": {"command": f"{_mock_device_cli()} --os iosxr --state enable"},
            },
        }}})
        cls.device = testbed.devices["R1"]
        cls.device.connect(
            log_stdout=False, learn_hostname=True, init_exec_commands=[],
            init_config_commands=collector.SESSION_CONFIG_SETUP, connection_timeout=30,
            logfile=str(Path(cls._tmp.name) / "unicon.log"),
        )

    @classmethod
    def tearDownClass(cls):
        cls.device.disconnect()
        cls._tmp.cleanup()

    def recorded(self):
        from unicon.eal.backend import spawn

        wire: list[str] = []
        original = spawn.RawSpawn.send

        def recording(self_, data, *args, **kwargs):
            wire.append(str(data))
            return original(self_, data, *args, **kwargs)

        return wire, mock.patch.object(spawn.RawSpawn, "send", recording)

    def test_genie_s_own_evpn_summary_parser_is_refused_and_sends_nothing(self):
        wire, recording = self.recorded()
        with recording, mock.patch.dict(collector.PARSER_OVERRIDES, clear=True):
            with self.assertRaises(ParseRefused) as caught:
                guarded_parse(self.device, "iosxr", "show bgp l2vpn evpn summary", XR_EVPN_SUMMARY)
        self.assertEqual(caught.exception.commands, ("show bgp l2vpn evpn summary",))
        self.assertEqual([data for data in wire if data], [], "nothing but zero-byte writes")

    def test_the_replacement_parses_the_captured_summary_and_sends_nothing(self):
        wire, recording = self.recorded()
        with recording:
            parsed = guarded_parse(self.device, "iosxr", "show bgp l2vpn evpn summary", XR_EVPN_SUMMARY)
        self.assertEqual([data for data in wire if data], [])
        default = parsed["instance"]["all"]["vrf"]["default"]
        self.assertEqual(default["address_family"]["l2vpn evpn"]["router_id"], "192.0.2.1")
        self.assertEqual(sorted(default["neighbor"]), ["192.0.2.2", "192.0.2.3"])
        self.assertEqual(default["neighbor"]["192.0.2.2"]["address_family"]["l2vpn evpn"]["state_pfxrcd"], "4")

    def test_a_parse_that_needs_nothing_more_still_works_and_the_session_is_whole_after(self):
        wire, recording = self.recorded()
        with recording:
            raw = self.device.execute("show version")
            before = len(wire)
            parsed = guarded_parse(self.device, "iosxr", "show version", raw)
            during = [data for data in wire[before:] if data]
            self.device.execute("show version")
        self.assertIn("software_version", parsed)
        self.assertEqual(during, [])
        self.assertIn("show version\r", wire[before:])


@unittest.skipUnless(
    HAVE_GENIE and sys.platform != "win32" and _mock_device_cli(), "needs Genie, unicon and its mock devices",
)
class OnADualRpSessionNeitherSupervisorIsReached(unittest.TestCase):
    """unicon's mock ASR, an active and a standby supervisor, every byte to either pty recorded.

    unicon's dual-RP connection has no spawn of its own: each supervisor is a
    subconnection with its own.
    """

    @classmethod
    def setUpClass(cls):
        from genie.testbed import load

        cls._tmp = tempfile.TemporaryDirectory()
        cli = _mock_device_cli()
        testbed = load({"devices": {"R1": {
            "os": "iosxe", "type": "router",
            "credentials": {"default": {"username": "operator", "password": "not-a-secret"}},
            "connections": {
                "defaults": {"class": "unicon.Unicon"},
                "a": {"command": f"{cli} --os iosxe --state asr_exec --hostname R1"},
                "b": {"command": f"{cli} --os iosxe --state asr_exec_standby --hostname R1"},
            },
        }}})
        cls.device = testbed.devices["R1"]
        cls.device.connect(
            log_stdout=False, init_exec_commands=[], init_config_commands=collector.SESSION_CONFIG_SETUP,
            connection_timeout=30, logfile=str(Path(cls._tmp.name) / "unicon.log"),
        )
        [cls.connection] = cls.device.connectionmgr.connections.values()

    @classmethod
    def tearDownClass(cls):
        cls.device.disconnect()
        cls._tmp.cleanup()

    recorded = OnARealSessionNothingButTheCollectorsCommandIsSent.recorded

    def test_the_connection_is_dual_rp(self):
        self.assertNotIn("spawn", vars(self.connection))
        self.assertEqual(sorted(vars(self.connection)["_subconnections"]), ["a", "b"])

    def test_no_route_to_either_supervisor_is_open_while_a_parser_runs(self):
        routes = {
            "device.ping": lambda: self.device.ping("192.0.2.1"),
            "device.active.execute": lambda: self.device.active.execute("show clock"),
            "connection.a.execute": lambda: self.connection.a.execute("show clock"),
            "connection.b.execute": lambda: self.connection.b.execute("show clock"),
            "connection.standby.execute": lambda: self.connection.standby.execute("show clock"),
            "connection.spawn.sendline": lambda: self.connection.spawn.sendline("show clock"),
        }
        for name, route in routes.items():
            wire, recording = self.recorded()
            with self.subTest(name), recording:
                with parse_guard(self.device) as attempts:
                    with self.assertRaises(collector._ParserSent):
                        route()
                self.assertTrue(attempts, name)
                self.assertEqual([data for data in wire if data], [], name)
            self.assertTrue(self.device.is_connected())

    def test_a_parse_works_and_the_session_is_whole_after(self):
        wire, recording = self.recorded()
        with recording:
            raw = self.device.execute("show version")
            before = len(wire)
            parsed = guarded_parse(self.device, "iosxe", "show version", raw)
            during = [data for data in wire[before:] if data]
            self.device.execute("show version")
        self.assertIn("version", parsed)
        self.assertEqual(during, [])
        self.assertIn("show version\r", wire[before:])


# --------------------------------------------------------------------------
# Every parse command in the allowlist, against the installed Genie
# --------------------------------------------------------------------------


def _allowlisted_parse_commands() -> list[tuple[str, str]]:
    """Every (os, command) the collector hands a parser: base, every feature, per-VRF and probe."""
    pairs: list[tuple[str, str]] = []
    for os_name in POLICY.os_names:
        plan = POLICY.plan_for(os_name)
        commands = list(plan.selected_parse(None))
        commands += [template.format(vrf="BLUE") for template in plan.per_vrf]
        commands += [template.format(addr="192.0.2.1") for template in plan.probe]
        pairs += [(os_name, command) for command in commands]
    return pairs


def _is_output(node) -> bool:
    return isinstance(node, ast.Name) and node.id == "output"


def _output_absent(test) -> bool:
    """`not output`, `output is None`, `output == ''`."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        return _is_output(test.operand)
    return (
        isinstance(test, ast.Compare) and _is_output(test.left) and len(test.ops) == 1
        and isinstance(test.ops[0], (ast.Is, ast.Eq))
        and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value in (None, "")
    )


def _output_present(test) -> bool:
    """`output`, `output is not None`."""
    return _is_output(test) or (
        isinstance(test, ast.Compare) and _is_output(test.left) and len(test.ops) == 1
        and isinstance(test.ops[0], (ast.IsNot, ast.NotEq))
        and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None
    )


def _open_device_uses(function: ast.AST) -> list[int]:
    """Lines where `self.device` is reached on a path the output does not close.

    Closed means: under `if not output` / `if output is None`, in the `else`
    of `if output`, in the second arm of `output or ...`, or the matching
    arm of a conditional expression. Anything else is reported, including
    `self.device` handed to another parser, which this cannot follow.
    """
    parents = {child: node for node in ast.walk(function) for child in ast.iter_child_nodes(node)}
    open_lines = []
    for node in ast.walk(function):
        if not (isinstance(node, ast.Attribute) and node.attr == "device"
                and isinstance(node.value, ast.Name) and node.value.id == "self"):
            continue
        current, closed = node, False
        while current in parents and not closed:
            parent = parents[current]
            if isinstance(parent, ast.If):
                closed = (current in parent.body and _output_absent(parent.test)) or (
                    current in parent.orelse and _output_present(parent.test))
            elif isinstance(parent, ast.IfExp):
                closed = (current is parent.body and _output_absent(parent.test)) or (
                    current is parent.orelse and _output_present(parent.test))
            elif isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.Or):
                closed = _is_output(parent.values[0]) and current is not parent.values[0]
            current = parent
        if not closed:
            open_lines.append(node.lineno)
    return open_lines


def _open_methods(parser_class) -> set[str]:
    """`module.Class.method` for each method of the parser and its Genie bases that reaches the device openly."""
    found = set()
    for klass in parser_class.__mro__:
        if not klass.__module__.startswith("genie.libs.parser."):
            continue
        tree = ast.parse(Path(sys.modules[klass.__module__].__file__).read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == klass.__name__:
                for method in node.body:
                    if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and _open_device_uses(method):
                        short = klass.__module__.removeprefix("genie.libs.parser.")
                        found.add(f"{short}.{klass.__name__}.{method.name}")
    return found


# Methods the source audit reports that were read by hand and do not send
# when the collector calls them, each with the reason. A Genie release that
# changes one of them, or adds another, fails the audit until it is read.
REVIEWED_OPEN_METHODS = {
    "iosxe.show_bgp.ShowBgpSummarySuperParser.cli": (
        "its `show run | sec address-family` and ShowVrf lookups need `cmd` or `rd`, which only "
        "the subclass passes, and only when it executed the command itself (output None)"
    ),
    "iosxe.show_routing.ShowIpRouteDistributor.cli": (
        "hands self.device to ShowIpRoute/ShowIpRouteWord/the multicast distributor together "
        "with the output it was given, and each of those reads it"
    ),
    "iosxe.show_routing.ShowIpv6RouteDistributor.cli": (
        "hands self.device to ShowIpv6Route/ShowIpv6RouteWord together with the output it was given"
    ),
    "nxos.show_bgp_vrf.ShowBgpVrfAllAllSummary.xml": "the XML path; the collector parses CLI text",
}

# Answers that reach no parser's data-dependent branches but do reach every
# parser that sends regardless of what it is given, which is the iosxr EVPN
# summary's kind of defect. The data-dependent kind is the source audit's.
GENERIC_ANSWERS = (
    "R1#\n",
    "% Invalid input detected at '^' marker.\n",
    "Interface  IP-Address  OK? Method Status Protocol\nGigabitEthernet1  192.0.2.1  YES NVRAM  up  up\n",
)


@unittest.skipUnless(HAVE_GENIE, "needs Genie")
class EveryAllowlistedParserIsAuditedUnderTheGuard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from genie.testbed import load

        logging.disable(logging.CRITICAL)
        connection = {"cli": {"protocol": "ssh", "ip": "192.0.2.1"}}
        cls.testbed = load({"devices": {
            f"R-{os_name}": {"os": os_name, "type": "router", "connections": connection}
            for os_name in POLICY.os_names
        }})

    @classmethod
    def tearDownClass(cls):
        logging.disable(logging.NOTSET)

    def device(self, os_name):
        return self.testbed.devices[f"R-{os_name}"]

    def parser_class(self, os_name, command):
        from genie.libs.parser.utils import get_parser

        if (os_name, command) in collector.NOT_PARSED:
            return None
        override = collector._override_parser(os_name, command)
        if override is not None:
            return override
        try:
            return get_parser(command, self.device(os_name))[0]
        except Exception:  # noqa: BLE001 - no Genie parser: the command is kept as text
            return None

    def test_the_allowlist_has_parse_commands_on_every_os(self):
        pairs = _allowlisted_parse_commands()
        self.assertEqual({os_name for os_name, _ in pairs}, set(POLICY.os_names))
        self.assertGreater(len(pairs), 150)

    def test_no_parser_sends_anything_given_an_answer(self):
        refused = []
        for os_name, command in _allowlisted_parse_commands():
            for answer in GENERIC_ANSWERS:
                try:
                    guarded_parse(self.device(os_name), os_name, command, answer)
                except ParseRefused as exc:
                    refused.append((os_name, command, exc.commands))
                    break
                except Exception:  # noqa: BLE001 - the parser's own complaint about a made-up answer
                    pass
        self.assertEqual(refused, [])

    def test_no_parser_reaches_the_device_on_a_path_its_output_does_not_close(self):
        open_methods: dict[str, set[tuple[str, str]]] = {}
        for os_name, command in _allowlisted_parse_commands():
            parser = self.parser_class(os_name, command)
            if parser is None:
                continue
            for method in _open_methods(parser):
                open_methods.setdefault(method, set()).add((os_name, command))
        unreviewed = {method: sorted(where) for method, where in open_methods.items() if method not in REVIEWED_OPEN_METHODS}
        self.assertEqual(unreviewed, {}, "read these by hand; replace or mark raw-only what sends")
        stale = sorted(set(REVIEWED_OPEN_METHODS) - set(open_methods))
        self.assertEqual(stale, [], "reviewed methods no allowlisted parser reaches any more")

    def test_the_source_audit_finds_the_defects_it_is_for(self):
        # Genie's own IOS-XR EVPN summary parser sends unconditionally, and
        # IOS-XE `show ip ospf neighbor detail` (not allowlisted) sends only
        # when the output names an interface: one of each kind.
        from genie.libs.parser.iosxe.show_ospf import ShowIpOspfNeighborDetail
        from genie.libs.parser.iosxr.show_bgp import ShowBgpL2vpnEvpnSummary

        self.assertIn("iosxr.show_bgp.ShowBgpL2vpnEvpnSummary.cli", _open_methods(ShowBgpL2vpnEvpnSummary))
        self.assertIn("iosxe.show_ospf.ShowIpOspfNeighborDetail.cli", _open_methods(ShowIpOspfNeighborDetail))

    def test_every_override_is_for_an_allowlisted_parse_command_and_is_importable(self):
        pairs = set(_allowlisted_parse_commands())
        for (os_name, command), (module, name, _) in collector.PARSER_OVERRIDES.items():
            with self.subTest(os=os_name, command=command):
                self.assertIn((os_name, command), pairs)
                self.assertIs(collector._override_parser(os_name, command), getattr(importlib.import_module(module), name))
        for os_name, command in collector.NOT_PARSED:
            with self.subTest(os=os_name, command=command):
                self.assertIn((os_name, command), pairs)

    def test_iosxr_evpn_summary_parses_from_the_captured_output(self):
        parsed = guarded_parse(self.device("iosxr"), "iosxr", "show bgp l2vpn evpn summary", XR_EVPN_SUMMARY)
        default = parsed["instance"]["all"]["vrf"]["default"]
        self.assertEqual(default["address_family"]["l2vpn evpn"]["local_as"], 65000)
        self.assertEqual(sorted(default["neighbor"]), ["192.0.2.2", "192.0.2.3"])

    def test_ios_ospf_interface_brief_is_kept_as_text(self):
        from genie.libs.parser.iosxe.show_ospf import ShowIpOspfInterfaceBrief
        from genie.libs.parser.utils import get_parser

        # What Genie picks on its own: the full form, with `brief` taken for
        # an interface name, which reads the brief table as nothing.
        chosen, arguments = get_parser("show ip ospf interface brief", self.device("ios"))
        self.assertEqual((chosen.__name__, arguments), ("ShowIpOspfInterface", {"interface": "brief"}))
        # IOS-XE's brief parser reads the same table, but drops a row whose
        # area IOS prints dotted, as configured, without a word.
        parsed = ShowIpOspfInterfaceBrief(device=self.device("ios")).parse(output=IOS_OSPF_BRIEF)
        kept = parsed["instance"]["1"]["areas"]["0.0.0.0"]["interfaces"]
        self.assertEqual(sorted(kept), ["GigabitEthernet0/1"], "Loopback0, in area 0.0.0.0, is lost")
        # So on IOS it is not parsed at all: the raw text is the record.
        with self.assertRaises(collector.NotParsed):
            guarded_parse(self.device("ios"), "ios", "show ip ospf interface brief", IOS_OSPF_BRIEF)


if __name__ == "__main__":
    unittest.main()
