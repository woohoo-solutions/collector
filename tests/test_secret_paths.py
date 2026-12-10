"""Where a credential could leave the run: the terminal, the logs, the archive, a file others can read.

Two things are held here.

A testbed pyATS refuses to load is reported by quoting what pyATS found
wrong, and what it found wrong can be the password: written as a list, set
beside `default:` instead of under it, or an %ENC{...} it could not decode.
The refusal is printed on the terminal, so it must not repeat the value.

And one whole run, from the command line, against unicon's mock device with
a secret planted in every place a real run has one: the login password in
the testbed, the enable password in the environment, and passwords, a
community string and a routing key in the configuration the device shows.
After `collect` (with the session echoed to the terminal and the session log
kept) and `export`, none of them may be anywhere but the testbed that was
written by hand: not on stdout or stderr, not in any file of the snapshot,
not in the archive, not in the home or temporary directory; and everything
written is its owner's alone under umask 022.

Public scope: no device, no address beyond the documentation ranges, no
customer data. Every secret here is made up for the test.
"""

from __future__ import annotations

import atexit
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from netstate import collector

try:
    from genie.testbed import load as load_testbed
    HAVE_GENIE = True
except ImportError:
    HAVE_GENIE = False

ROOT = Path(__file__).resolve().parents[1]

LOGIN = "PlantedLoginPw77"
ENABLE = "PlantedEnablePw88"
IN_THE_CONFIGURATION = ("PlantedUserPw99", "PlantedCommunity55", "PlantedOspfKey66", "PlantedHashAAAA")
EVERY_SECRET = (LOGIN, ENABLE, *IN_THE_CONFIGURATION)

HEAD = """\
testbed:
  name: lab
  credentials:
    default:
      username: ops
"""
DEVICE = """\
devices:
  R1:
    os: iosxe
    connections:
      cli:
        protocol: ssh
        ip: 192.0.2.11
"""


def _mock_device_cli() -> str | None:
    beside = Path(sys.executable).parent / "mock_device_cli"
    return str(beside) if beside.exists() else shutil.which("mock_device_cli")


class _WithATestbed(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)

    def write(self, text: str) -> Path:
        path = self.tmp / "testbed.yaml"
        path.write_text(text, encoding="utf-8")
        return path

    def refusal(self, loader, path: Path) -> str:
        with self.assertRaises(collector.CollectionError) as raised:
            collector._load_testbed(loader, path)
        # What the command line prints is str(); a traceback would also show
        # the exception it was raised from.
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.__suppress_context__)
        return str(raised.exception)


class ALoadErrorNeverQuotesACredential(_WithATestbed):
    """The message of a loader that quotes the file, cleaned by the file's own secrets."""

    def quoting(self, text: str, quoted: str) -> str:
        path = self.write(text)

        def loader(_path):
            raise ValueError(f"Type str expected but got '{quoted}' near {quoted!r}")

        return self.refusal(loader, path)

    def test_a_password_is_replaced_wherever_the_loader_repeats_it(self):
        error = self.quoting(HEAD + "      password: PlantedTb1\n" + DEVICE, "PlantedTb1")
        self.assertNotIn("PlantedTb1", error)
        self.assertEqual(error.count(collector._WITHHELD), 2)
        self.assertIn("could not load testbed", error)
        self.assertIn("ValueError", error)

    def test_each_item_of_a_password_written_as_a_list_is_replaced(self):
        error = self.quoting(HEAD + "      password: [PlantedTb2, PlantedTb3]\n" + DEVICE, "PlantedTb3")
        self.assertNotIn("PlantedTb3", error)

    def test_a_value_set_beside_the_credential_sets_is_replaced(self):
        error = self.quoting(HEAD + "    stray_secret: PlantedTb4\n" + DEVICE, "PlantedTb4")
        self.assertNotIn("PlantedTb4", error)

    def test_an_encoded_password_is_replaced_whole(self):
        error = self.quoting(HEAD + '      password: "%ENC{PlantedTb5}"\n' + DEVICE, "%ENC{PlantedTb5}")
        self.assertNotIn("PlantedTb5", error)

    def test_a_connection_s_own_password_and_a_legacy_block_are_replaced(self):
        text = "testbed:\n  name: lab\n  passwords:\n    tacacs: PlantedTb6\n" + DEVICE + "        password: PlantedTb7\n"
        for secret in ("PlantedTb6", "PlantedTb7"):
            with self.subTest(secret=secret):
                self.assertNotIn(secret, self.quoting(text, secret))

    def test_a_numeric_pin_is_replaced_by_its_text(self):
        error = self.quoting(HEAD + "      password: 80417733\n" + DEVICE, "80417733")
        self.assertNotIn("80417733", error)

    def test_a_short_password_is_replaced_where_it_stands_alone_and_the_rest_is_kept(self):
        error = self.quoting(HEAD + "      password: ab\n" + DEVICE, "ab")
        self.assertNotIn("'ab'", error)
        # `testbed` holds no `ab` on its own; a word that merely contains the
        # letters is left readable.
        self.assertIn("could not load testbed", error)

    def test_a_username_and_an_address_are_not_secrets_and_stay(self):
        error = self.quoting(HEAD + "      password: PlantedTb8\n" + DEVICE, "ops at 192.0.2.11")
        self.assertIn("ops at 192.0.2.11", error)

    def test_a_reference_to_the_environment_is_kept_because_it_holds_no_value(self):
        error = self.quoting(HEAD + '      password: "%ENV{LAB_PASSWORD}"\n' + DEVICE, "%ENV{LAB_PASSWORD}")
        self.assertIn("%ENV{LAB_PASSWORD}", error)

    def test_a_password_the_file_reads_from_the_environment_is_replaced(self):
        # pyATS resolves %ENV{...} before it checks the file, so the value it
        # quotes is the environment's, which the file itself does not hold.
        with mock.patch.dict(os.environ, {"LAB_PASSWORD": "PlantedEnvPw11"}):
            error = self.quoting(HEAD + '      password: "%ENV{LAB_PASSWORD}"\n' + DEVICE, "PlantedEnvPw11")
        self.assertNotIn("PlantedEnvPw11", error)
        self.assertIn(collector._WITHHELD, error)

    def test_a_reference_to_a_variable_that_is_not_set_withholds_nothing_else(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("LAB_UNSET_PASSWORD", None)
            error = self.quoting(HEAD + '      password: "%ENV{LAB_UNSET_PASSWORD}"\n' + DEVICE, "ops at 192.0.2.11")
        self.assertIn("ops at 192.0.2.11", error)

    def test_a_file_that_is_not_yaml_gives_the_position_and_none_of_its_text(self):
        path = self.write(HEAD + "      password: PlantedTb9: x: y\n" + DEVICE)

        def loader(_path):
            raise ValueError("could not parse the line `password: PlantedTb9: x: y`")

        error = self.refusal(loader, path)
        self.assertNotIn("PlantedTb9", error)
        self.assertIn("not readable YAML", error)
        self.assertIn("line 6", error)

    def test_a_testbed_that_holds_itself_gives_no_message_of_the_loader_s(self):
        path = self.write("testbed: &loop\n  name: lab\n  password: PlantedTb10\n  again: *loop\n")

        def loader(_path):
            raise ValueError("got 'PlantedTb10'")

        error = self.refusal(loader, path)
        self.assertNotIn("PlantedTb10", error)

    def test_a_file_that_was_never_read_keeps_the_loader_s_words(self):
        def loader(_path):
            raise ValueError("no such file")

        self.assertIn("no such file", self.refusal(loader, self.tmp / "absent.yaml"))


@unittest.skipUnless(HAVE_GENIE, "needs pyATS and Genie")
class PyatsItselfRefusingATestbedLeaksNothing(_WithATestbed):
    """The same, with the installed pyATS doing the refusing: these are the messages it really writes."""

    def refused(self, text: str) -> str:
        return self.refusal(load_testbed, self.write(text))

    def test_a_password_written_as_a_list(self):
        error = self.refused(HEAD + "      password: [PlantedTbList1]\n" + DEVICE)
        self.assertNotIn("PlantedTbList1", error)
        self.assertIn(collector._WITHHELD, error)

    def test_a_stray_value_under_credentials(self):
        error = self.refused(HEAD + "      password: PlantedTbOk4\n    secret_extra: PlantedTbStr5\n" + DEVICE)
        self.assertNotIn("PlantedTbStr5", error)
        self.assertNotIn("PlantedTbOk4", error)
        # The place pyATS names is still there to act on.
        self.assertIn("secret_extra", error)

    def test_a_password_from_the_environment_where_the_file_puts_it_at_the_wrong_level(self):
        # The credential set's password one level too high: pyATS resolves the
        # reference, refuses the structure and quotes the resolved value.
        text = HEAD + '    password: "%ENV{LAB_PASSWORD}"\n' + DEVICE
        with mock.patch.dict(os.environ, {"LAB_PASSWORD": "PlantedEnvPw12"}):
            error = self.refused(text)
        self.assertNotIn("PlantedEnvPw12", error)
        self.assertIn(collector._WITHHELD, error)

    def test_an_encoded_password_pyats_cannot_decode(self):
        error = self.refused(HEAD + '      password: "%ENC{PlantedTbEnc7}"\n' + DEVICE)
        self.assertNotIn("PlantedTbEnc7", error)

    def test_a_password_line_yaml_cannot_parse(self):
        error = self.refused(HEAD + "      password: PlantedTbBad2: x: y\n" + DEVICE)
        self.assertNotIn("PlantedTbBad2", error)
        self.assertIn("line 6", error)


MOCK_DEVICE = f"""\
login:
  prompt: "Username: "
  commands:
    "opsuser":
      new_state: password

password:
  prompt: "Password: "
  commands:
    "{LOGIN}":
      new_state: exec

exec:
  prompt: "%N>"
  commands:
    "enable":
      new_state: enable_password
    "show version": "Cisco IOS XE Software, Version 17.09.04a\\nR1 uptime is 1 day\\n"

enable_password:
  prompt: "Password: "
  commands:
    "{ENABLE}":
      new_state: enable

enable:
  prompt: "%N#"
  commands:
    "terminal length 0": ""
    "terminal width 0": ""
    "show version": |
      Cisco IOS XE Software, Version 17.09.04a
      Cisco IOS Software [Cupertino], Virtual XE Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.9.4a, RELEASE SOFTWARE (fc3)
      R1 uptime is 1 day, 2 hours, 3 minutes
      cisco C8000V (VXE) processor (revision VXE) with 2028465K/3075K bytes of memory.
    "show running-config": |
      Building configuration...
      hostname R1
      enable secret 9 $9$PlantedHashAAAA$bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
      username opsuser privilege 15 password 0 PlantedUserPw99
      snmp-server community PlantedCommunity55 RO
      snmp-server host 192.0.2.50 version 2c PlantedCommunity55
      interface GigabitEthernet1
       description uplink
       ip address 192.0.2.1 255.255.255.0
       ip ospf message-digest-key 1 md5 PlantedOspfKey66
      end
"""


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


# The command line, run in a fresh interpreter that also records what the run
# did besides: every module it loaded, and every audit event Python raises for
# a socket being connected, bound or resolved and for a process being started.
# tests/test_security_posture.py reads that record.
RECORDING_COMMAND_LINE = """
import json, sys
events = []
def hook(event, args):
    if event.startswith("socket.") or event in ("subprocess.Popen", "os.system", "os.posix_spawn"):
        if event == "subprocess.Popen":
            detail = str(args[0])
        elif event in ("socket.bind", "socket.connect", "socket.sendto", "socket.sendmsg"):
            # The address, and the family as a number, so that a failure says what was reached.
            detail = f"family={getattr(args[0], 'family', '?')!s} address={args[1]!r}"
        else:
            detail = ""
        events.append([event, detail])
sys.addaudithook(hook)
from netstate.cli import main
code = main(sys.argv[2:])
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    json.dump({"modules": sorted({name.split(".")[0] for name in sys.modules}), "events": events}, handle)
sys.exit(code)
"""

CAN_RUN = bool(HAVE_GENIE and sys.platform != "win32" and _mock_device_cli())
NEEDS = "needs pyATS and unicon's mock devices"


class WholeRun:
    """One `collect -v --session-log` and one `export`, made once for every test that reads them."""

    _made: WholeRun | None = None

    @classmethod
    def get(cls) -> WholeRun:
        if cls._made is None:
            cls._made = cls()
        return cls._made

    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        # At exit, not with this module's tests: tests/test_security_posture.py reads the same run.
        atexit.register(self._tmp.cleanup)
        top = Path(self._tmp.name)
        self.work, self.home, self.scratch = top / "work", top / "home", top / "tmp"
        mock_dir = top / "mock" / "iosxe"
        for directory in (self.work, self.home, self.scratch, mock_dir):
            directory.mkdir(parents=True)
        (mock_dir / "data.yaml").write_text(MOCK_DEVICE, encoding="utf-8")
        self.testbed = self.work / "testbed.yaml"
        self.testbed.write_text(
            "testbed:\n  name: lab\n  credentials:\n    default:\n      username: opsuser\n"
            f"      password: {LOGIN}\n"
            '    enable:\n      password: "%ENV{LAB_ENABLE_PASSWORD}"\n'
            "devices:\n  R1:\n    os: iosxe\n    connections:\n      cli:\n"
            f"        command: {_mock_device_cli()} --os iosxe --mock_data_dir {top / 'mock'}"
            " --state login --hostname R1\n",
            encoding="utf-8",
        )
        self.environment = {
            **os.environ, "HOME": str(self.home), "TMPDIR": str(self.scratch),
            "LAB_ENABLE_PASSWORD": ENABLE, "PYTHONPATH": str(ROOT),
        }
        self.collect_record = top / "collect-record.json"
        self.collect = self.run_command(
            self.collect_record, "collect", "--testbed", "testbed.yaml", "--features", "none",
            "-v", "--session-log",
        )
        self.export = self.run_command(top / "export-record.json", "export")
        archives = sorted((self.work / "snapshots").glob("*.export.tar.gz"))
        self.archive = archives[0] if archives else None

    def run_command(self, record: Path, *arguments: str) -> subprocess.CompletedProcess:
        def loosen():
            os.umask(0o022)

        return subprocess.run(
            [sys.executable, "-c", RECORDING_COMMAND_LINE, str(record), *arguments],
            cwd=self.work, env=self.environment,
            capture_output=True, text=True, timeout=300, preexec_fn=loosen,
        )

    def recorded(self) -> dict:
        return json.loads(self.collect_record.read_text(encoding="utf-8"))


@unittest.skipUnless(CAN_RUN, NEEDS)
class AWholeRunKeepsEverySecretToItself(unittest.TestCase):
    """collect -v --session-log, then export, as an operator runs them; see the module's text."""

    @classmethod
    def setUpClass(cls):
        run = WholeRun.get()
        cls.work, cls.home, cls.scratch, cls.testbed = run.work, run.home, run.scratch, run.testbed
        cls.collect, cls.export, cls.archive = run.collect, run.export, run.archive

    def written(self) -> list[Path]:
        return [path for path in sorted(self.work.rglob("*")) if path != self.testbed]

    def test_the_run_really_logged_in_enabled_and_read_the_configuration(self):
        self.assertEqual(self.collect.returncode, 0, self.collect.stderr[-2000:])
        self.assertEqual(self.export.returncode, 0, self.export.stderr[-2000:])
        configs = list(self.work.glob("snapshots/*/R1/raw/show_running_config.txt"))
        self.assertEqual(len(configs), 1)
        text = configs[0].read_text(encoding="utf-8")
        self.assertIn("hostname R1", text)
        self.assertIn(collector.REDACTION_MARKER, text)
        # The session was echoed and kept, so the dialog is there to leak from.
        self.assertIn("Password:", self.collect.stdout)
        self.assertEqual(len(list(self.work.glob("snapshots/*/session.log"))), 1)
        self.assertIsNotNone(self.archive)

    def test_nothing_printed_holds_a_secret(self):
        for name, text in (
            ("collect stdout", self.collect.stdout), ("collect stderr", self.collect.stderr),
            ("export stdout", self.export.stdout), ("export stderr", self.export.stderr),
        ):
            for secret in EVERY_SECRET:
                with self.subTest(stream=name, secret=secret):
                    self.assertNotIn(secret, text)

    def test_no_file_the_run_wrote_holds_a_secret(self):
        files = [path for path in self.written() if path.is_file()]
        self.assertGreaterEqual(len(files), 7)
        for path in files:
            data = path.read_bytes()
            for secret in EVERY_SECRET:
                with self.subTest(file=str(path.relative_to(self.work)), secret=secret):
                    self.assertNotIn(secret.encode(), data)

    def test_no_member_of_the_archive_holds_a_secret_and_the_testbed_in_it_is_redacted(self):
        with tarfile.open(self.archive) as tar:
            members = {info.name: tar.extractfile(info).read() for info in tar if info.isfile()}
        testbeds = [name for name in members if name.endswith("/testbed.yaml")]
        self.assertEqual(len(testbeds), 1)
        self.assertIn(collector.REDACTION_MARKER.encode(), members[testbeds[0]])
        self.assertIn(b"%ENV{LAB_ENABLE_PASSWORD}", members[testbeds[0]])
        for name, data in members.items():
            # No dialog and no log goes into an archive.
            self.assertFalse(name.endswith(".log"), name)
            for secret in EVERY_SECRET:
                with self.subTest(member=name, secret=secret):
                    self.assertNotIn(secret.encode(), data)

    def test_everything_written_is_its_owner_s_alone_under_umask_022(self):
        for path in self.written():
            with self.subTest(path=str(path.relative_to(self.work))):
                self.assertEqual(_mode(path), 0o700 if path.is_dir() else 0o600)

    def test_nothing_is_left_in_the_home_or_the_temporary_directory(self):
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertEqual(list(self.scratch.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
