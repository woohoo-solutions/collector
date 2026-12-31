"""0.5.1: how many passwords a device, or an account, is sent.

Each class is one defect of 0.5.0, reproduced against unicon's own
exceptions, mock devices and local servers on 127.0.0.1 only; its test
failed on 0.5.0.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import pty
import select
import shlex
import shutil
import subprocess
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

from netstate import collector, legacyssh, resilience
from netstate.resilience import Resilience
from tests.test_access_policy import ADDRESS, LadderTestCase
from tests.test_collector_enable import CONNECT_FAILED

try:
    import unicon  # noqa: F401 - imported only to learn whether it is installed
    from unicon import Connection
    HAVE_UNICON = True
except Exception:  # noqa: BLE001 - any import failure means "not here"
    HAVE_UNICON = False


def unicon_timeout() -> Exception:
    """What unicon itself raises for a connect that only timed out: no prompt, no password."""
    connection = Connection(
        hostname="r1", start=["sleep 30"], os="iosxe", connection_timeout=2, log_stdout=False,
        credentials={"default": {"username": "netops", "password": "login-secret"}},
    )
    try:
        connection.connect()
    except Exception as exc:  # noqa: BLE001 - the point is what it is
        return exc
    finally:
        try:
            connection.disconnect()
        except Exception:  # noqa: BLE001 - nothing was open
            pass
    raise AssertionError("the connect did not time out")


@unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
class ATimeoutIsNotARefusedPassword(unittest.TestCase):
    """unicon's timeout text lists the refusal patterns it waited for; that is no refusal."""

    @classmethod
    def setUpClass(cls):
        cls.timeout = unicon_timeout()

    def test_the_exception_alone_is_no_refusal(self):
        self.assertTrue("Login incorrect" in collector._chain_text(self.timeout))
        self.assertFalse(resilience.refusal_raised(self.timeout))

    def test_it_is_a_timeout_another_attempt_may_cure(self):
        self.assertEqual(
            collector.transient_connect_failure(self.timeout, "", credential_sent=False),
            resilience.TRANSIENT_TIMEOUT,
        )

    def test_a_timeout_after_a_password_prompt_is_still_no_refusal(self):
        # An AAA server that does not answer in time is not a wrong password.
        self.assertIsNone(
            collector.login_verdict(self.timeout, "netops@192.0.2.1's password: \n", hops=0)
        )

    def test_unicons_own_refusals_still_count(self):
        from unicon.core.errors import CredentialsExhaustedError, UniconAuthenticationError
        for exc in (
            CredentialsExhaustedError(creds_tried=["default"]),
            UniconAuthenticationError("Bad Password sent to device r1"),
            UniconAuthenticationError("Too many password retries"),
        ):
            with self.subTest(exc=type(exc).__name__):
                self.assertFalse(resilience.refusal_raised(RuntimeError("failed to connect")))
                wrapped = RuntimeError("failed to connect to r1")
                wrapped.__cause__ = exc
                self.assertTrue(resilience.refusal_raised(wrapped))

    def test_a_refused_enable_is_not_a_refused_login(self):
        from unicon.core.errors import UniconAuthenticationError
        self.assertFalse(resilience.refusal_raised(UniconAuthenticationError("Bad enable password sent to device r1")))
        self.assertFalse(resilience.refusal_raised(UniconAuthenticationError("Too many enable password retries")))


@unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
class ASlowFirstDeviceDoesNotStopTheEstate(unittest.TestCase):
    """End to end: three devices that only time out are three timeouts, not one 'auth' and two not tried."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.testbed = self.root / "testbed.yaml"
        blocks = "".join(textwrap.dedent(f"""
              r{index}:
                os: iosxe
                type: router
                connections:
                  cli: {{command: "sleep 40", protocol: unknown}}
            """) for index in (1, 2, 3))
        self.testbed.write_text(
            "testbed:\n  name: lab\n  credentials:\n    default: {username: netops, password: login-secret}\n"
            "devices:\n" + textwrap.indent(blocks, "  ")
        )

    def test_no_device_is_blamed_on_the_password(self):
        result = collector.run_collect(
            self.testbed, base_dir=self.root / "snapshots", connect_timeout=4, workers=3,
            host_keys="accept-new",
            resilience=Resilience.collector(connect_retries=0, login_interval=0.0, tcp_probe=0.0),
        )
        manifest = json.loads((Path(result["root"]) / "manifest.json").read_text()) \
            if "root" in result else result
        devices = manifest["devices"]
        causes = {name: entry.get("failure_cause") for name, entry in devices.items()}
        self.assertNotIn("auth", causes.values(), causes)
        self.assertNotIn("not-attempted", causes.values(), causes)
        self.assertFalse(manifest.get("logins_stopped"), manifest.get("logins_stopped"))


class EveryPromptUniconAnswersEndsTheLadder(LadderTestCase):
    """`Password for user@host:` is answered by unicon: no other way in is tried after it."""

    DIALOG = (
        f"+++ connection to spawn: ssh -l netops {ADDRESS} +++\n"
        f"Password for netops@{ADDRESS}: \n"
        f"Connection closed by {ADDRESS} port 22\n"
    )

    def test_no_relay_and_no_telnet_after_it(self):
        device = self.device(self.DIALOG, "sw-1#\n", errors=[CONNECT_FAILED, None])
        self.relay(device)
        outcome = self.collect(device)
        self.assertFalse(outcome.connected)
        self.assertEqual(len(device.steps), 1)
        self.patched["port_answers"].assert_not_called()

    def test_it_is_read_as_a_refusal(self):
        self.assertEqual(collector.login_verdict(None, self.DIALOG), collector.VERDICT_CLOSED)
        self.assertTrue(collector.credentials_reached(collector.device_words(self.DIALOG)))

    def test_last_login_is_no_prompt(self):
        self.assertFalse(collector.credentials_reached("Last login: Tue Dec 29 10:00:00 2026 from 192.0.2.9\n"))


@unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
class EveryPromptFormUniconAnswersIsACredentialPrompt(unittest.TestCase):
    """A table from unicon's own patterns: each form it answers counts as a credential asked for."""

    FORMS = {
        "username": ("Username:", "Username: ", "username:", "login:", "Router login: ", "User Name Username:"),
        "password": ("Password:", "Password: ", "password:", "Password for admin@192.0.2.1:",
                     "Password for admin:", "netops@192.0.2.1's password: "),
        "passphrase_prompt": ("Enter passphrase for key '/home/netops/.ssh/id_ed25519':",),
    }

    def test_each_form(self):
        import re

        from unicon.plugins.generic.patterns import GenericPatterns
        patterns = GenericPatterns()
        for name, forms in self.FORMS.items():
            for form in forms:
                with self.subTest(form=form):
                    self.assertTrue(re.search(getattr(patterns, name), form, re.M), f"unicon does not answer {form!r}")
                    dialog = f"+++ connection to spawn: ssh -l netops 192.0.2.1 +++\n{form}\n"
                    self.assertTrue(collector.credentials_reached(collector.device_words(dialog)))
                    self.assertIsNone(collector.ssh_failure_kind(dialog))

    def test_last_login_is_not_one(self):
        import re

        from unicon.plugins.generic.patterns import GenericPatterns
        form = "Last login: Tue Dec 29 10:00:00 2026 from 192.0.2.9"
        self.assertIsNone(re.search(GenericPatterns().username, form, re.M))
        self.assertFalse(collector.credentials_reached(form))


FAST_DEVICE = """
import sys, time
time.sleep(0.3)
sys.stdout.write("Password: "); sys.stdout.flush()
line = sys.stdin.readline()
with open(sys.argv[1], "a") as typed:
    typed.write(sys.argv[2] + "\\n")
print("\\nConnection closed by 192.0.2.1 port 22"); sys.stdout.flush()
time.sleep(0.3)
"""


@unittest.skipUnless(HAVE_UNICON, "unicon is not installed")
class APromptPrintedBeforeUniconsOwnLineIsStillAPrompt(unittest.TestCase):
    """A device that asks for the password within a second of the spawn: unicon logs it above its own line."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)
        self.script = self.root / "fast.py"
        self.script.write_text(FAST_DEVICE)
        self.typed = self.root / "typed.txt"

    def write_testbed(self, names):
        import sys
        blocks = "".join(
            f"  {name}:\n    os: iosxe\n    type: router\n    connections:\n      cli:\n"
            f"        command: \"{sys.executable} {self.script} {self.typed} {name}\"\n        protocol: unknown\n"
            for name in names
        )
        path = self.root / "testbed.yaml"
        path.write_text(
            "testbed:\n  name: lab\n  credentials:\n    default: {username: netops, password: Wr0ngPw}\n"
            "devices:\n" + blocks
        )
        return path

    def test_the_log_unicon_writes_holds_the_prompt_for_the_reading(self):
        from pyats.topology import loader
        device = loader.load(str(self.write_testbed(["r1"]))).devices["r1"]
        log = self.root / "r1.log"
        with contextlib.suppress(Exception):
            device.connect(log_stdout=False, connection_timeout=5, logfile=str(log), learn_hostname=True)
        dialog = log.read_text()
        self.assertLess(dialog.index("Password:"), dialog.index("%UNICON-INFO: connection to r1"))
        self.assertTrue(collector.credentials_reached(collector.device_words(dialog)))
        self.assertIn(collector.login_verdict(None, dialog), (collector.VERDICT_REFUSED, collector.VERDICT_CLOSED))

    def test_three_such_devices_are_sent_the_wrong_password_once_in_all(self):
        collector.run_collect(
            self.write_testbed(["r1", "r2", "r3"]), base_dir=self.root / "snapshots", connect_timeout=5, workers=3,
            host_keys="accept-new",
            resilience=Resilience.collector(connect_retries=0, login_interval=0.0, tcp_probe=0.0),
        )
        typed = self.typed.read_text().split() if self.typed.exists() else []
        # The canary alone: it refused, and nobody else was sent the password.
        self.assertEqual(len(typed), 1, typed)


@unittest.skipUnless(legacyssh.available(), "needs asyncssh")
class OneWrongPasswordIsOneAttempt(unittest.TestCase):
    """The Collector's own ssh client sends one password per login, by whichever method is asked."""

    METHODS = ("kbdint", "password")
    PROMPT = "Password: "

    def setUp(self):
        import asyncssh

        methods = self.METHODS
        challenge = self.PROMPT

        legacyssh._quiet()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        self.attempts: list[str] = []
        attempts = self.attempts
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return "password" in methods

            def validate_password(self, username, password):
                attempts.append(f"password {password}")
                return False

            def kbdint_auth_supported(self):
                return "kbdint" in methods

            def get_kbdint_challenge(self, username, lang, submethods):
                attempts.append("kbdint request")
                return "", "", "", [(challenge, False)]

            def validate_kbdint_response(self, username, responses):
                attempts.append(f"kbdint response {responses}")
                return False

        async def start():
            self.server = await asyncssh.create_server(
                Server, "127.0.0.1", 0, server_host_keys=[host_key],
            )
            self.port = self.server.sockets[0].getsockname()[1]
            ready.set()

        def run():
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(start())
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.assertTrue(ready.wait(10), "the test server did not start")
        self.addCleanup(self.stop)
        public = host_key.export_public_key("openssh").decode().split()
        self.pins = self.dir / "known_hosts"
        self.pins.write_text(f"[127.0.0.1]:{self.port} {public[0]} {public[1]}\n")

    def stop(self):
        self.loop.call_soon_threadsafe(self.server.close)
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()

    def read(self, fd, until=None, timeout=10.0):
        seen = b""
        deadline = time.monotonic() + timeout
        while until is None or until.encode() not in seen:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                break
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            seen += chunk
        return seen.decode(errors="replace")

    def login(self, *typed: bytes) -> str:
        controller, terminal = pty.openpty()
        command = legacyssh.relay_command("127.0.0.1", self.port, "netops", self.pins)
        process = subprocess.Popen(
            shlex.split(command), stdin=terminal, stdout=terminal, stderr=terminal,
            cwd=Path(__file__).resolve().parents[1], close_fds=True,
        )
        os.close(terminal)
        self.addCleanup(lambda: (process.poll() is None and process.kill(), os.close(controller)))
        asked = self.PROMPT.strip() if "kbdint" in self.METHODS else "Password:"
        self.assertIn(asked, self.read(controller, asked))
        os.write(controller, typed[0])
        after = self.read(controller, timeout=3.0)
        # A second credential (unicon's login_creds) typed all the same: it
        # must reach no server, because no second prompt is opened for it.
        for more in typed[1:]:
            with contextlib.suppress(OSError):
                os.write(controller, more)
            after += self.read(controller, timeout=1.5)
        process.wait(10)
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("Permission denied", after)
        self.assertLessEqual(after.count("Permission denied, please try again."), 1, after)
        return after

    def test_one_wrong_password_reaches_the_server_once(self):
        after = self.login(b"wrongpw\r")
        self.assertEqual(self.attempts, self.expected("wrongpw"), after)
        self.assertNotIn(self.PROMPT.strip(), after)

    def test_a_second_credential_typed_after_it_reaches_no_server(self):
        after = self.login(b"wrongpw\r", b"secondpw\r")
        self.assertEqual(self.attempts, self.expected("wrongpw"), after)

    def expected(self, password: str) -> list[str]:
        if "kbdint" in self.METHODS:
            return ["kbdint request", f"kbdint response ['{password}']"]
        return [f"password {password}"]


@unittest.skipUnless(legacyssh.available(), "needs asyncssh")
class OneWrongPasswordIsOneAttemptOnAKbdintOnlyServer(OneWrongPasswordIsOneAttempt):
    METHODS = ("kbdint",)


@unittest.skipUnless(legacyssh.available(), "needs asyncssh")
class OneWrongPasswordIsOneAttemptOnAPasswordOnlyServer(OneWrongPasswordIsOneAttempt):
    METHODS = ("password",)


# Round 3: a first round that does not say "password" is the one answer too.
for _prompt in ("Enter PASSCODE: ", "Lozinka: ", "Passwort: ", "Kennwort: ", "Token: "):
    _name = "OneWrongAnswerIsOneAttemptAt_" + "".join(ch for ch in _prompt if ch.isalpha())
    globals()[_name] = unittest.skipUnless(legacyssh.available(), "needs asyncssh")(
        type(_name, (OneWrongPasswordIsOneAttempt,), {"METHODS": ("kbdint",), "PROMPT": _prompt})
    )

@unittest.skipUnless(legacyssh.available(), "needs asyncssh")
class ASecondChallengeThatIsNoPasswordGoesThrough(OneWrongPasswordIsOneAttempt):
    """Keyboard-interactive in two rounds: the password, then a passcode. The second is no second attempt."""

    METHODS = ("kbdint",)

    def setUp(self):
        import asyncssh

        legacyssh._quiet()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        attempts: list[str] = []
        self.attempts = attempts
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        class Server(asyncssh.SSHServer):
            def begin_auth(self, username):
                return True

            def kbdint_auth_supported(self):
                return True

            def get_kbdint_challenge(self, username, lang, submethods):
                attempts.append("kbdint request")
                return "", "", "", [("Password: ", False)]

            def validate_kbdint_response(self, username, responses):
                attempts.append(f"kbdint response {responses}")
                if responses == ["right-pw"]:
                    return "", "", "", [("Enter PASSCODE: ", False)]
                return responses == ["48291377"]

        async def shell(process):
            process.stdout.write("\r\nR1#")
            await process.stdin.readline()
            process.exit(0)

        async def start():
            self.server = await asyncssh.create_server(
                Server, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=shell,
            )
            self.port = self.server.sockets[0].getsockname()[1]
            ready.set()

        def run():
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(start())
            self.loop.run_forever()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.assertTrue(ready.wait(10))
        self.addCleanup(self.stop)
        public = host_key.export_public_key("openssh").decode().split()
        self.pins = self.dir / "known_hosts"
        self.pins.write_text(f"[127.0.0.1]:{self.port} {public[0]} {public[1]}\n")

    def test_the_passcode_round_reaches_the_terminal_and_the_login_works(self):
        controller, terminal = pty.openpty()
        command = legacyssh.relay_command("127.0.0.1", self.port, "netops", self.pins)
        process = subprocess.Popen(
            shlex.split(command), stdin=terminal, stdout=terminal, stderr=terminal,
            cwd=Path(__file__).resolve().parents[1], close_fds=True,
        )
        os.close(terminal)
        self.addCleanup(lambda: (process.poll() is None and process.kill(), os.close(controller)))
        self.read(controller, "Password:")
        os.write(controller, b"right-pw\r")
        said = self.read(controller, "PASSCODE:")
        self.assertIn("Enter PASSCODE:", said)
        os.write(controller, b"48291377\r")
        said = self.read(controller, "R1#")
        self.assertIn("R1#", said)
        self.assertNotIn("Permission denied", said)
        self.assertEqual(self.attempts, ["kbdint request", "kbdint response ['right-pw']", "kbdint response ['48291377']"])

    # The cases of the parent class are not this server's.
    test_one_wrong_password_reaches_the_server_once = None  # type: ignore[assignment] - not this server's case
    test_a_second_credential_typed_after_it_reaches_no_server = None  # type: ignore[assignment] - not this server's case


@unittest.skipUnless(legacyssh.available(), "needs asyncssh")
class ScriptedKeyboardInteractive(unittest.TestCase):
    """A local server that asks its rounds in one keyboard-interactive conversation, and what the relay answers."""

    def start(self, rounds: list[str], accept: bool):
        import asyncssh

        legacyssh._quiet()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)
        host_key = asyncssh.generate_private_key("ssh-ed25519")
        answers: list[str] = []
        self.answers = answers
        self.loop = asyncio.new_event_loop()
        ready = threading.Event()

        class Server(asyncssh.SSHServer):
            step = 0

            def begin_auth(self, username):
                return True

            def kbdint_auth_supported(self):
                return True

            def get_kbdint_challenge(self, username, lang, submethods):
                Server.step = 0
                return "", "", "", [(rounds[0], False)]

            def validate_kbdint_response(self, username, responses):
                answers.extend(responses)
                Server.step += 1
                if Server.step < len(rounds):
                    return "", "", "", [(rounds[Server.step], False)]
                return accept

        async def shell(process):
            process.stdout.write("\r\nR1#")
            await process.stdin.readline()
            process.exit(0)

        async def begin():
            self.server = await asyncssh.create_server(
                Server, "127.0.0.1", 0, server_host_keys=[host_key], process_factory=shell,
            )
            self.port = self.server.sockets[0].getsockname()[1]
            ready.set()

        def run():
            asyncio.set_event_loop(self.loop)
            self.loop.run_until_complete(begin())
            self.loop.run_forever()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.assertTrue(ready.wait(10))

        def stop():
            self.loop.call_soon_threadsafe(self.server.close)
            self.loop.call_soon_threadsafe(self.loop.stop)
            thread.join(5)
            self.loop.close()

        self.addCleanup(stop)
        public = host_key.export_public_key("openssh").decode().split()
        self.pins = self.dir / "known_hosts"
        self.pins.write_text(f"[127.0.0.1]:{self.port} {public[0]} {public[1]}\n")

    def login(self, typed: list[tuple[str, bytes]]) -> str:
        controller, terminal = pty.openpty()
        command = legacyssh.relay_command("127.0.0.1", self.port, "netops", self.pins)
        process = subprocess.Popen(
            shlex.split(command), stdin=terminal, stdout=terminal, stderr=terminal,
            cwd=Path(__file__).resolve().parents[1], close_fds=True,
        )
        os.close(terminal)
        self.addCleanup(lambda: (process.poll() is None and process.kill(), os.close(controller)))
        said = ""
        for prompt, answer in typed:
            said += OneWrongPasswordIsOneAttempt.read(self, controller, prompt, timeout=4.0)
            with contextlib.suppress(OSError):
                os.write(controller, answer)
        said += OneWrongPasswordIsOneAttempt.read(self, controller, "R1#", timeout=3.0)
        return said

    def test_a_reworded_re_ask_of_the_password_gets_one_answer(self):
        self.start(["Lozinka: "] + ["Pogresna lozinka. Lozinka: "] * 4, accept=False)
        self.login([("Lozinka:", b"wrong0\r"), ("Lozinka:", b"wrong1\r"), ("Lozinka:", b"wrong2\r")])
        self.assertEqual(self.answers, ["wrong0"])

    def test_password_then_passcode_works(self):
        self.start(["Password: ", "Enter PASSCODE: "], accept=True)
        said = self.login([("Password:", b"right-pw\r"), ("PASSCODE:", b"48291377\r")])
        self.assertEqual(self.answers, ["right-pw", "48291377"])
        self.assertIn("R1#", said)

    def test_password_then_an_otp_password_works(self):
        self.start(["Password: ", "OTP password: "], accept=True)
        said = self.login([("Password:", b"right-pw\r"), ("OTP password:", b"482913\r")])
        self.assertEqual(self.answers, ["right-pw", "482913"])
        self.assertIn("R1#", said)

    def test_a_re_ask_of_the_same_second_factor_gets_one_answer(self):
        # pam_duo style: the factor is asked again in the same conversation.
        self.start(["Password: ", "Duo passcode: ", "Duo passcode: ", "Duo passcode: "], accept=False)
        self.login([("Password:", b"right-pw\r"), ("passcode:", b"111111\r"), ("passcode:", b"222222\r")])
        self.assertEqual(self.answers, ["right-pw", "111111"])


class TheLoginCheckCountsAsTheCollectionDoes(unittest.TestCase):
    """`init --check`: the same verdict, the same keys, and nothing after the login."""

    CLOSED = "netops@192.0.2.1's password: \nConnection to 192.0.2.1 closed by remote host.\n"

    def setUp(self):
        from tests import test_logincheck
        self.module = test_logincheck
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root, True)

    def run_check(self, names, script, credentials=None, errors=None, testbed_path="testbed.yaml"):
        from netstate.logincheck import check_logins
        from netstate.testbedgen import EstatePlan
        connects: list[str] = []
        seen: list[dict] = []
        fake = self.module.FakeDevice

        class Device(fake):
            def connect(self, **kwargs):
                seen.append(kwargs)
                if errors and self.name in errors:
                    self._connects.append(self.name)
                    if self.name in script:
                        Path(kwargs["logfile"]).write_text(script[self.name], encoding="utf-8")
                    raise errors[self.name]
                super().connect(**kwargs)

        devices = {}
        for index, name in enumerate(names, 1):
            device = Device(name, f"192.0.2.{index}", script, connects)
            device.credentials = (credentials or {}).get(name, {})
            devices[name] = device
        testbed = types_namespace(devices=devices)
        import sys
        import types
        from unittest import mock
        genie = types.ModuleType("genie")
        genie_testbed = types.ModuleType("genie.testbed")
        genie_testbed.load = lambda path: testbed
        with mock.patch.dict(sys.modules, {"genie": genie, "genie.testbed": genie_testbed}), \
                mock.patch.dict(os.environ), \
                mock.patch.object(collector, "login_dialog", new=lambda prompts: None):
            report = check_logins(EstatePlan(name="lab"), testbed_path)
        return report, connects, seen

    def test_a_connection_closed_after_the_password_is_a_refusal(self):
        names = ["r1", "r2", "r3", "r4"]
        report, connects, _ = self.run_check(
            names, {name: self.CLOSED for name in names},
            errors={name: ConnectionError(f"failed to connect to {name}") for name in names},
        )
        self.assertEqual(connects, ["r1", "r2"])
        self.assertTrue(report.stopped)

    def test_nothing_after_the_login_is_sent(self):
        _, _, seen = self.run_check(["r1"], {})
        self.assertTrue(seen[0].get("mit"))

    def test_two_sets_with_one_username_are_one_account(self):
        testbed = self.root / "testbed.yaml"
        testbed.write_text(
            "devices:\n  r1:\n    os: iosxe\n  r2:\n    os: iosxe\n"
            "  r3:\n    os: iosxe\n    credentials:\n      default:\n"
            "        username: \"%ENV{DISCONET_USERNAME_2}\"\n"
            "  r4:\n    os: iosxe\n    credentials:\n      default:\n"
            "        username: \"%ENV{DISCONET_USERNAME_2}\"\n",
            encoding="utf-8",
        )
        one = {"default": {"username": "netops", "password": "first-secret"}}
        two = {"default": {"username": "netops", "password": "second-secret"}}
        names = ["r1", "r3", "r2", "r4"]
        _, connects, _ = self.run_check(
            names, {name: "refused" for name in names},
            credentials={"r1": one, "r2": one, "r3": two, "r4": two}, testbed_path=testbed,
        )
        self.assertEqual(connects, ["r1", "r3"])

    def test_an_echoed_passcode_is_not_printed(self):
        credentials = {"r1": {"default": {"username": "netops", "password": "48291377"}}}
        error = TimeoutError("timeout occurred: Got: 'Enter PASSCODE: 48291377\r\njump$ '")
        report, _, _ = self.run_check(["r1"], {}, credentials=credentials, errors={"r1": error})
        self.assertNotIn("48291377", report.checks[0].error)


class AJumpHostIsSentNoMorePasswordsThanTheLimit(unittest.TestCase):
    """A jump host slow to refuse is not given a third password after the gate's hold."""

    def test_a_slow_refusal_at_the_hop_holds_the_next_login(self):
        governor = resilience.LoginGovernor(Resilience.collector(login_hold=0.5, login_interval=0.0))
        typed: list[float] = []
        lock = threading.Lock()
        start = time.monotonic()

        def login(name):
            try:
                with governor.gate("set-1", ("jh1",), name) as gate:
                    gate.watch(lambda: True)  # at the jump host's password prompt
                    with lock:
                        typed.append(round(time.monotonic() - start, 1))
                    time.sleep(0.8)
                    gate.verdict(True, " on the way, at the jump host jh1", "jh1")
            except resilience.LoginsStopped:
                pass

        workers = [threading.Thread(target=login, args=(f"R{n}",), daemon=True) for n in range(5)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(10)
        self.assertEqual(governor.refusals("jump:jh1"), 2, typed)
        self.assertEqual(len(typed), 2, typed)


class APromptAfterTheHoldIsTheDocumentedGap(unittest.TestCase):
    """The owner chose speed: a prompt that comes after the hold may let a third login reach its prompt.

    The review's timing: the prompt at 0.6 s, the refusal 0.8 s after it. With
    a hold of 0.5 s that is the documented gap; raising the hold past the
    prompt's delay closes it, which is the advice the documents give.
    """

    def passwords_sent(self, hold: float) -> list[str]:
        governor = resilience.LoginGovernor(Resilience.collector(login_hold=hold, login_interval=0.0))
        typed: list[str] = []
        lock = threading.Lock()

        def login(name):
            try:
                with governor.gate("set-1", (), name, account="user:admin") as gate:
                    asked = time.monotonic() + 0.6
                    gate.watch(lambda: time.monotonic() >= asked)
                    time.sleep(0.6)
                    with lock:
                        typed.append(name)
                    time.sleep(0.8)
                    gate.verdict(True)
            except resilience.LoginsStopped:
                pass

        workers = [threading.Thread(target=login, args=(f"R{n}",), daemon=True) for n in range(5)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(15)
        return typed

    def test_a_prompt_later_than_the_hold_can_let_a_third_login_in(self):
        # A third, or more: the gap the documents name.
        self.assertGreater(len(self.passwords_sent(0.5)), 2)

    def test_the_stop_says_so_when_more_logins_were_under_way(self):
        # Round 6: "no further login was attempted ... does not lock the
        # account" was said while further logins had already started.
        said: list[str] = []
        governor = resilience.LoginGovernor(Resilience.collector(login_hold=0.5, login_interval=0.0),
                                            announce=said.append)
        gates = [governor.gate("set-1", (), f"R{n}") for n in range(3)]
        for gate in gates:
            gate.__enter__()
        gates[0].verdict(True)
        gates[1].verdict(True)
        for gate in gates:
            gate.__exit__(None, None, None)
        self.assertEqual(len(said), 1)
        self.assertIn("had already started", said[0])
        self.assertNotIn("does not lock the account", said[0])

    def test_a_hold_longer_than_the_prompt_takes_keeps_it_to_two(self):
        self.assertEqual(len(self.passwords_sent(1.0)), 2)


class TwoSilentLoginsDoNotStallTheCredential(unittest.TestCase):
    """Round 3: two TCP-open but silent servers held every other login until the connect timeout."""

    def test_the_others_start_after_the_hold_not_the_timeout(self):
        governor = resilience.LoginGovernor(Resilience.collector(login_hold=1.0, login_interval=0.0))
        start = time.monotonic()
        started: list[float] = []
        lock = threading.Lock()

        def silent(name):
            with governor.gate("set-1", (), name) as gate:
                gate.watch(lambda: False)
                time.sleep(6.0)  # the connect timeout, nothing said

        def ordinary(name):
            with governor.gate("set-1", (), name) as gate:
                with lock:
                    started.append(time.monotonic() - start)
                gate.verdict(False)

        threads = [threading.Thread(target=silent, args=(f"dead{n}",), daemon=True) for n in range(2)]
        for thread in threads:
            thread.start()
        time.sleep(0.1)
        others = [threading.Thread(target=ordinary, args=(f"R{n}",), daemon=True) for n in range(3)]
        for thread in others:
            thread.start()
        for thread in others:
            thread.join(10)
        self.assertEqual(len(started), 3)
        self.assertLess(max(started), 3.0, started)
        for thread in threads:
            thread.join(10)


class AJumpHostsAccountIsTheDevicesAccountToo(unittest.TestCase):
    """A refusal at the hop counts under the hop's own username, which devices reached directly may share."""

    def test_one_hop_refusal_and_one_direct_refusal_stop_the_username(self):
        said: list[str] = []
        governor = resilience.LoginGovernor(Resilience.collector(login_interval=0.0), announce=said.append)
        hop_keys = {"jh1": ("jh-credential", "user:admin")}
        with governor.gate("set-1", ("jh1",), "behind", account="user:admin", hop_keys=hop_keys) as gate:
            gate.verdict(True, " on the way, at the jump host jh1", "jh1")
        self.assertEqual(governor.refusals("user:admin"), 1)
        with governor.gate("set-1", (), "direct0", account="user:admin") as gate:
            gate.verdict(True)
        self.assertIsNotNone(governor.blocked("set-1", (), "user:admin"))
        with self.assertRaises(resilience.LoginsStopped):
            with governor.gate("set-1", (), "direct1", account="user:admin"):
                self.fail("a third password was sent to the account")


class AJumpHostsRefusalSparesWhatIsProven(unittest.TestCase):
    """The hop branch: a refusal at the jump host stops no username that has been, or may be, accepted."""

    def test_s10_jump_a_proven_direct_set_goes_on(self):
        said: list[str] = []
        governor = resilience.LoginGovernor(Resilience.collector(login_interval=0.0), announce=said.append)
        with governor.gate("set-1", (), "a1", account="user:admin", alone=True) as gate:
            gate.verdict(False)
        hop_keys = {"jh1": ("jh-credential", "user:admin")}
        with governor.gate("set-2", ("jh1",), "b1", account="user:admin", alone=True, hop_keys=hop_keys) as gate:
            gate.verdict(True, " on the way, at the jump host jh1", "jh1")
        self.assertIsNone(governor.blocked("set-1", (), "user:admin"))

    def test_s8_localjump_a_jump_hosts_local_account_does_not_stop_the_directory_one(self):
        said: list[str] = []
        governor = resilience.LoginGovernor(Resilience.collector(login_interval=0.0), announce=said.append)
        hop_keys = {"jh1": ("jh-local", "user:admin")}
        with governor.gate("set-1", ("jh1",), "behind", account="user:admin", alone=True, hop_keys=hop_keys) as gate:
            gate.verdict(True, " on the way, at the jump host jh1", "jh1")
        # The direct devices log in with their own password: not untried.
        self.assertIsNone(governor.blocked("set-2", (), "user:admin"))
        with governor.gate("set-2", (), "direct0", account="user:admin", alone=True) as gate:
            gate.verdict(False)
        self.assertIsNone(governor.blocked("set-2", (), "user:admin"))

    def test_a_username_stop_after_two_is_announced(self):
        said: list[str] = []
        governor = resilience.LoginGovernor(Resilience.collector(login_interval=0.0), announce=said.append)
        hop_keys = {"jh1": ("jh-credential", "user:admin")}
        for name in ("b1", "b2"):
            with governor.gate("set-2", ("jh1",), name, account="user:admin", hop_keys=hop_keys) as gate:
                gate.verdict(True, " on the way, at the jump host jh1", "jh1")
        self.assertIsNotNone(governor.stopped("user:admin"))
        self.assertTrue(any("user:admin" in line or "username" in line for line in said), said)


class OneUsernameInAnyCaseIsOneAccount(unittest.TestCase):
    def test_admin_and_Admin(self):
        self.assertEqual(resilience.account_key("Admin"), resilience.account_key("admin"))


class ACanaryRefusalDoesNotStopAProvenPassword(unittest.TestCase):
    """Set 2's canary refused, set 1 already proven with the same username: set 1 goes on."""

    def test_the_proven_set_is_still_tried(self):
        governor = resilience.LoginGovernor(Resilience.collector(login_interval=0.0))
        with governor.gate("set-1", (), "a1", account="user:admin", alone=True) as gate:
            gate.verdict(False)
        with governor.gate("set-2", (), "b1", account="user:admin", alone=True) as gate:
            gate.verdict(True)
        self.assertIsNotNone(governor.stopped("set-2"))
        self.assertIsNone(governor.blocked("set-1", (), "user:admin"))

    def test_with_nothing_proven_the_username_still_stops_at_once(self):
        governor = resilience.LoginGovernor(Resilience.collector(login_interval=0.0))
        with governor.gate("set-2", (), "b1", account="user:admin", alone=True) as gate:
            gate.verdict(True)
        self.assertIsNotNone(governor.blocked("set-1", (), "user:admin"))


def types_namespace(**kwargs):
    from types import SimpleNamespace
    return SimpleNamespace(**kwargs)


if __name__ == "__main__":
    unittest.main()
