"""What a failure says never repeats a secret.

A library that fails says why by quoting what it was reading: a parser
quotes the line it could not read, unicon quotes the buffer it was waiting
on, a loader prints the mapping it was handed. In a collection what was
being read is a device's configuration, so the quoted text can be a
community, a password or a key. The collector puts such a failure in four
places: a command's `detail` and a device's `error` (both in the manifest,
which an export carries), `collect.log`, where the "unexpected error" branch
also writes the whole traceback, and the terminal.

Every one of them is held here against the same planted values, in the
positions the line rules of `redact` do not read on their own: inside
quotes, in the middle of a sentence, in a buffer whose line breaks are
escaped, in a printed mapping. And the other half: a failure still names
its type, its device and what failed, and the diagnostics an engineer
acts on are kept word for word.

Public scope: no device, no address beyond the documentation ranges. Every
secret here is made up for the test.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import logging
import pkgutil
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import netstate
from netstate import cli, collector
from netstate.collector import (
    REDACTION_MARKER,
    CommandPolicy,
    Snapshot,
    _collect_command,
    describe_failure,
    summarise_error,
)
from tests.test_collector_collection import FakeDevice, RunCollectTestCase, UniconTranscriptDevice
from tests.test_collector_enable import OwnTempDirectoryTestCase, RecordingDevice

COMMUNITY = "PlantedCommunity55"
PASSWORD = "PlantedUserPw99"
KEY = "PlantedOspfKey66"
HASH = "$1$PlantedHashAAAA"
LOGIN = "PlantedLoginPw77"
EVERY_SECRET = (COMMUNITY, PASSWORD, KEY, HASH, LOGIN)

COMMUNITY_LINE = f"snmp-server community {COMMUNITY} RO"

# One device line per kind of secret, as a configuration prints it.
DEVICE_LINES = (
    COMMUNITY_LINE,
    f"snmp-server host 192.0.2.9 version 2c {COMMUNITY}",
    f"username ops privilege 15 password 0 {PASSWORD}",
    f"enable secret 5 {HASH}",
    f"enable password {PASSWORD}",
    f"key-string {KEY}",
    f"ip ospf message-digest-key 1 md5 {KEY}",
    f"neighbor 192.0.2.1 password 7 {KEY}",
    f"tacacs-server key {KEY}",
    f"set snmp community {COMMUNITY} authorization read-only",
    f'authentication-key "{KEY}"; ## SECRET-DATA',
    f"pre-shared-key ascii-text {KEY}",
)

# The ways a library embeds such a line in what it raises.
EMBEDDINGS = {
    "in single quotes": "could not parse line '{line}' of the output",
    "in double quotes": 'no pattern matched "{line}" (line 14)',
    "after a colon, unquoted": "unexpected line 14: {line}",
    "in the middle of a sentence": "the reader stopped at {line}",
    "in a buffer with its line breaks escaped": (
        "Timeout occurred : Timeout value : 60 Last Command : show running-config "
        "Got : 'show running-config\\r\\nhostname R1\\r\\n{line}\\r\\nend\\r\\nR1#'"
    ),
    "on a line of its own": "the output could not be read:\nhostname R1\n{line}\nend",
    "indented, under a heading": "the output could not be read:\n  router ospf 1\n    {line}\n",
}

# What a library prints when it is handed a mapping or an argument.
PRINTED_VALUES = (
    f"connect() got credentials {{'default': {{'username': 'ops', 'password': '{PASSWORD}'}}}}",
    f'bad argument: {{"enable_password": "{PASSWORD}"}}',
    f"refused: password={PASSWORD}, username=ops",
    f"refused: secret = '{PASSWORD}'",
    f"snmp get failed, community: {COMMUNITY}",
    f"line 3: password: {PASSWORD}",
    f"auth_key={KEY!r} rejected",
)

# Diagnostics an engineer acts on, with the words the redaction keys on used
# as plain words. None holds a value, and each must come through whole.
KEPT_WHOLE = (
    "timeout occurred: timeout value: 120",
    "% Invalid input detected at '^' marker.",
    "connection reset by peer",
    "failed to connect to R1",
    "Host key verification failed.",
    "Unable to negotiate with 192.0.2.1 port 22: no matching key exchange method found. "
    "Their offer: diffie-hellman-group1-sha1",
    "Unable to negotiate with 192.0.2.1 port 22: no matching host key type found. "
    "Their offer: ssh-rsa",
    "Permission denied (publickey,password).",
    "Permission denied, please try again.",
    "% Authentication failed",
    "Authentication failed.",
    "Too many authentication failures",
    "Too many password retries",
    "% Bad secrets",
    "% Bad passwords",
    "% Login invalid",
    "% Access denied",
    "failed to authenticate with any of the credentials",
    "timed out waiting for the password prompt",
    "no parser for show ip ospf neighbor",
)


def holding(text: str) -> list[str]:
    """The planted secrets a text still holds."""
    return [secret for secret in EVERY_SECRET if secret in text]


class AFailureDetailNeverQuotesASecret(unittest.TestCase):
    """`summarise_error` and `describe_failure`: the text of every `detail` and `error`."""

    def test_the_reported_case_a_quoted_community(self):
        status, detail = describe_failure(
            ValueError(f"could not parse line '{COMMUNITY_LINE}'"), 60
        )
        self.assertEqual(status, "failed")
        self.assertNotIn(COMMUNITY, detail)
        self.assertIn(REDACTION_MARKER, detail)
        self.assertIn("ValueError: could not parse line 'snmp-server community", detail)

    def test_every_kind_of_secret_in_every_way_a_library_embeds_a_line(self):
        for how, template in EMBEDDINGS.items():
            for line in DEVICE_LINES:
                with self.subTest(how=how, line=line.split()[0:2]):
                    summary = summarise_error(RuntimeError(template.format(line=line)), 2000)
                    self.assertEqual(holding(summary), [], summary)
                    self.assertIn(REDACTION_MARKER, summary)
                    self.assertTrue(summary.startswith("RuntimeError: "), summary)
                    if "SECRET-DATA" not in line:
                        # The library's own words before the line. A line Junos
                        # marks as secret and `redact` cannot read word by word
                        # is cut at its first word, as it is in device output.
                        self.assertIn(template.split("{line}")[0].split("\n")[0][:12], summary)

    def test_a_printed_mapping_or_argument(self):
        for text in PRINTED_VALUES:
            with self.subTest(text=text[:24]):
                summary = summarise_error(TypeError(text), 2000)
                self.assertEqual(holding(summary), [], summary)
                self.assertIn(REDACTION_MARKER, summary)
                self.assertTrue(summary.startswith("TypeError: " + text[:8]), summary)
        self.assertIn("username=ops", summarise_error(TypeError(PRINTED_VALUES[2])))
        self.assertIn("'username': 'ops'", summarise_error(TypeError(PRINTED_VALUES[0])))

    def test_what_follows_a_quoted_line_is_kept(self):
        summary = summarise_error(
            ValueError(f"could not parse '{COMMUNITY_LINE}' at line 14 of show running-config")
        )
        self.assertNotIn(COMMUNITY, summary)
        self.assertIn("at line 14 of show running-config", summary)

    def test_a_secret_that_holds_the_quote_is_not_left_with_a_tail(self):
        summary = summarise_error(
            ValueError(f"could not parse 'enable password Pl4nted'{PASSWORD}' here")
        )
        self.assertNotIn(PASSWORD, summary)
        self.assertNotIn("Pl4nted", summary)

    def test_the_limit_is_applied_to_the_redacted_text_so_a_cut_cannot_free_a_value(self):
        for limit in range(40, 130):
            summary = summarise_error(
                ValueError(f"could not parse line '{COMMUNITY_LINE}' " + "x" * 200), limit
            )
            self.assertLessEqual(len(summary), limit + 1)
            self.assertEqual(
                [part for part in (COMMUNITY, COMMUNITY[:8]) if part in summary], [], summary
            )

    def test_a_credential_of_the_testbed_is_taken_out_wherever_it_stands(self):
        error = RuntimeError(f"spawn ssh ops@192.0.2.1 answered {LOGIN} at the wrong prompt")
        self.assertIn(
            LOGIN, summarise_error(error), "the value is known to no rule, only to the run"
        )
        with collector.known_secrets({LOGIN}):
            summary = summarise_error(error)
        self.assertNotIn(LOGIN, summary)
        self.assertIn("RuntimeError: spawn ssh ops@192.0.2.1 answered", summary)
        self.assertIn(LOGIN, summarise_error(error), "and to no run after it")

    def test_redacting_twice_changes_nothing(self):
        for template in EMBEDDINGS.values():
            once = summarise_error(RuntimeError(template.format(line=COMMUNITY_LINE)), 2000)
            twice = collector.redact_message(once)
            self.assertEqual(once, twice)


# What else a library puts directly before a line it quotes: no space, no
# plain quote. Found in review, each with a community going through whole.
CLOSE_EMBEDDINGS = {
    "after a terminal sequence, escaped": "Got : 'show run\\r\\n\\x1b[K{line}\\r\\nR1#'",
    "after a cursor move, escaped": "Got : '\\x1b[2;1H{line}'",
    "after echoed backspaces, escaped": "Got : 'show run\\x08\\x08{line}\\r\\nR1#'",
    "after a line break by its number": "Got : 'show run\\x0d\\x0a{line}\\x0d\\x0aR1#'",
    "after a unicode escape": "buffer 'a\\u000a{line}'",
    "in angle brackets": "error on R1 while reading <{line}>",
    "in typographic quotes": "no pattern matched \u201c{line}\u201d",
    "in guillemets": "no match:\u00ab{line}\u00bb",
    "as an added line of a diff": "unexpected change:\n+{line}\n-hostname R1",
    "as a removed line of a diff": "unexpected change:\n-{line}",
    "after a list number": "lines not read: [14]{line}",
    "between slashes": "no line matches /{line}/",
    "between asterisks": "stopped at *{line}*",
    "after a no-break space": "stopped at\u00a0{line}",
    "after an ellipsis": "\u2026{line}",
    "after a percent sign": "%{line}",
    "after a comment mark": "!{line}",
}

# A value printed beside its name in more than one word, or behind a quote
# that does not end it.
PRINTED_IN_PARTS = (
    (f"line 3: password: 7 {KEY}", "line 3: password: "),
    (f"enable secret: 5 {HASH}", "enable secret: "),
    (f"key-string: 7 {KEY}", "key-string: "),
    (f"'password': ('7', '{KEY}') was refused", "'password': "),
    (f"password = {{'type': 7, 'value': '{KEY}'}}, username=ops", "password = "),
    (f"'password': ['{PASSWORD}', '{KEY}']", "'password': "),
    (f"password='{PASSWORD}", "password="),
    (f'password="{PASSWORD} is not accepted', "password="),
    (f"password='it''{PASSWORD}'", "password="),
    (f"password='Pl4n'{PASSWORD}' refused", "password="),
    (f"password=`Pl4n`{PASSWORD}`", "password="),
)


class ALineIsFoundWhateverStandsBeforeIt(unittest.TestCase):
    """Review of the first fix: a line was only looked for after a space, a quote or a bracket."""

    def test_every_kind_of_secret_behind_every_other_thing_a_library_writes(self):
        for how, template in CLOSE_EMBEDDINGS.items():
            for line in DEVICE_LINES:
                error = RuntimeError(template.format(line=line))
                for name, said in (
                    ("summary", summarise_error(error, 2000)),
                    ("detail", collector.error_line(error)),
                    ("traceback", collector.format_exception_redacted(error)),
                ):
                    with self.subTest(how=how, line=line.split()[0:2], where=name):
                        self.assertEqual(holding(said), [], said)
                        if name != "detail" or "\n" not in template:
                            self.assertIn(REDACTION_MARKER, said)
                        self.assertIn("RuntimeError: ", said)

    def test_the_library_s_words_before_such_a_line_are_kept(self):
        summary = summarise_error(
            RuntimeError(CLOSE_EMBEDDINGS["in angle brackets"].format(line=COMMUNITY_LINE))
        )
        self.assertTrue(
            summary.startswith("RuntimeError: error on R1 while reading <snmp-server community "),
            summary,
        )

    def test_a_value_printed_in_more_than_one_word_or_behind_an_open_quote(self):
        for text, kept in PRINTED_IN_PARTS:
            with self.subTest(text=text[:24]):
                summary = summarise_error(TypeError(text), 2000)
                self.assertEqual(holding(summary), [], summary)
                self.assertNotIn("Pl4n", summary)
                self.assertTrue(summary.startswith(f"TypeError: {kept}{REDACTION_MARKER}"), summary)
        self.assertIn(
            "username=ops", summarise_error(TypeError(PRINTED_IN_PARTS[4][0])),
            "what follows the mapping is kept",
        )
        self.assertIn("was refused", summarise_error(TypeError(PRINTED_IN_PARTS[3][0])))

    def test_a_plain_value_still_ends_where_it_did(self):
        self.assertEqual(
            summarise_error(TypeError(f"refused: password={PASSWORD} 7 times, username=ops")),
            f"TypeError: refused: password={REDACTION_MARKER} 7 times, username=ops",
        )
        self.assertEqual(
            summarise_error(TypeError(f"'password': '{PASSWORD}', 'port': 22")),
            f"TypeError: 'password': {REDACTION_MARKER}, 'port': 22",
        )

    def test_a_long_message_on_one_line_is_not_read_once_per_word(self):
        # A parser that prints the structure it was handed: one line, no
        # break. Asking `redact` about the whole remainder from every word
        # took minutes at this size; the work is held to a fixed stretch a
        # word, plus the few whole readings that find something.
        words = 4000
        text = "interface up " * (words // 2) + COMMUNITY_LINE
        read = 0
        real = collector.redact

        def counting(part, **options):
            nonlocal read
            read += len(part)
            return real(part, **options)

        with mock.patch.object(collector, "redact", counting):
            said = collector.redact_message(f"SchemaError: {text}")
        self.assertNotIn(COMMUNITY, said)
        self.assertTrue(said.startswith("SchemaError: interface up interface up "), said[:60])
        self.assertLess(read, 2 * words * collector._LINE_WINDOW, "read once per word, whole")


class AFailureStillSaysWhatFailed(unittest.TestCase):
    """The message is for the engineer who has to act on it."""

    def test_diagnostics_that_use_the_words_of_a_secret_are_kept_whole(self):
        for text in KEPT_WHOLE:
            with self.subTest(text=text):
                self.assertEqual(summarise_error(RuntimeError(text), 400), f"RuntimeError: {text}")

    def test_a_missing_key_is_still_named(self):
        self.assertEqual(summarise_error(KeyError("interfaces")), "KeyError: 'interfaces'")
        self.assertEqual(summarise_error(KeyError("password")), "KeyError: 'password'")

    def test_the_classification_reads_the_library_s_words_as_before(self):
        self.assertEqual(
            describe_failure(RuntimeError("% Invalid input detected at '^' marker."), 60)[0],
            "unsupported",
        )
        status, detail = describe_failure(TimeoutError("timeout occurred: timeout value: 60"), 60)
        self.assertEqual((status, detail[:22]), ("failed", "no prompt within 60s —"))


class NoPathOutOfACollectionCarriesOne(OwnTempDirectoryTestCase):
    """Each place a failure is put: the command, the device, the run log, the terminal."""

    POLICY = CommandPolicy({"iosxe": {"parse": ["show version", "show ip ospf neighbor"]}})

    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def command(self, **device):
        with self.assertLogs("netstate.collector", level=logging.DEBUG) as captured:
            result = _collect_command(
                FakeDevice(**device),
                "iosxe",
                "show version",
                self.POLICY,
                self.root,
                "R1",
                parse=True,
                command_timeout=60,
            )
        return result, "\n".join(captured.output)

    def test_a_parser_that_quotes_the_line_it_could_not_read(self):
        result, logged = self.command(
            parsed={"show version": ValueError(f"cannot read '{COMMUNITY_LINE}'")}
        )
        self.assertEqual(result.status, "unparsed")
        self.assertNotIn(COMMUNITY, result.detail)
        self.assertIn("ValueError: cannot read 'snmp-server community", result.detail)
        self.assertNotIn(COMMUNITY, logged)

    def test_a_parser_whose_message_runs_over_several_lines(self):
        """Only the first line is kept, and it is cut from the redacted text."""
        error = ValueError(f"cannot read: enable password {PASSWORD}\nkey-string {KEY}")
        result, logged = self.command(parsed={"show version": error})
        self.assertEqual(holding(result.detail + logged), [])
        self.assertTrue(
            result.detail.startswith("ValueError: cannot read: enable password"), result.detail
        )

    def test_a_command_whose_failure_quotes_the_buffer(self):
        error = RuntimeError(
            f"sub_command failure, got: 'show version\\r\\n{COMMUNITY_LINE}\\r\\nR1#'"
        )
        result, logged = self.command(raw={"show version": error})
        self.assertEqual(result.status, "failed")
        self.assertNotIn(COMMUNITY, result.detail)
        self.assertIn("RuntimeError: sub_command failure", result.detail)
        self.assertNotIn(COMMUNITY, logged)

    def unexpected(self, error: Exception):
        """One device stopped by `error`, with the run log attached as a run attaches it."""
        package = logging.getLogger("netstate")
        terminal = io.StringIO()
        handlers = [collector._attach_run_log(self.root), logging.StreamHandler(terminal)]
        package.addHandler(handlers[1])
        level, package.level = package.level, logging.DEBUG
        try:
            with mock.patch.object(collector, "_collect_command", side_effect=error):
                outcome = collector._collect_device(RecordingDevice(), self.POLICY, self.root)
        finally:
            package.level = level
            for handler in handlers:
                package.removeHandler(handler)
                handler.close()
        return outcome, (self.root / "collect.log").read_text(encoding="utf-8"), terminal.getvalue()

    def test_the_traceback_of_an_unexpected_error_in_the_run_log_and_on_the_terminal(self):
        outcome, run_log, terminal = self.unexpected(
            TypeError(f"expected str, got line '{COMMUNITY_LINE}'")
        )
        for where, text in (
            ("the device's error", outcome.error),
            ("collect.log", run_log),
            ("the terminal", terminal),
        ):
            with self.subTest(where=where):
                self.assertNotIn(COMMUNITY, text)
                self.assertIn("TypeError: expected str, got line 'snmp-server community", text)
        self.assertIn("collection stopped by an unexpected error", outcome.error)
        # The traceback is still one: where it happened is what a defect report needs.
        for text in (run_log, terminal):
            self.assertIn("emo_mce_1: collection stopped by an unexpected error", text)
            self.assertIn("Traceback (most recent call last):", text)
            self.assertRegex(text, r'File ".*collector\.py", line \d+, in _collect_device')

    def test_the_error_an_unexpected_error_was_raised_from_is_redacted_too(self):
        try:
            try:
                raise ValueError(
                    f"no rule for:\n  username ops password 0 {PASSWORD}\n  key-string {KEY}"
                )
            except ValueError as cause:
                raise RuntimeError(f"reader failed on {COMMUNITY_LINE}") from cause
        except RuntimeError as chained:
            error = chained
        outcome, run_log, terminal = self.unexpected(error)
        self.assertEqual(holding(outcome.error + run_log + terminal), [])
        for text in (run_log, terminal):
            self.assertIn("ValueError: no rule for:", text)
            self.assertIn(
                "The above exception was the direct cause of the following exception:", text
            )
            self.assertIn("RuntimeError: reader failed on snmp-server community", text)

    def test_a_login_that_fails_with_the_password_in_its_words(self):
        device = RecordingDevice(
            credentials={"default": {"username": "ops", "password": LOGIN}},
            connect_errors=[
                RuntimeError(f"failed to connect to emo_mce_1\nsent {LOGIN!r}, got 'Login invalid'")
            ]
            * 4,
        )
        with self.assertLogs("netstate.collector", level=logging.DEBUG) as captured:
            outcome = collector._collect_device(device, self.POLICY, self.root, secrets={LOGIN})
        self.assertFalse(outcome.connected)
        self.assertNotIn(LOGIN, outcome.error)
        self.assertIn("connect failed: RuntimeError: failed to connect to emo_mce_1", outcome.error)
        self.assertIn("Login invalid", outcome.error)
        self.assertNotIn(LOGIN, "\n".join(captured.output))

    def test_an_exception_handed_to_a_log_call_is_redacted_whichever_module_logs_it(self):
        error = OSError(f"could not read '{COMMUNITY_LINE}'")
        names = sorted(
            f"netstate.{module.name}"
            for module in pkgutil.iter_modules(netstate.__path__)
            if module.name != "__main__"
            and isinstance(
                getattr(importlib.import_module(f"netstate.{module.name}"), "log", None),
                logging.Logger,
            )
        )
        self.assertIn("netstate.collector", names)
        self.assertGreater(len(names), 1)
        for name in names:
            with self.subTest(logger=name):
                with self.assertLogs(name, level=logging.DEBUG) as captured:
                    logging.getLogger(name).warning("skipped %s: %s", "R1", error)
                    try:
                        raise error
                    except OSError:
                        logging.getLogger(name).debug("could not prepare %s", "R1", exc_info=True)
                logged = "\n".join(
                    logging.Formatter().format(record) for record in captured.records
                )
                self.assertNotIn(COMMUNITY, logged)
                self.assertIn("skipped R1: could not read 'snmp-server community", logged)
                self.assertIn("OSError: could not read 'snmp-server community", logged)

    def test_the_collector_s_own_words_in_a_log_line_are_not_read_as_a_device_s(self):
        with self.assertLogs("netstate.collector", level=logging.INFO) as captured:
            collector.log.info("host keys: strict, pinned in %s", "/tmp/known_hosts")
            collector.log.warning(
                "%s: %s", "R1", "the host key of R1 has changed; nothing was sent"
            )
        self.assertEqual(
            [record.getMessage() for record in captured.records],
            [
                "host keys: strict, pinned in /tmp/known_hosts",
                "R1: the host key of R1 has changed; nothing was sent",
            ],
        )


class DeviceThatFailsQuoting(UniconTranscriptDevice):
    """A device whose library quotes the configuration in everything it raises."""

    def execute(self, command, timeout=None):
        if command == "show version":
            raise RuntimeError(
                f"sub_command failure after login with {self.credentials['default']['password']}"
            )
        if command == "show inventory":
            raise RuntimeError(
                f"Got : 'show inventory\\r\\n{COMMUNITY_LINE}\\r\\nenable secret 5 {HASH}\\r\\nR1#'"
            )
        return super().execute(command, timeout=timeout)

    def parse(self, command, output=None):
        if command == "show interfaces":
            raise ValueError(f"cannot read 'username ops password 0 {PASSWORD}'")
        if command == "show ip ospf neighbor":
            raise KeyError(f"ip ospf message-digest-key 1 md5 {KEY}")
        return super().parse(command, output=output)


class AWholeRunWritesNoSecretAFailureQuoted(RunCollectTestCase):
    """`run_collect` to the manifest, the run log and the estate of files under the snapshot."""

    SECRETS = (COMMUNITY, PASSWORD, KEY, HASH, "Hop!Pass77")

    def setUp(self):
        super().setUp()
        self.device = DeviceThatFailsQuoting()
        self.addCleanup(self.device.disconnect)
        self.addCleanup(setattr, self.device.logger, "propagate", True)
        self.testbed.devices = {"R1": self.device}
        with (
            mock.patch.object(collector, "record_snapshot"),
            self.assertLogs("netstate", level=logging.DEBUG) as captured,
        ):
            manifest = collector.run_collect(self.testbed_path, base_dir=self.base, workers=1)
        self.terminal = "\n".join(logging.Formatter().format(record) for record in captured.records)
        self.root = self.base / manifest["snapshot_id"]
        self.details = {
            entry["command"]: entry["detail"]
            for entry in manifest["devices"]["R1"]["commands"]
            if entry["detail"]
        }

    def test_the_failures_happened_and_each_still_says_what_it_was(self):
        self.assertIn(
            "RuntimeError: sub_command failure after login with", self.details["show version"]
        )
        self.assertIn("RuntimeError: Got : 'show inventory", self.details["show inventory"])
        self.assertIn(
            "ValueError: cannot read 'username ops password", self.details["show interfaces"]
        )
        self.assertIn(
            "KeyError: 'ip ospf message-digest-key", self.details["show ip ospf neighbor"]
        )

    def test_no_file_of_the_snapshot_holds_a_secret(self):
        files = [path for path in self.root.rglob("*") if path.is_file()]
        self.assertIn(self.root / "manifest.json", files)
        self.assertIn(self.root / "collect.log", files)
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            with self.subTest(file=str(path.relative_to(self.root))):
                self.assertEqual([secret for secret in self.SECRETS if secret in text], [])

    def test_nothing_logged_holds_a_secret(self):
        self.assertEqual([secret for secret in self.SECRETS if secret in self.terminal], [])

    def test_the_gap_list_read_back_from_the_snapshot_holds_none(self):
        gaps = "\n".join(Snapshot.load(self.root).gaps())
        self.assertEqual([secret for secret in self.SECRETS if secret in gaps], [])


class ARunStoppedByADefectSaysSoWithoutTheSecret(RunCollectTestCase):
    """The run cut short by an error: its manifest, and the traceback the command line prints."""

    def test_the_reason_in_the_manifest_of_the_interrupted_run(self):
        def collect_device(device, *args, **kwargs):
            if device.name == "R1":
                return self.answered("R1")
            raise RuntimeError(f"worker failed on '{COMMUNITY_LINE}'")

        with (
            mock.patch.object(collector, "_collect_device", side_effect=collect_device),
            mock.patch.object(collector, "record_snapshot"),
            self.assertRaises(RuntimeError),
        ):
            collector.run_collect(self.testbed_path, base_dir=self.base, workers=1)
        [root] = list(self.base.iterdir())
        reason = json.loads((root / "manifest.json").read_text(encoding="utf-8"))["interrupted"][
            "reason"
        ]
        self.assertNotIn(COMMUNITY, reason)
        self.assertIn("RuntimeError: worker failed on 'snmp-server community", reason)

    def main(self, error: BaseException):
        def command(args):
            try:
                raise ValueError(f"cannot read 'enable secret 5 {HASH}'")
            except ValueError as cause:
                raise error from cause

        parser = SimpleNamespace(
            parse_args=lambda argv: SimpleNamespace(func=command, verbose=False)
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(cli, "build_parser", return_value=parser),
            mock.patch.object(cli, "_setup_logging"),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = cli.main(["collect"])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_a_defect_that_reaches_the_command_line_writes_a_redacted_traceback_to_a_file_and_exits_70(self):
        # 0.5: the terminal gets one line naming the file; the traceback, with
        # the exception's words redacted as before, is in that file.
        import os
        import re
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            previous = os.getcwd()
            os.chdir(folder)
            try:
                code, stdout, stderr = self.main(RuntimeError(f"worker failed on '{COMMUNITY_LINE}'"))
            finally:
                os.chdir(previous)
            self.assertEqual(code, cli.EXIT_INTERNAL)
            self.assertEqual(stderr, "")
            self.assertNotIn("Traceback", stdout)
            found = re.search(r"^Internal error; details written to (\S+)$", stdout, re.MULTILINE)
            self.assertTrue(found, stdout)
            report = Path(found.group(1)).read_text(encoding="utf-8")
        self.assertEqual(holding(stdout + stderr + report), [])
        self.assertIn("Traceback (most recent call last):", report)
        self.assertIn("ValueError: cannot read 'enable secret", report)
        self.assertIn("RuntimeError: worker failed on 'snmp-server community", report)
        self.assertRegex(report, r'File ".*test_failure_redaction\.py", line \d+, in command')

    def test_what_a_library_under_the_collector_logs_to_the_terminal_is_redacted_whole(self):
        root = logging.getLogger()
        terminal = io.StringIO()
        handler = logging.StreamHandler(terminal)
        kept, root.handlers = root.handlers, [handler]
        self.addCleanup(setattr, root, "handlers", kept)
        cli._setup_logging(verbose=True)  # basicConfig finds a handler and adds none
        self.assertEqual(root.handlers, [handler])
        logging.getLogger("genie.libs.parser").warning("could not parse line %r", COMMUNITY_LINE)
        logging.getLogger("unicon").warning("got: enable secret 5 %s", HASH)
        collector.log.warning("host keys: strict, pinned in %s", "known_hosts")
        cli._setup_logging(verbose=True)  # and a second call adds no second filter
        self.assertEqual(len(handler.filters), 1)
        printed = terminal.getvalue()
        self.assertEqual(holding(printed), [])
        self.assertIn("could not parse line 'snmp-server community", printed)
        self.assertIn("got: enable secret", printed)
        self.assertIn("host keys: strict, pinned in known_hosts", printed)

    def test_an_interrupt_is_said_in_one_line_with_exit_130_and_no_traceback(self):
        code, stdout, stderr = self.main(KeyboardInterrupt())
        self.assertEqual(code, cli.EXIT_INTERRUPTED)
        self.assertIn("Interrupted; nothing more was done.", stdout)
        self.assertNotIn("Traceback", stdout + stderr)


if __name__ == "__main__":
    unittest.main()
