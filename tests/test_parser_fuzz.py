"""Property and fuzz tests of the text readers, and the tests that kill their surviving mutants.

Each reader is held to one contract: on any text it returns a result of
its documented shape, or raises its documented error; never an unexpected
exception, a hang, or a silently wrong structure. For `redact` the
contract is stronger: a secret planted after a keyword it knows never
reaches its output, whatever surrounds it (pager prompts, terminal
escapes, CRLF or lone CR line ends, prompt echo, error banners, very long
lines, a section given twice).

The property tests need hypothesis (constraints/dev.txt) and skip without
it; everything else here is plain unittest. See tests/fuzzing.py for the
profiles, and docs/pilot-hardening/REPORT-parsers.md for the mutation
results these tests answer.

Public scope: all input is synthetic, documentation-space addresses and
made-up names and secrets.
"""

from __future__ import annotations

import string
import time
import unittest

from netstate import readers
from netstate.collector import (
    REDACTION_MARKER,
    UNICON_DEBUG_STAMP,
    _secret_spellings,
    clean_text,
    redact,
    redact_transcript,
)
from tests.fuzzing import requires_hypothesis, st

if st is not None:
    from hypothesis import given


# --------------------------------------------------------------------------
# Synthetic material
# --------------------------------------------------------------------------

# Each line carries the secret where `{s}` stands; braces are Junos structure.
SECRET_TEMPLATES = (
    "username admin privilege 15 password 0 {s}",
    "username admin secret 9 {s}",
    "enable secret 5 {s}",
    "enable password {s}",
    "snmp-server community {s} RO",
    "snmp-server community {s} view all RW 10",
    " key-string 7 {s}",
    "tacacs-server key 7 {s}",
    " ip ospf message-digest-key 1 md5 {s}",
    "snmp-server host 192.0.2.1 {s}",
    "snmp-server host 192.0.2.1 version 2c {s}",
    "snmp-server host 192.0.2.1 traps version 2c {s} udp-port 162",
    "crypto isakmp key {s} address 192.0.2.9",
    " neighbor 192.0.2.2 password {s}",
    " neighbor 192.0.2.2 password 7 {s}",
    "radius-server key {s}",
    " ip ospf authentication-key {s}",
    " standby 1 authentication {s}",
    " vrrp 1 authentication text {s}",
    " ppp chap password 0 {s}",
    " pre-shared-key {s}",
    " pre-shared-key local {s}",
    "tacacs server t1\n address ipv4 192.0.2.5\n key 0 {s}",
    "snmp-server user u1 g1 v3 auth sha {s} priv aes 128 {s}",
    "ntp authentication-key 1 md5 {s}",
    "ntp server 192.0.2.1 md5 {s}",
    "router isis 1\n lsp-password hmac-md5 clear {s}",
    "router ospf 1\n area 0 authentication-key {s}",
    "snmp {{\n    community {s} {{\n        authorization read-only;\n    }}\n}}",
    "system {{\n    root-authentication {{\n        encrypted-password \"{s}\"; ## SECRET-DATA\n    }}\n}}",
    "protocols {{\n    bgp {{\n        group g1 {{\n            authentication-key \"{s}\"; ## SECRET-DATA\n        }}\n    }}\n}}",
    "set system root-authentication encrypted-password \"{s}\"",
    "set snmp community {s} authorization read-only",
    "set protocols bgp group g1 authentication-key \"{s}\"",
)
# What a session puts around the configuration: the prompt and command it
# echoes, a refusal, a paging device's prompt, a very long line.
FILLER_LINES = (
    "", "!", "r1#show running-config", "Building configuration...", "Current configuration : 1234 bytes",
    "% Invalid input detected at '^' marker.", "% Authorization failed.", "interface GigabitEthernet1",
    " description uplink", "end", "{master}", "user@r1> show configuration | no-more",
    "x" * 5000, " " * 3000 + "x",
)
# What a terminal leaves in front of a line: escapes, a NUL, an invisible
# character, a pager prompt erased by backspaces or a carriage return.
LINE_NOISE = (
    "", "\x1b[K", "\x00", "\x07", "​", "﻿", " --More-- " + "\b" * 10,
    "\x1b[7m --More-- \x1b[27m" + "\b" * 10, "---(more 42%)---\r                \r",
)
LINE_ENDS = ("\n", "\r\n", "\r", "\n\n", "\r\r\n")
SECRET_CHARACTERS = "".join(c for c in string.printable if not c.isspace())


def _planted(rows, upper: bool) -> str:
    text = ""
    for template, secret, noise, end, filler in rows:
        line = template.format(s=secret)
        if upper and "{{" not in template:   # the keywords in capitals, the secret as it is
            line = template.upper().replace("{S}", secret)
        text += filler + "\n" + noise + line + end
    return text


# --------------------------------------------------------------------------
# redact: properties
# --------------------------------------------------------------------------


@requires_hypothesis
class RedactProperties(unittest.TestCase):
    """Whatever surrounds it, a planted secret never reaches redact's output."""

    if st is not None:
        secrets = st.text(alphabet=st.sampled_from(SECRET_CHARACTERS), min_size=4, max_size=20).map(lambda s: "Zq9" + s)
        rows = st.lists(st.tuples(st.sampled_from(SECRET_TEMPLATES), secrets, st.sampled_from(LINE_NOISE),
                                  st.sampled_from(LINE_ENDS), st.sampled_from(FILLER_LINES)), min_size=1, max_size=5)

        @given(rows, st.booleans())
        def test_a_planted_secret_never_survives(self, rows, upper):
            text = _planted(rows, upper)
            out, _ = redact(text)
            twice, _ = redact(text + text)   # a section given twice
            for _template, secret, *_ in rows:
                for where in (out, twice):
                    self.assertNotIn(secret, where)
                    self.assertNotIn(secret.upper(), where)

        @given(rows, st.booleans())
        def test_a_second_pass_over_the_written_file_changes_nothing(self, rows, upper):
            out, _ = redact(_planted(rows, upper))
            # The raw file is written as the redacted text and a newline (_write_raw).
            self.assertEqual(redact(out + "\n"), (out, 0))

        @given(st.text(alphabet=st.characters(codec=None), max_size=400))
        def test_any_text_gives_a_string_line_for_line(self, text):
            """Any string, lone surrogates (undecodable bytes) and control characters too, is read without error.

            Lines are split as str.splitlines splits them, on the cleaned
            text, and joined with a newline: one output line per line, none
            lost or merged, and the count of changed lines is never more
            than there are lines.
            """
            out, changed = redact(text)
            self.assertIsInstance(out, str)
            lines = clean_text(text).splitlines()
            written = out.split("\n") if lines else []
            if not lines:
                self.assertEqual(out, "")
            self.assertEqual(len(written), len(lines))
            self.assertEqual(changed, sum(a != b for a, b in zip(lines, written, strict=False)))

        @given(st.binary(max_size=300))
        def test_undecodable_bytes_are_read_as_any_text(self, raw):
            for decoded in (raw.decode("utf-8", "surrogateescape"), raw.decode("latin-1"), raw.decode("utf-8", "replace")):
                out, _ = redact(decoded + "\nenable secret Zq9fuzz")
                self.assertNotIn("Zq9fuzz", out)


@requires_hypothesis
class RedactTranscriptProperties(unittest.TestCase):
    if st is not None:
        @given(st.text(max_size=200),
               st.lists(st.text(alphabet=st.characters(codec=None), min_size=4, max_size=12), min_size=1, max_size=3))
        def test_every_spelling_of_a_testbed_secret_goes(self, junk, secrets):
            text = junk
            for secret in secrets:
                text += f"\nPassword: {secret}\n{secret!r}\n" + secret.replace("\\", "\\\\") + "\n"
            out = redact_transcript(text, secrets)
            for secret in secrets:
                if clean_text(secret) == secret:   # what the cleaning changes is no longer that string
                    self.assertNotIn(secret, out)


# --------------------------------------------------------------------------
# redact: regressions and the mutants the battery left alive
# --------------------------------------------------------------------------


class RedactStaysLinearOnLongLines(unittest.TestCase):
    """A long run of blanks made three rules quadratic in the line's length.

    `_JUNOS_SECRET_DATA` (`\\s+.*##`) tried every split of the run, and
    `_JUNOS_ANNOTATION` in the collector, the inheritance resolver and the
    Junos path reader tried a match at every position in it: 256k blanks
    between two words took over 20 s in redact and about 50 s in
    junos_paths, an hour for a megabyte. A garbled session or a padded
    table can carry such a line. Each now takes milliseconds; the bound is
    generous so a slow runner does not fail it.
    """

    LINES = ("a" + " " * 300_000 + "b", "a" + "\t" * 300_000 + "b", " " * 300_000, "a" + " " * 300_000 + "## SECRET-DATAx")

    def assertFast(self, reader, text):
        started = time.perf_counter()
        reader(text)
        self.assertLess(time.perf_counter() - started, 3.0, f"{reader.__name__} on {text[:12]!r}...")

    def test_redact(self):
        for text in self.LINES:
            self.assertFast(redact, text)

    def test_junos_paths(self):
        from netstate.readers import junos_paths

        for text in self.LINES:
            self.assertFast(junos_paths, text)

    def test_the_junos_inheritance_resolver(self):
        from netstate.inheritance import resolve_junos

        grouped = "groups {\n    g1 {\n        system;\n    }\n}\napply-groups g1;\n"   # without groups it reads no line
        for text in self.LINES:
            self.assertFast(resolve_junos, grouped + text)


class RedactEdges(unittest.TestCase):
    """Each test kills a mutant of the redaction functions the battery let survive (REPORT-parsers.md)."""

    def test_an_interface_row_with_no_table_above_it_is_no_description(self):
        """Only a row under a description table's header is free text; the first line of an output is under none."""
        self.assertEqual(redact("Gi1        up      up       uplink password S1x")[0],
                         f"Gi1        up      up       uplink password {REDACTION_MARKER}")

    def test_a_description_table_ends_at_its_first_line_that_is_no_row(self):
        text = "Interface  Status  Protocol Description\nGi1        up      up       uplink password\n!\nGi2 x key S2x"
        self.assertEqual(redact(text)[0].splitlines(),
                         ["Interface  Status  Protocol Description", "Gi1        up      up       uplink password",
                          "!", f"Gi2 x key {REDACTION_MARKER}"])

    def test_an_eem_action_with_no_prompt_before_it_is_redacted_as_its_command(self):
        """Nothing waited for a password before the first action, so its command is kept."""
        self.assertEqual(redact(' action 1.0 cli command "show clock"')[0], ' action 1.0 cli command "show clock"')
        text = ' action 2.0 cli command "enable" pattern "Password"\n action 3.0 cli command "S9x"'
        self.assertEqual(redact(text)[0].splitlines()[1], f' action 3.0 cli command "{REDACTION_MARKER}"')

    def test_an_eem_pattern_is_matched_against_the_prompts_regardless_of_case(self):
        from netstate.collector import _eem_asks_for_secret

        # Not a valid regex, so it is matched as written; the prompt says `Password:`.
        self.assertTrue(_eem_asks_for_secret("login", 'pattern "PASSWORD:("'))

    def test_a_junos_login_message_is_free_text_at_any_depth(self):
        """`message` under `login` is read as free text however deep the block, and only there."""
        for depth in (1, 2, 3, 4):
            opened = "".join(f"{'    ' * i}b{i} {{\n" for i in range(depth - 1))
            pad = "    " * (depth - 1)
            text = f'{opened}{pad}login {{\n{pad}    message "see the key ring";\n'
            with self.subTest(depth=depth):
                self.assertEqual(redact(text)[0].splitlines()[-1], f'{pad}    message "see the key ring";')
        self.assertEqual(redact('system {\n    message "see the key ring";\n')[0].splitlines()[-1],
                         f'    message "see the key {REDACTION_MARKER}')

    def test_an_snmp_host_names_its_community_with_or_without_a_version(self):
        for line in ("snmp-server host 192.0.2.1 S3x", "snmp-server host 192.0.2.1 version 2c S3x",
                     "snmp-server host 192.0.2.1 informs version 2c S3x"):
            with self.subTest(line=line):
                self.assertEqual(redact(line)[0], line.replace("S3x", REDACTION_MARKER))

    def test_a_value_glued_to_the_brace_that_opens_a_block_still_goes(self):
        self.assertEqual(redact("secret a{")[0], f"secret {REDACTION_MARKER} {{")

    def test_only_the_key_of_an_ntp_association_is_a_key_number(self):
        self.assertEqual(redact("ntp server 192.0.2.1 key 1")[0], "ntp server 192.0.2.1 key 1")
        self.assertEqual(redact("ntp server 192.0.2.1 md5 1234")[0], f"ntp server 192.0.2.1 md5 {REDACTION_MARKER}")

    def test_a_banner_opened_with_caret_c_and_text_on_its_line_runs_to_its_close(self):
        """`^C` text on the opening line does not end the banner there; a lone other delimiter with text does."""
        text = "banner motd ^C Welcome\nkey holders only\n^C\nkey holders only"
        self.assertEqual(redact(text)[0].splitlines(),
                         ["banner motd ^C Welcome", "key holders only", "^C", f"key {REDACTION_MARKER}"])
        text = "banner motd # Welcome #\nkey holders only"
        self.assertEqual(redact(text)[0].splitlines()[1], f"key {REDACTION_MARKER}")

    def test_a_junos_secret_value_keeps_the_words_before_it_and_the_end_of_its_leaf(self):
        from netstate.collector import _junos_secret_data

        self.assertEqual(_junos_secret_data('    encrypted-password "$6$abc"; ## SECRET-DATA', True),
                         f"    encrypted-password {REDACTION_MARKER};")
        self.assertEqual(_junos_secret_data('    encrypted-password "$6$abc"; ## SECRET-DATA', False),
                         f"    encrypted-password {REDACTION_MARKER}")
        self.assertEqual(_junos_secret_data('    "$6$abc"; ## SECRET-DATA', True), f"    {REDACTION_MARKER};")
        self.assertEqual(_junos_secret_data('    md5 1 key "$9$abc" junk junk ## SECRET-DATA', True),
                         f"    md5 1 key {REDACTION_MARKER}")
        self.assertIsNone(_junos_secret_data('    a b c', True))


class SecretSpellings(unittest.TestCase):
    def test_each_spelling_a_repr_prints_longest_first(self):
        self.assertEqual(_secret_spellings(["p\\w'x"]), ["p\\\\w\\'x", "p\\\\w'x", "p\\w'x"])
        self.assertEqual(_secret_spellings(['p\\w"x']), ['p\\\\w\\"x', 'p\\\\w"x', 'p\\w"x'])

    def test_an_empty_secret_is_skipped_not_the_end_of_the_list(self):
        self.assertEqual(_secret_spellings(["", "Abcd1234"]), ["Abcd1234"])

    def test_a_transcript_keeps_its_lines_but_the_debug_ones(self):
        text = f"r1#show version\n{UNICON_DEBUG_STAMP} buffer 'S7x'\nPassword: S7x\nr1#"
        self.assertEqual(redact_transcript(text, ["S7x"]), f"r1#show version\nPassword: {REDACTION_MARKER}\nr1#")



# --------------------------------------------------------------------------
# netstate.readers
# --------------------------------------------------------------------------


class _Snapshot:
    """The four things the readers ask a snapshot, for one device `r1`."""

    def __init__(self, os_name=None, config="", state=None, raw=None):
        self.devices = {"r1": {"os": os_name}} if os_name is not None else {}
        self._config, self._state, self._raw = config, state or {}, raw or {}

    def config(self, device):
        return self._config if device == "r1" else ""

    def state(self, device, command):
        return self._state.get(command) if device == "r1" else None

    def raw(self, device, command):
        return self._raw.get(command) if device == "r1" else None


def _consumed(reader, *args, recorded="r1"):
    """(what the reader returned, {line number: reader key} it consumed while `recorded` is recorded)."""
    from netstate.ledger import StatementLedger, recording

    ledger = StatementLedger()
    with recording(ledger, recorded):
        result = reader(*args)
    return result, {line: key for line, (_bucket, key) in ledger.for_device(recorded).items()}


JUNOS_TWO_ENGINES = """groups {
    re0 {
        system {
            host-name r1-re0;
        }
    }
}
system {
    host-name r1;
}
"""


class HostnameFromTheDeviceItself(unittest.TestCase):
    def test_cisco_reads_the_hostname_line_and_credits_it(self):
        snapshot = _Snapshot("iosxe", "!\nhostname pe1\n!\n")
        self.assertEqual(_consumed(readers._hostname_from, snapshot, "r1", "iosxe"), ("pe1", {2: "readers.hostname"}))
        self.assertEqual(readers._hostname_from(_Snapshot("nxos", "switchname sw2\n"), "r1", "nxos"), "sw2")
        # The line number counts from the text's first character, a blank first line included.
        self.assertEqual(_consumed(readers._hostname_from, _Snapshot("iosxe", "\nhostname pe1\n"), "r1", "iosxe"),
                         ("pe1", {2: "readers.hostname"}))

    def test_a_reader_credits_only_the_device_it_was_given(self):
        for os_name, config, parsed in (
            ("iosxe", "hostname pe1\n", {}),
            ("nxos", "hostname vdc2\n", {"show version": {"platform": {"hardware": {"device_name": "sw1-vdc2"}}}}),
            ("junos", JUNOS_TWO_ENGINES, {}),
        ):
            with self.subTest(os_name=os_name):
                self.assertEqual(_consumed(readers._hostname_from, _Snapshot(os_name, config, parsed), "r1", os_name,
                                           recorded="r2")[1], {})

    def test_cisco_without_the_line_falls_back_to_show_version(self):
        parsed = {"show version": {"version": {"version": "17.9.4a", "platform": "ASR-920", "hostname": "pe9"}}}
        self.assertEqual(_consumed(readers._hostname_from, _Snapshot("iosxe", "!\n", parsed), "r1", "iosxe"), ("pe9", {}))
        self.assertEqual(readers._hostname_from(_Snapshot("nope", "!\n", parsed), "r1", "nope"), "")
        self.assertEqual(readers._hostname_from(_Snapshot("nope", "hostname pe3\n"), "r1", "nope"), "pe3")

    def test_nxos_takes_show_version_and_still_credits_the_vdc_line(self):
        parsed = {"show version": {"platform": {"hardware": {"device_name": "sw1-vdc2"}}}}
        snapshot = _Snapshot("nxos", "!\nhostname vdc2\n", parsed)
        self.assertEqual(_consumed(readers._hostname_from, snapshot, "r1", "nxos"), ("sw1-vdc2", {2: "readers.hostname"}))
        self.assertEqual(_consumed(readers._hostname_from, _Snapshot("nxos", "!\n", parsed), "r1", "nxos"), ("sw1-vdc2", {}))
        self.assertEqual(_consumed(readers._hostname_from, _Snapshot("nxos", "\n!\nhostname vdc2\n", parsed), "r1", "nxos"),
                         ("sw1-vdc2", {3: "readers.hostname"}))
        self.assertEqual(_consumed(readers._hostname_from, _Snapshot("nxos", "!\nhostname vdc2\n"), "r1", "nxos"),
                         ("vdc2", {2: "readers.hostname"}))

    def test_junos_prefers_show_version_then_its_own_system_host_name(self):
        parsed = {"show version": {"software-information": {"host-name": "r1-version"}}}
        self.assertEqual(readers._hostname_from(_Snapshot("junos", JUNOS_TWO_ENGINES, parsed), "r1", "junos"), "r1-version")
        self.assertEqual(_consumed(readers._hostname_from, _Snapshot("junos", JUNOS_TWO_ENGINES), "r1", "junos"),
                         ("r1", {8: "readers.hostname", 9: "readers.hostname"}))
        self.assertEqual(readers._hostname_from(_Snapshot("junos", "system {\n    ntp;\n}\n"), "r1", "junos"), "")
        # Deeper, or not under system, is no hostname.
        self.assertEqual(readers._hostname_from(
            _Snapshot("junos", "system {\n    x {\n        host-name r9;\n    }\n}\nfoo {\n    host-name r8;\n}\n"),
            "r1", "junos"), "")


class VersionAndSerials(unittest.TestCase):
    PARSED = {"show version": {"version": {"version": "17.9.4a", "platform": "ASR-920", "hostname": "pe1"}}}
    TEXT = {"show version": "cisco C9300-48P (X86) processor with 1K bytes of memory.\n"}
    HARDWARE = ("Hardware inventory:\nItem             Version  Part number  Serial number     Description\n"
                "Chassis                                JN1234567890      MX204\n")

    def test_the_parse_first_then_the_text_only_where_there_is_no_parse(self):
        from netstate.platforms import VersionFacts

        self.assertEqual(readers.device_version(_Snapshot("iosxe", state=self.PARSED, raw=self.TEXT), "r1"),
                         VersionFacts("17.9.4a", "ASR-920", "pe1"))
        self.assertEqual(readers.device_version(_Snapshot("IOSXE", raw=self.TEXT), "r1"), VersionFacts("", "C9300-48P", ""))
        self.assertEqual(readers.device_version(_Snapshot("iosxe", state={"show version": {}}, raw=self.TEXT), "r1"),
                         VersionFacts())
        self.assertEqual(readers.device_version(_Snapshot("nope", state=self.PARSED), "r1"), VersionFacts())
        self.assertEqual(readers.device_version(_Snapshot(None, state=self.PARSED), "r1"), VersionFacts())

    def test_serials_from_the_parse_then_from_the_inventory_text(self):
        self.assertEqual(readers.device_serials(_Snapshot("iosxe", state={"show version": {"version": {"chassis_sn": "FOC2"}}}), "r1"),
                         ("FOC2",))
        self.assertEqual(readers.device_serials(_Snapshot("JUNOS", raw={"show chassis hardware": self.HARDWARE}), "r1"),
                         ("JN1234567890",))
        self.assertEqual(readers.device_serials(_Snapshot("junos", state={"show chassis hardware": {}},
                                                          raw={"show chassis hardware": self.HARDWARE}), "r1"),
                         ("JN1234567890",))
        self.assertEqual(readers.device_serials(_Snapshot("iosxe", state={"show inventory": {"main": {"chassis": {"x": {"sn": "FOC3"}}}}}), "r1"),
                         ("FOC3",))
        self.assertEqual(readers.device_serials(_Snapshot("iosxe"), "r1"), ())
        self.assertEqual(readers.device_serials(_Snapshot("nope", raw={"show inventory": "x"}), "r1"), ())
        self.assertEqual(readers.device_serials(_Snapshot(None), "r1"), ())


JUNOS_CONFIG = """## Last commit: 2026-01-01 by admin
system {
    host-name r1; ## a note
    ntp {
        server 192.0.2.1 prefer;
    }
    /* a comment */
}
interfaces {
    inactive: ge-0/0/1 {
        unit 0 {
            family inet;
        }
    }
    protect: ge-0/0/0 {
        description "to r2";
    }
    inactive: ge-0/0/2;
}
}
"""


class JunosPaths(unittest.TestCase):
    def test_each_statement_on_the_path_of_its_blocks(self):
        paths = readers.junos_paths(JUNOS_CONFIG, inherit=False)
        self.assertEqual(paths, [
            ["system"], ["system", "host-name r1"], ["system", "ntp"], ["system", "ntp", "server 192.0.2.1 prefer"],
            ["interfaces"], ["interfaces", "ge-0/0/0"], ["interfaces", "ge-0/0/0", 'description "to r2"'],
        ])
        self.assertEqual([path.line_nos for path in paths], [
            (2,), (2, 3), (2, 4), (2, 4, 5), (9,), (9, 15), (9, 15, 16),
        ])
        self.assertEqual(readers.junos_paths(JUNOS_CONFIG), paths)

    def test_by_default_the_paths_are_those_the_device_runs(self):
        text = "groups {\n    g1 {\n        system {\n            ntp;\n        }\n    }\n}\napply-groups g1;\n"
        self.assertEqual(readers.junos_paths(text), [["system"], ["system", "ntp"]])

    def test_comments_braces_without_a_space_and_a_leaf_without_its_semicolon(self):
        text = "a {\n    # hash\n    /* one\n     * two */\n    syslog{\n        file LAX;\n        bare word\n    }\n}\n"
        self.assertEqual(readers.junos_paths(text, inherit=False),
                         [["a"], ["a", "syslog"], ["a", "syslog", "file LAX"], ["a", "syslog", "bare word"]])

    def test_leaf_paths_leave_out_the_blocks(self):
        self.assertEqual(readers.junos_leaf_paths(JUNOS_CONFIG, inherit=False), [
            ["system", "host-name r1"], ["system", "ntp", "server 192.0.2.1 prefer"],
            ["interfaces", "ge-0/0/0", 'description "to r2"'],
        ])

    def test_an_inactive_block_is_skipped_to_its_own_close_only(self):
        text = "a {\n    inactive: b {\n        c {\n            d;\n        }\n        e;\n    }\n    f;\n}\ng;\n"
        self.assertEqual(readers.junos_leaf_paths(text, inherit=False), [["a", "f"], ["g"]])

    def test_inherited_statements_come_from_the_group(self):
        text = "groups {\n    g1 {\n        system {\n            ntp;\n        }\n    }\n}\napply-groups g1;\nsystem {\n    host-name r1;\n}\n"
        self.assertEqual(sorted(map(list, readers.junos_leaf_paths(text))), [["system", "host-name r1"], ["system", "ntp"]])
        self.assertIn(["groups", "g1", "system", "ntp"], readers.junos_leaf_paths(text, inherit=False))



def _render_junos(tree, depth=0):
    """(text, expected paths) of a tree of (name, children-or-None) written as Junos braces."""
    text, paths = "", []
    for name, children in tree:
        pad = "    " * depth
        if children is None:
            text += f"{pad}{name};\n"
            paths.append(([name], True))
        else:
            inner, below = _render_junos(children, depth + 1)
            text += f"{pad}{name} {{\n{inner}{pad}}}\n"
            paths.append(([name], False))
            paths += [([name, *path], leaf) for path, leaf in below]
    return text, paths


if st is not None:
    _JUNOS_NAMES = st.sampled_from(["system", "ntp", "server 192.0.2.1 prefer", "interfaces", "ge-0/0/0", "unit 0",
                                    "family inet", "address 192.0.2.1/24", 'description "a b"', "host-name r1"])
    _JUNOS_TREES = st.recursive(st.lists(st.tuples(_JUNOS_NAMES, st.none()), max_size=3),
                                lambda inner: st.lists(st.tuples(_JUNOS_NAMES, inner | st.none()), max_size=3),
                                max_leaves=12)


@requires_hypothesis
class JunosPathProperties(unittest.TestCase):
    """Brace-balanced text keeps every statement on its path; with no groups, inheriting changes nothing."""

    if st is not None:
        @given(_JUNOS_TREES, st.sampled_from(["\n", "\r\n"]))
        def test_every_statement_on_its_path(self, tree, end):
            text, expected = _render_junos(tree)
            text = text.replace("\n", end)
            self.assertEqual(readers.junos_paths(text, inherit=False), [path for path, _ in expected])
            self.assertEqual(readers.junos_leaf_paths(text, inherit=False), [path for path, leaf in expected if leaf])
            self.assertEqual(readers.junos_paths(text), readers.junos_paths(text, inherit=False))

        @given(_JUNOS_TREES)
        def test_a_configuration_without_groups_resolves_to_itself(self, tree):
            from netstate.inheritance import resolve_iosxr, resolve_junos

            text, _ = _render_junos(tree)
            resolved = resolve_junos(text)
            self.assertEqual(resolved.text(), text)
            self.assertFalse(resolved.inherits)
            cisco = text.replace("{", "").replace("}", "!").replace(";", "")
            self.assertEqual(resolve_iosxr(cisco).text(), cisco)

        @given(st.text(alphabet=st.characters(codec=None), max_size=300))
        def test_any_text_is_read_without_error(self, text):
            from netstate.inheritance import resolve_iosxr, resolve_junos

            for paths in (readers.junos_paths(text), readers.junos_paths(text, inherit=False)):
                self.assertTrue(all(isinstance(path, list) and all(isinstance(p, str) for p in path) for path in paths))
            resolve_junos(text)
            resolve_iosxr(text)
            readers._junos_lldp_links_from_text("r1", LLDP_BRIEF.split("\n", 1)[0] + "\n" + text)


LLDP_BRIEF = """Local Interface    Parent Interface    Chassis Id          Port info          System Name
ge-0/0/0           -                   00:11:22:33:44:55   ge-0/0/1           pe-qx-2

garbage line
xe-0/0/8
xe-0/0/7           -                   not-a-mac           ge-0/0/9
xe-0/0/12          -                   not-a-mac           ge-0/0/9           pe-qx-7
xe-0/0/13          00:11:22:33:44:cc   ge-0/0/3                               pe-qx-6
xe-0/0/10          -                   00:11:22:33:44:dd                      pe-qx-8
xe-0/0/14          -                   00:11:22:33:44:ee   ge-0/0/3           .
xe-0/0/15          -                   00:11:22:33:44:ff   port dddddddddddddd pe-qx-10
xe-0/0/11          -                   00:11:22:33:44:01   averyveryverylongportdescriptionword pe-qx-9
ge-0/0/1           ae0                 00:11:22:33:44:66   Gi0/0/0/1          pe-qx-3.example.net
xe-0/0/2           -                   00:11:22:33:44:77   Port 1 of some unnamed device
xe-0/0/3           -                   00:11:22:33:44:88   517
xe-0/0/4           -                   00:11:22:33:44:99   uplink to pe-qx-4
xe-0/0/5           -                   00:11:22:33:44:aa   port description wide past it  pe-qx-5
xe-0/0/6           -                   00:11:22:33:44:bb   port description wide past it  r1
xe-0/0/7           -                   not-a-mac           ge-0/0/9
xe-0/0/16          -                   00:11:22:33:44:02   00:11:22:33:44:03  pe-qx-11
"""


class JunosLldpBrief(unittest.TestCase):
    def test_every_row_read_by_its_words(self):
        links = readers._junos_lldp_links_from_text("r1", LLDP_BRIEF, ["pe-qx-5", "r1"])
        self.assertEqual([(l.local_interface, l.remote_device, l.remote_interface, l.remote_reported) for l in links], [
            ("ge-0/0/0", "pe-qx-2", "ge-0/0/1", "pe-qx-2"),
            # A chassis id that is no MAC still has its port and name read.
            ("xe-0/0/12", "pe-qx-7", "ge-0/0/9", "pe-qx-7"),
            # No Parent Interface column: the chassis id is the second word.
            ("xe-0/0/13", "pe-qx-6", "ge-0/0/3", "pe-qx-6"),
            # One word under System Name and no Port info: a port, the chassis id the neighbour.
            ("xe-0/0/10", "00:11:22:33:44:dd", "pe-qx-8", ""),
            # A Port info that ends one short of the column, and one wider than it: no name.
            ("xe-0/0/15", "00:11:22:33:44:ff", "port dddddddddddddd pe-qx-10", ""),
            ("xe-0/0/11", "00:11:22:33:44:01", "averyveryverylongportdescriptionword pe-qx-9", ""),
            ("ge-0/0/1", "pe-qx-3", "Gi0/0/0/1", "pe-qx-3.example.net"),
            ("xe-0/0/2", "00:11:22:33:44:77", "Port 1 of some unnamed device", ""),
            ("xe-0/0/3", "00:11:22:33:44:88", "517", ""),
            ("xe-0/0/4", "00:11:22:33:44:99", "uplink to pe-qx-4", ""),
            ("xe-0/0/5", "pe-qx-5", "port description wide past it", "pe-qx-5"),
            ("xe-0/0/6", "00:11:22:33:44:bb", "port description wide past it r1", ""),
            # A port id that is a MAC too: the chassis id is the first of the two.
            ("xe-0/0/16", "pe-qx-11", "00:11:22:33:44:03", "pe-qx-11"),
        ])
        self.assertEqual({(l.local_device, l.protocol, l.remote_platform, l.remote_software) for l in links},
                         {("r1", "lldp", None, None)})

    def test_no_header_no_links(self):
        self.assertEqual(readers._junos_lldp_links_from_text("r1", LLDP_BRIEF.split("\n", 1)[1]), [])
        self.assertEqual(readers._junos_lldp_links_from_text("r1", ""), [])

    def test_the_far_port_is_whichever_field_names_an_interface(self):
        self.assertEqual(readers._far_port("ge-0/0/1", "uplink"), "ge-0/0/1")
        self.assertEqual(readers._far_port("517", "ge-0/0/1"), "ge-0/0/1")
        self.assertEqual(readers._far_port(" 517 ", "uplink"), "517")
        self.assertEqual(readers._far_port("", " uplink "), "uplink")
        self.assertEqual(readers._far_port(None, None), "")
        self.assertEqual(readers._far_port(" Gi1 ", None), "Gi1")
        self.assertEqual(readers._far_port("ge-0/0/1", "ge-0/0/9"), "ge-0/0/1")



# --------------------------------------------------------------------------
# netstate.inheritance
# --------------------------------------------------------------------------

# One configuration per platform that uses every construct the resolver reads
# or refuses. The expected results were generated from the resolver and
# checked by hand against netstate/inheritance.py's documented semantics:
# explicit statements win and are recorded as overrides, the first group to
# set an IOS-XR knob keeps it, a Junos `<pattern>` only adds to statements it
# matches, inactive groups and statements give nothing, and every case the
# documentation leaves open is listed as unresolved, not guessed.

XR_GROUPS = """
 stray indented line before any stanza
hostname pe1
group G-BUNDLE
 interface 'Bundle-Ether.*'
  mtu 9000
  load-interval 30
  ipv4 mtu 1500
  service-policy input QOS-IN
  bfd address-family ipv4 fast-detect
   ! nested comment
  lldp
   enable
  !
 !
 interface "GigabitEthernet0/0/0/[0-3]"
  description from-group
 !
 router bgp 65000
 !
 interface '([unclosed'
  mtu 1
 !
 interface 'TenGigE.*'
  mtu 9100
 !
end-group
group G-SECOND
 interface 'Bundle-Ether1'
  mtu 1514
  carrier-delay up 10
 !
 interface 'Bundle-Ether2'
  mtu 1600
  carrier-delay up 20
 !
end-group
group G-OPEN
 interface 'x'
apply-group G-BUNDLE G-SECOND G-MISSING
!
interface Bundle-Ether1
 mtu 9216
 ipv4 mtu 1500
 apply-group G-SECOND
!
interface Bundle-Ether2
!

interface TenGigE0/0/0/0
!
interface GigabitEthernet0/0/0/1
 shutdown
!
interface GigabitEthernet0/0/0/9
!
interface Loopback0
 ipv4 address 192.0.2.1 255.255.255.255
!
end
"""

JUNOS_GROUPS = """## Last changed by a synthetic author
groups {
    G-IF {
        snmp {
            contact from-g-if;
        }
        interfaces {
            <ge-*> {
                mtu 9192;
                description from-group;
                unit 0 {
                    family inet;
                }
            }
            "<xe-*>" {
                speed 10g;
            }
        }
    }
    G-SYS {
        system {
            host-name from-group;
            name-server 192.0.2.53;
            ntp {
                server 192.0.2.123;
            }
            services {
                ssh {
                    root-login deny;
                }
            }
            ;
            apply-groups G-IF;
            apply-groups-except G-IF;
        }
        inactive: snmp {
            location nowhere;
        }
    }
    re0 {
        system {
            host-name r1-re0;
        }
    }
    re1 {
        system {
            host-name r1-re1;
        }
    }
    "X-RAY" {
        system {
            location LAX;
        }
    }
    inactive: G-OFF {
        system {
            location off;
        }
    }
}
apply-groups [ G-SYS G-MISSING re0 re1 "X-RAY" ];
apply-groups-except G-SYS;
apply-groups-except re0;

/* a block comment
 * over two lines */
# a hash comment
system {
    protect: host-name r1; ## the name
    name-server 192.0.2.54;
    protect:time-zone UTC;
    inactive: protect: domain-name "a:b";
    syslog{
        bare word
    }
}
interfaces {
    apply-groups G-IF;
    ge-0/0/0 {
        description explicit;
    }
    ge-0/0/1 {
        apply-groups-except G-IF;
        mtu 1500;
    }
    xe-0/0/0;
    et-0/0/0 {
        apply-groups G-IF;
        apply-groups-except G-IF;
    }
    inactive: ge-0/0/2 {
        mtu 1;
    }
}
protocols {
    apply-groups-except [ G-IF G-NONE ];
    lldp {
        apply-groups G-IF;
    }
}
}
policy-options;
"""

XR_EXPECTED = {'lines': [(1, '', 'explicit'),
           (2, ' stray indented line before any stanza', 'explicit'),
           (3, 'hostname pe1', 'explicit'),
           (38, 'group G-OPEN', 'explicit'),
           (39, " interface 'x'", 'explicit'),
           (41, '!', 'explicit'),
           (42, 'interface Bundle-Ether1', 'explicit'),
           (43, ' mtu 9216', 'explicit'),
           (44, ' ipv4 mtu 1500', 'explicit'),
           (45, ' apply-group G-SECOND', 'explicit'),
           (7, ' load-interval 30', 'group:G-BUNDLE'),
           (9, ' service-policy input QOS-IN', 'group:G-BUNDLE'),
           (10, ' bfd address-family ipv4 fast-detect', 'group:G-BUNDLE'),
           (12, ' lldp', 'group:G-BUNDLE'),
           (13, '  enable', 'group:G-BUNDLE'),
           (31, ' carrier-delay up 10', 'group:G-SECOND'),
           (46, '!', 'explicit'),
           (47, 'interface Bundle-Ether2', 'explicit'),
           (6, ' mtu 9000', 'group:G-BUNDLE'),
           (7, ' load-interval 30', 'group:G-BUNDLE'),
           (8, ' ipv4 mtu 1500', 'group:G-BUNDLE'),
           (9, ' service-policy input QOS-IN', 'group:G-BUNDLE'),
           (10, ' bfd address-family ipv4 fast-detect', 'group:G-BUNDLE'),
           (12, ' lldp', 'group:G-BUNDLE'),
           (13, '  enable', 'group:G-BUNDLE'),
           (35, ' carrier-delay up 20', 'group:G-SECOND'),
           (48, '!', 'explicit'),
           (49, '', 'explicit'),
           (50, 'interface TenGigE0/0/0/0', 'explicit'),
           (25, ' mtu 9100', 'group:G-BUNDLE'),
           (51, '!', 'explicit'),
           (52, 'interface GigabitEthernet0/0/0/1', 'explicit'),
           (53, ' shutdown', 'explicit'),
           (17, ' description from-group', 'group:G-BUNDLE'),
           (54, '!', 'explicit'),
           (55, 'interface GigabitEthernet0/0/0/9', 'explicit'),
           (56, '!', 'explicit'),
           (57, 'interface Loopback0', 'explicit'),
           (58, ' ipv4 address 192.0.2.1 255.255.255.255', 'explicit'),
           (59, '!', 'explicit'),
           (60, 'end', 'explicit')],
 'groups_applied': ['G-BUNDLE', 'G-SECOND'],
 'groups': [('G-BUNDLE',
             4,
             [(4, 'group G-BUNDLE'),
              (5, " interface 'Bundle-Ether.*'"),
              (6, '  mtu 9000'),
              (7, '  load-interval 30'),
              (8, '  ipv4 mtu 1500'),
              (9, '  service-policy input QOS-IN'),
              (10, '  bfd address-family ipv4 fast-detect'),
              (11, '   ! nested comment'),
              (12, '  lldp'),
              (13, '   enable'),
              (14, '  !'),
              (15, ' !'),
              (16, ' interface "GigabitEthernet0/0/0/[0-3]"'),
              (17, '  description from-group'),
              (18, ' !'),
              (19, ' router bgp 65000'),
              (20, ' !'),
              (21, " interface '([unclosed'"),
              (22, '  mtu 1'),
              (23, ' !'),
              (24, " interface 'TenGigE.*'"),
              (25, '  mtu 9100'),
              (26, ' !'),
              (27, 'end-group')]),
            ('G-SECOND',
             28,
             [(28, 'group G-SECOND'),
              (29, " interface 'Bundle-Ether1'"),
              (30, '  mtu 1514'),
              (31, '  carrier-delay up 10'),
              (32, ' !'),
              (33, " interface 'Bundle-Ether2'"),
              (34, '  mtu 1600'),
              (35, '  carrier-delay up 20'),
              (36, ' !'),
              (37, 'end-group')])],
 'applications': [(40, ['G-BUNDLE', 'G-SECOND', 'G-MISSING'], [])],
 'exceptions': [],
 'overrides': [(('interface Bundle-Ether1',), 'G-BUNDLE', 6, 'mtu 9000', 43, 'mtu 9216'),
               (('interface Bundle-Ether1',), 'G-SECOND', 30, 'mtu 1514', 43, 'mtu 9216')],
 'unresolved': [(19, 'router bgp 65000', 'group content other than interface blocks'),
                (21, "interface '([unclosed'", 'a regex Python cannot read'),
                (38, 'group G-OPEN', 'group without end-group'),
                (45, 'apply-group G-SECOND', 'apply-group inside a stanza'),
                (40, 'apply-group G-MISSING', 'no such group')],
 'structure': [4, 5, 16, 24, 27, 28, 29, 33, 37, 40]}

JUNOS_EXPECTED = {'lines': [(68, 'system {', 'explicit'),
           (69, '    host-name r1;', 'explicit'),
           (70, '    name-server 192.0.2.54;', 'explicit'),
           (71, '    time-zone UTC;', 'explicit'),
           (73, '    syslog {', 'explicit'),
           (74, '        bare word;', 'explicit'),
           (0, '    }', 'explicit'),
           (23, '    name-server 192.0.2.53;', 'group:G-SYS'),
           (24, '    ntp {', 'group:G-SYS'),
           (25, '        server 192.0.2.123;', 'group:G-SYS'),
           (0, '    }', 'group:G-SYS'),
           (27, '    services {', 'group:G-SYS'),
           (28, '        ssh {', 'group:G-SYS'),
           (29, '            root-login deny;', 'group:G-SYS'),
           (0, '        }', 'group:G-SYS'),
           (0, '    }', 'group:G-SYS'),
           (32, '    ;', 'group:G-SYS'),
           (52, '    location LAX;', 'group:X-RAY'),
           (0, '}', 'explicit'),
           (77, 'interfaces {', 'explicit'),
           (79, '    ge-0/0/0 {', 'explicit'),
           (80, '        description explicit;', 'explicit'),
           (9, '        mtu 9192;', 'group:G-IF'),
           (11, '        unit 0 {', 'group:G-IF'),
           (12, '            family inet;', 'group:G-IF'),
           (0, '        }', 'group:G-IF'),
           (0, '    }', 'explicit'),
           (82, '    ge-0/0/1 {', 'explicit'),
           (84, '        mtu 1500;', 'explicit'),
           (0, '    }', 'explicit'),
           (86, '    xe-0/0/0 {', 'explicit'),
           (16, '        speed 10g;', 'group:G-IF'),
           (0, '    }', 'explicit'),
           (87, '    et-0/0/0 {', 'explicit'),
           (0, '    }', 'explicit'),
           (0, '}', 'explicit'),
           (95, 'protocols {', 'explicit'),
           (97, '    lldp {', 'explicit'),
           (0, '    }', 'explicit'),
           (0, '}', 'explicit'),
           (102, 'policy-options;', 'explicit')],
 'groups_applied': ['G-SYS', 'X-RAY', 'G-IF'],
 'groups': [('G-IF',
             3,
             [(3, 'G-IF {'),
              (4, '    snmp {'),
              (5, '        contact from-g-if;'),
              (0, '    }'),
              (7, '    interfaces {'),
              (8, '        <ge-*> {'),
              (9, '            mtu 9192;'),
              (10, '            description from-group;'),
              (11, '            unit 0 {'),
              (12, '                family inet;'),
              (0, '            }'),
              (0, '        }'),
              (15, '        "<xe-*>" {'),
              (16, '            speed 10g;'),
              (0, '        }'),
              (0, '    }'),
              (0, '}')]),
            ('G-SYS',
             20,
             [(20, 'G-SYS {'),
              (21, '    system {'),
              (22, '        host-name from-group;'),
              (23, '        name-server 192.0.2.53;'),
              (24, '        ntp {'),
              (25, '            server 192.0.2.123;'),
              (0, '        }'),
              (27, '        services {'),
              (28, '            ssh {'),
              (29, '                root-login deny;'),
              (0, '            }'),
              (0, '        }'),
              (32, '        ;'),
              (33, '        apply-groups G-IF;'),
              (34, '        apply-groups-except G-IF;'),
              (0, '    }'),
              (36, '    snmp {'),
              (37, '        location nowhere;'),
              (0, '    }'),
              (0, '}')]),
            ('re0',
             40,
             [(40, 're0 {'), (41, '    system {'), (42, '        host-name r1-re0;'), (0, '    }'), (0, '}')]),
            ('re1',
             45,
             [(45, 're1 {'), (46, '    system {'), (47, '        host-name r1-re1;'), (0, '    }'), (0, '}')]),
            ('X-RAY',
             50,
             [(50, '"X-RAY" {'), (51, '    system {'), (52, '        location LAX;'), (0, '    }'), (0, '}')])],
 'applications': [(61, ['G-SYS', 'G-MISSING', 're0', 're1', 'X-RAY'], []),
                  (78, ['G-IF'], ['interfaces']),
                  (88, ['G-IF'], ['interfaces', 'et-0/0/0']),
                  (98, ['G-IF'], ['protocols', 'lldp'])],
 'exceptions': [(62, ['G-SYS'], []),
                (63, ['re0'], []),
                (83, ['G-IF'], ['interfaces', 'ge-0/0/1']),
                (89, ['G-IF'], ['interfaces', 'et-0/0/0']),
                (96, ['G-IF', 'G-NONE'], ['protocols'])],
 'overrides': [(('system',), 'G-SYS', 22, 'host-name from-group', 69, 'host-name r1'),
               (('interfaces', 'ge-0/0/0'), 'G-IF', 10, 'description from-group', 80, 'description explicit')],
 'unresolved': [(62,
                 'apply-groups-except G-SYS',
                 'apply-groups-except at the top level, which Junos does not accept'),
                (63, 'apply-groups-except re0', 'apply-groups-except at the top level, which Junos does not accept'),
                (61, 'apply-groups [ G-SYS G-MISSING re0 re1 "X-RAY" ]', 'no such group G-MISSING'),
                (61,
                 'apply-groups [ G-SYS G-MISSING re0 re1 "X-RAY" ]',
                 're0 applies on one routing engine of re0, re1; which answered is not known'),
                (61,
                 'apply-groups [ G-SYS G-MISSING re0 re1 "X-RAY" ]',
                 're1 applies on one routing engine of re0, re1; which answered is not known'),
                (33, 'apply-groups G-IF', 'apply-groups inside a group'),
                (34, 'apply-groups-except G-IF', 'apply-groups-except inside a group'),
                (88, 'apply-groups G-IF', 'G-IF is applied and excepted at the same level; not applied'),
                (96, 'apply-groups-except [ G-IF G-NONE ]', 'no such group G-NONE'),
                (98, 'apply-groups G-IF', 'G-IF is applied below an apply-groups-except that names it; not applied')],
 'structure': [61, 62, 63, 78, 83, 88, 89, 96, 98]}


def _resolved_summary(resolved):
    return {
        "lines": [(l.line_no, l.text, l.origin) for l in resolved.lines],
        "groups_applied": list(resolved.groups_applied),
        "groups": [(g.name, g.line_no, [(l.line_no, l.text) for l in g.lines]) for g in resolved.groups],
        "applications": [(a.line_no, list(a.groups), list(a.context)) for a in resolved.applications],
        "exceptions": [(a.line_no, list(a.groups), list(a.context)) for a in resolved.exceptions],
        "overrides": [(o.context, o.group, o.group_line, o.group_text, o.explicit_line, o.explicit_text)
                      for o in resolved.overridden_by_explicit],
        "unresolved": [(u.line_no, u.text, u.reason) for u in resolved.unresolved],
        "structure": list(resolved.structure),
    }


class InheritanceGoldens(unittest.TestCase):
    maxDiff = None

    def test_iosxr_groups_resolve_whole(self):
        from netstate.inheritance import resolve_iosxr

        resolved = resolve_iosxr(XR_GROUPS, "pe1")
        self.assertEqual(_resolved_summary(resolved), XR_EXPECTED)
        self.assertEqual((resolved.device, resolved.os_name, resolved.inherits), ("pe1", "iosxr", True))

    def test_junos_groups_resolve_whole(self):
        from netstate.inheritance import resolve_junos

        resolved = resolve_junos(JUNOS_GROUPS, "r1")
        self.assertEqual(_resolved_summary(resolved), JUNOS_EXPECTED)
        self.assertEqual((resolved.device, resolved.os_name, resolved.inherits), ("r1", "junos", True))

    def test_text_and_origins_of_the_resolved_configuration(self):
        from netstate.inheritance import resolve_iosxr

        resolved = resolve_iosxr(XR_GROUPS)
        self.assertEqual(resolved.text(), "\n".join(text for _, text, _ in XR_EXPECTED["lines"]) + "\n")
        self.assertEqual(resolved.origins(), {n: o for n, _, o in XR_EXPECTED["lines"] if o != "explicit"})
        self.assertEqual([(l, l.line_no) for l in resolved.config_lines()],
                         [(text, n) for n, text, _ in XR_EXPECTED["lines"]])
        plain = resolve_iosxr("")
        self.assertEqual((plain.text(), plain.lines, plain.inherits), ("", (), False))

    def test_resolve_credits_the_structure_and_labels_the_device(self):
        from netstate.inheritance import effective_lines, resolve

        for nested, text, expected in ((False, XR_GROUPS, XR_EXPECTED), (True, JUNOS_GROUPS, JUNOS_EXPECTED)):
            with self.subTest(nested=nested):
                resolved, consumed = _consumed(resolve, text, nested, "dev9")
                self.assertEqual(resolved.device, "dev9")
                self.assertEqual(consumed, {n: "inheritance.resolve" for n in expected["structure"]})
                self.assertEqual(resolve(text, nested).device, "")
                self.assertEqual([(str(l), l.line_no) for l in effective_lines(text, nested)],
                                 [(t, n) for n, t, _ in expected["lines"]])
        self.assertEqual(resolve(None, False).lines, ())

    def test_iosxr_knobs_and_items(self):
        from netstate.inheritance import _xr_items, _xr_knob

        self.assertEqual([_xr_knob(t) for t in ("", "  MTU 9000", "ipv4 address 192.0.2.1/32", "ipv4", "No Shutdown",
                                                 "service-policy input X", "load-interval 30")],
                         ["", "mtu", "ipv4 address", "ipv4", "no shutdown", "service-policy input", "load-interval"])
        body = [(1, "  a"), (2, "   b"), (3, "  !"), (4, ""), (5, "  c"), (6, "    d")]
        self.assertEqual(_xr_items(body), [[(1, "  a"), (2, "   b")], [(5, "  c"), (6, "    d")]])
        self.assertEqual(_xr_items([(1, "   x"), (2, "  y")]), [[(1, "   x")], [(2, "  y")]])
        self.assertEqual(_xr_items([(1, " !"), (2, "")]), [])

    def test_junos_words_patterns_and_matches(self):
        from netstate.inheritance import _is_pattern, _matches

        self.assertEqual([_is_pattern(w) for w in ("<*>", '"<ge-*>"', "<", "<>", "ge-0/0/0", "<a", "a>")],
                         [True, True, False, True, False, False, False])
        self.assertTrue(_matches("ge-0/0/0", "ge-0/0/0"))
        self.assertTrue(_matches("<ge-*>", "ge-0/0/0"))
        self.assertTrue(_matches('unit "<*>"', "unit 0"))
        self.assertFalse(_matches("<ge-*>", "xe-0/0/0"))
        self.assertFalse(_matches("<ge-*> x", "ge-0/0/0"))
        self.assertFalse(_matches("ge-0/0/0", "ge-0/0/1"))
        self.assertFalse(_matches("unit 0", "unit 1"))
        self.assertFalse(_matches("<GE-*>", "ge-0/0/0"))   # case matters, as on the device

    def test_plain_configurations_keep_their_device_and_os(self):
        from netstate.inheritance import resolve_iosxr, resolve_junos

        for resolver, os_name in ((resolve_iosxr, "iosxr"), (resolve_junos, "junos")):
            with self.subTest(os_name=os_name):
                plain = resolver("a\n b\n")
                self.assertEqual((plain.device, plain.os_name, [(l.line_no, l.text, l.origin) for l in plain.lines]),
                                 ("", os_name, [(1, "a", "explicit"), (2, " b", "explicit")]))
                self.assertEqual(resolver("a\n", "dev9").device, "dev9")

    def test_one_engine_group_alone_is_applied(self):
        from netstate.inheritance import resolve_junos

        text = "groups {\n    re0 {\n        system {\n            host-name r1-re0;\n        }\n    }\n}\napply-groups re0;\n"
        resolved = resolve_junos(text)
        self.assertEqual(resolved.text(), "system {\n    host-name r1-re0;\n}\n")
        self.assertEqual(resolved.unresolved, ())

    def test_two_groups_setting_one_knob_is_no_override(self):
        from netstate.inheritance import resolve_junos

        text = ("groups {\n    a {\n        system {\n            host-name one;\n        }\n    }\n"
                "    b {\n        system {\n            host-name two;\n        }\n    }\n}\napply-groups [ a b ];\n")
        resolved = resolve_junos(text)
        self.assertEqual(resolved.text(), "system {\n    host-name one;\n}\n")
        self.assertEqual(resolved.overridden_by_explicit, ())

    def test_apply_names_read_only_an_apply_leaf(self):
        from netstate.inheritance import _apply_names, _except_names, _junos_tree

        leaf, block, other, empty = _junos_tree('apply-groups [ "g1" g2 ];\napply-groups g3 {\n}\nhost-name x;\n;\n')
        self.assertEqual(_apply_names(leaf), ["g1", "g2"])
        self.assertIsNone(_apply_names(block))
        self.assertIsNone(_apply_names(other))
        self.assertIsNone(_apply_names(empty))
        self.assertEqual(_except_names(_junos_tree("apply-groups-except g4;\n")[0]), ["g4"])

    def test_quoted_and_unusual_words_in_patterns(self):
        from netstate.inheritance import _is_pattern, _matches

        self.assertFalse(_is_pattern("X<a>"))
        self.assertTrue(_matches("<ge-*>", '"ge-0/0/0"'))
        self.assertFalse(_matches("<ge*>", "Xge"))

    def test_a_flag_is_cut_at_its_own_colon_only(self):
        from netstate.inheritance import _junos_tree

        node, = _junos_tree('protect: inactive: description "a:b:c";\n')
        self.assertEqual((node.text, node.inactive), ('description "a:b:c"', True))



# --------------------------------------------------------------------------
# netstate.platforms: the version, serial, address and MTU readers
# --------------------------------------------------------------------------

from netstate import platforms as P  # noqa: E402  (grouped with the tests that use it)
from netstate.platforms import VersionFacts  # noqa: E402  (grouped with the tests that use it)


class PlatformVersionReaders(unittest.TestCase):
    def test_iosxe_falls_back_from_platform_to_chassis_to_router_type(self):
        self.assertEqual(P._iosxe_version({"version": {"chassis": "C1", "rtr_type": "R"}}), VersionFacts("", "C1", ""))
        self.assertEqual(P._iosxe_version({"version": {"rtr_type": "R"}}), VersionFacts("", "R", ""))
        self.assertEqual(P._iosxe_version({"version": {"platform": "P", "chassis": "C1", "hostname": 7}}),
                         VersionFacts("", "P", "7"))

    def test_iosxr_falls_back_to_the_chassis_detail(self):
        self.assertEqual(P._iosxr_version({"chassis_detail": "ASR 9K"}), VersionFacts("", "ASR 9K", ""))
        self.assertEqual(P._iosxr_version({"device_family": "NCS", "chassis_detail": "x"}), VersionFacts("", "NCS", ""))

    def test_nxos_reads_under_platform_and_names_an_aci_fabric(self):
        parsed = {"platform": {"system_version": "9.3", "software": {"kickstart_image_file": "bootflash:///ACI-N9000-dk9.bin"},
                               "hardware": {"chassis": "Nexus9000 C93180", "device_name": "leaf1"}}}
        self.assertEqual(P._nxos_version(parsed), VersionFacts("9.3", "Nexus9000 C93180", "leaf1", "ACI"))
        parsed = {"platform": {"system_version": "9.2", "software": {"system_version": "9.3(8)", "system_image_file": "nxos.bin"},
                               "hardware": {"model": "N9K-C93180YC-FX", "chassis": "x"}}}
        self.assertEqual(P._nxos_version(parsed), VersionFacts("9.3(8)", "N9K-C93180YC-FX", "", ""))
        parsed = {"platform": {"software": {"system_image_file": "bootflash:///aci-n9000-dk9.bin"}, "hardware": {}}}
        self.assertEqual(P._nxos_version(parsed).fabric, "ACI")
        for broken in ({"platform": "x"}, {"platform": {"software": "x", "hardware": 3}}, {}):
            self.assertEqual(P._nxos_version(broken), VersionFacts())
        self.assertEqual(P._fabric_in(None, {"a": "b"}), "")
        self.assertEqual(P._fabric_in("x b y", {"a": "A", "b": "B"}), "B")

    def test_junos_and_asa(self):
        self.assertEqual(P._junos_version({"software-information": {"junos-version": "21.4R3", "product-model": "mx204",
                                                                    "host-name": "r1"}}), VersionFacts("21.4R3", "mx204", "r1"))
        self.assertEqual(P._junos_version({"software-information": "x"}), VersionFacts())
        self.assertEqual(P._asa_version({"version": {"asa_version": "9.16", "platform": "ASAv", "hostname": "fw1"}}),
                         VersionFacts("9.16", "ASAv", "fw1"))
        self.assertEqual(P._asa_version({"version": {"asa_model": "ASA5516", "platform": "x"}}), VersionFacts("", "ASA5516", ""))
        self.assertEqual(P._asa_version({"version": "x"}), VersionFacts())

    def test_banner_hints_and_detection_say_nothing_when_unsure(self):
        self.assertEqual(P.hint_from_banner(None), "")
        self.assertEqual(P.hint_from_banner("SSH-2.0-OpenSSH_8.0"), "")
        self.assertEqual(P.detect(""), "")
        self.assertEqual(P.detect("Welcome\nr1#"), "")


class PlatformSerialReaders(unittest.TestCase):
    def test_serials_are_cleaned_sorted_and_upper_case(self):
        self.assertEqual(P._clean_serials([" foc1 ", "FOC1", "n/a", "N/A", "0000", "", None, "abc", "-"]), ("ABC", "FOC1"))
        # A flag is no serial: `sn: true` in a damaged parse read as the serial TRUE.
        self.assertEqual(P._serials_under({"a": {"sn": "X1", "b": [{"sn": 2}, {"sn": ["no"]}, "sn"]}, "sn": True}, "sn"),
                         ["X1", "2"])
        self.assertEqual(P._serials_under({"a": {"sn": "X1", "b": [{"sn": 2}, {"sn": ["no"]}, "sn"]}}, "sn"), ["X1", "2"])
        self.assertEqual(P._serials_under({"sn": "TOP", "x": {"sn": "IN"}}, "sn"), ["TOP", "IN"])
        self.assertEqual(P._serials_under("sn", "sn"), [])

    def test_iosxe_reads_version_and_every_member_under_main(self):
        version = {"version": {"chassis_sn": "foc1", "system_sn": "FOC2"}}
        inventory = {"main": {"chassis": {"C9300": {"sn": "FOC3"}}, "x": [{"sn": "FOC4"}]}, "slot": {"1": {"sn": "PART"}}}
        self.assertEqual(P._iosxe_serials(version, inventory), ("FOC1", "FOC2", "FOC3", "FOC4"))
        self.assertEqual(P._iosxe_serials({"version": "x"}, "x"), ())
        self.assertEqual(P._iosxe_serials(None, None), ())
        self.assertEqual(P._iosxe_serials("x", None), ())

    def test_chassis_rank(self):
        cases = {("Rack 0", ""): 2, ("Chassis", ""): 2, (" CHASSIS ", ""): 2, ("chassis ASR-9006", ""): 2,
                 ("chassis 1 fan tray", ""): 0, ("0/RP0", "ASR 9006 chassis"): 1, ("0/FT0", "chassis fan tray"): 0,
                 ("0/0", "line card"): 0, (None, None): 0, ("rackmount", ""): 0, ("0/PM0", "Chassis power supply"): 0}
        for (name, descr), rank in cases.items():
            with self.subTest(name=name, descr=descr):
                self.assertEqual(P.chassis_rank(name, descr), rank)

    def test_iosxr_takes_the_rack_entries_and_the_described_chassis_only_without_them(self):
        modules = {"bad": "x", "Rack 1": {"descr": "x"}, "Rack 0": {"descr": "x", "sn": "RACK0"},
                   "0/RP0": {"descr": "chassis", "sn": "RP0"}, "0/FT0": {"descr": "fan", "sn": "FAN"}}
        self.assertEqual(P._iosxr_serials(None, {"module_name": modules}), ("RACK0",))
        del modules["Rack 0"], modules["Rack 1"]
        self.assertEqual(P._iosxr_serials(None, {"module_name": modules}), ("RP0",))
        self.assertEqual(P._iosxr_serials(None, {"module_name": "x"}), ())
        self.assertEqual(P._iosxr_serials(None, "x"), ())

    def test_nxos_reads_the_board_id_and_every_chassis_row(self):
        version = {"platform": {"hardware": {"processor_board_id": "fdo1"}}}
        inventory = {"name": {"Chassis": {"serial_number": "FDO2"}, "Slot 1": {"serial_number": "PART"},
                              "chassis 2": "x", "CHASSIS 3": {"serial_number": "FDO3"}}}
        self.assertEqual(P._nxos_serials(version, inventory), ("FDO1", "FDO2", "FDO3"))
        self.assertEqual(P._nxos_serials({"platform": "x"}, {"name": "x"}), ())
        self.assertEqual(P._nxos_serials({"platform": {"hardware": {}}}, {"name": {"Chassis": {}}}), ())
        self.assertEqual(P._nxos_serials("x", "x"), ())

    def test_junos_reads_the_chassis_serial_from_the_parse_or_the_text(self):
        self.assertEqual(P._junos_serials(None, {"chassis-inventory": {"chassis": {"serial-number": "jn1"}}}), ("JN1",))
        for broken in ({"chassis-inventory": {"chassis": "x"}}, {"chassis-inventory": "x"}, "x", None):
            self.assertEqual(P._junos_serials(None, broken), ())
        text = ("Hardware inventory:\nItem             Version  Part number  Serial number     Description\n"
                "Chassis                                JN1234567890      MX204\n"
                "Chassis          REV 01   650-012345   JN0000000002      EX4300\n"
                "Midplane         REV 01   711-000001   ABCDEF            Midplane\n"
                "Chassis                                short             X\n")
        self.assertEqual(P._junos_serials_text(text), ("JN0000000002", "JN1234567890"))

    def test_asa_reads_show_version_and_the_chassis_row(self):
        self.assertEqual(P._asa_serials({"version": {"serial_number": "jad1"}},
                                        {"Chassis": {"sn": "JAD2"}, "Slot 0": {"sn": "PART"}, "chassis": "x"}),
                         ("JAD1", "JAD2"))
        self.assertEqual(P._asa_serials({"version": "x"}, "x"), ())
        self.assertEqual(P._asa_serials("x", None), ())
        self.assertEqual(P._asa_serials({"version": {}}, {"Chassis": {}}), ())


class PlatformAddressAndMtuReaders(unittest.TestCase):
    def test_junos_addresses(self):
        parsed = {
            "ge-0/0/3.0": {"protocol": "x"}, "ge-0/0/4.0": "x", "ge-0/0/5.0": {"protocol": {"inet": "x"}},
            "ge-0/0/0.0": {"protocol": {"inet": {"junk": {}, "key-only": {"local": "192.0.2.1/30"}},
                                        "inet6": {"fe80::1/64": {"local": "fe80::1/64"},
                                                  "2001:db8::1/64": {"local": "2001:db8::1/64"}}}},
            "lo0.0": {"protocol": {"inet": {"127.0.0.1": {"local": "127.0.0.1"},
                                            "192.0.2.9": {"local": "192.0.2.9", "remote": ""},
                                            "192.0.2.10/24": {"local": "192.0.2.10/24"}}}},
            "ge-0/0/1.0": {"protocol": {"inet": {"198.51.100.1": {"local": "198.51.100.1", "remote": "0/0"},
                                                 "198.51.100.5": "x", "198.51.100.6": {}}}},
            "ge-0/0/2.0": {"protocol": {"inet": {"203.0.113.1": {"local": "203.0.113.1"}}}},
        }
        self.assertEqual(P._junos_addresses(parsed, "ipv4"), {
            "ge-0/0/0.0": ["192.0.2.1/30"], "lo0.0": ["192.0.2.10/24", "192.0.2.9/32"],
            "ge-0/0/1.0": ["198.51.100.1/32", "198.51.100.5", "198.51.100.6"], "ge-0/0/2.0": ["203.0.113.1"],
        })
        self.assertEqual(P._junos_addresses(parsed, "ipv6"), {"ge-0/0/0.0": ["2001:db8::1/64"]})
        self.assertEqual(P._junos_addresses({"lo0.0": {"protocol": {"inet6": {"2001:db8::9": {}}}}}, "inet6"),
                         {"lo0.0": ["2001:db8::9/128"]})

    def test_asa_addresses_join_address_and_mask(self):
        parsed = {"interfaces": {
            "Management0/0": "x", "GigabitEthernet0/4": {"ipv4": "x"},
            "GigabitEthernet0/0": {"name": "outside", "subnet": "255.255.255.0",
                                   "ipv4": {"junk": {}, "key-only": {"ip": "192.0.2.1"}}},
            "GigabitEthernet0/1": {"name": "inside", "ipv4": {"198.51.100.1/25": {"prefix_length": "25"}}},
            "GigabitEthernet0/2": {"subnet": "255.0.255.0", "ipv4": {"203.0.113.1": "x"}},
            "GigabitEthernet0/3": {"ipv4": {"203.0.113.9": {}}},
        }}
        self.assertEqual(P._asa_addresses(parsed, "ipv4"), {
            "GigabitEthernet0/0": ["192.0.2.1/24"], "GigabitEthernet0/1": ["198.51.100.1/25"],
            "GigabitEthernet0/2": ["203.0.113.1"], "GigabitEthernet0/3": ["203.0.113.9"],
        })
        self.assertEqual(P._asa_addresses(parsed, "ipv6"), {})
        self.assertEqual(P._asa_addresses({"interfaces": "x"}, "ipv4"), {})
        self.assertEqual(P._asa_aliases(parsed), {"outside": "GigabitEthernet0/0", "inside": "GigabitEthernet0/1"})
        self.assertEqual(P._asa_aliases({"interfaces": "x"}), {})

    def test_whole_mtu(self):
        cases = {" 1500 ": 1500, 9000: 9000, "1": 1, "0": None, 0: None, "-5": None, "1500.0": None, True: None, None: None,
                 "": None, "\u00b2": None, "\u0661\u0665\u0660\u0660": None}
        for value, mtu in cases.items():
            with self.subTest(value=value):
                self.assertEqual(P._whole_mtu(value), mtu)

    def test_mtu_tables_of_each_platform(self):
        self.assertEqual(P._mappings({"a": 1}), [{"a": 1}])
        self.assertEqual(P._mappings([{"a": 1}, "x", 3]), [{"a": 1}])
        self.assertEqual(P._mappings("x"), [])
        self.assertEqual(P._iosxe_ip_mtu({"Gi1": {"mtu": 1500}, "Gi2": {"mtu": "x"}, "Gi3": "x", "Gi4": {}}), {"Gi1": 1500})
        self.assertEqual(P._nxos_ip_mtu({"Eth1/1": {"ip_mtu": "9216"}, "Eth1/2": {"mtu": 1}, "Eth1/3": 7}), {"Eth1/1": 9216})
        self.assertEqual(P._iosxr_ip_mtu({"Gi0/0/0/0": {"ipv4": {"mtu": 1514, "mtu_available": 1500}},
                                          "Gi0/0/0/1": {"ipv4": "x"}, "Gi0/0/0/2": "x", "Gi0/0/0/3": {"ipv4": {"mtu": 1514}}}),
                         {"Gi0/0/0/0": 1500})
        parsed = {"interface-information": {"physical-interface": [
            {"logical-interface": [
                {"name": "ge-0/0/0.0", "address-family": [{"address-family-name": "mpls", "mtu": "1488"},
                                                          {"address-family-name": "INET", "mtu": "1500"}]},
                {"name": "", "address-family": {"address-family-name": "inet", "mtu": "1500"}},
                {"name": "ge-0/0/0.1", "address-family": {"address-family-name": "inet", "mtu": "Unlimited"}},
            ]},
            {"logical-interface": {"name": "ge-0/0/1.0", "address-family": {"address-family-name": "inet", "mtu": 9000}}},
        ]}}
        self.assertEqual(P._junos_ip_mtu(parsed), {"ge-0/0/0.0": 1500, "ge-0/0/1.0": 9000})
        self.assertEqual(P._junos_ip_mtu({"interface-information": "x"}), {})

    def test_junos_mtu_from_the_text(self):
        text = """    Protocol inet, MTU: 1100
Physical interface: ge-0/0/0, Enabled, Physical link is Up
  Link-level type: Ethernet, MTU: 1514
  Logical interface ge-0/0/0.0 (Index 333)
    Protocol inet, MTU: 1500
    Protocol inet, MTU: 1400
    Protocol mpls, MTU: 1488
  Logical interface ge-0/0/0.1 (Index 334)
    Protocol inet, MTU: Unlimited
Physical interface: ge-0/0/1, Enabled
    Protocol inet, MTU: 1300
  Logical interface ge-0/0/1.0 (Index 335)
    Protocol inet, MTU: 1500\u00b2
    Protocol inet,  MTU:  9000
"""
        self.assertEqual(P._junos_ip_mtu_text(text), {"ge-0/0/0.0": 1500, "ge-0/0/1.0": 9000})


if st is not None:
    _KEYS = st.sampled_from(["version", "platform", "software", "hardware", "main", "sn", "name", "module_name", "descr",
                             "chassis-inventory", "chassis", "serial-number", "serial_number", "software-information",
                             "protocol", "inet", "inet6", "local", "remote", "interfaces", "ipv4", "subnet", "ip",
                             "prefix_length", "mtu", "ip_mtu", "mtu_available", "interface-information",
                             "physical-interface", "logical-interface", "address-family", "address-family-name",
                             "Chassis", "Rack 0", "lo0.0", "192.0.2.1", "processor_board_id"])
    _SCALARS = st.one_of(st.none(), st.booleans(), st.integers(-2, 70000), st.floats(allow_nan=True),
                         st.text(max_size=12), st.sampled_from(["192.0.2.1/24", "255.255.255.0", "0/0", "inet", "1500"]))
    _PARSES = st.recursive(_SCALARS, lambda inner: st.one_of(st.lists(inner, max_size=4),
                                                              st.dictionaries(_KEYS, inner, max_size=5)), max_leaves=25)


@requires_hypothesis
class PlatformReadersTakeAnyShape(unittest.TestCase):
    """A parse of any shape (a Genie schema change, a Junos single-versus-list quirk, a damaged state file) gives a result, never an exception."""

    if st is not None:
        @given(st.dictionaries(_KEYS, _PARSES, max_size=6), _PARSES)
        def test_every_reader(self, parsed, other):
            for platform in P.PLATFORMS:
                self.assertIsInstance(platform.version(parsed), VersionFacts)
                serials = platform.serials(parsed, other if isinstance(other, dict) else parsed)
                self.assertTrue(isinstance(serials, tuple) and all(isinstance(x, str) and x for x in serials))
                mtus = platform.ip_mtus(parsed)
                self.assertTrue(all(isinstance(v, int) and v > 0 for v in mtus.values()))
            for reader in (P._junos_addresses, P._asa_addresses):
                for family in ("ipv4", "ipv6"):
                    found = reader(parsed, family)
                    self.assertTrue(all(isinstance(v, list) and v for v in found.values()))
            P._asa_aliases(parsed)

        @given(st.text(alphabet=st.characters(codec=None), max_size=300))
        def test_every_text_reader(self, text):
            for platform in P.PLATFORMS:
                self.assertIsInstance(platform.version_from_text(text), VersionFacts)
                self.assertIsInstance(platform.serials_from_text(text), tuple)
                self.assertIsInstance(platform.ip_mtus(None, text), dict)
            self.assertIsInstance(P.detect(text), str)
            self.assertIsInstance(P.hint_from_banner(text), str)


# --------------------------------------------------------------------------
# netstate.testbed: the testbed file read as text
# --------------------------------------------------------------------------

TESTBED = """# synthetic testbed
testbed:
  name: lab
devices:
  # above r1
  r1: &base
    os: iosxe
    connections:
      cli:
        ip: 192.0.2.1
    credentials:
      default:
        username: '%ENV{DISCONET_USERNAME_2}'  # username: '%ENV{DISCONET_USERNAME_9}'
        password: '%ENV{DISCONET_PASSWORD_2}'

  # --- Site B ---
  r2:
    <<: *base
    connections:
      cli:
        ip: "192.0.2.2"  # ip: 192.0.2.99
  # --- NOT REACHED: r3 (192.0.2.3) ---
  # reason: timed out
  # Uncomment when it is fixed and run finalize again.
  # # above r3
  # r3:
  #   os: junos
  #   connections:
  #     cli:
  #       ip: 192.0.2.3
  #   credentials:
  #     default:
  #       username: '%ENV{DISCONET_USERNAME_3}'

  # a note an engineer wrote
  r4:
    os: nxos
    connections:
      cli:
        ip: 192.0.2.4
  # --- NOT REACHED: r5 (192.0.2.5) ---
  # r5:
  #   os: iosxr
  #   connections:
  #     cli:
  #       ip: 192.0.2.5
  # trailing comment
topology:
  r1: {}
"""

# Checked by hand against _split_blocks' docstring: comments above a device
# travel with it (before the first device they stay in the preamble), a
# disabled block keeps its reason and loses its marker and banner, a comment
# in no commented-out shape after a disabled block waits for the next block
# or goes to the trailer.
TESTBED_EXPECTED = {'preamble': ['# synthetic testbed', 'testbed:', '  name: lab', 'devices:', '  # above r1'],
 'blocks': [('r1',
             ['  r1: &base',
              '    os: iosxe',
              '    connections:',
              '      cli:',
              '        ip: 192.0.2.1',
              '    credentials:',
              '      default:',
              "        username: '%ENV{DISCONET_USERNAME_2}'  # username: '%ENV{DISCONET_USERNAME_9}'",
              "        password: '%ENV{DISCONET_PASSWORD_2}'"],
             False),
            ('r2',
             ['',
              '  # --- Site B ---',
              '  r2:',
              '    <<: *base',
              '    connections:',
              '      cli:',
              '        ip: "192.0.2.2"  # ip: 192.0.2.99'],
             False),
            ('r3',
             ['  # reason: timed out',
              '  # # above r3',
              '  # r3:',
              '  #   os: junos',
              '  #   connections:',
              '  #     cli:',
              '  #       ip: 192.0.2.3',
              '  #   credentials:',
              '  #     default:',
              "  #       username: '%ENV{DISCONET_USERNAME_3}'",
              ''],
             True),
            ('r4',
             ['  # a note an engineer wrote',
              '  r4:',
              '    os: nxos',
              '    connections:',
              '      cli:',
              '        ip: 192.0.2.4'],
             False),
            ('r5',
             ['  # r5:', '  #   os: iosxr', '  #   connections:', '  #     cli:', '  #       ip: 192.0.2.5'],
             True)],
 'trailer': ['  # trailing comment', 'topology:', '  r1: {}']}


class TestbedText(unittest.TestCase):
    maxDiff = None

    def test_the_blocks_of_a_testbed(self):
        from netstate.testbed import _split_blocks

        preamble, blocks, trailer = _split_blocks(TESTBED)
        self.assertEqual({"preamble": preamble, "blocks": blocks, "trailer": trailer}, TESTBED_EXPECTED)

    def test_credential_sets_and_disabled_devices(self):
        from netstate.testbed import credential_sets, disabled_devices

        # r2 takes r1's credentials through the merge key `<<: *base`, but the
        # set is read from the block's own lines: "1" (REPORT-parsers.md).
        self.assertEqual(credential_sets(TESTBED), {"r1": "2", "r2": "1", "r3": "3", "r4": "1", "r5": "1"})
        self.assertEqual(disabled_devices(TESTBED), {"r3": "192.0.2.3", "r5": "192.0.2.5"})

    def test_a_file_without_devices_is_all_preamble(self):
        from netstate.testbed import _split_blocks

        self.assertEqual(_split_blocks("testbed:\n  name: x\n"), (["testbed:", "  name: x"], [], []))
        self.assertEqual(_split_blocks("devices:\n# only a note\n"), (["devices:", "# only a note"], [], []))
        self.assertEqual(_split_blocks("devices:\n  r1:\n    os: x\n  # after\n"),
                         (["devices:"], [("r1", ["  r1:", "    os: x", "  # after"], False)], []))

    def test_a_marker_with_no_device_under_it_leaves_its_lines_waiting(self):
        from netstate.testbed import _split_blocks

        text = "devices:\n  r1:\n    os: x\n  # --- NOT REACHED: nothing ---\n  # stray\n  r2:\n    os: y\n"
        self.assertEqual(_split_blocks(text)[1],
                         [("r1", ["  r1:", "    os: x"], False), ("r2", ["  # stray", "  r2:", "    os: y"], False)])

    def test_rarer_block_shapes(self):
        from netstate.testbed import _split_blocks, credential_sets

        # Notes between two disabled blocks, and a comment above the second's
        # name, go into it commented as _comment_out writes them; a first
        # disabled block without a reason gets none.
        text = ("devices:\n  # --- NOT REACHED: r1 ---\n  # r1:\n  #   os: x\n  # note1\n  # note2\n"
                "  # --- NOT REACHED: r2 ---\n  # --- Site C ---\n  # r2:\n  #   os: y\n  r3:\n    os: z\n")
        self.assertEqual(_split_blocks(text), (["devices:"], [
            ("r1", ["  # r1:", "  #   os: x"], True),
            ("r2", ["  # # note1", "  # # note2", "  # # --- Site C ---", "  # r2:", "  #   os: y"], True),
            ("r3", ["  r3:", "    os: z"], False)], []))
        # A commented-out name line with no marker above it is a comment.
        text = "devices:\n  r1:\n    os: x\n  # r9:\n  #   os: y\n  r2:\n    os: z\n"
        self.assertEqual(_split_blocks(text)[1], [("r1", ["  r1:", "    os: x"], False),
                                                  ("r2", ["  # r9:", "  #   os: y", "  r2:", "    os: z"], False)])
        # After a disabled last block, a comment goes to the trailer, not into the block.
        text = "devices:\n  # --- NOT REACHED: r1 ---\n  # r1:\n  #   os: x\n  # note\n"
        self.assertEqual(_split_blocks(text), (["devices:"], [("r1", ["  # r1:", "  #   os: x"], True)], ["  # note"]))
        # A marker with nothing under it before any device: its lines are preamble.
        self.assertEqual(_split_blocks("devices:\n  # --- NOT REACHED: nothing ---\n  # x\n"),
                         (["devices:", "  # x"], [], []))
        # A live block's commented-out username is no credential set.
        self.assertEqual(credential_sets("devices:\n  r1:\n  #     username: '%ENV{DISCONET_USERNAME_7}'\n    os: x\n"),
                         {"r1": "1"})

    def test_the_small_readers(self):
        from netstate import testbed as T

        self.assertEqual(T.placeholder_name("192.0.2.1"), "dev_192_0_2_1")
        self.assertEqual(T.placeholder_name("2001:db8::1"), "dev_2001_db8__1")
        self.assertEqual([T._commented(x) for x in ("", "  ", "  os: x", "os: x")], ["", "", "  # os: x", "  # os: x"])
        self.assertEqual([T._is_commented(x) for x in (" # ", "#", "  #   os: x", "  #  os: x", "  # # note", "  # --- Site ---",
                                                       "  os: x", "  #x")],
                         [True, True, True, True, True, False, False, False])
        self.assertEqual(T._uncomment(["  # reason: x", "  #   os: x", " #", "   ", "  # # n", "plain", "", "  #   "]),
                         ["    os: x", "", "", "  # n", "plain"])
        self.assertEqual(T.credential_set_of(["  # username: '%ENV{DISCONET_USERNAME_4}'",
                                              "    password: '%ENV{DISCONET_USERNAME_5}'",
                                              "    username: '%ENV{DISCONET_USERNAME}'"]), "1")
        self.assertEqual(T.credential_set_of(["    username: '%ENV{DISCONET_USERNAME_12}'"]), "12")
        self.assertEqual(T.credential_set_of(["    username: admin  # '%ENV{DISCONET_USERNAME_4}' # z"]), "1")
        self.assertEqual(T.credential_set_of(["    username: admin", "    username: '%ENV{DISCONET_USERNAME_3}'"]), "3")
        self.assertEqual(T.block_address(["    # ip: 192.0.2.9", "      ip: '192.0.2.7'  # ip: x # y", "      ip: 192.0.2.8"]),
                         "192.0.2.7")
        self.assertEqual(T.block_address(["ip:192.0.2.8"]), "192.0.2.8")
        self.assertEqual(T.block_address(["ip: 'jumpX'"]), "jumpX")
        self.assertEqual(T.block_address(["    os: x"]), "")


if st is not None:
    _TB_LINES = st.sampled_from(["    os: iosxe", "    connections:", "      cli:", "        ip: 192.0.2.1", "",
                                 "  # a comment", "    # deep comment", "  # --- Site ---", "    credentials: {}"])
    _TB_DEVICE = st.builds(lambda name, body: [f"  {name}:"] + body,
                           st.from_regex(r"\A[a-z][a-z0-9_.-]{0,8}\Z"), st.lists(_TB_LINES, max_size=5))


@requires_hypothesis
class TestbedProperties(unittest.TestCase):
    if st is not None:
        @given(st.lists(st.sampled_from(["testbed:", "  name: lab", "# note", ""]), max_size=3),
               st.lists(_TB_DEVICE, max_size=5), st.lists(st.sampled_from(["topology:", "  r1: {}", "# end"]), max_size=3))
        def test_a_file_without_disabled_blocks_splits_losslessly(self, head, devices, tail):
            from netstate.testbed import _split_blocks

            tail = (["topology:"] + tail) if tail else []
            lines = head + ["devices:"] + [line for device in devices for line in device] + tail
            preamble, blocks, trailer = _split_blocks("\n".join(lines) + "\n")
            self.assertEqual(preamble + [line for _, block, _ in blocks for line in block] + trailer, lines)
            self.assertEqual([name for name, _, _ in blocks], [device[0].strip()[:-1] for device in devices])
            self.assertFalse(any(disabled for _, _, disabled in blocks))

        @given(st.text(alphabet=st.characters(codec=None), max_size=400))
        def test_any_text_is_read(self, text):
            from netstate.testbed import credential_sets, disabled_devices

            self.assertTrue(all(isinstance(v, str) and v for v in credential_sets("devices:\n" + text).values()))
            self.assertIsInstance(disabled_devices(text), dict)


# --------------------------------------------------------------------------
# netstate.collector: the stanza split, banners, VRF names, neighbour tables
# --------------------------------------------------------------------------

STANZA_CONFIG = """!
hostname pe1
banner motd ^C
router bgp is not a stanza
^C
banner exec # Key personnel only#
interface Gi1
 description x
\tmtu 9000
!
banner login *
  text
*
banner incoming #
rack #4 uplink#
interface Gi2
banner prompt-timeout %
never closed
"""


class StanzasAndBanners(unittest.TestCase):
    def test_stanzas_with_their_line_numbers(self):
        from netstate.collector import config_stanzas

        expected = [
            [("hostname pe1", 2)],
            [("banner motd ^C", 3), ("router bgp is not a stanza", 4), ("^C", 5)],
            [("banner exec # Key personnel only#", 6)],
            [("interface Gi1", 7), (" description x", 8), ("\tmtu 9000", 9)],
            [("banner login *", 11), ("  text", 12), ("*", 13)],
            # A delimiter inside the line after it: no banner was opened.
            [("banner incoming #", 14)], [("rack #4 uplink#", 15)], [("interface Gi2", 16)],
            # Never closed: read line by line, not swallowed.
            [("banner prompt-timeout %", 17)], [("never closed", 18)],
        ]
        for inherit in (True, False):
            stanzas = config_stanzas(STANZA_CONFIG, inherit=inherit)
            self.assertEqual([[(str(l), l.line_no) for l in stanza] for stanza in stanzas], expected)
        self.assertEqual(config_stanzas("  indented before anything\nhostname r1  \n"), [["hostname r1"]])

    def test_iosxr_groups_are_resolved_unless_asked_not_to(self):
        from netstate.collector import config_stanzas

        text = "group G\n interface 'Gi.*'\n  mtu 1\n !\nend-group\napply-group G\ninterface Gi1\n!\nbanner motd #\nx\n#\\\nfoo\n"
        as_run = [[(str(l), l.line_no) for l in s] for s in config_stanzas(text)]
        self.assertEqual(as_run, [[("interface Gi1", 7), (" mtu 1", 3)],
                                  [("banner motd #", 9), ("x", 10), ("#\\", 11)], [("foo", 12)]])
        as_written = [[(str(l), l.line_no) for l in s] for s in config_stanzas(text, inherit=False)]
        self.assertEqual(as_written[:3], [[("group G", 1), (" interface 'Gi.*'", 2), ("  mtu 1", 3), (" !", 4)],
                                          [("end-group", 5)], [("apply-group G", 6)]])

    def test_banner_end(self):
        from netstate.collector import _banner_end

        def end(text, **kw):
            return _banner_end(text.split("\n"), 0, **kw)

        self.assertEqual(end("banner motd ^C\ntext\nlast line^C\nafter"), 2)
        self.assertIsNone(end("banner motd ^C text ^C"))
        self.assertEqual(end("banner motd #\n!\ntext\n#"), 3)
        self.assertEqual(end("banner motd #\nKey personnel only#"), 1)
        self.assertIsNone(end("banner motd *\nremark ***\n*"))
        self.assertEqual(end("banner motd *\nend of text.*\n*"), 2)     # `*` closes only alone
        self.assertIsNone(end("banner motd #\n#\\"))
        self.assertEqual(end("banner motd #\n#\\", escaped_close=True), 1)
        self.assertIsNone(end("banner motd #\nbanner exec #\n#"))
        self.assertIsNone(end("banner motd #\nASA Version 9.16\n#"))
        self.assertIsNone(end("banner motd (text\nnameif inside\n("))
        self.assertIsNone(end("hostname r1\n#"))
        self.assertIsNone(end("banner motd #\ntext"))
        self.assertEqual(end("banner motd ^C\ntext ^C more\nend^C"), 2)   # `^C` closes only at a line's end
        self.assertEqual(end("banner motd !\ntext\n!\nmore!"), 3)        # a lone `!` is a separator
        self.assertIsNone(end("banner motd #\ntext##"))


class VrfNamesAndNeighbourTables(unittest.TestCase):
    def test_vrf_names_in_the_order_declared_once_each(self):
        from netstate.collector import vrf_names_from_config

        cases = {
            "iosxe": ("vrf definition A\r\n!\nip vrf B\nvrf definition A\n vrf definition C\n", ["A", "B"]),
            "iosxr": ("vrf A\n address-family ipv4 unicast\nrouter bgp 1\n vrf B\nvrf C\n", ["A", "C"]),
            "nxos": ("vrf context A\nvrf context management\n", ["A", "management"]),
            "ios": ("ip vrf C\n", ["C"]),
            "junos": ("routing-instances {\n    A {\n        instance-type vrf;\n    }\n}\n", []),
            "nope": ("vrf A\n", []),
        }
        for os_name, (config, names) in cases.items():
            with self.subTest(os_name=os_name):
                self.assertEqual(vrf_names_from_config(config, os_name), names)
        self.assertEqual(vrf_names_from_config(None, "iosxe"), [])

    def test_neighbour_tables_in_either_layout(self):
        from netstate.collector import neighbour_tables

        cisco = {"interfaces": {"Gi1": {}}, "interface": {"Gi2": {}}}
        self.assertEqual(neighbour_tables(cisco), [{"Gi1": {}}, {"Gi2": {}}])
        self.assertEqual(neighbour_tables({"interface": {"Gi2": {}}, "interfaces": "x"}), [{"Gi2": {}}])
        asa = {"inside": {"ipv4": {}}, "outside": {"ipv4": {"neighbors": {}}}}
        self.assertEqual(neighbour_tables(asa), [asa])
        for other in ({}, {"inside": {"ipv4": {}}, "outside": {"ipv6": {}}}, {"inside": "x"}, {"inside": {"ipv4": "x"}}):
            with self.subTest(other=other):
                self.assertEqual(neighbour_tables(other), [])


# --------------------------------------------------------------------------
# netstate.naming: interface and hostname spellings
# --------------------------------------------------------------------------

# name -> (normalise_interface with no OS, iosxr, junos, nxos; abbreviate_interface;
#          is_interface_name; interface_capacity; interface_match_key; is_loopback, is_tunnel, is_physical)
INTERFACE_TABLE = {'Gi0/0/0/0': ('GigabitEthernet0/0/0/0',
               'GigabitEthernet0/0/0/0',
               'Gi0/0/0/0',
               'Gi0/0/0/0',
               'Gi0/0/0/0',
               True,
               1000,
               ('1000', '0/0/0/0'),
               False,
               False,
               True),
 'gi0/1': ('GigabitEthernet0/1',
           'GigabitEthernet0/1',
           'gi0/1',
           'gi0/1',
           'gi0/1',
           True,
           1000,
           ('1000', '0/1'),
           False,
           False,
           True),
 'GigabitEthernet1': ('GigabitEthernet1',
                      'GigabitEthernet1',
                      'GigabitEthernet1',
                      'GigabitEthernet1',
                      'Gi1',
                      True,
                      1000,
                      ('1000', '1'),
                      False,
                      False,
                      True),
 'Te0/0/0/1': ('TenGigabitEthernet0/0/0/1',
               'TenGigE0/0/0/1',
               'Te0/0/0/1',
               'Te0/0/0/1',
               'Te0/0/0/1',
               True,
               10000,
               ('10000', '0/0/0/1'),
               False,
               False,
               True),
 'TenGigE0/0/0/1': ('TenGigE0/0/0/1',
                    'TenGigE0/0/0/1',
                    'TenGigE0/0/0/1',
                    'TenGigE0/0/0/1',
                    'Te0/0/0/1',
                    True,
                    10000,
                    ('10000', '0/0/0/1'),
                    False,
                    False,
                    True),
 'TenGigabitEthernet1/1': ('TenGigabitEthernet1/1',
                           'TenGigE1/1',
                           'TenGigabitEthernet1/1',
                           'TenGigabitEthernet1/1',
                           'Te1/1',
                           True,
                           10000,
                           ('10000', '1/1'),
                           False,
                           False,
                           True),
 'Hu0/0/0/0': ('HundredGigE0/0/0/0',
               'HundredGigE0/0/0/0',
               'Hu0/0/0/0',
               'Hu0/0/0/0',
               'Hu0/0/0/0',
               True,
               100000,
               ('100000', '0/0/0/0'),
               False,
               False,
               True),
 'BE10': ('BE10', 'Bundle-Ether10', 'BE10', 'BE10', 'BE10', True, None, ('be', '10'), False, False, True),
 'Bundle-Ether10.100': ('Bundle-Ether10.100',
                        'Bundle-Ether10.100',
                        'Bundle-Ether10.100',
                        'Bundle-Ether10.100',
                        'BE10.100',
                        True,
                        None,
                        ('bundle-ether', '10.100'),
                        False,
                        False,
                        True),
 'Po1': ('Port-channel1',
         'Po1',
         'Po1',
         'Port-channel1',
         'Po1',
         True,
         None,
         ('port-channel', '1'),
         False,
         False,
         True),
 'Port-channel1': ('Port-channel1',
                   'Port-channel1',
                   'Port-channel1',
                   'Port-channel1',
                   'Po1',
                   True,
                   None,
                   ('port-channel', '1'),
                   False,
                   False,
                   True),
 'tt5': ('tt5', 'Tunnel-te5', 'tt5', 'tt5', 'tt5', True, None, ('tt', '5'), False, False, False),
 'tunnel-te5': ('Tunnel-te5',
                'Tunnel-te5',
                'Tunnel-te5',
                'Tunnel-te5',
                'tt5',
                True,
                None,
                ('tunnel-te', '5'),
                False,
                True,
                False),
 'Lo0': ('Loopback0', 'Loopback0', 'Lo0', 'Loopback0', 'Lo0', True, None, ('loopback', '0'), True, False, False),
 'Loopback0': ('Loopback0',
               'Loopback0',
               'Loopback0',
               'Loopback0',
               'Lo0',
               True,
               None,
               ('loopback', '0'),
               True,
               False,
               False),
 'lo0.0': ('lo0', 'lo0', 'lo0', 'lo0', 'lo0.0', True, None, ('lo', '0'), True, False, False),
 'ge-0/0/0.0': ('ge-0/0/0',
                'ge-0/0/0',
                'ge-0/0/0',
                'ge-0/0/0',
                'ge-0/0/0.0',
                True,
                1000,
                ('1000', '0/0/0'),
                False,
                False,
                True),
 'ge-0/0/0.5': ('ge-0/0/0.5',
                'ge-0/0/0.5',
                'ge-0/0/0.5',
                'ge-0/0/0.5',
                'ge-0/0/0.5',
                True,
                1000,
                ('1000', '0/0/0.5'),
                False,
                False,
                True),
 'xe-0/0/1': ('xe-0/0/1',
              'xe-0/0/1',
              'xe-0/0/1',
              'xe-0/0/1',
              'xe-0/0/1',
              True,
              10000,
              ('10000', '0/0/1'),
              False,
              False,
              True),
 'ae0.0': ('ae0', 'ae0', 'ae0', 'ae0', 'ae0.0', True, None, ('ae', '0'), False, False, True),
 'irb.100': ('irb.100', 'irb.100', 'irb.100', 'irb.100', 'irb.100', True, None, ('irb.100', ''), False, False, False),
 'Eth1/1': ('Ethernet1/1',
            'Eth1/1',
            'Eth1/1',
            'Ethernet1/1',
            'Et1/1',
            True,
            None,
            ('ethernet', '1/1'),
            False,
            False,
            True),
 'mgmt0': ('mgmt0', 'mgmt0', 'mgmt0', 'mgmt0', 'mg0', True, None, ('mgmt', '0'), False, False, False),
 'Vlan10': ('Vlan10', 'Vlan10', 'Vlan10', 'Vlan10', 'Vlan10', True, None, ('vlan', '10'), False, False, False),
 'Twe1/0/1': ('TwentyFiveGigE1/0/1',
              'TwentyFiveGigE1/0/1',
              'Twe1/0/1',
              'Twe1/0/1',
              'Tw1/0/1',
              True,
              25000,
              ('25000', '1/0/1'),
              False,
              False,
              True),
 'TwentyFiveGigE1/0/1': ('TwentyFiveGigE1/0/1',
                         'TwentyFiveGigE1/0/1',
                         'TwentyFiveGigE1/0/1',
                         'TwentyFiveGigE1/0/1',
                         'Twe1/0/1',
                         True,
                         25000,
                         ('25000', '1/0/1'),
                         False,
                         False,
                         True),
 'FH0/0/0/0': ('FH0/0/0/0',
               'FourHundredGigE0/0/0/0',
               'FH0/0/0/0',
               'FH0/0/0/0',
               'FH0/0/0/0',
               True,
               None,
               ('fh', '0/0/0/0'),
               False,
               False,
               True),
 'FourHundredGigE0/0/0/0': ('FourHundredGigE0/0/0/0',
                            'FourHundredGigE0/0/0/0',
                            'FourHundredGigE0/0/0/0',
                            'FourHundredGigE0/0/0/0',
                            'FH0/0/0/0',
                            True,
                            400000,
                            ('400000', '0/0/0/0'),
                            False,
                            False,
                            True),
 'Tu1': ('Tunnel1', 'Tunnel1', 'Tu1', 'Tunnel1', 'Tu1', True, None, ('tunnel', '1'), False, True, False),
 'Mg0/RP0/CPU0/0': ('Management0/RP0/CPU0/0',
                    'MgmtEth0/RP0/CPU0/0',
                    'Mg0/RP0/CPU0/0',
                    'Mg0/RP0/CPU0/0',
                    'Mg0/RP0/CPU0/0',
                    True,
                    None,
                    ('management', '0/RP0/CPU0/0'),
                    False,
                    False,
                    False),
 'MgmtEth0/RP0/CPU0/0': ('MgmtEth0/RP0/CPU0/0',
                         'MgmtEth0/RP0/CPU0/0',
                         'MgmtEth0/RP0/CPU0/0',
                         'MgmtEth0/RP0/CPU0/0',
                         'Mg0/RP0/CPU0/0',
                         True,
                         None,
                         ('mgmteth', '0/RP0/CPU0/0'),
                         False,
                         False,
                         False),
 'foo1': ('foo1', 'foo1', 'foo1', 'foo1', 'fo1', False, None, ('foo', '1'), False, False, True),
 '': ('', '', '', '', '', False, None, ('', ''), False, False, False),
 '  Gi1  ': ('GigabitEthernet1',
             'GigabitEthernet1',
             'Gi1',
             'Gi1',
             '  Gi1  ',
             True,
             1000,
             ('1000', '1'),
             False,
             False,
             True),
 'ap1': ('AppGigabitEthernet1',
         'ap1',
         'ap1',
         'ap1',
         'ap1',
         False,
         None,
         ('appgigabitethernet', '1'),
         False,
         False,
         True),
 'ce0/1': ('Cellular0/1', 'ce0/1', 'ce0/1', 'ce0/1', 'ce0/1', True, None, ('cellular', '0/1'), False, False, True),
 '1/1': ('1/1', '1/1', '1/1', '1/1', '1/1', False, None, ('1/1', ''), False, False, True),
 'em0': ('em0', 'em0', 'em0', 'em0', 'em0', True, None, ('em', '0'), False, False, False),
 'fxp0': ('fxp0', 'fxp0', 'fxp0', 'fxp0', 'fxp0', True, None, ('fxp', '0'), False, False, False),
 'Nu0': ('Null0', 'Null0', 'Nu0', 'Null0', 'Nu0', True, None, ('null', '0'), False, False, False),
 'Null0': ('Null0', 'Null0', 'Null0', 'Null0', 'Nu0', True, None, ('null', '0'), False, False, False),
 'TwoHundredGigE0/0/0/0': ('TwoHundredGigE0/0/0/0',
                           'TwoHundredGigE0/0/0/0',
                           'TwoHundredGigE0/0/0/0',
                           'TwoHundredGigE0/0/0/0',
                           'TH0/0/0/0',
                           True,
                           200000,
                           ('200000', '0/0/0/0'),
                           False,
                           False,
                           True)}

HOSTNAME_TABLE = {'pe1.example.net': ('pe1', 'pe1'),
 'PE1': ('PE1', 'pe1'),
 'pe1(FOC1234)': ('pe1', 'pe1'),
 'pe1-re0': ('pe1-re0', 'pe1'),
 'Router': ('Router', 'router'),
 '': ('', ''),
 ' sw-1 ': ('sw-1', 'sw-1'),
 'r1.lab.example.com': ('r1', 'r1'),
 '...': ('', '')}

# abbreviate_interface is a diagram-label shortener; these types' labels do
# not read back as the same interface on their platform (REPORT-parsers.md).
ABBREVIATION_ROUND_TRIP_EXCEPTIONS = {("iosxr", "tunnel-ip"), ("nxos", "Ethernet"), ("nxos", "mgmt"), ("nxos", "nve"),
                                      ("asa", "BVI"), ("asa", "Redundant")}


class InterfaceAndHostnameSpellings(unittest.TestCase):
    maxDiff = None

    def test_the_interface_table(self):
        from netstate import naming as N

        for name, expected in INTERFACE_TABLE.items():
            with self.subTest(name=name):
                self.assertEqual((N.normalise_interface(name), N.normalise_interface(name, "iosxr"),
                                  N.normalise_interface(name, "junos"), N.normalise_interface(name, "nxos"),
                                  N.abbreviate_interface(name), N.is_interface_name(name), N.interface_capacity(name),
                                  N.interface_match_key(name), N.is_loopback(name), N.is_tunnel(name), N.is_physical(name)),
                                 expected)
        self.assertEqual((N.normalise_interface(None), N.abbreviate_interface(None), N.interface_capacity(None),
                          N.interface_match_key(None), N.is_interface_name(None)), ("", "", None, ("", ""), False))

    def test_a_short_form_of_a_logical_interface_is_no_physical_port(self):
        """`Tu1` was a physical port while `Tunnel1` was not, `Nu0` while `Null0` was not: is_physical read the spelling.

        Every platform's short form now reads as its full form does, with the
        platform given or not.
        """
        from netstate import naming as N
        from netstate.platforms import PLATFORMS

        for name in ("Tu1", "Nu0", "Vl10", "Di1", "Vi1", "BV1", "ti1", "tt1", "tu0/0/0/1", "Lo0", "Mg0/RP0/CPU0/0"):
            with self.subTest(name=name):
                self.assertFalse(N.is_physical(name))
        for name in ("Gi1", "Te0/0/0/1", "BE10", "Po1", "Eth1/1", "ge-0/0/0", "ae0"):
            with self.subTest(name=name):
                self.assertTrue(N.is_physical(name))
        for platform in PLATFORMS:
            for short in platform.abbreviations:
                for rest in ("1", "0/0/0/1"):
                    full = N.normalise_interface(short + rest, platform.key)
                    with self.subTest(os=platform.key, name=short + rest):
                        self.assertEqual(N.is_physical(short + rest), N.is_physical(full))
                        self.assertEqual(N.is_physical(short + rest, platform.key), N.is_physical(full, platform.key))

    def test_capacity_labels(self):
        from netstate.naming import capacity_label

        self.assertEqual([capacity_label(x) for x in (None, 0, 100, 1000, 1500, 10000, 400000)],
                         ["capacity not known", "capacity not known", "100 Mbit/s", "1 Gbit/s", "1500 Mbit/s",
                          "10 Gbit/s", "400 Gbit/s"])

    def test_the_hostname_table_and_natural_order(self):
        from netstate import naming as N

        for name, expected in HOSTNAME_TABLE.items():
            with self.subTest(name=name):
                self.assertEqual((N.normalise_hostname(name), N.hostname_key(name)), expected)
        self.assertEqual((N.normalise_hostname(None), N.hostname_key(None)), ("", ""))
        self.assertEqual(sorted(["r10", "r2", "R2", "r01", "10.0.0.4:0", "r1", "Gi1/\u00b2"], key=N.natural_key),
                         ["10.0.0.4:0", "Gi1/\u00b2", "r01", "r1", "R2", "r2", "r10"])
        # An address and an IS-IS system id are no dotted hostnames to cut; a name that is only a suffix stays.
        self.assertEqual([N.normalise_hostname(h) for h in ("192.0.2.1", "1921.6800.1001")], ["192.0.2.1", "1921.6800.1001"])
        self.assertEqual(N.hostname_key("-re1"), "-re1")
        self.assertFalse(N.is_loopback("lo"))
        self.assertEqual(sorted(["a1", "_1"], key=N.natural_key), ["_1", "a1"])
        # A superscript digit is a digit to str.isdigit() but not to `\d` or int(): it raised (found by the long fuzz run).
        self.assertEqual(sorted(["r\u00b9", "\u00b9", "r1"], key=N.natural_key), ["r1", "r\u00b9", "\u00b9"])

    def test_every_abbreviation_reads_back_on_its_platform(self):
        """The brief's round trip: short form -> full form -> label -> the same interface, per platform."""
        from netstate import naming as N
        from netstate.platforms import PLATFORMS

        failing = set()
        for platform in PLATFORMS:
            for short, full in platform.abbreviations.items():
                for rest in ("0/0/0/1", "1", "0/1.100"):
                    name = N.normalise_interface(full + rest, platform.key)
                    with self.subTest(os=platform.key, short=short, rest=rest):
                        self.assertEqual(N.normalise_interface(short + rest, platform.key), name)
                        self.assertTrue(N.is_interface_name(name))
                    back = N.normalise_interface(N.abbreviate_interface(name), platform.key)
                    if N.interface_match_key(back, platform.key) != N.interface_match_key(name, platform.key):
                        failing.add((platform.key, full))
        self.assertEqual(failing, ABBREVIATION_ROUND_TRIP_EXCEPTIONS)


@requires_hypothesis
class NamingProperties(unittest.TestCase):
    if st is not None:
        @given(st.text(alphabet=st.characters(codec=None), max_size=60), st.sampled_from([None, "iosxe", "iosxr", "junos", "nxos", "asa", "x"]))
        def test_any_name_is_read(self, name, os_name):
            from netstate import naming as N

            normalised = N.normalise_interface(name, os_name)
            self.assertIsInstance(normalised, str)
            self.assertEqual(N.normalise_interface(normalised, os_name), normalised)   # idempotent
            self.assertIsInstance(N.abbreviate_interface(name), str)
            key = N.interface_match_key(name, os_name)
            self.assertTrue(isinstance(key, tuple) and len(key) == 2)
            capacity = N.interface_capacity(name)
            self.assertTrue(capacity is None or capacity > 0)
            self.assertIsInstance(N.normalise_hostname(name), str)
            self.assertEqual(N.hostname_key(N.hostname_key(name)), N.hostname_key(name))
            N.natural_key(name)

if __name__ == "__main__":
    unittest.main()
