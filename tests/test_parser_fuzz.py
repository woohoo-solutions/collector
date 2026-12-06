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

from netstate.collector import (
    REDACTION_MARKER,
    UNICON_DEBUG_STAMP,
    _secret_spellings,
    clean_text,
    redact,
    redact_transcript,
)
from tests.fuzzing import long_fuzz, requires_hypothesis, st

if st is not None:
    from hypothesis import given, settings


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
            self.assertEqual(changed, sum(a != b for a, b in zip(lines, written)))

        @given(st.binary(max_size=300))
        def test_undecodable_bytes_are_read_as_any_text(self, raw):
            for decoded in (raw.decode("utf-8", "surrogateescape"), raw.decode("latin-1"), raw.decode("utf-8", "replace")):
                out, _ = redact(decoded + "\nenable secret Zq9fuzz")
                self.assertNotIn("Zq9fuzz", out)

    @long_fuzz
    def test_long_run(self):
        """The long profile: many more examples of the planted-secret property."""
        self.test_a_planted_secret_never_survives()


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


if __name__ == "__main__":
    unittest.main()
