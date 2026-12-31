"""Every document is held to the command line and the code it describes.

A document that names a `disconet-collector` subcommand the parser does not
have, a `--flag` no command takes, a file that is not in the repository, a
test that does not exist, an exit code or a default the code does not use, is
wrong the day it is written or the day the code moves. Each of those is read
out of every document here and compared with the parser and the tree.

Public scope: no device, no address, no customer data.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

from netstate import cli, testbed

ROOT = Path(__file__).resolve().parents[1]

# Every document a reader is handed: the ones in the repository's root and
# docs/, and the example testbed, whose comments are documentation.
DOCUMENTS = (
    "README.md", "SECURITY.md", "CHANGELOG.md", "CONTRIBUTING.md",
    "docs/INSTALL-OFFLINE.md", "docs/SECURITY-POSTURE.md",
    "docs/pilot-hardening/LAB-RUN-0.5.md", "netstate/testbed.example.yaml",
)

# Flags of other programs the documents show in a command line, each with the
# program it belongs to. A flag listed here must still be used by a document
# (test_no_exemption_is_stale), so the list cannot grow into a way around
# the check.
FOREIGN_FLAGS = {
    "--no-index": "pip",
    "--find-links": "pip",
    "--require-hashes": "pip",
    "--show-keys": "gpg",
    "--with-fingerprint": "gpg",
    "--dearmor": "gpg",
    "--verify": "gpg",
    "--keyring": "gpgv",
    "--check": "sha256sum",
    "--strict": "sha256sum",
    "--wildcards": "tar",
}
# `init --check` is the Collector's; sha256sum's is another program's flag of the same name.
SHARED_WITH_THE_COLLECTOR = {"--check"}

FLAG = re.compile(r"(?<![\w-])--[a-z][a-z-]*[a-z]")
SUBCOMMAND_USE = re.compile(r"disconet-collector[ \t]+([a-z][a-z-]*)")
# `collect --retry-failed`, `init --addresses hosts.txt --force --check`: a subcommand and what follows it on its line.
AFTER_SUBCOMMAND = re.compile(r"\b(collect|export|verify|init|finalize|support-bundle)((?:[ \t]+[^\s`|;&#]+)*)")
REPOSITORY_PATH = re.compile(r"(?<![\w/.-])((?:netstate|tests|tools|docs|constraints)/[\w./-]*[\w])")
TEST_NAME = re.compile(r"`(test_\w+|[A-Z][a-z]+(?:[A-Z][a-z]*){3,})`")
# A path the changelog names as one the Collector's messages no longer point at.
NAMED_AS_GONE = {"docs/RUN-GUIDE.md"}
VARIABLE = re.compile(r"\bDISCONET_[A-Z][A-Z0-9_]*[A-Z0-9]\b")


def text_of(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def parser_facts() -> tuple[dict[str, set[str]], set[str], dict[str, dict[str, object]]]:
    """Each subcommand's flags, the top-level flags, and each flag's default per subcommand."""
    parser = cli.build_parser()
    sub = next(action for action in parser._actions if action.dest == "command")
    flags = {
        name: {flag for action in choice._actions for flag in action.option_strings if flag.startswith("--")}
        for name, choice in sub.choices.items()
    }
    top = {flag for action in parser._actions for flag in action.option_strings if flag.startswith("--")}
    defaults = {
        name: {flag: action.default for action in choice._actions for flag in action.option_strings}
        for name, choice in sub.choices.items()
    }
    return flags, top, defaults


class EveryDocumentIsRead(unittest.TestCase):
    def test_the_list_is_every_document_in_the_repository(self):
        found = {path.relative_to(ROOT).as_posix() for path in [*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md")]}
        # The two REPORT-* files are dated records of work done on 0.4.x, not
        # descriptions of the current command line.
        reports = {name for name in found if Path(name).name.startswith("REPORT-")}
        self.assertEqual(found - reports, set(DOCUMENTS) - {"netstate/testbed.example.yaml"})
        for name in DOCUMENTS:
            self.assertTrue((ROOT / name).is_file(), name)


class TheCommandLineTheDocumentsDescribeIsTheParsers(unittest.TestCase):
    def setUp(self):
        self.flags, self.top, self.defaults = parser_facts()
        self.every_flag = set().union(*self.flags.values()) | self.top

    def test_every_subcommand_a_document_names_exists(self):
        for name in DOCUMENTS:
            for match in SUBCOMMAND_USE.finditer(text_of(name)):
                with self.subTest(document=name, named=match.group(0)):
                    self.assertIn(match.group(1), self.flags)

    def test_every_flag_a_document_names_is_one_a_command_takes(self):
        for name in DOCUMENTS:
            text = text_of(name)
            for match in FLAG.finditer(text):
                flag = match.group(0)
                line = text[text.rfind("\n", 0, match.start()) + 1:text.find("\n", match.end())]
                with self.subTest(document=name, flag=flag, line=line.strip()[:100]):
                    self.assertIn(flag, self.every_flag | set(FOREIGN_FLAGS))

    def test_a_flag_written_after_a_subcommand_is_one_that_subcommand_takes(self):
        checked = 0
        for name in DOCUMENTS:
            for line in text_of(name).splitlines():
                for match in AFTER_SUBCOMMAND.finditer(line):
                    command = match.group(1)
                    for flag in FLAG.findall(match.group(2)):
                        checked += 1
                        with self.subTest(document=name, command=command, flag=flag, line=line.strip()[:100]):
                            self.assertIn(flag.split("=")[0], self.flags[command])
        # The check read something: the documents do show flags after their commands.
        self.assertGreater(checked, 40)

    def test_no_exemption_is_stale(self):
        everything = "\n".join(text_of(name) for name in DOCUMENTS)
        for flag, program in FOREIGN_FLAGS.items():
            with self.subTest(flag=flag, program=program):
                self.assertRegex(everything, rf"(?<![\w-]){re.escape(flag)}(?![\w-])")
                if flag not in SHARED_WITH_THE_COLLECTOR:
                    self.assertNotIn(flag, self.every_flag)

    def test_every_command_and_every_flag_of_collect_is_in_the_operators_guide(self):
        """The other way round: nothing an operator can type is missing from the README."""
        readme = text_of("README.md")
        for command in self.flags:
            with self.subTest(command=command):
                self.assertRegex(readme, rf"`(?:disconet-collector )?{command}\b")
        hidden = {"--allow-legacy-ssh", "--allow-telnet", "--help"}     # accepted, and change nothing
        for flag in sorted(self.flags["collect"] - hidden):
            with self.subTest(flag=flag):
                self.assertRegex(readme, rf"(?<![\w-]){re.escape(flag)}(?![\w-])")


class TheNumbersTheDocumentsGiveAreTheCodes(unittest.TestCase):
    def test_the_readme_s_exit_codes_are_the_command_line_s(self):
        readme = text_of("README.md")
        section = readme.split("## Exit codes", 1)[1].split("\n## ", 1)[0]
        documented = {int(code) for code in re.findall(r"^\| (\d+) \|", section, re.MULTILINE)}
        actual = {cli.EXIT_COMPLETE, cli.EXIT_PARTIAL, cli.EXIT_REFUSED, cli.EXIT_NOTHING,
                  cli.EXIT_INTERNAL, cli.EXIT_INTERRUPTED}
        self.assertEqual(documented, actual)
        self.assertEqual({int(code) for code in re.findall(r"^  (\d+) ", cli.EXIT_CODES, re.MULTILINE)}, actual)
        # Each row says what --help says of that code, in its first words.
        for code, words in re.findall(r"^  (\d+)\s+(\S+ \S+)", cli.EXIT_CODES, re.MULTILINE):
            row = re.search(rf"^\| {code} \| (.*) \|$", section, re.MULTILINE).group(1)
            with self.subTest(code=code):
                self.assertIn(words.replace("collect", "`collect`").rstrip(":"), row)

    def test_the_readme_s_defaults_are_the_parser_s(self):
        _flags, _top, defaults = parser_facts()
        readme = text_of("README.md")
        section = readme.split("## Retries, pacing and timeouts", 1)[1].split("\n## ", 1)[0]
        rows = re.findall(r"^\| [^|]+ \| (\d+)(?: s)? \| `(--[a-z-]+)` \|$", section, re.MULTILINE)
        self.assertEqual({flag for _value, flag in rows},
                         {"--workers", "--login-interval", "--login-hold", "--connect-retries",
                          "--jump-host-sessions", "--connect-timeout", "--command-timeout"})
        from netstate import collector

        for value, flag in rows:
            default = defaults["collect"][flag]
            if flag == "--workers" and default is None:
                default = collector.DEFAULT_WORKERS if hasattr(collector, "DEFAULT_WORKERS") else None
            with self.subTest(flag=flag):
                self.assertIsNotNone(default, f"{flag} has no default the parser states")
                self.assertEqual(float(value), float(default))

    def test_the_account_protection_the_documents_state_is_the_run_s(self):
        from netstate.resilience import MAX_PASSWORD_REFUSALS, Resilience

        run = Resilience.collector()
        self.assertEqual((MAX_PASSWORD_REFUSALS, run.refusal_limit, run.canary), (2, 2, True))
        self.assertEqual((run.connect_retries, run.relogin_limit, run.timeout_ceiling, run.timeout_growth,
                          run.tcp_probe), (2, 3, 900, 2.0, 2.5))
        for name, words in (
            ("README.md", "logins with a credential stop once two devices in a row refuse it"),
            ("README.md", "at most three fresh logins in a run"),
            ("README.md", "twice their timeout, 900 s at most"),
            ("docs/SECURITY-POSTURE.md", "logins with a credential stop after two devices in a row refuse it"),
            ("docs/SECURITY-POSTURE.md", "2.5 seconds at most"),
            ("SECURITY.md", "after two devices in a row refused it"),
        ):
            with self.subTest(document=name):
                self.assertIn(words, " ".join(text_of(name).split()))

    def test_the_heavy_command_timeouts_the_readme_gives_are_the_allowlist_s(self):
        import yaml

        from netstate.collector import DEFAULT_COMMANDS_FILE

        allowlist = yaml.safe_load(DEFAULT_COMMANDS_FILE.read_text(encoding="utf-8"))
        seconds = {value for block in allowlist.values() for value in (block.get("timeouts") or {}).values()}
        configuration = {block["timeouts"][command] for block in allowlist.values()
                         for command in block.get("raw_only") or [] if command in (block.get("timeouts") or {})}
        self.assertEqual(configuration, {600})
        self.assertEqual(seconds, {300, 600})
        readme = " ".join(text_of("README.md").split())
        self.assertIn("The running configuration gets 600 s", readme)
        self.assertIn("get 300 s", readme)


class WhatTheDocumentsPointAtIsThere(unittest.TestCase):
    def test_every_repository_path_a_document_names_exists(self):
        for name in DOCUMENTS:
            for path in sorted(set(REPOSITORY_PATH.findall(text_of(name)))):
                if "*" in path or "<" in path:
                    continue
                if path in NAMED_AS_GONE:
                    self.assertFalse((ROOT / path).exists(), path)
                    continue
                with self.subTest(document=name, path=path):
                    self.assertTrue((ROOT / path).exists(), path)

    def test_every_test_a_document_names_exists(self):
        tests = "\n".join(path.read_text(encoding="utf-8") for path in sorted((ROOT / "tests").glob("test_*.py")))
        for name in DOCUMENTS:
            for named in sorted(set(TEST_NAME.findall(text_of(name)))):
                if named.startswith("Show"):
                    continue        # a Genie parser's class, named for what it reads

                with self.subTest(document=name, test=named):
                    self.assertRegex(tests, rf"(?:def|class) {named}\b")

    def test_every_login_variable_a_document_names_is_one_the_collector_reads(self):
        base = {testbed.ENV_USERNAME, testbed.ENV_PASSWORD, testbed.ENV_ENABLE,
                testbed.ENV_JUMP_USERNAME, testbed.ENV_JUMP_PASSWORD}
        # Any DISCONET_ name is asked for; the documents use these two forms beside the five.
        example = set(VARIABLE.findall(text_of("netstate/testbed.example.yaml")))
        for name in DOCUMENTS:
            for variable in sorted(set(VARIABLE.findall(text_of(name)))):
                with self.subTest(document=name, variable=variable):
                    self.assertIn(re.sub(r"_\d+$", "", variable), base | example)

    def test_field_status_is_stated_once_per_document_and_claims_one_device(self):
        stale = re.compile(r"not yet (?:run|met|been run)|has not yet|have not yet|fixtures and test doubles", re.IGNORECASE)
        for name in ("README.md", "docs/SECURITY-POSTURE.md"):
            text = text_of(name)
            with self.subTest(document=name):
                self.assertEqual(text.count("\n## Field status\n"), 1)
                section = text.split("\n## Field status\n", 1)[1].split("\n## ", 1)[0]
                said = " ".join(section.split())
                # The owner's lab run of December 2026: one router, and what it left open.
                self.assertIn("against **one real device**", said)
                self.assertIn("Cisco 1812 router on IOS 12.4(15)T6", said)
                self.assertRegex(said, r"\*\*Not proven on real equipment\*\*: collection over Telnet, which is on by default")
                self.assertNotIn("pending", section)
                # Nowhere else: the scattered repeats are gone.
                self.assertIsNone(stale.search(text.replace(section, "")))
        for name in ("SECURITY.md", "docs/INSTALL-OFFLINE.md"):
            with self.subTest(document=name):
                self.assertIsNone(stale.search(text_of(name)))


class ThePositionOnAccessIsStatedAndNotApologisedFor(unittest.TestCase):
    """0.5.0: the operator's network, the operator's access, recorded per device.

    Up to 0.4.5 SECURITY.md listed "a host key accepted without the
    engineer's explicit `y`" as a vulnerability and the documents described
    Telnet and legacy SSH as opt-ins. Those are the defaults now. The
    documents must say so in one place each, must not call a default a
    vulnerability, and must still name as one everything the code refuses.
    """

    def squeezed(self, name: str) -> str:
        return " ".join(text_of(name).split())

    def test_security_md_calls_no_default_a_vulnerability_and_still_names_what_is_one(self):
        text = self.squeezed("SECURITY.md")
        scope = text.split("## Scope", 1)[1].split("## What counts as a vulnerability", 1)[0]
        for words in ("over Telnet wherever no SSH route got as far as asking for a credential and TCP/23 answers",
                      "SSH that could not be negotiated", "closed before the key exchange", "legacy algorithms",
                      "pins a new SSH host key on first use without asking",
                      "It records, per device, which of these was used", "not a vulnerability"):
            self.assertIn(words, scope)
        listed = text.split("## What counts as a vulnerability", 1)[1].split("## Supported versions", 1)[0]
        for gone in ("accepted without the engineer's explicit `y`, or a changed key",):
            self.assertNotIn(gone, text)
        for words in ("a changed SSH host key accepted",
                      "when `--strict-host-keys` was given",
                      "a login sent over Telnet when `--no-telnet` was given",
                      "legacy SSH algorithms offered when `--no-legacy-ssh` was given",
                      "missing from, or wrong in, the manifest's access record",
                      "any path into configuration mode",
                      "a command sent to a device that is not in `netstate/commands.yaml`",
                      "a secret written to disk unredacted",
                      "an export archive or a support bundle"):
            self.assertIn(words, listed)

    def test_the_posture_states_the_position_and_what_stays_refused(self):
        text = self.squeezed("docs/SECURITY-POSTURE.md")
        scope = text.split("## Scope and responsibility", 1)[1].split("## Summary", 1)[0]
        for words in ("run by the customer, against the customer's own network",
                      "does not restrict it", "The Collector introduced none of this",
                      "**record, per device, of how the device was reached**"):
            self.assertIn(words, scope)
        for words in ("A key that differs from the pinned one is refused",
                      "accepted on first use: the fingerprint was confirmed by nobody",
                      "Telnet is never tried after a password was asked for"):
            self.assertIn(words, text)
        # The words the pin file itself carries.
        from netstate import hostkeys

        self.assertIn("accepted on first use: the fingerprint was confirmed by nobody",
                      (ROOT / "netstate" / "hostkeys.py").read_text(encoding="utf-8"))
        self.assertEqual((hostkeys.ACCEPT_NEW, hostkeys.STRICT), ("accept-new", "strict"))

    def test_the_posture_s_access_record_is_the_one_the_manifest_carries(self):
        from netstate import collector, hostkeys

        text = text_of("docs/SECURITY-POSTURE.md")
        section = text.split("**The access record.**", 1)[1].split("**What a support bundle contains.**", 1)[0]
        documented = set(re.findall(r"`([a-z_]+)`", section.split("|---|---|", 1)[1].split("\n\n", 1)[0]))
        keys = set(collector.DeviceResult(name="x", os="ios").access())
        self.assertLessEqual(keys, documented, keys - documented)
        for value in (hostkeys.PINNED_UNCONFIRMED, hostkeys.PINNED_CONFIRMED, hostkeys.PINNED_SHOWN,
                      hostkeys.PINNED_BY_HAND, collector.PRIVILEGE_ENABLED, collector.PRIVILEGE_USER_EXEC,
                      collector.PRIVILEGE_LOGIN, "accepted-new-on-jump-host", "jump-host", "unmanaged"):
            with self.subTest(value=value):
                self.assertIn(f"`{value}`", section)

    def test_what_a_support_bundle_holds_is_what_the_documents_list(self):
        import inspect

        from netstate import bundle

        source = inspect.getsource(bundle.build_bundle)
        for member in ("version.txt", "manifest.json", "collect.log", "errors/"):
            self.assertIn(member, source)
            for name in ("README.md", "docs/SECURITY-POSTURE.md"):
                with self.subTest(document=name, member=member):
                    self.assertIn(member.rstrip("/"), text_of(name).split("upport", 1)[1])
        self.assertEqual(bundle.LOG_LIMIT, 20 << 20)
        for name in ("README.md", "docs/SECURITY-POSTURE.md"):
            self.assertIn("20 MB", text_of(name))


# --------------------------------------------------------------------------
# Claims, exit codes and credited flags, wherever a document writes them
# --------------------------------------------------------------------------

FIELD_SECTION = re.compile(r"\n## Field status\n.*?(?=\n## |\Z)", re.DOTALL)
CLAIM = re.compile(
    r"\b(verified|tested|proven|proved|validated|exercised|ran|(?:has|have|was|were|been) run)\b", re.IGNORECASE)
REAL = re.compile(
    r"\b(real (?:equipment|devices?|networks?|hardware|routers?|switch(?:es)?)|in the field|field[- ]tested|"
    r"customer(?:'s)? networks?|production networks?|1841|2950|2960)\b", re.IGNORECASE)
NEGATED = re.compile(r"\b(not|never|no|pending|only fakes|so far only|has to|must|should|to be|will be|"
                     r"checklist|takes version)\b", re.IGNORECASE)
EXIT_CODE = re.compile(r"\bexit(?:s|ed)?(?: with)?(?: code| status)?(?: is| of)? (\d+)\b", re.IGNORECASE)
CREDITED = re.compile(r"`(--[a-z][a-z-]*)`(?: flag| option)? (?:on|of|to|for) `(?:disconet-collector )?([a-z][a-z-]*)`")


def sentences(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"(?<=[.!?:;])\s+|\n\s*\n|\s\|\s", text) if part.strip()]


def real_device_claims(text: str) -> list[str]:
    """Sentences outside "Field status" that say something was verified, tested or run on real equipment."""
    found = []
    for sentence in sentences(FIELD_SECTION.sub("\n", text)):
        flat = " ".join(sentence.split())
        if CLAIM.search(flat) and REAL.search(flat) and not NEGATED.search(flat):
            found.append(flat)
    return found


def exit_codes_written(text: str) -> list[int]:
    return [int(code) for code in EXIT_CODE.findall(text)]


def wrongly_credited(text: str, flags: dict[str, set[str]]) -> list[str]:
    """`--flag` on `command`, and `command --flag` across a line break, where the command takes no such flag."""
    found = []
    for flag, command in CREDITED.findall(" ".join(text.split())):
        if command in flags and flag not in flags[command]:
            found.append(f"{flag} on {command}")
    for span in re.findall(r"`([^`\n]*(?:\n[^`\n]*)?)`", text):
        for match in AFTER_SUBCOMMAND.finditer(" ".join(span.split())):
            for flag in FLAG.findall(match.group(2)):
                if flag not in flags[match.group(1)]:
                    found.append(f"{flag} after {match.group(1)}")
    return found


class WhatAReviewerWouldCatchIsCaughtHere(unittest.TestCase):
    """The three things the first version of this file let through, each proved caught on a planted sentence."""

    ACTUAL = {cli.EXIT_COMPLETE, cli.EXIT_PARTIAL, cli.EXIT_REFUSED, cli.EXIT_NOTHING,
              cli.EXIT_INTERNAL, cli.EXIT_INTERRUPTED}

    def setUp(self):
        self.flags, _top, _defaults = parser_facts()

    def test_no_document_claims_a_real_device_outside_field_status(self):
        for name in DOCUMENTS:
            with self.subTest(document=name):
                self.assertEqual(real_device_claims(text_of(name)), [])

    def test_a_planted_claim_is_caught_and_an_honest_sentence_is_not(self):
        for planted in (
            "Version 0.5.0 was verified on a Cisco 1841 and a Catalyst 2960.",
            "The access order has been tested against real equipment.",
            "Proven in the field on three customer networks.",
            "The Telnet path ran on real devices in the lab.",
            "The retries have been run in the field.",
        ):
            with self.subTest(planted=planted):
                self.assertEqual(real_device_claims(f"# Title\n\nSome text.\n\n{planted}\n"), [planted])
                self.assertEqual(real_device_claims(text_of("README.md") + f"\n{planted}\n"), [planted])
                self.assertEqual(real_device_claims(text_of("CHANGELOG.md") + f"\n{planted}\n"), [planted])
                # Inside the one section that states field status it is that section's to say.
                self.assertEqual(real_device_claims(f"\n## Field status\n\n{planted}\n\n## Next\n\nText.\n"), [])
        for honest in (
            "It has not been verified against real equipment.",
            "The lab run on Cisco 1841 routers is pending.",
            "Each row is a path that so far only fakes have exercised on a 2950.",
            "A device that offers SSH can still be logged into over Telnet.",
        ):
            with self.subTest(honest=honest):
                self.assertEqual(real_device_claims(honest), [])

    def test_every_exit_code_a_document_writes_is_one_the_command_line_uses(self):
        written = 0
        for name in DOCUMENTS:
            for code in exit_codes_written(text_of(name)):
                written += 1
                with self.subTest(document=name, code=code):
                    self.assertIn(code, self.ACTUAL)
        # The check read something outside the README's table.
        self.assertGreater(written, 15)
        self.assertEqual(exit_codes_written("it exits 4, or with exit code 64; exit status is 5; Exit 0"),
                         [4, 64, 5, 0])

    def test_what_each_exit_code_is_said_to_mean_is_what_it_means(self):
        """A code that exists but is credited with another one's meaning."""
        meaning = {
            cli.EXIT_NOTHING: re.compile(r"no device|nothing was collected|logged in nowhere", re.IGNORECASE),
            cli.EXIT_INTERRUPTED: re.compile(r"interrupt|Ctrl-C|SIGTERM|stopp", re.IGNORECASE),
            cli.EXIT_INTERNAL: re.compile(r"internal|defect", re.IGNORECASE),
        }
        checked = 0
        for name in DOCUMENTS:
            # A paragraph, a list item or a table row: where a code is written, its meaning is beside it.
            for block in re.split(r"\n\s*\n|\n(?=\||- )", text_of(name)):
                flat = " ".join(block.split())
                codes = set(exit_codes_written(flat))
                for code in codes & set(meaning):
                    if len(codes & set(meaning)) == 1:
                        checked += 1
                        with self.subTest(document=name, block=flat[:120]):
                            self.assertRegex(flat, meaning[code])
        self.assertGreaterEqual(checked, 4)
        self.assertNotRegex("A run that was refused before it started exits 3.", meaning[cli.EXIT_NOTHING])
        self.assertNotRegex("An archive that does not verify exits 130.", meaning[cli.EXIT_INTERRUPTED])

    def test_a_flag_is_credited_only_to_a_command_that_takes_it(self):
        for name in DOCUMENTS:
            with self.subTest(document=name):
                self.assertEqual(wrongly_credited(text_of(name), self.flags), [])
        for planted, caught in (
            ("Pass `--sign` to `collect` to sign it.", ["--sign on collect"]),
            ("The `--retry-failed` flag of `export` does that.", ["--retry-failed on export"]),
            ("Use `--dry-run` on `disconet-collector collect`.", ["--dry-run on collect"]),
            ("Run `export\n--retry-failed` afterwards.", ["--retry-failed after export"]),
            ("Run `finalize --strict-host-keys`.", ["--strict-host-keys after finalize"]),
        ):
            with self.subTest(planted=planted):
                self.assertEqual(wrongly_credited(planted, self.flags), caught)
        for fine in ("Pass `--sign` to `export`.", "`collect --retry-failed`", "`--yes` on `collect`"):
            self.assertEqual(wrongly_credited(fine, self.flags), [])


if __name__ == "__main__":
    unittest.main()
