"""The lint gate and the offline bundle, held by tests rather than by habit.

These read the repository's own files (pyproject.toml, constraints/, tools/,
the workflow, the documents), so they run from a source checkout, which is
where CI runs them. tests/test_dependency_pins.py holds the ranges and the
tested lock; this holds what was added for a host with no network: the
hash-pinned bundle locks, the scripts, the CI job that builds the bundle and
installs it with the index off, and the documents the bundle carries. It
also holds the lint and the type check in the workflow, before the suite.

Public scope: no device, no address, no customer data.
"""

from __future__ import annotations

import os
import re
import tomllib
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
WORKFLOW_TEXT = (ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
WORKFLOW = yaml.safe_load(WORKFLOW_TEXT)
PYTHONS = ("3.11", "3.12")
# pyATS requires setuptools and wheel at run time, so the bundle ships them;
# tools/lock_dependencies.sh leaves the installer's own packages out of the
# tested lock.
INSTALLER = {"pip", "setuptools", "wheel"}
DEV_TOOLS = {"ruff", "mypy", "mypy-extensions", "types-pyyaml", "librt", "hypothesis", "mutmut",
             "pytest", "coverage", "libcst", "textual", "sortedcontainers"}


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path: Path) -> dict[str, str]:
    """{canonical name: version} of every `name==version` line, hashed or not."""
    text = path.read_text(encoding="utf-8")
    return {
        canonical(name): version
        for name, version in re.findall(r"^([A-Za-z0-9._-]+)==([^\s\;]+)", text, re.MULTILINE)
    }


def steps(job: str) -> list[dict]:
    return WORKFLOW["jobs"][job]["steps"]


def commands(job: str) -> str:
    return "\n".join(step.get("run", "") for step in steps(job))


class TheLintAndTheTypeCheckGateEveryChange(unittest.TestCase):
    def test_ci_runs_ruff_and_mypy_before_the_suite_on_both_pythons(self):
        job = WORKFLOW["jobs"]["offline-suite"]
        self.assertEqual([str(v) for v in job["strategy"]["matrix"]["python-version"]], list(PYTHONS))
        runs = [step.get("run", "").strip() for step in job["steps"]]
        lint, types = runs.index("ruff check ."), runs.index("mypy")
        suite = runs.index("python -m unittest discover -s tests -t .")
        self.assertLess(lint, suite)
        self.assertLess(types, suite)

    def test_neither_step_is_allowed_to_fail(self):
        for step in steps("offline-suite"):
            with self.subTest(step=step.get("name")):
                self.assertNotIn("continue-on-error", step)
                self.assertNotIn("|| true", step.get("run", ""))
        self.assertNotIn("continue-on-error", WORKFLOW["jobs"]["offline-suite"])

    def test_the_tools_are_installed_at_the_versions_pinned_for_development(self):
        self.assertIn("-c constraints/dev.txt ruff mypy types-PyYAML", commands("offline-suite"))
        dev = pins(ROOT / "constraints" / "dev.txt")
        for tool in ("ruff", "mypy", "types-pyyaml"):
            with self.subTest(tool=tool):
                self.assertIn(tool, dev)

    def test_the_rules_are_the_family_s(self):
        ruff = PYPROJECT["tool"]["ruff"]
        self.assertEqual(ruff["line-length"], 100)
        self.assertEqual(ruff["target-version"], "py311")
        self.assertEqual(ruff["lint"]["select"], ["F", "E", "W", "I", "B", "UP"])
        mypy = PYPROJECT["tool"]["mypy"]
        self.assertEqual(mypy["python_version"], "3.11")
        self.assertEqual(mypy["files"], ["netstate"])
        for setting in ("check_untyped_defs", "warn_unused_ignores", "warn_redundant_casts"):
            with self.subTest(setting=setting):
                self.assertIs(mypy[setting], True)

    def test_what_is_not_yet_gated_is_named_rule_by_rule_and_never_a_whole_module(self):
        # Three lint rules and four modules' error codes wait for a tested
        # change (docs/pilot-hardening/REPORT-packaging.md has the counts).
        # This fails when the list grows, so that it can only shrink.
        self.assertEqual(sorted(PYPROJECT["tool"]["ruff"]["lint"]["ignore"]), ["B023", "E501", "E741"])
        self.assertNotIn("per-file-ignores", PYPROJECT["tool"]["ruff"]["lint"])
        self.assertNotIn("exclude", PYPROJECT["tool"]["ruff"])
        allowed = {
            "netstate.collector": {"arg-type", "assignment", "attr-defined", "call-overload", "misc",
                                   "no-redef", "union-attr"},
            "netstate.export": {"arg-type", "assignment", "union-attr"},
            "netstate.platforms": {"union-attr"},
            "netstate.naming": {"assignment"},
        }
        found = {}
        for override in PYPROJECT["tool"]["mypy"]["overrides"]:
            modules = override["module"] if isinstance(override["module"], list) else [override["module"]]
            self.assertNotIn("ignore_errors", override)
            self.assertNotIn("follow_imports", override)
            if modules == ["tests.*"]:
                self.assertEqual(override, {"module": "tests.*", "check_untyped_defs": False})
                continue
            for module in modules:
                found[module] = set(override["disable_error_code"])
        self.assertEqual(set(found), set(allowed))
        for module, codes in found.items():
            with self.subTest(module=module):
                self.assertLessEqual(codes, allowed[module])

    def test_every_noqa_and_type_ignore_names_its_rule_and_says_why(self):
        marker = re.compile(r"#\s*(noqa|type:\s*ignore)(?P<rest>.*)$")
        bare = []
        for directory in ("netstate", "tests", "tools"):
            for path in sorted((ROOT / directory).rglob("*.py")):
                for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    match = marker.search(line)
                    if match is None or "marker = re.compile" in line:
                        continue
                    rest = match.group("rest")
                    named = re.match(r"(:\s*[A-Z]+\d+(?:\s*,\s*[A-Z]+\d+)*|\[[a-z-]+(?:,\s*[a-z-]+)*\])", rest)
                    reason = rest[named.end():].strip(" -—#()") if named else ""
                    if not named or len(reason) < 8:
                        bare.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual(bare, [])


class TheBundleLockIsHashPinnedAndShipsWhatTheSuiteRunsOn(unittest.TestCase):
    def lock(self, python: str) -> Path:
        return ROOT / "constraints" / f"bundle-py{python}.txt"

    def test_every_pin_of_each_python_s_lock_carries_a_hash(self):
        for python in PYTHONS:
            with self.subTest(python=python):
                entries = re.split(r"\n(?=\S)", self.lock(python).read_text(encoding="utf-8"))
                pinned = [entry for entry in entries if "==" in entry and not entry.startswith("#")]
                self.assertGreater(len(pinned), 100)
                self.assertEqual([p.split()[0] for p in pinned if "--hash=sha256:" not in p], [])

    def test_the_lock_says_how_it_is_regenerated(self):
        for python in PYTHONS:
            with self.subTest(python=python):
                self.assertIn("tools/lock_bundle.sh", self.lock(python).read_text(encoding="utf-8")[:400])

    def test_the_bundle_ships_the_versions_the_suite_is_run_on(self):
        for python in PYTHONS:
            tested = pins(ROOT / "constraints" / f"py{python}.txt")
            shipped = pins(self.lock(python))
            with self.subTest(python=python):
                differing = {
                    name: (version, tested[name])
                    for name, version in shipped.items() if name in tested and tested[name] != version
                }
                self.assertEqual(differing, {})
                self.assertLessEqual(set(shipped) - set(tested), INSTALLER)
                self.assertEqual(set(tested) - set(shipped), set())

    def test_no_development_tool_is_in_the_bundle(self):
        self.assertEqual(PYPROJECT["project"].get("optional-dependencies", {}), {})
        for python in PYTHONS:
            with self.subTest(python=python):
                self.assertEqual(DEV_TOOLS & set(pins(self.lock(python))), set())

    def test_the_build_tools_are_hash_pinned_too(self):
        text = (ROOT / "tools" / "bundle-tools.txt").read_text(encoding="utf-8")
        for tool in ("pip", "build", "cyclonedx-bom", "pip-audit", "uv"):
            with self.subTest(tool=tool):
                self.assertRegex(text, rf"(?m)^{re.escape(tool)}==\S+ \\\n\s+--hash=sha256:")


class TheBundleIsBuiltInstalledOfflineAndNeverCommitted(unittest.TestCase):
    SCRIPTS = (
        "build_offline_bundle.sh", "lock_bundle.sh", "test_offline_install.sh", "sign_release.sh",
        "bundle_wheelhouse.py", "bundle_sbom.py", "third_party_notices.py",
    )

    def conf(self) -> str:
        return (ROOT / "tools" / "bundle.conf").read_text(encoding="utf-8")

    def test_the_scripts_are_there_and_executable(self):
        for name in self.SCRIPTS:
            with self.subTest(script=name):
                script = ROOT / "tools" / name
                self.assertTrue(script.is_file())
                if os.name != "nt":
                    self.assertTrue(os.access(script, os.X_OK))

    def test_ci_builds_the_bundle_and_installs_it_without_an_index_or_a_network(self):
        run = commands("offline-bundle")
        self.assertIn("tools/build_offline_bundle.sh", run)
        self.assertIn("tools/test_offline_install.sh", run)
        self.assertIn("--network none", run)
        self.assertIn("almalinux:8", run)
        self.assertNotIn("--no-audit", run)
        common = (ROOT / "tools" / "bundle_common.sh").read_text(encoding="utf-8")
        self.assertIn("--no-index --find-links", common)
        self.assertIn("--require-hashes", common)

    def test_ci_signs_nothing_uploads_nothing_and_holds_no_secret(self):
        self.assertEqual(WORKFLOW["permissions"], {"contents": "read"})
        self.assertNotIn("sign_release", WORKFLOW_TEXT)
        self.assertNotIn("secrets.", WORKFLOW_TEXT)
        self.assertNotIn("upload-artifact", WORKFLOW_TEXT)

    def test_the_release_to_pypi_is_as_it_was(self):
        release = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("pypa/gh-action-pypi-publish", release)
        self.assertIn("tools/check_wheel.py --tag", release)
        self.assertNotIn("build_offline_bundle", release)

    def test_the_smoke_commands_are_the_collector_s_own_and_need_no_device(self):
        conf = self.conf()
        for command in ('"disconet-collector --version"', '"disconet-collector --help"', '"disconet-ssh --help"'):
            with self.subTest(command=command):
                self.assertIn(command, conf)
        smoke = conf.split("BUNDLE_SMOKE=(", 1)[1].split("\n)", 1)[0]
        self.assertNotIn(" collect", smoke)

    def test_every_document_the_bundle_ships_exists(self):
        match = re.search(r"^BUNDLE_DOCS=\((.*?)\)", self.conf(), re.MULTILINE | re.DOTALL)
        listed = match.group(1).split()
        for required in ("LICENSE", "NOTICE", "SECURITY.md", "CHANGELOG.md", "README.md",
                         "docs/INSTALL-OFFLINE.md", "docs/SECURITY-POSTURE.md"):
            self.assertIn(required, listed)
        for name in listed:
            with self.subTest(document=name):
                self.assertTrue((ROOT / name).is_file())

    def test_build_results_are_ignored_not_committed(self):
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for entry in ("dist/", "wheels/", "wheelhouse/", "*.whl", "*.cdx.json", "SHA256SUMS", "*.tar.gz",
                      "SHA256SUMS.asc", "*.tar.gz.asc", "*.tar.gz.sha256"):
            with self.subTest(entry=entry):
                self.assertIn(entry, ignored)

    def test_no_key_material_and_one_published_contact(self):
        security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertRegex(security, r"(?:[0-9A-F]{4} ){9}[0-9A-F]{4}")
        for name in ("SECURITY.md", "docs/SECURITY-POSTURE.md", "docs/INSTALL-OFFLINE.md", "CHANGELOG.md",
                     "NOTICE", "tools/bundle.conf", "tools/licence-overrides.toml"):
            text = (ROOT / name).read_text(encoding="utf-8")
            with self.subTest(document=name):
                self.assertEqual(
                    set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", text)) - {"info@woohoo-solutions.com"},
                    set(),
                )
        signing = (ROOT / "tools" / "sign_release.sh").read_text(encoding="utf-8")
        for forbidden in ("--gen-key", "--generate-key", "--quick-gen", "--import", "--recv-keys"):
            with self.subTest(option=forbidden):
                self.assertNotIn(forbidden, signing)


class TheDocumentsSayWhatTheBundleHolds(unittest.TestCase):
    """Figures a reviewer will check against the bundle in front of them."""

    COPYLEFT = re.compile(r"GPL|MPL|EPL|Artistic|CDDL|EUPL", re.IGNORECASE)

    def setUp(self):
        self.posture = (ROOT / "docs" / "SECURITY-POSTURE.md").read_text(encoding="utf-8")
        self.install = (ROOT / "docs" / "INSTALL-OFFLINE.md").read_text(encoding="utf-8")

    def test_the_package_counts_are_the_locks(self):
        for python in PYTHONS:
            count = len(pins(ROOT / "constraints" / f"bundle-py{python}.txt"))
            with self.subTest(python=python):
                self.assertIn(f"`requirements-py{python}.txt` ({count}", self.posture.replace("\n", " "))

    def test_every_package_the_copyleft_table_names_is_shipped_at_that_version(self):
        section = self.posture.split("### Copyleft and reciprocal licences in the bundle", 1)[1]
        table = section.split("\n\n", 3)[2]
        rows = re.findall(r"^\| \**([a-z0-9-]+)\** \| ([0-9.]+) \| ([^|]+) \|", table, re.MULTILINE)
        self.assertEqual(len(rows), 10)
        for python in PYTHONS:
            shipped = pins(ROOT / "constraints" / f"bundle-py{python}.txt")
            for name, version, licence in rows:
                with self.subTest(python=python, package=name):
                    self.assertEqual(shipped.get(name), version)
                    self.assertRegex(licence, self.COPYLEFT)

    def test_the_install_command_is_the_one_the_build_proves(self):
        self.assertIn(
            "pip install --no-index --find-links wheels \\\n        --require-hashes -r requirements-py3.12.txt",
            self.install,
        )

    def test_both_documents_have_the_family_s_sections(self):
        for heading in ("## What you received", "## Requirements", "## Verify", "## Install",
                        "## Where the Collector keeps its data", "## Upgrade", "## Rollback", "## Uninstall"):
            with self.subTest(document="INSTALL-OFFLINE.md", heading=heading):
                self.assertIn(f"\n{heading}\n", self.install)
        for heading in ("## Summary", "## What the Collector is", "## Network", "## What it reads",
                        "## What it writes", "### Limits you should know", "## Credentials and keys",
                        "## What data is stored and what leaves the machine", "## Dependencies",
                        "### Vulnerability audit", "## How the bundle is built and how you can check it",
                        "## Reporting a vulnerability"):
            with self.subTest(document="SECURITY-POSTURE.md", heading=heading):
                self.assertIn(f"\n{heading}\n", self.posture)


if __name__ == "__main__":
    unittest.main()
