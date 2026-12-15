"""What docs/SECURITY-POSTURE.md tells a reviewer, held by tests where a test can hold it.

Three statements of that document rest on this file.

Which of the package's files can open a connection or start a process: every
source file is read, and the modules of that kind each imports must be
exactly the ones the document names.

What a collection does besides talking to the device: the whole run of
tests/test_secret_paths.py (the command line against unicon's mock device,
in a fresh interpreter that records Python's audit events) connected no
socket, resolved no name and started no process of the Collector's own, and
`export` did none of it at all.

That the known vulnerabilities the bundle accepts are not reachable: the same
run loaded none of the packages they are in, the package imports none of
them, pyATS still forbids the fixed releases, and the list the build accepts
(tools/bundle.conf) is the list the document justifies.

Public scope: no device, no address, no customer data.
"""

from __future__ import annotations

import ast
import json
import re
import subprocess
import unittest
from importlib import metadata
from pathlib import Path

from tests.test_secret_paths import CAN_RUN, NEEDS, WholeRun

# urllib3's import-time check for IPv6 (urllib3/util/connection.py, `_has_ipv6("::1")`):
# a bind to the IPv6 loopback address on port 0, closed at once, with nothing sent.
# Matched by its address, which only an IPv6 socket can be bound to.
URLLIB3_IPV6_PROBE_ADDRESS = "address=('::1', 0)"

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "netstate"
POSTURE = (ROOT / "docs" / "SECURITY-POSTURE.md").read_text(encoding="utf-8")
ADVISORY = re.compile(r"\b(?:PYSEC-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3})\b")

# Standard-library and third-party modules through which Python code opens a
# connection or starts a process.
REACHING = frozenset({
    "socket", "ssl", "http", "urllib", "ftplib", "smtplib", "poplib", "imaplib", "telnetlib",
    "xmlrpc", "socketserver", "asyncio", "subprocess", "multiprocessing", "pty", "ctypes",
    "requests", "httpx", "aiohttp", "urllib3", "websocket", "grpc", "paramiko", "asyncssh",
    "ncclient", "pexpect", "socketio", "engineio",
})

# What docs/SECURITY-POSTURE.md, "Where the code can open a connection", says.
EXPECTED = {
    "collector.py": {"subprocess"},     # `ssh -Q`, a question to the local ssh client
    "hostkeys.py": {"subprocess"},      # ssh-keyscan
    "legacyssh.py": {"asyncio", "asyncssh"},   # the short-key SSH client
    "probe.py": {"socket"},             # one TCP connect to a device's port 22 or 23
}

# pyATS is imported inside functions; these are the files that may.
PYATS = frozenset({"pyats", "genie", "unicon"})
MAY_IMPORT_PYATS = {"collector.py", "legacyssh.py", "logincheck.py"}

# The packages the accepted advisories are in, and what loading them would
# mean: a web server started (socketio, engineio, aiohttp) or a build run
# (setuptools, pkg_resources). yamllint is the GPL-3.0 package of the bundle
# and pathspec is there for it; the document says neither is loaded.
NEVER_LOADED = ("socketio", "engineio", "aiohttp", "setuptools", "pkg_resources", "yamllint", "pathspec")


def _imports(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            found.add(node.module.split(".")[0])
    return found


def accepted_ids() -> list[str]:
    """The ids in BUNDLE_AUDIT_IGNORE, read as bash reads them."""
    result = subprocess.run(
        ["bash", "-c", '. "$1"; printf "%s\\n" "${BUNDLE_AUDIT_IGNORE[@]}"', "bash",
         str(ROOT / "tools" / "bundle.conf")],
        capture_output=True, text=True, check=True,
    )
    return [line for line in result.stdout.splitlines() if line]


class TheCollectorReachesOutFromFourFiles(unittest.TestCase):
    def test_the_files_that_import_a_network_or_process_module_are_the_ones_the_document_names(self):
        found = {}
        for path in sorted(PACKAGE.glob("*.py")):
            reaching = _imports(path) & REACHING
            if reaching:
                found[path.name] = reaching
        self.assertEqual(found, EXPECTED)

    def test_the_package_has_no_file_this_scan_does_not_read(self):
        self.assertEqual(
            sorted(path.name for path in PACKAGE.rglob("*.py")),
            sorted(path.name for path in PACKAGE.glob("*.py")),
        )

    def test_pyats_is_imported_only_where_a_device_is_logged_in_to(self):
        found = {path.name for path in PACKAGE.glob("*.py") if _imports(path) & PYATS}
        self.assertLessEqual(found, MAY_IMPORT_PYATS)

    def test_the_document_names_each_of_the_four(self):
        section = POSTURE.split("### Where the code can open a connection", 1)[1].split("\n### ", 1)[0]
        for name in EXPECTED:
            with self.subTest(file=name):
                self.assertIn(f"netstate/{name}", section)


@unittest.skipUnless(CAN_RUN, NEEDS)
class AWholeCollectionReachesNothingButItsDevice(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        run = WholeRun.get()
        top = run.work.parent
        cls.collect = json.loads((top / "collect-record.json").read_text(encoding="utf-8"))
        cls.export = json.loads((top / "export-record.json").read_text(encoding="utf-8"))

    def events(self, record: dict) -> set[str]:
        return {event for event, _detail in record["events"]}

    def test_the_run_was_a_real_one(self):
        for module in ("unicon", "genie", "pyats"):
            self.assertIn(module, self.collect["modules"])

    def test_collect_connects_binds_and_resolves_nothing(self):
        reaching = {
            (event, detail) for event, detail in self.collect["events"]
            if event in {"socket.connect", "socket.bind", "socket.getaddrinfo", "socket.gethostbyname",
                         "socket.gethostbyaddr", "socket.sendto", "socket.sendmsg"}
        }
        # The one exception, as SECURITY-POSTURE.md "Network" says: urllib3,
        # imported by pyATS through requests, binds a socket to the IPv6 loopback
        # address on port 0 when it is imported, to learn whether the host has
        # IPv6, and closes it at once. It never listens and sends nothing; on a
        # host without IPv6 the socket cannot even be made, and there is no bind.
        reaching = {(event, detail) for event, detail in reaching
                    if not (event == "socket.bind" and detail.endswith(URLLIB3_IPV6_PROBE_ADDRESS))}
        self.assertEqual(reaching, set())

    def test_the_processes_started_in_a_collection_are_the_local_lookups_the_document_lists(self):
        started = {detail for event, detail in self.collect["events"] if event == "subprocess.Popen"}
        # Started by the libraries under the Collector to describe the machine
        # they run on; the device's session is a forked terminal, not one of these.
        self.assertLessEqual(started, {"git", "file", "lsb_release", "uname"})
        for name in started:
            with self.subTest(process=name):
                self.assertIn(f"`{name}", POSTURE)
        self.assertNotIn("os.system", self.events(self.collect))

    def test_export_touches_no_socket_and_starts_no_process(self):
        self.assertEqual(self.export["events"], [])
        for module in ("unicon", "genie", "pyats", "asyncssh", "requests"):
            self.assertNotIn(module, self.export["modules"])

    def test_the_run_loaded_none_of_the_packages_the_accepted_advisories_are_in(self):
        self.assertEqual([name for name in NEVER_LOADED if name in self.collect["modules"]], [])


class TheAcceptedAdvisoriesStayUnreachableAndWrittenDown(unittest.TestCase):
    def test_the_package_itself_imports_none_of_the_affected_packages(self):
        offenders = {
            path.name: sorted(_imports(path) & set(NEVER_LOADED))
            for path in PACKAGE.glob("*.py") if _imports(path) & set(NEVER_LOADED)
        }
        self.assertEqual(offenders, {})

    def test_every_accepted_id_is_justified_in_the_posture_document(self):
        ids = accepted_ids()
        self.assertTrue(ids, "expected the pyATS-pinned advisories to be listed")
        self.assertEqual(len(ids), len(set(ids)))
        for advisory in ids:
            with self.subTest(advisory=advisory):
                self.assertRegex(advisory, ADVISORY)
                self.assertIn(advisory, POSTURE)

    def test_the_posture_document_accepts_nothing_the_build_does_not(self):
        section = POSTURE.split("### Vulnerability audit", 1)[1].split("\n## ", 1)[0]
        named = {match.group(0) for match in ADVISORY.finditer(section)}
        self.assertEqual(named, set(accepted_ids()))

    def test_pyats_still_forbids_the_fixed_releases(self):
        """When this fails the pin has moved: try the fixed releases, and take
        the exception out of tools/bundle.conf and the document, not keep it."""
        wanted = {
            "pyats.log": ("python-engineio", "<4.10.0"),
            "pyats.easypy": ("setuptools", "<80.0.0"),
        }
        for distribution, (requirement, ceiling) in wanted.items():
            try:
                requires = metadata.requires(distribution) or []
            except metadata.PackageNotFoundError:
                self.skipTest("pyATS is not installed")
            lines = [line for line in requires if re.match(rf"{re.escape(requirement)}\b", line)]
            with self.subTest(distribution=distribution):
                self.assertTrue(any(ceiling in line.replace(" ", "") for line in lines), lines)
        socketio = [line for line in metadata.requires("pyats.log") or [] if line.startswith("python-socketio")]
        self.assertTrue(any("<5.11.3" in line.replace(" ", "") for line in socketio), socketio)


if __name__ == "__main__":
    unittest.main()
