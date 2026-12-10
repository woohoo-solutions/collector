"""The wheelhouse check of the offline bundle refuses every difference, an empty side included.

`check_wheelhouse_exact` (tools/bundle_common.sh) is what the build and the
install test rely on for "the bundle holds exactly the wheels its
requirements files pin". It is run here as the scripts run it, against a
made-up bundle of two small files: as built, with a file too many, with one
missing, with one changed, and in the two cases an earlier version let
through: no wheel at all, and requirements files that pin no hash.

Linux only, like the bundle scripts: it needs bash, GNU find and sha256sum.
"""

from __future__ import annotations

import errno
import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = next(
    parent for parent in Path(__file__).resolve().parents
    if (parent / "tools" / "bundle_common.sh").is_file()
)
COMMON = ROOT / "tools" / "bundle_common.sh"
BASH = shutil.which("bash")
WHEELS = {"first-1.0-py3-none-any.whl": b"first", "second-2.0-py3-none-any.whl": b"second"}


@unittest.skipUnless(
    sys.platform.startswith("linux") and BASH,
    "the bundle scripts are for Linux with bash",
)
class TheWheelhouseHoldsExactlyWhatIsPinned(unittest.TestCase):
    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.bundle = Path(holder.name) / "bundle"
        (self.bundle / "wheels").mkdir(parents=True)
        lines = []
        for name, content in WHEELS.items():
            (self.bundle / "wheels" / name).write_bytes(content)
            project, version = name.split("-")[:2]
            digest = hashlib.sha256(content).hexdigest()
            lines.append(f"{project}=={version} \\\n    --hash=sha256:{digest}\n")
        self.requirements = self.bundle / "requirements-py3.12.txt"
        self.requirements.write_text("".join(lines), encoding="utf-8")

    def check(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - this repository's script, on a directory made here
            [str(BASH), "-c", 'set -euo pipefail; source "$1"; check_wheelhouse_exact "$2"',
             "check", str(COMMON), str(self.bundle)],
            capture_output=True, text=True, timeout=60, check=False,
        )

    def refused(self, saying: str) -> str:
        result = self.check()
        self.assertNotEqual(result.returncode, 0, "accepted")
        self.assertIn(saying, result.stderr)
        return result.stderr

    def test_a_bundle_as_built_is_accepted(self):
        result = self.check()
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_a_file_no_requirements_file_pins_is_refused_and_named(self):
        (self.bundle / "wheels" / "stray-1.0-py3-none-any.whl").write_bytes(b"stray")
        said = self.refused("files in wheels/ that no requirements file installs")
        self.assertIn("stray-1.0-py3-none-any.whl", said)
        self.assertNotIn("first-1.0", said)

    def test_a_file_in_a_directory_below_is_refused(self):
        (self.bundle / "wheels" / "below").mkdir()
        (self.bundle / "wheels" / "below" / "stray.whl").write_bytes(b"stray")
        self.assertIn("below/stray.whl", self.refused("no requirements file installs"))

    def test_a_missing_wheel_is_refused_by_its_hash(self):
        (self.bundle / "wheels" / "second-2.0-py3-none-any.whl").unlink()
        said = self.refused("hashes in the requirements files with no wheel in wheels/")
        self.assertIn(hashlib.sha256(b"second").hexdigest(), said)
        self.assertNotIn(hashlib.sha256(b"first").hexdigest(), said)

    def test_a_changed_wheel_is_refused(self):
        (self.bundle / "wheels" / "first-1.0-py3-none-any.whl").write_bytes(b"other")
        self.assertIn("first-1.0-py3-none-any.whl", self.refused("no requirements file installs"))

    def test_a_wheelhouse_with_no_wheel_in_it_is_refused(self):
        # Once accepted: the list of shipped hashes was used as a list of
        # patterns, and an empty pattern matches every line.
        for name in WHEELS:
            (self.bundle / "wheels" / name).unlink()
        said = self.refused("hashes in the requirements files with no wheel in wheels/")
        for content in WHEELS.values():
            self.assertIn(hashlib.sha256(content).hexdigest(), said)

    def test_a_bundle_without_its_wheels_directory_is_refused(self):
        shutil.rmtree(self.bundle / "wheels")
        self.refused("no wheels/ directory")

    def test_requirements_files_that_pin_no_hash_are_refused(self):
        # Once accepted, for the same reason from the other side.
        self.requirements.write_text("first==1.0\nsecond==2.0\n", encoding="utf-8")
        self.refused("pin no hash")



@unittest.skipUnless(
    importlib.util.find_spec("packaging"),
    "tools/bundle_wheelhouse.py needs the packaging library, which this environment does not install",
)
class AWheelBuiltFromAnSdistIsMovedAcrossFileSystems(unittest.TestCase):
    """The build puts a wheel it built from an sdist into the bundle with a move.

    Its temporary directory can be on another file system than the bundle (a
    /tmp in memory, as on WSL's Ubuntu 26.04), where a rename fails with EXDEV
    ("Invalid cross-device link"). The build stopped there before.
    """

    def test_the_wheel_arrives_when_a_rename_cannot_cross_file_systems(self):
        # Loaded from its file: tools/ is not a package in every repository.
        spec = importlib.util.spec_from_file_location("bundle_wheelhouse", ROOT / "tools" / "bundle_wheelhouse.py")
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, {spec.name: module}):  # its dataclasses look themselves up there
            spec.loader.exec_module(module)

        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        built = Path(holder.name) / "built"
        wheels = Path(holder.name) / "wheels"
        built.mkdir()
        wheels.mkdir()
        wheel = built / "first-1.0-py3-none-any.whl"
        wheel.write_bytes(b"first")

        def no_cross_device_rename(src, dst, *args, **kwargs):
            raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), str(src), None, str(dst))

        with mock.patch("os.rename", no_cross_device_rename):
            module._move_into(wheel, wheels)

        self.assertEqual((wheels / wheel.name).read_bytes(), b"first")
        self.assertFalse(wheel.exists())

if __name__ == "__main__":
    unittest.main()
