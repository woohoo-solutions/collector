#!/usr/bin/env python3
"""Fill an offline wheelhouse from a hash-pinned lock, for one target Python.

Called by tools/build_offline_bundle.sh; generic, nothing here names a product.

    bundle_wheelhouse.py --lock constraints/bundle-py3.11.txt --python 3.11 \
        --wheels BUNDLE/wheels --project-wheel dist/tool-1.0-py3-none-any.whl \
        --interpreter /path/to/python3.11 --out BUNDLE/requirements-py3.11.txt

What it does, in order:

1. Reads the lock (``name==version`` with ``--hash=sha256:`` lines, as written by
   tools/lock_bundle.sh). A line without a hash is an error.
2. Downloads one wheel per pinned package for the target, not for the build host:
   CPython of the given version, x86_64, glibc no newer than 2.28. pip checks each
   file against the lock's hashes.
3. A package PyPI has no usable wheel for is built from its hash-checked sdist with
   the target interpreter. The result must be a pure-Python wheel; a compiled one
   would be bound to the build host's glibc and is refused.
4. Checks that every wheel in play can be installed on the target.
5. Writes the requirements file a customer installs from: the project's own wheel
   and every dependency, each pinned to the hash of the exact file in the wheelhouse.

The wheelhouse is shared between Python versions: run once per version into the
same directory.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from packaging.markers import Marker
from packaging.tags import Tag, compatible_tags, cpython_tags
from packaging.utils import canonicalize_name, parse_wheel_filename

MAX_GLIBC_MINOR = 28  # manylinux_2_28: RHEL 8, Debian 10, Ubuntu 18.10 and anything newer
ARCH = "x86_64"
_LEGACY = {5: "manylinux1", 12: "manylinux2010", 17: "manylinux2014"}
_ENTRY = re.compile(
    r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==(?P<version>[^\s;]+)\s*"
    r"(?:;(?P<marker>.*?))?(?P<hashes>(?:\s+--hash=sha256:[0-9a-f]{64})*)\s*$"
)


class BundleError(Exception):
    pass


@dataclass
class Pin:
    name: str  # canonical
    version: str
    hashes: list[str]
    built_from_sdist: bool = False
    sdist_wheels: list[str] = field(default_factory=list)  # file names, when just built
    wheel: Path | None = field(default=None, repr=False)

    def requirement(self) -> str:
        return f"{self.name}=={self.version} " + " ".join(f"--hash=sha256:{h}" for h in self.hashes)


def platforms() -> list[str]:
    """Platform tags a glibc 2.28 x86_64 host accepts, most specific first."""
    found = []
    for minor in range(MAX_GLIBC_MINOR, 4, -1):
        found.append(f"manylinux_2_{minor}_{ARCH}")
        if minor in _LEGACY:
            found.append(f"{_LEGACY[minor]}_{ARCH}")
    return found


def target_tags(python: str) -> list[Tag]:
    """Every wheel tag the target accepts, best first (what pip on the target would compute)."""
    major, minor = (int(part) for part in python.split("."))
    interpreter = f"cp{major}{minor}"
    plats = platforms()
    return [
        *cpython_tags((major, minor), abis=[interpreter, "abi3", "none"], platforms=plats),
        *compatible_tags((major, minor), interpreter=interpreter, platforms=plats),
    ]


def marker_environment(python: str) -> dict[str, str]:
    return {
        "implementation_name": "cpython",
        "implementation_version": f"{python}.0",
        "os_name": "posix",
        "platform_machine": ARCH,
        "platform_python_implementation": "CPython",
        "platform_release": "",
        "platform_system": "Linux",
        "platform_version": "",
        "python_full_version": f"{python}.0",
        "python_version": python,
        "sys_platform": "linux",
    }


def read_lock(path: Path, python: str) -> list[Pin]:
    """The pins in ``path`` that apply to the target; every one must carry a hash."""
    logical: list[str] = []
    current = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        continued = line.endswith("\\")
        current += " " + line.rstrip("\\").strip()
        if not continued:
            logical.append(current.strip())
            current = ""
    if current.strip():
        logical.append(current.strip())

    pins: dict[str, Pin] = {}
    for entry in logical:
        match = _ENTRY.match(entry)
        if match is None:
            raise BundleError(f"{path}: cannot read this line as a pinned requirement: {entry[:80]}")
        marker = match["marker"]
        if marker and not Marker(marker.strip()).evaluate(marker_environment(python)):
            continue
        hashes = re.findall(r"--hash=sha256:([0-9a-f]{64})", match["hashes"])
        if not hashes:
            raise BundleError(f"{path}: {match['name']}=={match['version']} has no --hash; regenerate the lock")
        name = canonicalize_name(match["name"])
        if name in pins:
            raise BundleError(f"{path}: {name} is pinned twice")
        pins[name] = Pin(name, match["version"], hashes)
    if not pins:
        raise BundleError(f"{path}: no pinned requirements found")
    return list(pins.values())


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def pip(*args: str, interpreter: Path | None = None, quiet: bool = False) -> bool:
    """Run the build host's pinned pip; with ``interpreter``, on behalf of that Python."""
    command = [sys.executable, "-m", "pip", "--disable-pip-version-check"]
    if interpreter is not None:
        command += ["--python", str(interpreter)]
    command += args
    result = subprocess.run(command, check=False, capture_output=quiet, text=True)  # noqa: S603 - pip, with arguments built here
    return result.returncode == 0


def download_args(python: str) -> list[str]:
    major, minor = python.split(".")
    args = [
        "--no-deps", "--require-hashes", "--only-binary=:all:",
        "--python-version", python, "--implementation", "cp",
        "--abi", f"cp{major}{minor}", "--abi", "abi3", "--abi", "none",
    ]
    for platform in platforms():
        args += ["--platform", platform]
    return args


def write_requirements(path: Path, pins: list[Pin]) -> None:
    path.write_text("".join(pin.requirement() + "\n" for pin in pins), encoding="utf-8")



def _move_into(wheel: Path, wheels: Path) -> None:
    """Move a wheel built in the temporary directory into ``wheels``.

    A move, not a rename: the temporary directory can be on another file system
    (a /tmp in memory, as on WSL and many distributions), where a rename fails
    with "Invalid cross-device link".
    """
    shutil.move(str(wheel), str(wheels / wheel.name))


def fetch(pins: list[Pin], python: str, wheels: Path, interpreter: Path, work: Path) -> None:
    """Put a wheel for every pin into ``wheels``; build from the sdist where PyPI has none."""
    everything = work / "all.txt"
    write_requirements(everything, pins)
    if not pins or pip(
        "download", *download_args(python), "-r", str(everything), "--dest", str(wheels), "--quiet", quiet=True
    ):
        return
    # At least one package has no wheel for the target. Go one by one to find which.
    for pin in pins:
        one = work / f"{pin.name}.txt"
        write_requirements(one, [pin])
        if pip("download", *download_args(python), "-r", str(one), "--dest", str(wheels), "--quiet", quiet=True):
            continue
        print(f"    {pin.name}=={pin.version}: no wheel for the target on the index, building from the sdist",
              file=sys.stderr)
        built = work / f"built-{pin.name}"
        built.mkdir()
        if not pip("wheel", "--no-deps", "--require-hashes", "--no-binary=:all:", "-r", str(one),
                   "--wheel-dir", str(built), "--quiet", interpreter=interpreter):
            raise BundleError(
                f"{pin.name}=={pin.version}: no wheel for Python {python} on glibc 2.{MAX_GLIBC_MINOR} "
                f"{ARCH}, and building the sdist failed (output above)"
            )
        produced = list(built.glob("*.whl"))
        if len(produced) != 1:
            raise BundleError(f"{pin.name}=={pin.version}: the sdist build left {len(produced)} wheels, expected 1")
        _, _, _, tags = parse_wheel_filename(produced[0].name)
        if any(tag.platform != "any" for tag in tags):
            raise BundleError(
                f"{pin.name}=={pin.version}: the sdist builds a compiled wheel ({produced[0].name}), which "
                f"would be bound to this build host. Build it in a manylinux_2_{MAX_GLIBC_MINOR} container "
                "and add the result as a local wheel."
            )
        _move_into(produced[0], wheels)
        pin.sdist_wheels.append(produced[0].name)


def best_wheel(name: str, version: str, wheels: Path, accepted: dict[Tag, int]) -> Path | None:
    """The wheel of ``name`` ``version`` in ``wheels`` that pip on the target would choose."""
    best: tuple[int, Path] | None = None
    for candidate in sorted(wheels.glob("*.whl")):
        wheel_name, wheel_version, _, tags = parse_wheel_filename(candidate.name)
        if canonicalize_name(wheel_name) != name or str(wheel_version) != version:
            continue
        ranks = [accepted[tag] for tag in tags if tag in accepted]
        if ranks and (best is None or min(ranks) < best[0]):
            best = (min(ranks), candidate)
    return None if best is None else best[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lock", required=True, type=Path, help="hash-pinned lock for this Python version")
    parser.add_argument("--python", required=True, metavar="X.Y", help="target Python version, e.g. 3.11")
    parser.add_argument("--wheels", required=True, type=Path, help="wheelhouse directory (shared between versions)")
    parser.add_argument("--project-wheel", required=True, type=Path, help="the project's own wheel")
    parser.add_argument("--extras", default="", help="extras of the project to install, comma-separated")
    parser.add_argument("--local-wheel", action="append", default=[], type=Path, metavar="WHEEL",
                        help="a wheel of our own that is not on PyPI; never downloaded (repeatable)")
    parser.add_argument("--interpreter", required=True, type=Path, help="a pythonX.Y to build sdist-only packages with")
    parser.add_argument("--state", required=True, type=Path,
                        help="a file outside the bundle that remembers which wheels this build made from sdists")
    parser.add_argument("--out", required=True, type=Path, help="requirements file to write")
    args = parser.parse_args(argv)

    if not re.fullmatch(r"3\.\d+", args.python):
        parser.error("--python must look like 3.11")
    try:
        return run(args)
    except BundleError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def run(args: argparse.Namespace) -> int:
    accepted = {tag: rank for rank, tag in reversed(list(enumerate(target_tags(args.python))))}
    args.wheels.mkdir(parents=True, exist_ok=True)

    # Our own wheels: copied in, never looked up on an index (a name of ours that
    # somebody else registers on PyPI must not be able to replace our code).
    own: list[Pin] = []
    for index, source in enumerate([args.project_wheel, *args.local_wheel]):
        name, version, _, _ = parse_wheel_filename(source.name)
        target = args.wheels / source.name
        if not target.exists() or sha256(target) != sha256(source):
            target.write_bytes(source.read_bytes())
        pin = Pin(canonicalize_name(name), str(version), [], wheel=target)
        if index == 0 and args.extras:
            pin.name = f"{pin.name}[{args.extras}]"
        own.append(pin)
    own_names = {canonicalize_name(parse_wheel_filename(pin.wheel.name)[0]): pin for pin in own if pin.wheel}
    for pin in own:
        assert pin.wheel is not None
        _, _, _, tags = parse_wheel_filename(pin.wheel.name)
        if not any(tag in accepted for tag in tags):
            raise BundleError(f"{pin.wheel.name} does not install on Python {args.python}, {ARCH}, glibc 2.{MAX_GLIBC_MINOR}")

    pins = read_lock(args.lock, args.python)
    for pin in pins:
        ours = own_names.get(pin.name)
        if ours is not None and ours.version != pin.version:
            raise BundleError(f"{args.lock} pins {pin.name}=={pin.version}, but the wheel given is {ours.version}")
    third_party = [pin for pin in pins if pin.name not in own_names]

    # Wheels an earlier run for another Python version left here serve this one too
    # (pure-Python and abi3 wheels); only what is still missing is fetched.
    missing = [pin for pin in third_party if best_wheel(pin.name, pin.version, args.wheels, accepted) is None]
    with tempfile.TemporaryDirectory(prefix="bundle-wheelhouse-") as work:
        fetch(missing, args.python, args.wheels, args.interpreter, Path(work))
    built = set(args.state.read_text(encoding="utf-8").split()) if args.state.exists() else set()
    built.update(name for pin in missing for name in pin.sdist_wheels)
    args.state.write_text("".join(name + "\n" for name in sorted(built)), encoding="utf-8")

    for pin in third_party:
        pin.wheel = best_wheel(pin.name, pin.version, args.wheels, accepted)
        if pin.wheel is None:
            raise BundleError(
                f"{pin.name}=={pin.version}: no wheel in {args.wheels} installs on Python {args.python}, "
                f"{ARCH}, glibc 2.{MAX_GLIBC_MINOR}"
            )
        pin.built_from_sdist = pin.wheel.name in built
        if not pin.built_from_sdist and sha256(pin.wheel) not in pin.hashes:
            # Not a file the lock knows and not one this build made: it does not belong here.
            raise BundleError(f"{pin.wheel.name} matches no hash in {args.lock}; start from an empty wheelhouse")

    lines = [
        f"# Python {args.python}, Linux {ARCH}, glibc 2.{MAX_GLIBC_MINOR} or newer.",
        "# Every line is pinned to the SHA-256 of the file in wheels/. Install with:",
        f"#   python{args.python} -m pip install --no-index --find-links wheels --require-hashes \\",
        f"#       -r {args.out.name}",
    ]
    for pin in [*own, *sorted(third_party, key=lambda p: p.name)]:
        assert pin.wheel is not None
        if pin.built_from_sdist:
            lines.append(f"# {pin.name}: PyPI has no wheel; built on the build host from the hash-checked sdist")
        lines.append(f"{pin.name}=={pin.version} \\")
        lines.append(f"    --hash=sha256:{sha256(pin.wheel)}")
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"    {args.out.name}: {len(own)} of our own, {len(third_party)} third-party "
          f"({sum(p.built_from_sdist for p in third_party)} built from sdist)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
