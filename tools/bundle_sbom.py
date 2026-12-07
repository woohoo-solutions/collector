#!/usr/bin/env python3
"""Write the CycloneDX SBOM of an offline bundle for one Python version.

Called by tools/build_offline_bundle.sh; generic, nothing here names a product.

    bundle_sbom.py --venv WORK/venv-3.11 --requirements BUNDLE/requirements-py3.11.txt \
        --pyproject pyproject.toml --out BUNDLE/sbom-py3.11.cdx.json

cyclonedx-py describes the venv the bundle was just installed into (so licences and
the dependency graph are what was really installed), and three things are then put
right, because the SBOM is to describe the bundle and not the build host:

- the product gets its version (pyproject.toml declares it as dynamic);
- pip and setuptools, which ``python -m venv`` puts into every venv, are removed
  unless the bundle itself ships them;
- every component gets the SHA-256 of its wheel in wheels/, taken from the
  requirements file: the same value as in SHA256SUMS.

The result is checked against the CycloneDX 1.6 schema before it is written.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packaging.utils import canonicalize_name

_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==(\S+) \\$")
_HASH = re.compile(r"^\s+--hash=sha256:([0-9a-f]{64})$")


def read_requirements(path: Path) -> list[tuple[str, str, str]]:
    """(canonical name, version, sha256) for each entry, the product itself first."""
    entries: list[tuple[str, str, str]] = []
    pending: tuple[str, str] | None = None
    for line in path.read_text(encoding="utf-8").splitlines():
        pin, digest = _PIN.match(line), _HASH.match(line)
        if pin:
            pending = (canonicalize_name(pin[1]), pin[2])
        elif digest and pending:
            entries.append((*pending, digest[1]))
            pending = None
    return entries


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--venv", required=True, type=Path, help="the venv the bundle was installed into")
    parser.add_argument("--requirements", required=True, type=Path, help="the bundle's requirements file for it")
    parser.add_argument("--pyproject", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)

    generated = subprocess.run(  # noqa: S603 - a fixed command; the only variable parts are paths we were given
        [
            sys.executable, "-m", "cyclonedx_py", "environment",
            "--pyproject", str(args.pyproject), "--mc-type", "application",
            "--spec-version", "1.6", "--output-format", "JSON", "--output-reproducible",
            "--output-file", "-", str(args.venv / "bin" / "python"),
        ],
        check=True, capture_output=True, text=True,
    )
    bom = json.loads(generated.stdout)

    entries = read_requirements(args.requirements)
    if not entries:
        print(f"error: {args.requirements} lists nothing", file=sys.stderr)
        return 1
    (product, product_version, product_hash), shipped = entries[0], entries[1:]
    hashes = {(name, version): digest for name, version, digest in shipped}

    root = bom["metadata"]["component"]
    if canonicalize_name(root["name"]) != product:
        print(f"error: the SBOM describes {root['name']}, the bundle {product}", file=sys.stderr)
        return 1
    root["version"] = product_version
    root["purl"] = f"pkg:generic/{product}@{product_version}"
    root["hashes"] = [{"alg": "SHA-256", "content": product_hash}]

    kept, dropped = [], set()
    for component in bom.get("components", []):
        key = (canonicalize_name(component["name"]), component.get("version", ""))
        if key in hashes:
            component["hashes"] = [{"alg": "SHA-256", "content": hashes.pop(key)}]
            kept.append(component)
        else:
            dropped.add(component["bom-ref"])
    if hashes:
        missing = ", ".join(f"{name} {version}" for name, version in sorted(hashes))
        print(f"error: in the bundle but not in the installed environment: {missing}", file=sys.stderr)
        return 1
    not_seed = sorted(ref for ref in dropped if not re.match(r"^(pip|setuptools|wheel)==", ref))
    if not_seed:
        print(f"error: installed but not in the bundle: {', '.join(not_seed)}", file=sys.stderr)
        return 1
    bom["components"] = kept
    bom["dependencies"] = [
        {**node, "dependsOn": [ref for ref in node.get("dependsOn", []) if ref not in dropped]}
        for node in bom.get("dependencies", [])
        if node["ref"] not in dropped
    ]
    for node in bom["dependencies"]:
        if not node["dependsOn"]:
            del node["dependsOn"]

    text = json.dumps(bom, indent=2, sort_keys=True) + "\n"
    problem = JsonStrictValidator(SchemaVersion.V1_6).validate_str(text)
    if problem is not None:
        print(f"error: the SBOM does not validate as CycloneDX 1.6: {problem}", file=sys.stderr)
        return 1
    args.out.write_text(text, encoding="utf-8")
    print(f"    {args.out.name}: {product} {product_version} and {len(kept)} components", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
