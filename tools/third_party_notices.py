#!/usr/bin/env python3
"""Write THIRD-PARTY-NOTICES.txt for an offline wheelhouse, from the wheels themselves.

Called by tools/build_offline_bundle.sh; generic, nothing here names a product.

    third_party_notices.py --wheels BUNDLE/wheels --own tool-1.0-py3-none-any.whl \
        --overrides tools/licence-overrides.toml --out BUNDLE/THIRD-PARTY-NOTICES.txt

For every wheel that is not our own it reads the licence from the wheel's metadata
(License-Expression, else the Trove classifiers, else the free-text License field),
the licence and notice files the wheel carries, and where the source is published.

tools/licence-overrides.toml corrects what metadata gets wrong or leaves open:

    [package-name]                 # as on PyPI, any spelling
    licence = "MIT"                # replaces missing or wrong metadata
    elected = "EPL-2.0"            # for "A OR B": the alternative we distribute under
    source = "https://..."         # where the source is, if the metadata does not say
    licence_text = "tools/licence-texts/NAME.txt"   # text to print if the wheel has none
    note = "one sentence shown in the notices"

The run fails, and no file is written, when a package has no stated licence and no
override, or when a copyleft package (GPL, LGPL, AGPL, MPL, EPL, CDDL, EUPL,
Artistic) comes without its licence text: those are the cases a person must look at.
"""

from __future__ import annotations

import argparse
import email
import email.policy
import re
import sys
import tomllib
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name, parse_wheel_filename

# Licences that put conditions on redistribution beyond keeping a notice.
_COPYLEFT = re.compile(
    r"\b(A?GPL|LGPL|GNU (Lesser |Library |Affero )?General Public|MPL|Mozilla Public|EPL|Eclipse Public|"
    r"CDDL|EUPL|European Union Public|Artistic)",
    re.IGNORECASE,
)
_LICENCE_FILE = re.compile(r"(^|/)(LICEN[CS]E|COPYING|COPYRIGHT|NOTICE|AUTHORS)[^/]*$", re.IGNORECASE)
_UNKNOWN = {"", "unknown", "other/proprietary license", "dual license", "see license file"}
_MAX_FREE_TEXT = 120  # a License field longer than this is a licence text, not a name


@dataclass
class Package:
    name: str
    version: str
    wheels: list[str] = field(default_factory=list)
    licence: str = ""
    elected: str = ""
    note: str = ""
    source: str = ""
    homepage: str = ""
    texts: dict[str, str] = field(default_factory=dict)  # file name -> content

    @property
    def effective(self) -> str:
        return self.elected or self.licence

    @property
    def copyleft(self) -> bool:
        return _COPYLEFT.search(self.effective) is not None

    @property
    def sdist_page(self) -> str:
        return f"https://pypi.org/project/{self.name}/{self.version}/#files"


class NoticesError(Exception):
    pass


def licence_from_metadata(meta: email.message.Message) -> str:
    expression = (meta.get("License-Expression") or "").strip()
    if expression:
        return expression
    classifiers = [
        value.split("::")[-1].strip()
        for value in meta.get_all("Classifier") or []
        if value.startswith("License ::")
    ]
    classifiers = [value for value in classifiers if value.lower() not in _UNKNOWN and value != "OSI Approved"]
    if classifiers:
        return " AND ".join(sorted(set(classifiers)))
    free = " ".join((meta.get("License") or "").split())
    if free.lower() in _UNKNOWN or len(free) > _MAX_FREE_TEXT:
        return ""
    return free


def urls_from_metadata(meta: email.message.Message) -> tuple[str, str]:
    """(source, homepage) as the metadata names them; either may be empty."""
    labelled: dict[str, str] = {}
    for value in meta.get_all("Project-URL") or []:
        label, _, url = value.partition(",")
        labelled[re.sub(r"[^a-z]", "", label.lower())] = url.strip()
    source = next(
        (labelled[key] for key in ("source", "sourcecode", "repository", "code", "github", "sources") if key in labelled),
        "",
    )
    homepage = labelled.get("homepage") or labelled.get("home") or (meta.get("Home-page") or "").strip()
    return source, homepage


def read_wheel(path: Path) -> Package:
    name, version, _, _ = parse_wheel_filename(path.name)
    package = Package(canonicalize_name(name), str(version), [path.name])
    with zipfile.ZipFile(path) as archive:
        names = archive.namelist()
        metadata = [n for n in names if re.fullmatch(r"[^/]+\.dist-info/METADATA", n)]
        if len(metadata) != 1:
            raise NoticesError(f"{path.name}: expected one METADATA file, found {len(metadata)}")
        meta = email.message_from_bytes(archive.read(metadata[0]), policy=email.policy.compat32)
        package.licence = licence_from_metadata(meta)
        package.source, package.homepage = urls_from_metadata(meta)
        dist_info = metadata[0].rsplit("/", 1)[0]
        for member in sorted(names):
            if not member.startswith(dist_info + "/") or member.endswith("/"):
                continue
            inner = member[len(dist_info) + 1:]
            if inner.startswith("licenses/") or _LICENCE_FILE.search(inner):
                label = inner.removeprefix("licenses/")
                package.texts[label] = archive.read(member).decode("utf-8", errors="replace")
    return package


def collect(wheels: Path, own: set[str]) -> list[Package]:
    packages: dict[tuple[str, str], Package] = {}
    for path in sorted(wheels.glob("*.whl")):
        if path.name in own:
            continue
        package = read_wheel(path)
        known = packages.get((package.name, package.version))
        if known is None:
            packages[package.name, package.version] = package
        else:  # the same release for another Python version or platform
            known.wheels.append(path.name)
            for label, text in package.texts.items():
                known.texts.setdefault(label, text)
    return sorted(packages.values(), key=lambda p: (p.name, p.version))


def apply_overrides(packages: list[Package], overrides: dict[str, Any], root: Path) -> None:
    by_name = {canonicalize_name(name): value for name, value in overrides.items()}
    present = {package.name for package in packages}
    stale = sorted(set(by_name) - present)
    if stale:
        raise NoticesError("licence overrides for packages that are not in the wheelhouse: " + ", ".join(stale))
    for package in packages:
        entry = by_name.get(package.name)
        if entry is None:
            continue
        unknown = set(entry) - {"licence", "elected", "source", "licence_text", "note"}
        if unknown:
            raise NoticesError(f"licence override for {package.name}: unknown keys {sorted(unknown)}")
        package.licence = entry.get("licence", package.licence)
        package.elected = entry.get("elected", "")
        package.source = entry.get("source", package.source)
        package.note = entry.get("note", "")
        if "licence_text" in entry:
            text_path = root / entry["licence_text"]
            package.texts.setdefault(text_path.name, text_path.read_text(encoding="utf-8"))


def check(packages: list[Package]) -> None:
    problems = []
    for package in packages:
        if not package.licence:
            problems.append(f"{package.name} {package.version}: no licence in the metadata; add an override")
        elif package.copyleft and not package.texts:
            problems.append(
                f"{package.name} {package.version}: {package.effective} but the wheel carries no licence text; "
                "add licence_text to its override"
            )
    if problems:
        raise NoticesError("the notices cannot be written:\n  " + "\n  ".join(problems))


def render(packages: list[Package], project: str) -> str:
    rule = "=" * 78
    out = [
        f"THIRD-PARTY NOTICES for the {project} offline bundle",
        "",
        "The wheels/ directory of this bundle holds unmodified copies of the open-source",
        "packages listed below, as published on the Python Package Index (pypi.org),",
        "except where an entry says the wheel was built from the published source.",
        f"Each stays under its own licence; none of them is part of {project} itself,",
        "which is under the terms in LICENSE.",
        "",
        f"{len(packages)} packages.",
        "",
        "SUMMARY",
        "",
    ]
    width = max(len(f"{p.name} {p.version}") for p in packages) if packages else 0
    for package in packages:
        out.append(f"  {f'{package.name} {package.version}':<{width}}  {package.effective}")
    copyleft = [package for package in packages if package.copyleft]
    out += ["", "COPYLEFT AND RECIPROCAL LICENCES (GPL, LGPL, AGPL, MPL, EPL, CDDL, EUPL, Artistic)", ""]
    if not copyleft:
        out.append("  None.")
    for package in copyleft:
        out.append(f"  {package.name} {package.version}: {package.effective}")
        if package.elected:
            out.append(f"    offered as {package.licence}; distributed here under {package.elected}")
        out.append(f"    complete corresponding source: {package.source or package.sdist_page}")
        out.append(f"    source archive of this exact version: {package.sdist_page}")
    out.append("")
    for package in packages:
        out += [rule, f"{package.name} {package.version}", rule, f"Licence: {package.effective}"]
        if package.elected:
            out.append(f"Offered as: {package.licence} (we distribute under {package.elected})")
        if package.note:
            out.append(f"Note: {package.note}")
        if package.homepage:
            out.append(f"Project: {package.homepage}")
        out.append(f"Source: {package.source or package.sdist_page}")
        out.append(f"Source archive of this version: {package.sdist_page}")
        out.append("Files in wheels/: " + ", ".join(sorted(package.wheels)))
        if not package.texts:
            out.append("")
            out.append("The wheel carries no licence file; the licence named above is what its metadata declares.")
        for label, text in package.texts.items():
            out += ["", f"--- {label} ---", "", text.replace("\r\n", "\n").rstrip("\n")]
        out.append("")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wheels", required=True, type=Path, help="the wheelhouse directory")
    parser.add_argument("--own", action="append", default=[], metavar="FILE",
                        help="file name of a wheel of our own, left out of the notices (repeatable)")
    parser.add_argument("--project", required=True, help="the product's name, for the heading")
    parser.add_argument("--overrides", type=Path, help="tools/licence-overrides.toml")
    parser.add_argument("--out", required=True, type=Path, help="notices file to write")
    args = parser.parse_args(argv)
    try:
        packages = collect(args.wheels, set(args.own))
        if args.overrides is not None and args.overrides.exists():
            with args.overrides.open("rb") as handle:
                apply_overrides(packages, tomllib.load(handle), args.overrides.resolve().parent.parent)
        check(packages)
    except NoticesError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    args.out.write_text(render(packages, args.project), encoding="utf-8")
    for package in packages:
        flag = "  <-- copyleft" if package.copyleft else ""
        print(f"    {package.name} {package.version}: {package.effective}{flag}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
