#!/usr/bin/env bash
# Prove that an offline bundle installs with no network, the way docs/INSTALL-OFFLINE.md
# tells a customer to do it.
#
#     tools/test_offline_install.sh BUNDLE [X.Y]...
#
# BUNDLE is the bundle directory or its .tar.gz. For each Python version (default:
# every requirements-pyX.Y.txt in the bundle) it
#
#   1. checks every file against SHA256SUMS (and fails on a file SHA256SUMS does not list),
#      and that wheels/ holds exactly the files the requirements files pin;
#   2. creates a fresh venv with pythonX.Y and installs with that venv's own pip,
#      --no-index --find-links wheels --require-hashes, with every proxy variable
#      pointed at a closed port so that any attempt to reach the network fails;
#   3. runs `pip check` and the BUNDLE_SMOKE commands from tools/bundle.conf.
#
# A signature (SHA256SUMS.asc) is verified when present and gpg knows the key; an
# unsigned bundle passes, with a line saying so: CI builds are not signed.
# Generic: copied unchanged between repositories.
set -euo pipefail

. "$(dirname "$0")/bundle_common.sh"
load_bundle_conf

[ $# -ge 1 ] || die "usage: tools/test_offline_install.sh BUNDLE [X.Y]..."
case "$1" in -h|--help) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;; esac
source_path="$1"; shift
versions=("$@")

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

if [ -d "$source_path" ]; then
    bundle="$(cd "$source_path" && pwd)"
else
    [ -f "$source_path" ] || die "$source_path is neither a directory nor an archive"
    mkdir "$work/unpacked"
    tar -xzf "$source_path" -C "$work/unpacked"
    bundle="$(find "$work/unpacked" -mindepth 1 -maxdepth 1 -type d)"
    [ "$(echo "$bundle" | wc -l)" -eq 1 ] || die "$source_path does not hold exactly one directory"
fi

note "checksums"
(cd "$bundle" && sha256sum --check --strict --quiet SHA256SUMS) || die "SHA256SUMS does not match"
unlisted="$(cd "$bundle" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.asc -printf '%P\n' \
    | LC_ALL=C sort | comm -23 - <(sed 's/^[0-9a-f]*  //' SHA256SUMS | LC_ALL=C sort))"
[ -z "$unlisted" ] || die "files in the bundle that SHA256SUMS does not list: $unlisted"
check_wheelhouse_exact "$bundle"

if [ -f "$bundle/SHA256SUMS.asc" ] && command -v gpg >/dev/null; then
    if gpg --verify "$bundle/SHA256SUMS.asc" "$bundle/SHA256SUMS" 2>"$work/gpg.log"; then
        note "signature: $(grep -m1 'Good signature' "$work/gpg.log" || echo good)"
    else
        cat "$work/gpg.log" >&2
        die "SHA256SUMS.asc does not verify (is the release key imported?)"
    fi
else
    note "signature: none to check (unsigned bundle, or no gpg here)"
fi

if [ ${#versions[@]} -eq 0 ]; then
    for file in "$bundle"/requirements-py*.txt; do
        version="${file##*/requirements-py}"
        versions+=("${version%.txt}")
    done
fi
for version in "${versions[@]}"; do
    [ -f "$bundle/requirements-py${version}.txt" ] || die "the bundle has no requirements-py${version}.txt"
    note "python${version}: offline install into a fresh venv"
    offline_install "$bundle" "$version" "$work/venv-${version}"
done
note "offline install test passed for Python ${versions[*]}"
