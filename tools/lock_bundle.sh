#!/usr/bin/env bash
# Write the hash-pinned locks the offline bundle is built from.
#
#     tools/lock_bundle.sh                 # constraints/bundle-py<X.Y>.txt for every BUNDLE_PYTHONS
#     tools/lock_bundle.sh 3.12            # one version
#     tools/lock_bundle.sh --upgrade       # re-resolve instead of keeping the versions already locked
#     tools/lock_bundle.sh --tools         # tools/bundle-tools.txt from tools/bundle-tools.in
#
# A lock holds the runtime dependencies of this project (pyproject.toml, plus the
# extras named in tools/bundle.conf) and nothing else: no test, lint or build tools.
# It is resolved for the customer's platform, not this host: CPython X.Y on Linux
# x86_64 with glibc 2.28. Every line carries the SHA-256 of every file PyPI publishes
# for that version, so a download is checked whichever file is chosen.
#
# Where constraints/py<X.Y>.txt exists (the versions the test suite runs on), the
# lock is held to the same versions, so what is tested is what is shipped.
#
# Needs network access to PyPI. Commit the result once tools/build_offline_bundle.sh
# passes on it. Generic: copied unchanged between repositories.
set -euo pipefail

. "$(dirname "$0")/bundle_common.sh"
cd "$BUNDLE_REPO"
load_bundle_conf

tools_only=0
upgrade=()
versions=()
for arg in "$@"; do
    case "$arg" in
        --tools) tools_only=1 ;;
        --upgrade) upgrade=(--upgrade) ;;
        -h|--help) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;;
        -*) die "unknown option $arg" ;;
        *) versions+=("$arg") ;;
    esac
done
[ ${#versions[@]} -gt 0 ] || versions=("${BUNDLE_PYTHONS[@]}")

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
note "installing the pinned build tools"
make_tools_venv "$work/tools"
uv="$work/tools/bin/uv"

if [ "$tools_only" -eq 1 ]; then
    out="tools/bundle-tools.txt"
    "$uv" pip compile tools/bundle-tools.in --universal --python-version 3.11 \
        --generate-hashes --no-header --quiet "${upgrade[@]}" -o "$out"
    echo "wrote $out ($(grep -c '==' "$out") packages)"
    exit 0
fi

name="$(project_name "$work/tools/bin/python")"
mkdir -p constraints
for version in "${versions[@]}"; do
    out="constraints/bundle-py${version}.txt"
    args=(pyproject.toml --python-version "$version" --python-platform "$BUNDLE_UV_PLATFORM"
          --generate-hashes --no-header --quiet "${upgrade[@]}")
    if [ -n "$BUNDLE_EXTRAS" ]; then
        IFS=, read -ra extras <<< "$BUNDLE_EXTRAS"
        for extra in "${extras[@]}"; do args+=(--extra "$extra"); done
    fi
    [ -f "constraints/py${version}.txt" ] && args+=(-c "constraints/py${version}.txt")
    args+=("${BUNDLE_LOCK_EXTRA_ARGS[@]}")
    # An existing lock is read as the preferred versions, then replaced.
    [ -f "$out" ] && grep -v '^#' "$out" > "$work/previous.txt" || : > "$work/previous.txt"
    cp "$work/previous.txt" "$work/lock.txt"
    "$uv" pip compile "${args[@]}" -o "$work/lock.txt"
    {
        echo "# Runtime dependencies of ${name} for the offline bundle: CPython ${version}, Linux x86_64,"
        echo "# glibc 2.28 or newer. Exact versions with the SHA-256 of every published file."
        echo "# Written by tools/lock_bundle.sh ${version}; do not edit by hand."
        cat "$work/lock.txt"
    } > "$out"
    echo "wrote $out ($(grep -c '==' "$out") packages)"
done
