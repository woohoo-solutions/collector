#!/usr/bin/env bash
# Build the offline bundle a customer installs from on a host with no network.
#
#     tools/build_offline_bundle.sh [--out DIR] [--python X.Y]... [--no-audit]
#
#     --out DIR      where to put the bundle (default: dist/offline)
#     --python X.Y   build for this Python only (repeatable; default: BUNDLE_PYTHONS
#                    in tools/bundle.conf, normally 3.11 and 3.12)
#     --no-audit     skip pip-audit (for a build host that cannot reach pypi.org's
#                    advisory service); the bundle then carries no audit result
#
# Result, for project NAME at version VERSION:
#
#     DIR/NAME-VERSION-offline-linux-x86_64/
#         wheels/                    NAME's wheel and every dependency, for all Pythons built
#         requirements-pyX.Y.txt     what to install on Python X.Y, pinned to the hashes in wheels/
#         sbom-pyX.Y.cdx.json        CycloneDX 1.6 SBOM of what that installs, with wheel hashes
#         pip-audit-pyX.Y.json       known-vulnerability check of the locked dependencies
#         THIRD-PARTY-NOTICES.txt    licence, source location and licence text per dependency
#         BUILD-INFO.txt             commit, build tools, Python versions
#         LICENSE, SECURITY.md, CHANGELOG.md, INSTALL-OFFLINE.md, SECURITY-POSTURE.md
#         SHA256SUMS                 over every file above
#     DIR/NAME-VERSION-offline-linux-x86_64.tar.gz
#
# The bundle is not signed here: tools/sign_release.sh does that, with the
# owner's key, and repacks the archive with the signature inside.
#
# Needs: bash, python3 (3.11+) and pythonX.Y with venv for every version built,
# tar, sha256sum, git, and network access to PyPI. Each wheelhouse is proved by
# installing it into a fresh venv with the index switched off before anything is
# written about it. Generic: copied unchanged between repositories; what differs
# is in tools/bundle.conf and tools/licence-overrides.toml.
set -euo pipefail

. "$(dirname "$0")/bundle_common.sh"
cd "$BUNDLE_REPO"
load_bundle_conf

out="dist/offline"
audit=1
versions=()
while [ $# -gt 0 ]; do
    case "$1" in
        --out) [ $# -ge 2 ] || die "--out needs a directory"; out="$2"; shift 2 ;;
        --python) [ $# -ge 2 ] || die "--python needs a version"; versions+=("$2"); shift 2 ;;
        --no-audit) audit=0; shift ;;
        -h|--help) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;;
        *) die "unknown argument $1 (see --help)" ;;
    esac
done
[ ${#versions[@]} -gt 0 ] || versions=("${BUNDLE_PYTHONS[@]}")
for version in "${versions[@]}"; do
    command -v "python${version}" >/dev/null || die "python${version} is not on PATH"
    [ -f "constraints/bundle-py${version}.txt" ] \
        || die "constraints/bundle-py${version}.txt is missing; run tools/lock_bundle.sh ${version}"
done
for doc in "${BUNDLE_DOCS[@]}"; do
    [ -f "$doc" ] || die "$doc (listed in BUNDLE_DOCS) does not exist"
done

# One timestamp for everything that records a time, so that two builds of one
# commit differ only where PyPI's files or the tools did.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || date +%s)"
fi
export SOURCE_DATE_EPOCH

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

note "installing the pinned build tools"
make_tools_venv "$work/tools"
tools="$work/tools/bin"
name="$(project_name "$tools/python")"

note "building the ${name} wheel"
"$tools/python" -m build --wheel --outdir "$work/dist" . >"$work/build.log" 2>&1 \
    || { cat "$work/build.log" >&2; die "the wheel build failed"; }
wheel="$(ls "$work/dist"/*.whl)"
version_built="$(basename "$wheel" | cut -d- -f2)"

bundle_name="${name}-${version_built}-offline-${BUNDLE_PLATFORM_LABEL}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
bundle="$out/$bundle_name"
rm -rf "$bundle" "$bundle.tar.gz" "$bundle.tar.gz.asc" "$bundle.tar.gz.sha256"
mkdir -p "$bundle/wheels"

own_args=(--own "$(basename "$wheel")")
local_args=()
for local_wheel in "${BUNDLE_LOCAL_WHEELS[@]}"; do
    [ -f "$local_wheel" ] || die "$local_wheel (listed in BUNDLE_LOCAL_WHEELS) does not exist"
    local_args+=(--local-wheel "$local_wheel")
    own_args+=(--own "$(basename "$local_wheel")")
done

for version in "${versions[@]}"; do
    lock="constraints/bundle-py${version}.txt"
    note "python${version}: collecting wheels for glibc 2.28 x86_64 from ${lock}"
    "$tools/python" tools/bundle_wheelhouse.py --lock "$lock" --python "$version" \
        --wheels "$bundle/wheels" --project-wheel "$wheel" --extras "$BUNDLE_EXTRAS" \
        "${local_args[@]}" --interpreter "$(command -v "python${version}")" \
        --state "$work/sdist-built.txt" --out "$bundle/requirements-py${version}.txt"

    note "python${version}: installing from the wheelhouse alone into a fresh venv"
    offline_install "$bundle" "$version" "$work/venv-${version}"

    note "python${version}: SBOM"
    "$tools/python" tools/bundle_sbom.py --venv "$work/venv-${version}" --pyproject pyproject.toml \
        --requirements "$bundle/requirements-py${version}.txt" --out "$bundle/sbom-py${version}.cdx.json"

    if [ "$audit" -eq 1 ]; then
        note "python${version}: pip-audit of ${lock}"
        ignore=()
        for id in "${BUNDLE_AUDIT_IGNORE[@]}"; do ignore+=(--ignore-vuln "$id"); done
        "$tools/pip-audit" --requirement "$lock" --require-hashes --disable-pip --strict \
            --progress-spinner off --format json --output "$bundle/pip-audit-py${version}.json" \
            "${ignore[@]}" \
            || { "$tools/python" -m json.tool "$bundle/pip-audit-py${version}.json" >&2 || true
                 die "pip-audit found a vulnerability that tools/bundle.conf does not list as accepted"; }
    fi
done

check_wheelhouse_exact "$bundle"

note "third-party notices"
"$tools/python" tools/third_party_notices.py --wheels "$bundle/wheels" "${own_args[@]}" \
    --project "$name" --overrides tools/licence-overrides.toml --out "$bundle/THIRD-PARTY-NOTICES.txt"

for doc in "${BUNDLE_DOCS[@]}"; do
    cp "$doc" "$bundle/$(basename "$doc")"
done

{
    echo "project:        ${name} ${version_built}"
    echo "platform:       Linux x86_64, glibc 2.28 or newer"
    echo "pythons:        ${versions[*]}"
    echo "commit:         $(git rev-parse HEAD 2>/dev/null || echo unknown)$(git diff --quiet HEAD 2>/dev/null || echo ' (with uncommitted changes)')"
    # Wheels of our own that came from another repository, each with the line its
    # builder left beside it (<wheel>.source: which repository and commit), if any.
    for local_wheel in "${BUNDLE_LOCAL_WHEELS[@]}"; do
        echo "own wheel:      $(basename "$local_wheel")$([ ! -f "$local_wheel.source" ] || echo " ($(cat "$local_wheel.source"))")"
    done
    echo "source date:    $(date -u -d "@${SOURCE_DATE_EPOCH}" +%Y-%m-%dT%H:%M:%SZ)"
    echo "accepted advisories: ${BUNDLE_AUDIT_IGNORE[*]:-none}"
    [ "$audit" -eq 1 ] || echo "pip-audit:      NOT RUN (--no-audit)"
    echo "build tools:    $("$tools/python" - <<'PY'
from importlib.metadata import version
print(", ".join(f"{name} {version(name)}" for name in ("pip", "build", "cyclonedx-bom", "pip-audit", "uv", "packaging")))
PY
)"
} > "$bundle/BUILD-INFO.txt"

# Owner-independent modes, then the checksums, then the archive.
find "$bundle" -type d -exec chmod 755 {} +
find "$bundle" -type f -exec chmod 644 {} +
(cd "$bundle" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.asc -printf '%P\n' \
    | LC_ALL=C sort | xargs -d '\n' sha256sum > SHA256SUMS)
pack_bundle "$bundle"

note "done"
echo "bundle:  $bundle"
echo "archive: $bundle.tar.gz ($(du -h "$bundle.tar.gz" | cut -f1), $(find "$bundle/wheels" -name '*.whl' | wc -l) wheels)"
echo "next:    tools/sign_release.sh --key <fingerprint> $bundle"
