# Shared by lock_bundle.sh, build_offline_bundle.sh and test_offline_install.sh.
# Sourced, not run. Generic: nothing in this file names a product; what differs
# between repositories is in tools/bundle.conf.

BUNDLE_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUNDLE_TOOLS_DIR="$BUNDLE_REPO/tools"

# The platform every bundle is built for. Wheels tagged for a newer glibc are refused.
BUNDLE_PLATFORM_LABEL="linux-x86_64"
BUNDLE_UV_PLATFORM="x86_64-manylinux_2_28"

die() {
    echo "error: $*" >&2
    exit 1
}

note() {
    echo "==> $*" >&2
}

# Defaults; tools/bundle.conf overrides them.
BUNDLE_PYTHONS=(3.11 3.12)
BUNDLE_EXTRAS=""
BUNDLE_SMOKE=()
BUNDLE_DOCS=(LICENSE SECURITY.md CHANGELOG.md docs/INSTALL-OFFLINE.md docs/SECURITY-POSTURE.md)
BUNDLE_LOCAL_WHEELS=()
BUNDLE_LOCK_EXTRA_ARGS=()
BUNDLE_AUDIT_IGNORE=()

load_bundle_conf() {
    [ -f "$BUNDLE_TOOLS_DIR/bundle.conf" ] || die "tools/bundle.conf is missing"
    # shellcheck source=/dev/null
    . "$BUNDLE_TOOLS_DIR/bundle.conf"
    [ ${#BUNDLE_SMOKE[@]} -gt 0 ] || die "tools/bundle.conf sets no BUNDLE_SMOKE command"
}

# The distribution name from pyproject.toml, normalised as wheel file names spell it.
project_name() {
    "$1" - "$BUNDLE_REPO/pyproject.toml" <<'PY'
import re, sys, tomllib
with open(sys.argv[1], "rb") as handle:
    print(re.sub(r"[-_.]+", "_", tomllib.load(handle)["project"]["name"]).lower())
PY
}

# A throwaway venv holding the pinned build-host tools (tools/bundle-tools.txt).
# Usage: make_tools_venv DIR   -> DIR/bin/{python,pip,uv,cyclonedx-py,pip-audit}
make_tools_venv() {
    local dir="$1" python="${BUNDLE_TOOLS_PYTHON:-python3}"
    "$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' \
        || die "$python is older than 3.11; set BUNDLE_TOOLS_PYTHON"
    "$python" -m venv "$dir"
    "$dir/bin/python" -m pip install --quiet --disable-pip-version-check \
        --require-hashes --only-binary=:all: -r "$BUNDLE_TOOLS_DIR/bundle-tools.txt"
}

# Run a command that must not reach the network: pip is told to use no index and no
# cache (a cached download would hide a missing wheel), and
# every proxy variable points at a closed port so that an accidental request fails
# instead of quietly succeeding.
offline() {
    env PIP_NO_INDEX=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_CONFIG_FILE=/dev/null \
        http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 \
        HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 \
        no_proxy= NO_PROXY= "$@"
}

# Install a bundle into a fresh venv and run the smoke commands, as INSTALL-OFFLINE.md
# tells a customer to. Usage: offline_install BUNDLE_DIR PYTHON_VERSION VENV_DIR
offline_install() {
    local bundle="$1" version="$2" venv="$3" command
    command -v "python${version}" >/dev/null || die "python${version} is not on PATH"
    "python${version}" -m venv "$venv"
    # The venv's own pip, as shipped with that Python: an offline host cannot upgrade it.
    offline "$venv/bin/python" -m pip install --quiet --no-index --find-links "$bundle/wheels" \
        --require-hashes --only-binary=:all: -r "$bundle/requirements-py${version}.txt"
    offline "$venv/bin/python" -m pip check
    for command in "${BUNDLE_SMOKE[@]}"; do
        note "python${version}: $command"
        # shellcheck disable=SC2086
        (cd "$venv" && offline env PATH="$venv/bin:$PATH" $command)
    done
}

# The wheelhouse must hold exactly what the requirements files install: a wheel that
# no requirements-py*.txt names by its SHA-256 would be shipped without being in any
# SBOM, and a hash without its wheel could not be installed.
# Each side is compared as a set of whole hashes. An empty side is an empty set and
# not a pattern that matches everything: a wheelhouse with no wheel in it, or
# requirements files that pin no hash, are refused like any other difference.
# Usage: check_wheelhouse_exact BUNDLE_DIR
check_wheelhouse_exact() {
    local bundle="$1" pinned shipped extra absent
    [ -d "$bundle/wheels" ] || die "$bundle has no wheels/ directory"
    pinned="$(cat "$bundle"/requirements-py*.txt | { grep -oE 'sha256:[0-9a-f]{64}' || true; } \
        | cut -d: -f2 | LC_ALL=C sort -u)"
    [ -n "$pinned" ] || die "the requirements files of $bundle pin no hash"
    shipped="$(cd "$bundle/wheels" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' -r sha256sum)"
    extra="$(awk 'NR == FNR { pinned[$1]; next }
                  NF && !($1 in pinned) { sub(/^[0-9a-f]+  /, ""); print }' \
        <(echo "$pinned") <(echo "$shipped"))"
    [ -z "$extra" ] || die "files in wheels/ that no requirements file installs: $(echo $extra)"
    absent="$(LC_ALL=C comm -23 <(echo "$pinned") <(echo "$shipped" | cut -d' ' -f1 | LC_ALL=C sort -u))"
    [ -z "$absent" ] || die "hashes in the requirements files with no wheel in wheels/: $(echo $absent)"
}

# Pack BUNDLE_DIR as BUNDLE_DIR.tar.gz, with nothing in the archive that depends on
# who built it or when (names sorted, owner 0, times from SOURCE_DATE_EPOCH).
pack_bundle() {
    local bundle="$1" epoch="${SOURCE_DATE_EPOCH:-}"
    [ -n "$epoch" ] || epoch="$(stat -c %Y "$bundle/SHA256SUMS")"
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${epoch}" \
        -C "$(dirname "$bundle")" -cf - "$(basename "$bundle")" | gzip -n -9 > "$bundle.tar.gz"
}
