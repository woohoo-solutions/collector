#!/usr/bin/env bash
# Sign an offline bundle with the owner's release key. Run by the owner, by hand,
# on the machine that holds the key; never in CI.
#
#     tools/sign_release.sh --key FINGERPRINT BUNDLE_DIR
#
#     --key FINGERPRINT     the full 40-character fingerprint of the signing key
#                           (spaces allowed). Required: nothing is signed with
#                           whatever key gpg happens to consider the default.
#     --allow-other-key     sign although FINGERPRINT is not the one SECURITY.md
#                           publishes. Customers verify against SECURITY.md, so
#                           use this only together with updating that file.
#
# BUNDLE_DIR is the directory tools/build_offline_bundle.sh wrote. The script
#
#   1. checks every file in it against SHA256SUMS, and that nothing is unlisted;
#   2. writes SHA256SUMS.asc, an armoured detached signature of SHA256SUMS;
#   3. repacks BUNDLE_DIR.tar.gz so that the archive holds the signature;
#   4. writes BUNDLE_DIR.tar.gz.asc and BUNDLE_DIR.tar.gz.sha256 beside it.
#
# It uses the key that is already in your gpg keyring (or on your smart card).
# It does not create, import, export or fetch keys, and it has no way to: if the
# secret key for FINGERPRINT is not available, it stops. No key material belongs
# in this repository. Generic: copied unchanged between repositories.
set -euo pipefail

. "$(dirname "$0")/bundle_common.sh"

key=""
allow_other=0
bundle=""
while [ $# -gt 0 ]; do
    case "$1" in
        --key) [ $# -ge 2 ] || die "--key needs a fingerprint"; key="$2"; shift 2 ;;
        --allow-other-key) allow_other=1; shift ;;
        -h|--help) sed -n '2,/^set -euo/{/^set -euo/d;s/^# \{0,1\}//;p}' "$0"; exit 0 ;;
        -*) die "unknown option $1 (see --help)" ;;
        *) [ -z "$bundle" ] || die "one bundle directory at a time"; bundle="$1"; shift ;;
    esac
done
[ -n "$bundle" ] || die "usage: tools/sign_release.sh --key FINGERPRINT BUNDLE_DIR"
[ -d "$bundle" ] || die "$bundle is not a directory (give the bundle directory, not the archive)"
[ -f "$bundle/SHA256SUMS" ] || die "$bundle has no SHA256SUMS; build it with tools/build_offline_bundle.sh"
bundle="$(cd "$bundle" && pwd)"
command -v gpg >/dev/null || die "gpg is not installed"

key="$(printf '%s' "$key" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
[[ "$key" =~ ^[0-9A-F]{40}$ ]] \
    || die "--key must be the full 40-character fingerprint of your release key (gpg --list-secret-keys)"

# The fingerprint customers are told to trust.
published="$(grep -oE '([0-9A-F]{4} ?){10}' "$BUNDLE_REPO/SECURITY.md" 2>/dev/null | head -1 | tr -d ' ' || true)"
if [ "$key" != "$published" ] && [ "$allow_other" -eq 0 ]; then
    die "the key ${key} is not the one SECURITY.md publishes (${published:-none found}). Customers would not be able to verify the bundle. Use the published key, or update SECURITY.md and pass --allow-other-key."
fi

# The secret key must already be here. Asking for the primary key's fingerprint
# also finds it when a signing subkey does the work.
gpg --batch --with-colons --list-secret-keys "$key" >/dev/null 2>&1 \
    || die "gpg has no secret key ${key} on this machine. This script never creates or imports one."

note "checking the bundle against its SHA256SUMS"
(cd "$bundle" && sha256sum --check --strict --quiet SHA256SUMS) || die "SHA256SUMS does not match; rebuild the bundle"
unlisted="$(cd "$bundle" && find . -type f ! -name SHA256SUMS ! -name SHA256SUMS.asc -printf '%P\n' \
    | LC_ALL=C sort | comm -23 - <(sed 's/^[0-9a-f]*  //' SHA256SUMS | LC_ALL=C sort))"
[ -z "$unlisted" ] || die "files in the bundle that SHA256SUMS does not list: $unlisted"

note "signing SHA256SUMS with ${key}"
rm -f "$bundle/SHA256SUMS.asc"
gpg --local-user "$key" --armor --detach-sign --output "$bundle/SHA256SUMS.asc" "$bundle/SHA256SUMS"
chmod 644 "$bundle/SHA256SUMS.asc"
gpg --verify "$bundle/SHA256SUMS.asc" "$bundle/SHA256SUMS" 2>/dev/null \
    || die "the signature just written does not verify"

note "repacking the archive with the signature inside"
SOURCE_DATE_EPOCH="$(stat -c %Y "$bundle/SHA256SUMS")" pack_bundle "$bundle"
rm -f "$bundle.tar.gz.asc"
gpg --local-user "$key" --armor --detach-sign --output "$bundle.tar.gz.asc" "$bundle.tar.gz"
(cd "$(dirname "$bundle")" && sha256sum "$(basename "$bundle").tar.gz" > "$(basename "$bundle").tar.gz.sha256")

echo "signed with: $(gpg --batch --with-colons --fingerprint "$key" | awk -F: '$1 == "fpr" {print $10; exit}')"
echo "send the customer:"
echo "  $bundle.tar.gz"
echo "  $bundle.tar.gz.asc"
echo "  $bundle.tar.gz.sha256"
if [ "$key" = "$published" ]; then
    echo "and, by a separate channel, the fingerprint above (it is also in SECURITY.md)."
else
    echo "and, by a separate channel, the fingerprint above. SECURITY.md publishes ${published:-none}:"
    echo "a customer who follows INSTALL-OFFLINE.md will refuse this bundle until that file names this key."
fi
