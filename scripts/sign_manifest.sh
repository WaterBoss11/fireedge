#!/usr/bin/env bash
# [NEW DRAFT] Optional, secret-gated GPG detached signature for the release manifest. No key material in the repository.
#   GPG_PRIVATE_KEY   ASCII-armored secret key (from a GitHub secret)      GPG_PASSPHRASE   its passphrase
#   usage: sign_manifest.sh SHA256SUMS   ->   SHA256SUMS.asc and fireedge-release.pub next to it
# Either secret missing: prints an [UNSIGNED MANIFEST] notice and exits 0 (CI must not break without secrets).
# Both present: any failure exits non-zero, because a release meant to be signed must not quietly ship unsigned.
set -euo pipefail
manifest="${1:?usage: sign_manifest.sh SHA256SUMS}"
[ -f "$manifest" ] && [ ! -L "$manifest" ] || { echo "no such manifest: $manifest" >&2; exit 2; }
if [ -z "${GPG_PRIVATE_KEY:-}" ] || [ -z "${GPG_PASSPHRASE:-}" ]; then
  echo "::notice title=[UNSIGNED MANIFEST]::SHA256SUMS is NOT GPG-signed: GPG_PRIVATE_KEY / GPG_PASSPHRASE are not configured. Verify against the build attestation instead."
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] && printf '### [UNSIGNED MANIFEST]\nSHA256SUMS is not GPG-signed (no signing secrets).\n' >> "$GITHUB_STEP_SUMMARY"
  [ -n "${GITHUB_OUTPUT:-}" ] && echo "signed=false" >> "$GITHUB_OUTPUT"
  exit 0
fi
dir="$(dirname "$manifest")"
home="$(mktemp -d)"; chmod 700 "$home"
trap 'gpgconf --homedir "$home" --kill all >/dev/null 2>&1 || true; rm -rf "$home"' EXIT
export GNUPGHOME="$home"
printf '%s\n' "$GPG_PRIVATE_KEY" | gpg --batch --quiet --import
fpr="$(gpg --batch --with-colons --list-secret-keys | awk -F: '/^fpr:/ {print $10; exit}')"
[ -n "$fpr" ] || { echo "no secret key was imported" >&2; exit 1; }
rm -f "$manifest.asc"
printf '%s' "$GPG_PASSPHRASE" | gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 \
  --local-user "$fpr" --armor --detach-sign --output "$manifest.asc" "$manifest"
gpg --batch --armor --export "$fpr" > "$dir/fireedge-release.pub"
# Check with a different, empty keyring that holds only the exported public key.
verify="$(mktemp -d)"; chmod 700 "$verify"
trap 'gpgconf --homedir "$home" --kill all >/dev/null 2>&1 || true; gpgconf --homedir "$verify" --kill all >/dev/null 2>&1 || true; rm -rf "$home" "$verify"' EXIT
GNUPGHOME="$verify" gpg --batch --quiet --import "$dir/fireedge-release.pub"
GNUPGHOME="$verify" gpg --batch --verify "$manifest.asc" "$manifest"
echo "Signed $(basename "$manifest") with key fingerprint $fpr"
echo "Confirm this fingerprint through a second channel before trusting the signature."
[ -n "${GITHUB_STEP_SUMMARY:-}" ] && printf '### Manifest signed\nKey fingerprint: `%s`\n' "$fpr" >> "$GITHUB_STEP_SUMMARY"
[ -n "${GITHUB_OUTPUT:-}" ] && echo "signed=true" >> "$GITHUB_OUTPUT"
exit 0
