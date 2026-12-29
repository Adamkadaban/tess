#!/usr/bin/env bash
# Run only on the trusted signing machine. Never imports, exports or generates a signing key.
set -euo pipefail
[[ $# == 3 ]] || { echo "Usage: $0 EVIDENCE_DIRECTORY EXPECTED_COMMIT SIGNING_FINGERPRINT" >&2; exit 2; }
checker=$(realpath "$(dirname "$0")/../verify/receipt.py")
cd "$1"
commit=$2
key=$3
[[ "$commit" =~ ^[0-9a-f]{40}$ && "$key" =~ ^([0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})$ ]]
shopt -s nullglob
packages=(tess_*.deb)
[[ "${#packages[@]}" == 1 ]] || { echo "Expected one candidate package." >&2; exit 1; }
python3 "$checker" --private . "${packages[0]}" "$commit"
gpg --batch --armor --detach-sign --local-user "$key" --output SHA256SUMS.asc SHA256SUMS
tar -czf "${packages[0]%.deb}.evidence.tar.gz" SHA256SUMS SHA256SUMS.asc release.txt checksums \
    tools.log configurations.log fixtures.log materials.cdx.json advisories.json
