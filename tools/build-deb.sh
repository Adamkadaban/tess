#!/usr/bin/env bash
# Build the Debian package into dist/. Needs the build dependencies in debian/control and a Rust toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || PATH="$HOME/.cargo/bin:$PATH"
python3 verify/version.py
# dpkg-buildpackage writes next to the source tree, so give it a copy with room around it.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tess" dist target
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git ls-files -z --cached --others --exclude-standard |
    tar --null --files-from=- -cf - | tar -xf - -C "$work/tess"
else
  tar --exclude=target --exclude=.lake --exclude=./dist --exclude=./.git --exclude=./verify/tla/out \
    --exclude=./mock-data --exclude=./camera-tests --exclude=./models -cf - . | tar -xf - -C "$work/tess"
fi
ln -s "$PWD/target" "$work/tess/target"
(cd "$work/tess" && dpkg-buildpackage -b -us -uc)
rm -f dist/*.deb dist/SHA256SUMS
find "$work" -maxdepth 1 -name '*.deb' ! -name '*-dbgsym_*' -exec mv -t dist {} +
(cd dist && sha256sum -- *.deb > SHA256SUMS)
ls -lh dist
