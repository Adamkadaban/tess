#!/usr/bin/env bash
# Build the Debian packages into dist/. Needs the build dependencies in debian/control and a Rust toolchain.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo >/dev/null || PATH="$HOME/.cargo/bin:$PATH"
for m in yunet edgeface_s sface frir flir; do
  [[ -f "models/$m.onnx" ]] || { ./tools/fetch-models.sh models; break; }
done
version="$(dpkg-parsechangelog -S Version)"
grep -qxF "version = \"$version\"" Cargo.toml || { echo "debian/changelog and Cargo.toml disagree on the version" >&2; exit 1; }
# dpkg-buildpackage writes next to the source tree, so give it a copy with room around it.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tess" dist target
tar --exclude=./target --exclude=./dist --exclude=./.git --exclude=./mock-data --exclude=./camera-tests -cf - . |
  tar -xf - -C "$work/tess"
ln -s "$PWD/target" "$work/tess/target"
(cd "$work/tess" && dpkg-buildpackage -b -us -uc)
rm -f dist/*.deb
find "$work" -maxdepth 1 -name '*.deb' ! -name '*-dbgsym_*' -exec mv -t dist {} +
ls -lh dist
