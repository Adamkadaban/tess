#!/usr/bin/env bash
# P14: runs the unsafe code in Miri, with a libpam, libcrypt and camera driver written in Rust.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TERM_COLOR=never

miri() { cargo +nightly-2026-12-28 miri test -q "$@"; }

miri -p pam-tess --lib ffi::
miri -p tessd --bin tessd shadow::
# These open /dev/null in place of a camera.
MIRIFLAGS=-Zmiri-disable-isolation miri -p tess-face --lib v4l2

# Each of these breaks a promise of the C side, and Miri has to notice. Otherwise the runs above show nothing.
notices() {
  local out
  if out="$(miri "$@" broken_promise -- --ignored 2>&1)" || ! grep -q "Undefined Behavior" <<<"$out"; then
    echo "$out"
    echo "FAIL: Miri does not notice the broken promise in: $*"
    exit 1
  fi
}
notices -p pam-tess --lib
notices -p tessd --bin tessd
notices -p tess-face --lib
echo "Miri: no undefined behavior, and the three broken promises are noticed"
