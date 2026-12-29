#!/usr/bin/env bash
# P9 with a PIN that is checked and one that is set, and P31, against a software TPM that allows three failures. Never touches the TPM of the computer.
set -euo pipefail
cd "$(dirname "$0")/.."
dir="${TESS_SWTPM_DIR:-$PWD/target/swtpm}"
port="${TESS_SWTPM_PORT:-23210}"
export TMPDIR="$PWD/target/tmp"
mkdir -p "$dir" "$TMPDIR"

if ! command -v swtpm >/dev/null && [[ ! -x "$dir/root/usr/bin/swtpm" ]]; then
  (cd "$dir" && apt-get download swtpm swtpm-libs libtpms0 && for d in *.deb; do dpkg -x "$d" root; done)
fi
lib="$dir/root/usr/lib/x86_64-linux-gnu"
daemon=
trap '[[ -z "$daemon" ]] || kill "$daemon" 2>/dev/null; rm -rf "$dir"/state-*' EXIT

# Each test gets a software TPM that nobody used before.
with_tpm() {
  local package="$1" target="$2" test="$3" state
  state="$(mktemp -d "$dir/state-XXXXXX")"
  PATH="$PATH:$dir/root/usr/bin" LD_LIBRARY_PATH="$lib:$lib/swtpm" swtpm socket --tpm2 --tpmstate "dir=$state" \
    --server "type=tcp,port=$port" --ctrl "type=tcp,port=$((port + 1))" --flags not-need-init,startup-clear &
  daemon=$!
  sleep 1
  TESS_TCTI="swtpm:port=$port" cargo test -p "$package" $target "$test" -- --ignored 2>&1 | tee "$dir/log"
  grep -q "1 passed" "$dir/log"
  kill "$daemon" 2>/dev/null || true
  wait "$daemon" 2>/dev/null || true
  daemon=
}
with_tpm tess-tpm --lib another_boot_state
with_tpm tessd "--bin tessd" last_try_stays
