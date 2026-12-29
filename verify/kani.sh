#!/usr/bin/env bash
# Reruns everything about the Rust code: proofs, the broken versions that they must refuse, Miri and the software TPM.
# Fails on any problem. `verify/mutants.sh` takes longer and is separate.
set -euo pipefail
cd "$(dirname "$0")/.."
export CARGO_TERM_COLOR=never TMPDIR="$PWD/target/tmp"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
mkdir -p "$TMPDIR"

prove() {
  local crate="$1" log="target/kani-$1.log" proofs wanted covers
  proofs="$(grep -rh "^#\\[kani::proof\\]" "crates/$crate/src" | wc -l)"
  echo "== $crate: $proofs proofs"
  if ! cargo kani -Z stubbing -p "$crate" >"$log" 2>&1; then
    grep -E "^Checking harness|^Failed Checks|^VERIFICATION|^error|^SUMMARY| \\*\\* " "$log" || tail -20 "$log"
    echo "FAIL: see $log"
    exit 1
  fi
  grep -E "^Checking harness|cover properties|^VERIFICATION" "$log"
  # Kani calls it a success if a proof is gone, or if a case that has to be possible is not.
  [[ "$(grep -c "^VERIFICATION:- SUCCESSFUL" "$log")" == "$proofs" ]] || { echo "FAIL: not all proofs ran"; exit 1; }
  covers="$(grep -c "cover properties satisfied" "$log")"
  wanted="$(grep -cE " ([0-9]+) of \\1 cover properties satisfied" "$log")"
  [[ "$covers" == "$proofs" && "$wanted" == "$proofs" ]] || { echo "FAIL: an interesting case is impossible"; exit 1; }
}

for crate in tess-proto pam-tess tessd tess-face; do prove "$crate"; done
python3 verify/kani-mutants.py
verify/miri.sh
verify/tpm.sh
# The tests make sockets, whose paths have to be short.
env -u TMPDIR cargo test --workspace --quiet
echo "all of it holds"
