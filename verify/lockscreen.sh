#!/usr/bin/env bash
# Checks the lock screen extension: tests, all short sequences of events, the proof of P12 and P18, and mutants. Safe
# anywhere. Needs Node 20.19, python3-z3, and the network the first time. Takes about 8 minutes with four processors.
#   verify/lockscreen.sh              # everything
#   verify/lockscreen.sh PART...      # only some of: explore mutants
set -euo pipefail
cd "$(dirname "$0")/.."
MODEL=tests/lockscreen-model
OUT=target/lockscreen
PASSED=
trap '[[ -n "$PASSED" ]] && echo "lock screen: all checks passed" || echo "lock screen: FAILED"' EXIT

parts() { printf "%s\n" "${@:2}" | xargs -P "$1" -I {} node "$MODEL/check.js" {}; }

explore() {
  rm -rf "$OUT"; mkdir -p "$OUT"
  echo "== tests"
  node --test --test-reporter=dot "$MODEL/lockscreen.test.js"
  echo "== all short sequences"
  # The longest first, so that no processor waits for it at the end.
  parts "$(nproc)" asked prompt shield wrong-pins unheard-pins pin-last answers no-face-service plain lifecycle
  echo "== long random ones"
  # These run for a fixed time, so with more at once each would get less far.
  parts 2 long-prompt long-shield
  echo "== proof"
  python3 verify/lockscreen.py "$OUT"/*.json
}

mutants() {
  echo "== mutants"
  node "$MODEL/mutants.js"
}

"$MODEL/fetch-gnome.sh"
[[ $# -gt 0 ]] || set -- explore mutants
for part in "$@"; do
  case "$part" in
    explore | mutants) "$part" ;;
    *) echo "unknown part: $part" >&2; exit 2 ;;
  esac
done
PASSED=yes
