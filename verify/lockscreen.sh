#!/usr/bin/env bash
# Checks the lock screen extension: tests, all short sequences of events, the proof of P12 and P18, and mutants. Safe
# anywhere. Needs Node 20.19, python3-z3, and the network the first time. Takes about 15 minutes with two processes.
#   verify/lockscreen.sh
set -euo pipefail
cd "$(dirname "$0")/.."
MODEL=tests/lockscreen-model
OUT=target/lockscreen
rm -rf "$OUT"; mkdir -p "$OUT"
PASSED=
trap '[[ -n "$PASSED" ]] && echo "lock screen: all checks passed" || echo "lock screen: FAILED"' EXIT

"$MODEL/fetch-gnome.sh"
echo "== tests"
node --test --test-reporter=dot "$MODEL/lockscreen.test.js"
echo "== all short sequences, and long random ones"
printf "%s\n" prompt pin-last shield asked answers wrong-pins unheard-pins no-face-service lifecycle plain long-prompt long-shield |
  xargs -P 2 -I {} node "$MODEL/check.js" {}
echo "== proof"
python3 verify/lockscreen.py "$OUT"/*.json
echo "== mutants"
node "$MODEL/mutants.js"
PASSED=yes
