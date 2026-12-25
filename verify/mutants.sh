#!/usr/bin/env bash
# cargo-mutants on the code that the proofs and tests here are about. Prints what no test notices, which `KANI.md`
# explains. Takes the names of crates, or none for all.
set -uo pipefail
cd "$(dirname "$0")/.."
export TMPDIR="$PWD/target/tmp"
out=target/mutants
mkdir -p "$TMPDIR" "$out"
status=0
only="$*"

mutate() {
  [[ -z "$only" || " $only " == *" $1 "* ]] || return 0
  cargo mutants --no-shuffle -j 2 -e "**/proofs.rs" -e "**/fake*.rs" -e "**/any_driver.rs" \
    -o "$out/$1" -p "$1" "${@:2}" || status=1
}
mutate tess-proto
mutate pam-tess
mutate tess-face -f "crates/tess-face/src/v4l2*.rs"
mutate tessd -f "crates/tessd/src/{ticket,shadow,engine}.rs" \
  --re "ticket.rs|shadow.rs|valid_pin|obvious_pin|check_new_pin|pin_attempt_allowed|key_from_pin"
exit $status
