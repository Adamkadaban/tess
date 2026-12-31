#!/usr/bin/env bash
# Checks the model of tessd and its link to the code, and fails on any problem. See README.md.
#   ./run.sh                    everything, about an hour and a half
#   ./run.sh PART...            only some of: model claims mistakes proof code replay
#   ONLY="last try" ./run.sh mistakes code      only one line of mutants.txt
# WORKERS=1 makes the ways in which claims and mistakes fail the shortest ones.
# TLA holds tla2tools.jar, CommunityModules-deps.jar and apalache-*/ (default ~/tla). WORKERS is for TLC (default 3).
set -euo pipefail
cd "$(dirname "$0")"
TLA="${TLA:-$HOME/tla}"
WORKERS="${WORKERS:-3}"
OUT="${TESS_TLA_OUT:-$PWD/out}"
REPO="$(cd ../.. && pwd)"
export TMPDIR="$OUT/tmp" CARGO_INCREMENTAL=0
mkdir -p "$TMPDIR"

say() { printf '\n== %s\n' "$*"; }
fail() { echo "run.sh: $*" >&2; exit 1; }

# tlc LOG MODULE CONFIG [OPTION...]: the exit code is TLC's, 0 if nothing was found.
tlc() {
  local log="$OUT/$1.log" module="$2" config="$3" result=0 states="$OUT/states-$1-$$"
  shift 3
  java -Xmx8g -XX:ActiveProcessorCount="$WORKERS" -XX:+UseParallelGC -Djava.io.tmpdir="$TMPDIR" -cp "$TLA/tla2tools.jar:$TLA/CommunityModules-deps.jar" \
    tlc2.TLC -workers "$WORKERS" -metadir "$states" -noGenerateSpecTE -config "$config" "$@" "$module" \
    >"$log" 2>&1 || result=$?
  rm -rf "$states"
  return "$result"
}

# Nothing may be found, and TLC has to get to the end.
holds() {
  tlc "$@" || { tail -40 "$OUT/$1.log"; fail "$1: TLC found something, see $OUT/$1.log"; }
  grep -q "No error has been found" "$OUT/$1.log" || fail "$1: TLC did not finish"
  echo "$1: holds, $(grep "states generated" "$OUT/$1.log" | tail -1)"
}

# breaks LOG PROPERTY MODULE CONFIG: exactly this property has to fail, and not something else.
breaks() {
  local log="$1" property="$2"
  shift 2
  ! tlc "$log" "$@" || fail "$log: TLC should have refuted $property"
  grep -qE "(Invariant|Action property) $property[A-Za-z_]* is violated" "$OUT/$log.log" ||
    { tail -20 "$OUT/$log.log"; fail "$log: this is not the failure of $property"; }
  echo "$log: $property fails after $(($(grep -c '^State ' "$OUT/$log.log") - 1)) steps:" \
    "$(grep -oE 'op \|-> "[A-Za-z]+"' "$OUT/$log.log" | cut -d'"' -f2 | tail -n +2 | tr '\n' ' ')"
}

model() {
  say "every state of the model within the bounds"
  holds one-user Tess Tess.cfg
  # With more workers, TLC counts steps too high at times, and leaves out what is within the limit of Short.
  WORKERS=1 holds two-users Tess Pair.cfg
  holds boot-changes Tess Boot.cfg
  sed 's/Users = .*/Users = {"ann", "bob"}/; s/Askers = .*/Askers = {"root"}/; s/World = .*/World = {"boot"}/; $aCONSTRAINT Short' Boot.cfg >"$OUT/boot-two.cfg"
  WORKERS=1 holds boot-changes-for-two Tess "$OUT/boot-two.cfg"
  for tries in 5 6 7; do
    sed "s/MaxTries = .*/MaxTries = $tries/" Tries.cfg >"$OUT/tries.cfg"
    holds "shared-$tries-tries" Tries "$OUT/tries.cfg"
  done
  holds coverage Tess Cover.cfg -coverage 60
  # The last report has a line "<Action ...>: new:taken" for each action.
  local taken
  taken="$(tac "$OUT/coverage.log" | sed '/The coverage statistics/q' | grep -E '^<[A-Z].*>: [0-9]+:[0-9]+$')"
  [[ "$(wc -l <<<"$taken")" -ge 25 ]] || fail "cannot read the coverage"
  ! grep ':0$' <<<"$taken" || fail "these actions never happen"
  echo "coverage: $(wc -l <<<"$taken") actions, none is dead"
}

claims() {
  say "claims that must be refuted"
  local claim
  for claim in P5Literal $(sed -n 's/^\(No[A-Za-z]*\) ==.*/\1/p' Claims.tla); do
    { cat Small.cfg; echo "PROPERTY $claim"; } >"$OUT/claim.cfg"
    breaks "claim-$claim" "$claim" Claims "$OUT/claim.cfg"
  done
  { sed 's/World = .*/World = {"boot"}/' Small.cfg; echo "PROPERTY P31Never"; } >"$OUT/claim.cfg"
  breaks claim-P31Never P31Never Claims "$OUT/claim.cfg"
  # Where the words of P17 say more than what holds, see README.md.
  shared() { # INVARIANT TRIES WORLD [CONSTRAINT]
    sed "/^INVARIANT/d; /^PROPERTIES/d; s/MaxTries = .*/MaxTries = $2/; s/World = .*/World = {$3}/" Tries.cfg
    echo "INVARIANT $1"
    [[ -z "${4:-}" ]] || echo "CONSTRAINT $4"
  }
  shared P17Literal 5 '"tries", "others"' Early >"$OUT/claim.cfg"
  breaks claim-P17-others P17Literal Tries "$OUT/claim.cfg"
  shared P17Literal 5 '"tries"' >"$OUT/claim.cfg"
  breaks claim-P17-alone-before P17Literal Tries "$OUT/claim.cfg"
  shared P17Literal 5 '"tries", "restarts"' Early >"$OUT/claim.cfg"
  breaks claim-P17-restart P17Literal Tries "$OUT/claim.cfg"
  shared P17Usable 5 '"tries", "others"' >"$OUT/claim.cfg"
  breaks claim-P17-usable P17Usable Tries "$OUT/claim.cfg"
  shared P17Any 3 '"tries", "others", "restarts"' >"$OUT/claim.cfg"
  breaks claim-P17-3-tries P17Any Tries "$OUT/claim.cfg"
  shared P17Any 4 '"tries", "others", "restarts"' >"$OUT/claim.cfg"
  holds P17-4-tries Tries "$OUT/claim.cfg"
}

# Calls $1 with PROPERTY NAME MODULE WORLD for each line of mutants.txt.
each_mistake() {
  local property name module world
  while IFS='|' read -r -u 3 property name module world; do
    [[ "$name" == ${ONLY:-*} ]] || continue
    "$1" "$property" "$name" "$module" "$world"
  done 3< <(sed -E '/^#/d; s/ +old$//; s/ {2,}/|/g; s/^(P[^ |]+) /\1|/; s/\|\|/|/' mutants.txt)
}

in_model() {
  local property="$1" name="$2" module="$3" world="${4#.}"
  local config="Small.cfg" also="" jumps=1
  [[ "$world" == *slow* ]] && jumps="1, 2"
  [[ "$module" == Tries ]] && config="Tries.cfg"
  if [[ "$module" == Tess ]]; then
    also="PROPERTIES P1_Ticket P2_FirstPin P3_Change P4_OtherUsers P5_Locked P6_FaceNeedsTyping P7_TypingStopsFace
      P9_LastTpmTry P16_Camera P31_BootState
      INVARIANT P8_FiveTries"
  fi
  { sed "s/World = .*/World = {$world}/; s/Bugs = .*/Bugs = {\"$name\"}/; s/Jumps = .*/Jumps = {$jumps}/" "$config"; echo "$also"; } >"$OUT/mistake.cfg"
  breaks "mistake-${name// /-}" "${property}_" "$module" "$OUT/mistake.cfg"
}

mistakes() {
  say "every mistake breaks its property in the model"
  each_mistake in_model
}

proof() {
  say "an inductive invariant, for any number of steps and the real limits"
  local step init inv length outcome
  for step in "Init IndInv 0 NoError" "AnyInit NeverPaused 1 Error" "AnyInit Safe 1 NoError" "AnyInit IndInv 1 NoError"; do
    read -r init inv length outcome <<<"$step"
    "$TLA"/apalache-*/bin/apalache-mc check --cinit=Shipped --init="$init" --next=AnyNext \
      --inv="$inv" --length="$length" --out-dir="$OUT/apalache" Proof.tla >"$OUT/proof.log" 2>&1 || true
    grep -q "The outcome is: $outcome " "$OUT/proof.log" || { tail -20 "$OUT/proof.log"; fail "no proof: $step"; }
    echo "$init, $length step(s), $inv: $outcome, as it should be"
  done
}

follows() { TESS_TRACE_FILE="$1" WORKERS=1 tlc "$(basename "$1" .ndjson)" Trace Trace.cfg; }

replay_traces() {
  local dir="$1" lean="$REPO/verify/lean" seed trace converted rc
  [[ $(sha256sum "$dir"/trace-{1,2,3}.ndjson | cut -d' ' -f1 | sort -u | wc -l) -eq 3 ]] ||
    fail "three distinct Rust traces are required"
  (cd "$lean" && lake build --wfail tracecheck)
  for seed in 1 2 3; do
    trace="$dir/trace-$seed.ndjson"
    [[ -f "$trace" && $(wc -l <"$trace") -eq 40000 ]] || fail "missing or incomplete seed $seed"
    converted="$OUT/trace-$seed.jsonl"
    local maximum=3
    [[ $seed != 3 ]] || maximum=8
    python3 "$lean/from_engine.py" --expect-maximum "$maximum" <"$trace" >"$converted"
    "$lean/.lake/build/bin/tracecheck" "$converted" || fail "Lean refused seed $seed"
    follows "$trace" || { tail -30 "$OUT/trace-$seed.log"; fail "TLA refused seed $seed"; }
    grep -q "40001 distinct states found" "$OUT/trace-$seed.log" || fail "TLA did not finish seed $seed"
  done

  # The very first step changes neither user's failure budget to 100.
  python3 - "$dir/trace-1.ndjson" "$OUT" <<'PY'
import json, sys
from pathlib import Path
out = Path(sys.argv[2])
with open(sys.argv[1]) as f, (out / "replay-job.ndjson").open("w") as log:
    for i, line in enumerate(f):
        row = json.loads(line)
        if i == 0:
            wrong = json.loads(line)
            wrong["s"]["ann"]["failures"] = 100
            (out / "replay-wrong.ndjson").write_text(json.dumps(wrong) + "\n")
        if row["op"] == "Finish":
            row["old"] = not row["old"]
            print(json.dumps(row), file=log)
            break
        log.write(line)
    else:
        sys.exit("seed 1 contains no completed job")
PY
  local name
  for name in replay-wrong replay-job; do
    trace="$OUT/$name.ndjson"
    ! follows "$trace" || fail "TLA accepted $name"
    grep -q "Deadlock reached" "$OUT/$name.log" || fail "unexpected TLA failure"
    python3 "$lean/from_engine.py" <"$trace" >"$OUT/$name.jsonl"
    rc=0
    "$lean/.lake/build/bin/tracecheck" "$OUT/$name.jsonl" >"$OUT/$name.lean.log" || rc=$?
    [[ $rc -eq 1 ]] && grep -q "the model does not allow this" "$OUT/$name.lean.log" ||
      fail "Lean did not reject $name"
  done
  echo "both checkers refused a changed observation and a wrongly retired job"
}

replay() {
  local dir="$OUT/generated"
  mkdir -p "$dir"
  rm -f "$dir"/trace-{1,2,3}.ndjson
  (cd "$REPO" && TESS_TRACE="$dir" cargo test --locked -j "$WORKERS" -p tessd random_steps_ -- --test-threads="$WORKERS")
  replay_traces "$dir"
}

in_code() {
  local property="$1" name="$2" dir="$OUT/mutant" log
  log="$OUT/code-${name// /-}.log"
  rsync -a --delete --exclude target --exclude .git --exclude verify "$REPO/" "$dir/"
  patch -s --batch --forward --fuzz=0 -d "$dir" -p1 <"mutants/${name// /-}.patch" ||
    fail "mutants/${name// /-}.patch does not fit the code"
  # Cargo goes by the time of the files. An old one would leave the last mistake in the build.
  find "$dir/crates/tessd" -name '*.rs' -exec touch {} +
  # The random steps have to find it, not only the tests that were written for it.
  ! CARGO_TARGET_DIR="$OUT/target" cargo test -q -j "$WORKERS" --manifest-path "$dir/Cargo.toml" -p tessd random_steps \
    -- --test-threads="$WORKERS" >"$log" 2>&1 || { echo "$name: NOT NOTICED"; missed+=("$name"); return; }
  grep -qE "^$property broken by" "$log" || { grep -E "broken by|^error" "$log"; fail "$name: not the failure of $property"; }
  echo "$name: $(grep -m1 -E "^$property broken by" "$log")"
}

code() {
  say "the engine does what the model does"
  rm -f "$OUT"/trace-*
  (cd "$REPO" && TESS_TRACE="$OUT" CARGO_TARGET_DIR="$REPO/target" cargo test -q -j "$WORKERS" -p tessd -- \
    --test-threads="$WORKERS") || fail "the tests of tessd fail"
  replay_traces "$OUT"
  # A checker that allows everything would be useless.
  sed '20000s/"failures":0/"failures":1/' "$OUT/trace-1.ndjson" >"$OUT/trace-wrong.ndjson"
  ! cmp -s "$OUT/trace-1.ndjson" "$OUT/trace-wrong.ndjson" || fail "cannot make a wrong trace"
  ! follows "$OUT/trace-wrong.ndjson" || fail "the model allows a wrong trace"
  grep -q "Deadlock reached" "$OUT/trace-wrong.log" || fail "a wrong trace fails for another reason"
  echo "a trace with one wrong number: refused"
  say "every mistake breaks its property in the code"
  missed=()
  each_mistake in_code
  [[ ${#missed[@]} -eq 0 ]] || fail "no test notices: ${missed[*]}"
}

[[ $# -gt 0 ]] || set -- model claims mistakes proof code
if [[ ${1:-} == replay-traces && $# == 2 ]]; then
  replay_traces "$(realpath "$2")"
  exit
fi
for part in "$@"; do
  case "$part" in
    model | claims | mistakes | proof | code | replay) "$part" ;;
    *) fail "unknown part: $part" ;;
  esac
done
say "all good"
