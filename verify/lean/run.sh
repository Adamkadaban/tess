#!/bin/sh
# Builds the model and the proofs from nothing, checks what they rest on, and checks the sample logs.
# With arguments, checks those logs after that.
set -eu
cd "$(dirname "$0")"
PATH="$HOME/.elan/bin:$PATH"
export LEAN_NUM_THREADS="${LEAN_NUM_THREADS:-2}"

# Lean's kernel would let these through, or they are easy to miss.
if grep -nEw 'sorry|admit|native_decide|ofReduceBool|axiom|unsafe|implemented_by|extern' Tess/*.lean; then
    echo "run.sh: not allowed in a proof" >&2
    exit 1
fi

lake clean
lake build --wfail

axioms=$(lake env lean Axioms.lean) || { echo "$axioms"; exit 1; }
echo "$axioms"
for theorem in p1 p2 p3 p4 p4_memory p5 p6 p7 p8 p9 honest current_at_completion background_no_pin edit_requires_proof replacement_keeps_prefs shared_charge_bound; do
    echo "$axioms" | tr '\n' ' ' | grep -qE "'Tess\.$theorem' (does not depend on any axioms|depends on axioms: \[[^]]*\])" || {
        echo "run.sh: no proof of $theorem" >&2
        exit 1
    }
done

check=.lake/build/bin/tracecheck
python3 conformance.py
$check traces/*.jsonl
for log in traces/refused/*.jsonl; do
    # 1 means refused. Anything else is a broken log or a broken checker.
    result=0
    said=$($check "$log") || result=$?
    case "$result $said" in
    "1 "*"the model does not allow this"*) echo "$log: refused, as it should be" ;;
    *)
        echo "run.sh: $log should be refused: $said" >&2
        exit 1
        ;;
    esac
done
[ $# -eq 0 ] || $check "$@"
echo "run.sh: all good"
