#!/usr/bin/env bash
# Compare fresh Rust extractions to the definitions used by the proof, then check the theorem.
set -euo pipefail
cd "$(dirname "$0")/../.."
root=$PWD
proof="$root/verify/refinement"
mode="${1:-check}"
# The proof uses the definitions that are checked in. So it does not have to wait for whether those are the current ones.
[[ "$#" -le 1 && "$mode" =~ ^(check|extraction|proof|--regenerate)$ ]] || {
    echo "Usage: $0 [extraction|proof|--regenerate]" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

extract() {
    local crate=$1 item
    shift
    local args=()
    for item in "$@"; do args+=(--start-from "$item"); done
    (cd "$work/src/crates/$crate" && cargo hax into lean --charon-args="${args[*]}")
}
sync_file() {
    if [[ "$mode" = --regenerate ]]; then
        cp "$1" "$proof/$2"
    else
        cmp "$1" "$proof/$2" || { echo "$2 is not the current Rust extraction" >&2; exit 1; }
    fi
}

compare_extraction() {
    command -v cargo-hax >/dev/null
    cargo hax --version | grep -Fxq 'version=0.5.1'
    mkdir "$work/src"
    git ls-files -z --cached --others --exclude-standard -- Cargo.lock Cargo.toml rust-toolchain.toml deploy/models.sha256 crates |
        tar --null --files-from=- -cf - | tar -xf - -C "$work/src"
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target/refinement}"
    extract tessd tessd::engine::pin_attempt_allowed tessd::engine::completion::verify
    extract tess-tpm tess_tpm::LockoutState
    for module in Funs Types FunsExternal; do
        name="Tessd/Extraction/$module.lean"
        sync_file "$work/src/crates/tessd/proofs/lean/$name" "$name"
    done
    sync_file "$work/src/crates/tess-tpm/proofs/lean/TessTpm/Extraction/Types.lean" Tessd/Verification/LockoutState.lean
}

prove() {
    cd "$proof"
    if [[ ! -d .lake/packages/mathlib/.lake/build/lib/lean/Mathlib ]]; then
        lake exe cache get
    fi
    lake build
    lake env lean -DwarningAsError=true ReserveExtracted.lean >"$work/axioms"
    lake env lean -DwarningAsError=true CompletionAgreement.lean >>"$work/axioms"
    for theorem in extracted_reserve extracted_model_agreement both_results_possible \
        Completion.completion_table Completion.completion_model_agreement Completion.both_completions; do
        grep -Fx "'Review.$theorem' depends on axioms: [propext, Classical.choice, Quot.sound]" "$work/axioms"
    done
}

[[ "$mode" = proof ]] || compare_extraction
[[ "$mode" = extraction ]] || prove
