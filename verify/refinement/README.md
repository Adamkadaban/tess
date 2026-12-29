# Checking the Rust decisions

`./run.sh` extracts `pin_attempt_allowed`, its `LockoutState` argument, and `engine::completion::verify`
from the Rust crates that own them. It compares the generated definitions byte for byte, then checks two
implementation-to-model theorems against `../lean/Tess/Model.lean`. No copy of the policy model is kept here.

- `ReserveExtracted.lean`: the global reserve decision agrees for all `u32` inputs, including zero, saturation
  and counters greater than the maximum. Both Boolean outcomes have witnesses.
- `CompletionAgreement.lean`: the extracted face finalizer's acceptance and attempt charge agree with `finishFace`
  for the represented job, owner, account, seat, expiry and scan observations. The decision table also covers
  retired jobs and changed identity. Positive and negative witnesses prevent an always-refuse proof.

Use cargo-hax 0.5.1, its default Charon and Aeneas, and the Lean version in `lean-toolchain`.
Use `./run.sh --regenerate` after changing the Rust source. Review and commit the resulting diff.
The proofs do not establish that a camera, clock, PAM stack, or Unix socket supplied the right observations.
That remains an integration obligation. They do not verify the compiler or the packaged binary.
