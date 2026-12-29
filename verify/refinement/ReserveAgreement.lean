import Tess.Model

namespace Review
open Tess

-- The postcondition asserted of the real Rust function in engine/proofs.rs.
-- Nat subtraction here truncates at zero, as u32::saturating_sub does.
def rustReserveContract (w : World) : Bool :=
  decide (2 ≤ w.tpmMax - w.tpmFails)

theorem reserve_agreement (w : World) :
    attemptAllowed ({} : Code) w = rustReserveContract w := by
  have eqv : (w.tpmFails + 1 < w.tpmMax) ↔ (2 ≤ w.tpmMax - w.tpmFails) := by omega
  simp [attemptAllowed, rustReserveContract, eqv]

#print axioms reserve_agreement
end Review
