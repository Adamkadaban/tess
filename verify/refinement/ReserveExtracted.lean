import Tessd.Extraction.Funs
import ReserveAgreement

namespace Review
open Aeneas Aeneas.Std

theorem extracted_reserve (l : tess_tpm.LockoutState) :
    tessd.engine.pin_attempt_allowed l =
      RustM.ok (decide (2 ≤ l.max_auth_fail.val - l.counter.val)) := by
  unfold tessd.engine.pin_attempt_allowed CoreModels.core.num.U32.saturating_add
    CoreModels.rust_primitives.arithmetic.saturating_add_u32
  simp [UScalar.saturating_add, U32.max_eq]
  change (BitVec.ofNat 32 (min 4294967295 (l.counter.val + 1))).toNat < l.max_auth_fail.val ↔ _
  have hm : l.max_auth_fail.val < 4294967296 := l.max_auth_fail.bv.isLt
  have hl : min 4294967295 (l.counter.val + 1) < 2 ^ 32 :=
    lt_of_le_of_lt (Nat.min_le_left _ _) (by decide)
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hl]
  omega

theorem extracted_model_agreement (l : tess_tpm.LockoutState) (w : Tess.World)
    (hc : w.tpmFails = l.counter.val) (hm : w.tpmMax = l.max_auth_fail.val) :
    tessd.engine.pin_attempt_allowed l = RustM.ok (Tess.attemptAllowed ({} : Tess.Code) w) := by
  rw [extracted_reserve, ← hc, ← hm, reserve_agreement]
  rfl

theorem both_results_possible :
    (∃ l, tessd.engine.pin_attempt_allowed l = RustM.ok true) ∧
    (∃ l, tessd.engine.pin_attempt_allowed l = RustM.ok false) := by
  constructor
  · refine ⟨⟨0#u32, 2#u32, 0#u32, 0#u32, false⟩, ?_⟩
    rw [extracted_reserve]
    rfl
  · refine ⟨⟨0#u32, 0#u32, 0#u32, 0#u32, false⟩, ?_⟩
    rw [extracted_reserve]
    rfl

#print axioms extracted_reserve
#print axioms extracted_model_agreement
#print axioms both_results_possible
end Review
