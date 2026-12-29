import Tessd.Extraction.Funs
import Tess.Model

namespace Review.Completion
open Aeneas.Std tessd.engine.completion

def accepts (g : Guards) (scan : Scan) : Bool :=
  g.current_job && g.same_identity && !g.cancelled && g.usable && g.in_front && g.recent &&
    (match scan with | .Match => true | _ => false)

def charge (g : Guards) (scan : Scan) (compared : Bool) : Bool :=
  g.current_job && g.same_identity && !accepts g scan &&
    (match scan with | .Other => compared | _ => true)

def observe (r : RustM (Decision × Bool)) : RustM (Bool × Bool) := do
  let (decision, fee) ← r
  RustM.ok (match decision with | .Accept => true | _ => false, fee)

-- Includes missing jobs and changed identity, which the mathematical model normally rules out at admission.
theorem completion_table (g : Guards) (scan : Scan) (compared : Bool) :
    observe (verify g scan compared) = RustM.ok (accepts g scan, charge g scan compared) := by
  cases g with
  | mk job owner cancelled usable front recent =>
    cases job <;> cases owner <;> cases cancelled <;> cases usable <;> cases front <;> cases recent <;>
      cases scan <;> cases compared <;> simp [observe, verify, accepts, charge]

def guards (s : Tess.State) (a : Tess.Attempt) : Guards :=
  ⟨true, true, a.cancelled || decide (a.id < s.cutoff a.user),
   Tess.usable s.world a.user, decide (s.world.seat = some a.user),
   match (s.users a.user).session with
   | none => false
   | some ses => decide (s.world.now - ses.signedIn < Tess.expiry {} s.world)⟩

def seen (scan : Scan) (compared : Bool) : Tess.Seen :=
  match scan with
  | .Match => .matched
  | .Mismatch => .mismatch
  | .Other => if compared then .comparedError else .nothing

def modelObservation (s : Tess.State) (u : Nat) (after : Tess.State × Tess.Out) : Bool × Bool :=
  (match after.2 with | .signedIn .face => true | _ => false,
   decide ((after.1.users u).failures = (s.users u).failures + 1))

-- For an associated job of the same identity, the concrete decision and failure accounting refine finishFace.
theorem completion_model_agreement (s : Tess.State) (a : Tess.Attempt) (scan : Scan) (compared : Bool) :
    observe (verify (guards s a) scan compared) =
      RustM.ok (modelObservation s a.user (Tess.finishFace {} s a (seen scan compared) .ok)) := by
  rw [completion_table]
  cases scan with
  | Mismatch =>
    simp [accepts, charge, guards, seen, modelObservation, Tess.finishFace, Tess.State.setUser, Tess.upd]
  | Other =>
    cases compared <;>
      simp [accepts, charge, guards, seen, modelObservation, Tess.finishFace, Tess.State.setUser, Tess.upd]
  | Match =>
    cases hs : (s.users a.user).session
    all_goals try (rename_i ses; by_cases age : s.world.now - ses.signedIn < Tess.expiry {} s.world)
    all_goals try have notExpired : ¬ Tess.expiry {} s.world ≤ s.world.now - ses.signedIn := Nat.not_le_of_gt age
    all_goals try have expired : Tess.expiry {} s.world ≤ s.world.now - ses.signedIn := Nat.le_of_not_gt age
    all_goals
      cases hc : a.cancelled <;> by_cases id : a.id < s.cutoff a.user <;>
        cases hu : Tess.usable s.world a.user <;> by_cases hf : s.world.seat = some a.user <;>
        simp (disch := omega) [*, accepts, charge, guards, seen, modelObservation, Tess.finishFace, Tess.State.setUser, Tess.upd]

theorem both_completions :
    observe (verify ⟨true, true, false, true, true, true⟩ .Match true) = RustM.ok (true, false) ∧
    observe (verify ⟨true, true, true, true, true, true⟩ .Match true) = RustM.ok (false, true) ∧
    observe (verify ⟨true, false, false, true, true, true⟩ .Match true) = RustM.ok (false, false) := by
  simp [completion_table, accepts, charge]

#print axioms completion_table
#print axioms completion_model_agreement
#print axioms both_completions
end Review.Completion
