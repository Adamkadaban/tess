import Lean
import Tess.Examples
import Tess.Sharing

/-! Run with `lake env lean Axioms.lean`. Fails if anything in `Tess` rests on more than Lean's own three axioms. -/

open Lean Elab Command

run_cmd
  let allowed := [``propext, ``Classical.choice, ``Quot.sound]
  let mut n : Nat := 0
  for (name, info) in (← getEnv).constants.toList do
    if (`Tess).isPrefixOf name || (`Tess).isPrefixOf (privateToUserName name) then
      if info.isAxiom then throwError "{name} is an axiom"
      let used ← liftCoreM (collectAxioms name)
      if let some a := used.toList.find? (!allowed.contains ·) then throwError "{name} uses {a}"
      n := n + 1
  logInfo m!"{n} definitions and theorems use only {allowed}"

#print axioms Tess.p1
#print axioms Tess.p2
#print axioms Tess.p3
#print axioms Tess.p4
#print axioms Tess.p4_memory
#print axioms Tess.p5
#print axioms Tess.p6
#print axioms Tess.p7
#print axioms Tess.p8
#print axioms Tess.p9
#print axioms Tess.honest
#print axioms Tess.one_user
#print axioms Tess.current_at_completion
#print axioms Tess.background_no_pin
#print axioms Tess.edit_requires_proof
#print axioms Tess.replacement_keeps_prefs
#print axioms Tess.shared_charge_bound
