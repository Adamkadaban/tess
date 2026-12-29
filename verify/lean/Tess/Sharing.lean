import Tess.Model

namespace Tess

/-- A modeled PIN attempt must pass the actual sharing guard, not just the global reserve. -/
theorem pin_below_share (c : Code) (s : State) (u : Nat) (token : Secret) (prepared pin : Bool) (io : Io)
    (h : startCheck c s u token prepared io pin = .ok .pin) : usedShare s u = false := by
  cases full : usedShare s u with
  | false => rfl
  | true =>
    simp only [startCheck] at h
    repeat' split at h
    all_goals simp_all

/-- Charging this admitted attempt leaves at least half of every maximum ≥ 5 uncharged to this user.
This is a property of the daemon's accounting window, not of other programs using the same TPM. -/
theorem shared_charge_bound (c : Code) (s : State) (u : Nat) (token : Secret) (prepared pin : Bool) (io : Io)
    (h : startCheck c s u token prepared io pin = .ok .pin) (size : 5 ≤ s.world.tpmMax)
    (several : (s.world.uids.eraseDups.filter fun v =>
      (s.world.disk v).isSome && (s.world.account v).status != .missing).length > 1) :
    2 * ((countedWrong s ++ [u]).count u) ≤ s.world.tpmMax := by
  have share := pin_below_share c s u token prepared pin io h
  have floor : 2 ≤ s.world.tpmMax / 2 := by omega
  simp [usedShare, several, Nat.max_eq_right floor] at share
  simp [List.count_append]
  omega

end Tess
