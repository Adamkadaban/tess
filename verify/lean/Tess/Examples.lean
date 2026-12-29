import Tess.Proofs

/-!
# The proofs are about something

First, runs of the fixed code that reach what matters. Then a run for each check that the old code lacks or that the
model can leave out, which breaks a property. Last, what the properties do not say. Lean's kernel computes every run.
-/

namespace Tess

/-! ## The words can be computed -/

instance decSince {p : Entry → Trace → Prop} {stop : Entry → Prop} [∀ e t, Decidable (p e t)]
    [∀ e, Decidable (stop e)] : ∀ t, Decidable (Since p stop t)
  | [] => .isFalse id
  | e :: t =>
    have : Decidable (Since p stop t) := decSince t
    inferInstanceAs (Decidable (p e t ∨ (¬ stop e ∧ Since p stop t)))

section
variable (u : Uid) (e : Entry) (t : Trace) (op : Bool)

instance {id : ReqId} {p : Uid → Request → Prop} [∀ a r, Decidable (p a r)] : Decidable (Asks id u p e) := by
  unfold Asks; split <;> infer_instance
instance : Decidable (Restart e) := by unfold Restart; infer_instance
instance {p : Request → Prop} {o : Out} [∀ r, Decidable (p r)] : Decidable (Answered u p o e) := by
  unfold Answered; split <;> infer_instance
instance : Decidable (TurnedOff u e) := by unfold TurnedOff; infer_instance
instance : Decidable (TypingReported u e) := by unfold TypingReported; infer_instance
instance : Decidable (FaceChosen u e) := by unfold FaceChosen; infer_instance
instance : Decidable (AppAsked u e) := by unfold AppAsked; infer_instance
instance : Decidable (GotTicket u e) := by unfold GotTicket; split <;> infer_instance
instance : Decidable (TicketEnds u e) := by unfold TicketEnds; infer_instance
instance : Decidable (Typed op u e) := by
  unfold Typed IsPassword IsPin; split
  · next r _ _ _ => cases r.typed <;> infer_instance
  · infer_instance
instance : Decidable (TypedInWindow op u e) := by
  unfold TypedInWindow; have : Decidable (Typed op u e) := inferInstance
  split <;> infer_instance
instance {y : Secret} {now : Time} : Decidable (GoodTicket op u y now t) := by unfold GoodTicket; infer_instance
instance {r : Request} : Decidable (Proved op u r e t) := by
  unfold Proved; split
  · split <;> infer_instance
  · split <;> infer_instance
  · split <;> infer_instance
  · infer_instance
instance : Decidable (FromProof op u e t) := by unfold FromProof; split <;> infer_instance
instance : Decidable (FirstPin u e) := by unfold FirstPin; infer_instance
instance : Decidable (PinReplaced u e) := by unfold PinReplaced; split <;> infer_instance
instance : Decidable (FaceAdded u e) := by unfold FaceAdded; split <;> infer_instance
instance : Decidable (FaceEasier u e) := by unfold FaceEasier; split <;> infer_instance
instance : Decidable (SignsInByFace u e) := by unfold SignsInByFace; infer_instance
instance : Decidable (FaceStarts u e) := by unfold FaceStarts; split <;> infer_instance
instance : Decidable (TwoTriesLeft w) := by unfold TwoTriesLeft; infer_instance
end

/-! ## Runs -/

/-- User 1000 has the password `text 1`, and user 1001 `text 2`. Nobody has a PIN. The TPM locks after `max` tries. -/
def world (fails max : Nat) : World where
  now := 0
  awake := 0
  account u := if u = 1000 then ⟨.usable, .text 1⟩ else if u = 1001 then ⟨.usable, .text 2⟩ else ⟨.missing, .text 0⟩
  disk _ := none
  uids := [1000, 1001]
  tpmFails := fails
  tpmMax := max
  seat := some 1000
  nextId := 0

def run (c : Code) (w : World) (es : List Event) : Trace := ((runFrom c (freshState c w) [] es).map (·.2)).getD []

/-- The last answer, if every event could happen. -/
def answer (c : Code) (w : World) (es : List Event) : Option Out :=
  (runFrom c (freshState c w) [] es).bind (·.2.head?.map (·.out))

theorem reach_run (c : Code) : ∀ {s t es s' t'}, Reach c s t → runFrom c s t es = some (s', t') → Reach c s' t'
  | _, _, [], _, _, h, hr => by cases hr; exact h
  | s, t, e :: es, s', t', h, hr => by
    unfold runFrom at hr
    split at hr
    · next hs => exact reach_run c (.step h hs) hr
    · cases hr

/-- The code `c` has a history whose last entry breaks `P`. -/
def Breaks (c : Code) (P : Entry → Trace → Prop) : Prop := ∃ s e past, Reach c s (e :: past) ∧ ¬ P e past

theorem breaks (c : Code) (w : World) (es : List Event) {P : Entry → Trace → Prop}
    (h : match run c w es with | e :: past => ¬ P e past | [] => False) : Breaks c P := by
  unfold run at h
  cases hr : runFrom c (freshState c w) [] es with
  | none => rw [hr] at h; exact h.elim
  | some r =>
    rw [hr] at h
    obtain ⟨s, t⟩ := r
    have k := reach_run c (.start w) hr
    cases t with
    | nil => exact h.elim
    | cons e past => exact ⟨s, e, past, k, h⟩

/-- The fixed code has no such history. -/
theorem fixed_never {P : Entry → Trace → Prop} (h : ∀ {s e past}, Reach fixed s (e :: past) → P e past) :
    ¬ Breaks fixed P := fun ⟨_, _, _, hr, hn⟩ => hn (h hr)

abbrev me : Uid := 1000
abbrev pw : Secret := .text 1
abbrev pin : Secret := .digits [4, 8, 2, 9]
abbrev pin2 : Secret := .digits [1, 2, 3, 5]
/-- The desktop's authentication window, the lock screen, and `sudo`. -/
abbrev window : Service := ⟨true, false, false⟩
abbrev lockScreen : Service := ⟨false, true, false⟩
abbrev sudo : Service := ⟨false, false, false⟩

/-- Request `n` comes in. The ticket it may get is `text 7`. -/
abbrev ask (n : ReqId) (peer : Uid) (r : Request) : Event := .request n peer r .ok 7
/-- Request `n` of user 1000 goes on. -/
abbrev on (n : ReqId) : Event := .go n me .ok (100 + n)
abbrev cam (n : ReqId) (seen : Seen) : Event := .camera n me seen .ok

/-- Request `n` sets the first PIN, with the password. -/
def firstPin (n : ReqId) : List Event := [ask n me (.setPin me (.typed pw) pin true), on n, on n, on n]
/-- Request `n` sets a PIN with the ticket. -/
def ticketPin (n : ReqId) (pin : Secret) : List Event :=
  [ask n me (.setPin me (.ticket (.text 7)) pin true), on n, on n]
/-- tessd has started, and the quiet seconds are over. -/
def up : List Event := [.faceReady, .pass (4 * second) false]
/-- Request `n` adds a face, with the PIN. -/
def addFace (n : ReqId) : List Event := [ask n me (.faceEnroll me (.typed pin)), on n, on n]
/-- Requests 0 and 1: the first PIN and a face. -/
def ready : List Event := up ++ firstPin 0 ++ addFace 1 ++ [cam 1 (.enrolled 5)]
/-- Request `n`: a look at the face, which ends with `seen`. -/
def look (n : ReqId) (seen : Seen) : List Event := [ask n 0 (.face me lockScreen), cam n seen]
/-- Requests `n` to `n + 2`: the app gets a ticket for something typed. -/
def getTicket (n : ReqId) (typed : Secret) : List Event :=
  [ask n me (.prepare me), ask (n + 1) 0 (.authenticate me typed window), on (n + 1), ask (n + 2) 0 (.authorize me)]

/-! ## What the fixed code still does -/

/-- A face sign-in. -/
example : answer fixed (world 0 32) (ready ++ look 2 .matched) = some (.signedIn .face) := by decide +kernel
/-- A ticket. -/
example : answer fixed (world 0 32) (getTicket 0 pw) = some (.ticket (.text 7)) := by decide +kernel
/-- A first PIN with the password, and one with a ticket. -/
example : answer fixed (world 0 32) (firstPin 0) = some .ok := by decide +kernel
example : answer fixed (world 0 32) (getTicket 0 pw ++ ticketPin 3 pin) =
    some .ok := by decide +kernel
/-- A PIN sign-in, and another PIN with the old one. -/
example : answer fixed (world 0 32) (firstPin 0 ++ [ask 1 0 (.authenticate me pin sudo), on 1]) =
    some (.signedIn .pin) := by decide +kernel
example : answer fixed (world 0 32) (firstPin 0 ++ [ask 1 me (.setPin me (.typed pin) pin2 true), on 1, on 1, on 1]) =
    some .ok := by decide +kernel
def fiveFailures : List Event :=
  look 2 .mismatch ++ look 3 .mismatch ++ look 4 .mismatch ++ look 5 .mismatch ++ look 6 .mismatch
/-- A fifth failure, and no sixth look, until something is typed. -/
example : answer fixed (world 0 32) (ready ++ fiveFailures) = some (.denied .faceNoMatch) ∧
    mismatches me (run fixed (world 0 32) (ready ++ fiveFailures)) = 5 := by decide +kernel
example : answer fixed (world 0 32) (ready ++ fiveFailures ++ [ask 7 0 (.face me lockScreen)]) =
    some (.denied .faceNotEstablished) := by decide +kernel
example : answer fixed (world 0 32)
    (ready ++ fiveFailures ++ [ask 7 0 (.authenticate me pin sudo), on 7] ++ look 8 .matched) =
    some (.signedIn .face) := by decide +kernel
/-- A wrong PIN costs a try. With one try left the PIN is paused, and the password still works. -/
def onePinGuess : List Event := firstPin 0 ++ [ask 1 0 (.authenticate me pin2 sudo), on 1]
example : answer fixed (world 1 3) onePinGuess = some (.denied .wrongCredential) := by decide +kernel
example : answer fixed (world 1 3) (onePinGuess ++ [ask 2 0 (.authenticate me pin sudo)]) =
    some (.denied .pinThrottled) := by decide +kernel
example : answer fixed (world 1 3) (onePinGuess ++ [ask 2 0 (.authenticate me pw sudo), on 2]) =
    some (.signedIn .password) := by decide +kernel

/-! ## What the old code breaks

Each run breaks the property in the code at the base commit (`Code.old`), and also in the fixed code without the one
fix that it is about. -/

/-- **P3.** An enrollment that is running outlives `TurnOff` and a new PIN, and is then saved. -/
def enrollOutlivesTurnOff : List Event :=
  up ++ firstPin 0 ++ addFace 1 ++ [ask 2 me (.turnOff me)] ++ firstPin 3 ++ [cam 1 (.enrolled 5)]
theorem old_p3 : Breaks .old P3 :=
  breaks _ (world 0 32) enrollOutlivesTurnOff fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
example : Breaks { turnOffStopsEnroll := false } P3 :=
  breaks _ (world 0 32) enrollOutlivesTurnOff fun h => absurd (h me (by decide +kernel)) (by decide +kernel)

/-- **P5.** The account is locked while the PIN is with the TPM, and the sign-in still succeeds. -/
def lockDuringPin : List Event :=
  firstPin 0 ++ [ask 1 0 (.authenticate me pin sudo), .account me ⟨.locked, pw⟩, on 1]
theorem old_p5 : Breaks .old P5 :=
  breaks _ (world 0 32) lockDuringPin fun h => absurd (h me (by decide +kernel)).1 (by decide +kernel)
example : Breaks { accountAgain := false } P5 :=
  breaks _ (world 0 32) lockDuringPin fun h => absurd (h me (by decide +kernel)).1 (by decide +kernel)
/-- The account is locked while `set_pin` seals the first PIN, and the PIN is saved. -/
def lockDuringSetPin : List Event :=
  [ask 0 me (.setPin me (.typed pw) pin true), on 0, on 0, .account me ⟨.locked, pw⟩, on 0]
theorem old_p5_pin : Breaks .old P5 :=
  breaks _ (world 0 32) lockDuringSetPin fun h => absurd (h me (by decide +kernel)).2.1 (by decide +kernel)

/-- **P6.** Setting a PIN with a ticket starts the 72 hours again, 4 minutes after the typing. -/
def ticketStartsAgain : List Event :=
  up ++ getTicket 0 pw ++ [
    .pass (4 * minute) false] ++ ticketPin 3 pin ++ [
    ask 4 me (.faceEnroll me (.ticket (.text 7))), cam 4 (.enrolled 5),
    .pass (72 * hour - 1) false] ++ look 5 .matched
theorem old_p6 : Breaks .old P6 :=
  breaks _ (world 0 32) ticketStartsAgain fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
example : Breaks { keepTypedTime := false } P6 :=
  breaks _ (world 0 32) ticketStartsAgain fun h => absurd (h me (by decide +kernel)) (by decide +kernel)

/-- **P6.** A look that starts just before the 72 hours are over signs in after them. The computer may have slept for
days in between. -/
def lateLook : List Event :=
  ready ++ [.pass (72 * hour - 1) false, ask 2 0 (.face me lockScreen), .pass (48 * hour) true, cam 2 .matched]
theorem old_p6_late : Breaks .old P6 :=
  breaks _ (world 0 32) lateLook fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
example : Breaks { ageAgain := false } P6 :=
  breaks _ (world 0 32) lateLook fun h => absurd (h me (by decide +kernel)) (by decide +kernel)

/-- **P8.** Setting a PIN with a ticket forgets the failures, so a sixth attempt can fail. -/
def ticketForgetsFailures : List Event :=
  up ++ getTicket 0 pw ++ ticketPin 3 pin ++ [
    ask 4 me (.faceEnroll me (.ticket (.text 7))), cam 4 (.enrolled 5)] ++
  look 5 .mismatch ++ look 6 .mismatch ++ look 7 .mismatch ++ look 8 .mismatch ++ look 9 .mismatch ++
  ticketPin 10 pin2 ++ look 11 .mismatch
theorem old_p8 : Breaks .old P8 :=
  breaks _ (world 0 32) ticketForgetsFailures fun h => absurd (h me) (by decide +kernel)
example : Breaks { keepFailures := false } P8 :=
  breaks _ (world 0 32) ticketForgetsFailures fun h => absurd (h me) (by decide +kernel)

/-- **P8.** A look that was running when something was typed does not count when it fails, so five more can. -/
def lateFailure : List Event :=
  ready ++ [ask 2 0 (.face me lockScreen), .pass 1 false, ask 3 0 (.authenticate me pin sudo), on 3, cam 2 .mismatch] ++
  look 4 .mismatch ++ look 5 .mismatch ++ look 6 .mismatch ++ look 7 .mismatch ++ look 8 .mismatch
theorem old_p8_late : Breaks .old P8 :=
  breaks _ (world 0 32) lateFailure fun h => absurd (h me) (by decide +kernel)
example : Breaks { countLate := false } P8 :=
  breaks _ (world 0 32) lateFailure fun h => absurd (h me) (by decide +kernel)

/-- **P1.** The computer sleeps for 8 hours between the typing and `Authorize`. `Instant` does not see that. -/
def ticketAfterSleep : List Event :=
  [ask 0 me (.prepare me), ask 1 0 (.authenticate me pw window), on 1, .pass (8 * hour) true, ask 2 0 (.authorize me)]
theorem old_p1 : Breaks .old P1 :=
  breaks _ (world 0 32) ticketAfterSleep fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
example : Breaks { sleepCounts := false } P1 :=
  breaks _ (world 0 32) ticketAfterSleep fun h => absurd (h me (by decide +kernel)) (by decide +kernel)

/-- **P1.** The 10 seconds start only after the check, so a check of 5 seconds makes it 14. -/
def slowCheck : List Event :=
  [ask 0 me (.prepare me), ask 1 0 (.authenticate me pw window), .pass (5 * second) false, on 1,
    .pass (9 * second) false, ask 2 0 (.authorize me)]
theorem old_p1_slow : Breaks .old P1 :=
  breaks _ (world 0 32) slowCheck fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
example : Breaks { stampFirst := false } P1 :=
  breaks _ (world 0 32) slowCheck fun h => absurd (h me (by decide +kernel)) (by decide +kernel)

/-- **P1.** A `SetPin` with a wrong password prepares the user, although the app never asked for a ticket. -/
def refusedSetPinPrepares : List Event :=
  [ask 0 me (.setPin me (.typed (.text 9)) pin true), ask 1 0 (.authenticate me pw window), on 1, ask 2 0 (.authorize me)]
theorem old_p1_prepared : Breaks .old P1 :=
  breaks _ (world 0 32) refusedSetPinPrepares fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
example : Breaks { onlyAppPrepares := false } P1 :=
  breaks _ (world 0 32) refusedSetPinPrepares fun h => absurd (h me (by decide +kernel)) (by decide +kernel)

/-- **P7.** After a restart, tessd does not know that someone typed. -/
def restartForgetsTyping : List Event :=
  ready ++ [ask 2 0 (.faceCancel me), .restart, .faceReady, ask 3 0 (.authenticate me pin sudo), on 3,
    ask 4 0 (.face me lockScreen)]
theorem old_p7 : Breaks .old P7 :=
  breaks _ (world 0 32) restartForgetsTyping fun h => absurd ((h me).2 (by decide +kernel)) (by decide +kernel)
example : Breaks { quietStart := false } P7 :=
  breaks _ (world 0 32) restartForgetsTyping fun h => absurd ((h me).2 (by decide +kernel)) (by decide +kernel)

/-- **P9.** `set_pin` tries the new PIN once without looking at the counter. It is right, so it costs nothing, but the
contract makes no exception. -/
def newPinOnLastTry : List Event := [ask 0 me (.setPin me (.typed pw) pin true), on 0, on 0]
theorem old_p9 : Breaks .old P9 :=
  breaks _ (world 2 3) newPinOnLastTry fun h => absurd (h.1 (by decide +kernel)) (by decide +kernel)
example : Breaks { carefulTry := false } P9 :=
  breaks _ (world 2 3) newPinOnLastTry fun h => absurd (h.1 (by decide +kernel)) (by decide +kernel)

/-! ## Without a check that both have

One line of the fixed code is missing in each of these. -/

/-- **P1** without the check for `polkit-1`: typing for `sudo` gives a ticket. -/
example : Breaks { polkitOnly := false } P1 :=
  breaks _ (world 0 32) [ask 0 me (.prepare me), ask 1 0 (.authenticate me pw sudo), on 1, ask 2 0 (.authorize me)]
    fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
/-- **P1** without `is_prepared`. -/
example : Breaks { preparedOnly := false } P1 :=
  breaks _ (world 0 32) (firstPin 0 ++ [ask 1 0 (.authenticate me pin window), on 1, ask 2 0 (.authorize me)])
    fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
/-- **P1** when `Authorize` does not use up the typing: two tickets. -/
example : Breaks { ticketOnce := false } P1 :=
  breaks _ (world 0 32) (getTicket 0 pw ++ [ask 3 0 (.authorize me)])
    fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
/-- **P2** when `TurnOff` leaves the ticket: a first PIN with a ticket for a typed PIN. -/
example : Breaks { turnOffRevokes := false } P2 :=
  breaks _ (world 0 32) (firstPin 0 ++ getTicket 1 pin ++
      [ask 4 me (.turnOff me)] ++ ticketPin 5 pin2)
    fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
/-- **P3** when `FaceSettings` needs no proof. -/
example : Breaks { proofForEasier := false } P3 :=
  breaks _ (world 0 32) (firstPin 0 ++ [ask 1 me (.faceSettings me { turn := true } none),
    ask 2 me (.faceSettings me { turn := false } none)])
    fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
/-- **P4** without `peer == uid`: user 1001 removes the PIN of user 1000. -/
example : Breaks { ownUserOnly := false } P4 :=
  breaks _ (world 0 32) (firstPin 0 ++ [ask 1 1001 (.turnOff me)]) fun h => by
    obtain ⟨id, h1, h2⟩ := (h me).1 (by decide +kernel)
    cases h1; exact absurd h2 (by decide +kernel)
/-- **P4** when anyone may ask for a sign-in. -/
example : Breaks { rootSignsIn := false } P4 :=
  breaks _ (world 0 32) (firstPin 0 ++ [ask 1 1001 (.authenticate me pw sudo), on 1]) fun h => by
    obtain ⟨id, h1, h2⟩ := (h me).2 (.inl (by decide +kernel))
    cases h1; exact absurd h2 (by decide +kernel)
/-- **P6** with `reauth_after_secs` above 72 hours. -/
example : Breaks { reauthAfter := 100 * hour } P6 :=
  breaks _ (world 0 32) (ready ++ [.pass (73 * hour) false] ++ look 2 .matched)
    fun h => absurd (h me (by decide +kernel)) (by decide +kernel)
/-- **P7** when `FaceCancel` does not stop what is running. -/
example : Breaks { cancelStops := false } P7 :=
  breaks _ (world 0 32) (ready ++ [ask 2 0 (.face me lockScreen), ask 3 0 (.faceCancel me), cam 2 .matched]) fun h => by
    obtain ⟨id, h1, h2⟩ := (h me).1 (by decide +kernel)
    cases h1
    exact absurd (h2.mono (q := fun e _ => FaceStarts me e) (fun _ _ y => y.2) (fun _ y => y)) (by decide +kernel)
/-- **P7** when face may start right after typing. -/
example : Breaks { typingBlocks := false } P7 :=
  breaks _ (world 0 32) (ready ++ [ask 2 0 (.faceCancel me), .pass (3 * second) false, ask 3 0 (.face me lockScreen)])
    fun h => absurd ((h me).2 (by decide +kernel)) (by decide +kernel)
/-- **P8** when attempts that are running do not count: six at once. -/
example : Breaks { countRunning := false } P8 :=
  breaks _ (world 0 32) (ready ++ (List.range 6).map (fun n => ask (n + 2) 0 (.face me lockScreen)) ++
      (List.range 6).map fun n => cam (n + 2) .mismatch) fun h => absurd (h me) (by decide +kernel)
/-- **P9** without the reserve of one try. -/
example : Breaks { tpmReserve := 0 } P9 :=
  breaks _ (world 2 3) (firstPin 0 ++ [ask 1 0 (.authenticate me pin sudo)])
    fun h => absurd (h.1 (by decide +kernel)) (by decide +kernel)

/-! ## What the properties do not say

These runs of the fixed code break no property as `Spec.lean` states it, but someone could read the words so that they do.
A person has to decide. -/

/-- **P9.** Someone else uses a try after tessd read the counter. The wrong PIN then takes the last one. No change to
tessd alone can rule this out, as reading and sending are two commands. -/
example : (run fixed (world 1 3)
    (firstPin 0 ++ [ask 1 0 (.authenticate me pin2 sudo), .tpm 2 3, on 1])).head?.map (·.after.tpmFails) = some 3 := by
  decide +kernel
/-- **P4.** User 1001 uses up tries with wrong PINs of their own, and the PIN of user 1000 is paused. -/
example : answer fixed (world 1 3) (firstPin 0 ++
    [ask 1 1001 (.setPin 1001 (.typed (.text 2)) pin true), .go 1 1001 .ok 5, .go 1 1001 .ok 5, .go 1 1001 .ok 5,
      ask 2 1001 (.setPin 1001 (.typed pin2) pin true), .go 2 1001 .ok 5, ask 3 0 (.authenticate me pin sudo)]) =
    some (.denied .pinThrottled) := by decide +kernel
/-- **P5.** A program of a locked user can still remove the PIN and the face. -/
example : answer fixed (world 0 32) (firstPin 0 ++ [.account me ⟨.locked, pw⟩, ask 1 me (.turnOff me)]) = some .ok := by
  decide +kernel
end Tess
