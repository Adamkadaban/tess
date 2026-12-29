import Tess.Model

/-!
# P1 to P9 of `verify/PROPERTIES.md`

Each property is about a history: requests, events and answers, and the world before and after each. The world is the
clock, `/etc/shadow`, the file that tess keeps for each user, and the TPM's counter. What tessd remembers is not in a
history, so nothing here can lean on it. The newest entry comes first, and each property is about the newest entry `e`
and what was `past`. It holds for every history that can happen, so it holds for every entry of each.

`verify/lean/README.md` says how each reading was chosen where the words leave room.
-/

namespace Tess

/-- `p` was true of some entry, and `stop` of none after it. `p` also sees what came before that entry. -/
@[simp] def Since (p : Entry → Trace → Prop) (stop : Entry → Prop) : Trace → Prop
  | [] => False
  | e :: past => p e past ∨ (¬ stop e ∧ Since p stop past)

/-- `p` was true of some entry. -/
abbrev Once (p : Entry → Trace → Prop) : Trace → Prop := Since p fun _ => False

/-! ## Words -/

/-- Entry `e` is about user `u`. -/
def Event.about : Event → Uid → Prop
  | .request _ _ r _ _, u => r.user = u
  | .go _ v _ _, u | .camera _ v _ _, u => v = u
  | _, _ => False

/-- Entry `e` is where request `id` of user `u` came in, and `p` is true of who sent it and what it asks. -/
def Asks (id : ReqId) (u : Uid) (p : Uid → Request → Prop) (e : Entry) : Prop :=
  match e.event with
  | .request i peer r _ _ => i = id ∧ r.user = u ∧ p peer r
  | _ => False

/-- The request that entry `e` belongs to. -/
def Event.id? : Event → Option ReqId
  | .request i _ _ _ _ | .go i _ _ _ | .camera i _ _ _ => some i
  | _ => none

def Restart (e : Entry) : Prop := e.event = .restart

/-- A request about `u` for which `p` is true was answered with `o`. -/
def Answered (u : Uid) (p : Request → Prop) (o : Out) (e : Entry) : Prop :=
  match e.event with
  | .request _ _ r _ _ => r.user = u ∧ p r ∧ e.out = o
  | _ => False

def TurnedOff (u : Uid) : Entry → Prop := Answered u (· = .turnOff u) .ok
def TypingReported (u : Uid) : Entry → Prop := Answered u (· = .faceCancel u) .ok
def FaceChosen (u : Uid) : Entry → Prop := Answered u (· = .faceResume u) .ok

/-- `u` got a ticket. -/
def GotTicket (u : Uid) (e : Entry) : Prop :=
  match e.event, e.out with
  | .request _ _ r _ _, .ticket _ => r.user = u
  | _, _ => False

/-- The secret in a request. -/
def Request.typed : Request → Option Secret
  | .authenticate _ t _ | .setPin _ (.typed t) _ _ | .faceEnroll _ (.typed t) | .faceSettings _ _ (some (.typed t)) =>
    some t
  | _ => none

def IsPassword (w : World) (u : Uid) (s : Secret) : Prop := s = (w.account u).password

def IsPin (w : World) (u : Uid) (s : Secret) : Prop := (w.disk u).map (·.blob.pin) = some s

/-- Someone typed `u`'s right PIN or login password (or, if `onlyPassword`, the password), and tessd did not refuse it
at once, for example because the account is locked or the PIN is paused. -/
def Typed (onlyPassword : Bool) (u : Uid) (e : Entry) : Prop :=
  match e.event with
  | .request _ _ r _ _ => r.user = u ∧ (e.out = .wait ∨ e.out = .sent) ∧
    match r.typed with
    | some s => IsPassword e.before u s ∨ (onlyPassword = false ∧ IsPin e.before u s)
    | none => False
  | _ => False

/-- The same, in the desktop's authentication window. -/
def TypedInWindow (onlyPassword : Bool) (u : Uid) (e : Entry) : Prop :=
  Typed onlyPassword u e ∧
  match e.event with
  | .request _ _ (.authenticate _ _ service) _ _ => service.polkit = true
  | _ => False

/-- The app asked for `u`'s ticket. -/
def AppAsked (u : Uid) : Entry → Prop := Answered u (· = .prepare u) .ok

/-- What ends a ticket, and the right to get one. -/
def TicketEnds (u : Uid) (e : Entry) : Prop := GotTicket u e ∨ TurnedOff u e ∨ Restart e

/-- `t` is `u`'s latest ticket, less than 5 minutes old at `now`, from since the last restart and since the PIN was
last turned off. With `onlyPassword`, it was also given out for a typed login password. -/
def GoodTicket (onlyPassword : Bool) (u : Uid) (t : Secret) (now : Time) : Trace → Prop :=
  Since (fun e past =>
      GotTicket u e ∧ e.out = .ticket t ∧ now < e.before.now + 5 * minute ∧
      (onlyPassword = true → Since (fun e _ => TypedInWindow true u e) (TicketEnds u) past))
    (TicketEnds u)

/-- A request to change how `u` signs in came with something typed or with a good ticket. -/
def Proved (onlyPassword : Bool) (u : Uid) (r : Request) (e : Entry) (past : Trace) : Prop :=
  match r with
  | .setPin _ p _ _ | .faceEnroll _ p | .faceSettings _ _ (some p) =>
    match p with
    | .typed _ => Typed onlyPassword u e
    | .ticket t => GoodTicket onlyPassword u t e.before.now past
  | _ => False

/-- Entry `e` belongs to a request that was proved, with no restart and no `TurnOff` since. -/
def FromProof (onlyPassword : Bool) (u : Uid) (e : Entry) (past : Trace) : Prop :=
  match e.event.id? with
  | some id => Since (fun e past => Asks id u (fun _ r => Proved onlyPassword u r e past) e)
      (fun e => TurnedOff u e ∨ Restart e) (e :: past)
  | none => False

/-! What an entry did to the file of `u`. -/

def FirstPin (u : Uid) (e : Entry) : Prop := e.before.disk u = none ∧ e.after.disk u ≠ none

def PinReplaced (u : Uid) (e : Entry) : Prop :=
  match e.before.disk u, e.after.disk u with
  | some old, some new => old.blob ≠ new.blob
  | _, _ => False

def FaceAdded (u : Uid) (e : Entry) : Prop :=
  match (e.after.disk u).bind (·.face) with
  | some new => (e.before.disk u).bind (·.face) ≠ some new
  | none => False

/-- A head turn is no longer required, color is no longer required, or color checks may now be skipped. -/
def FaceEasier (u : Uid) (e : Entry) : Prop :=
  match e.before.disk u, e.after.disk u with
  | some old, some new => old.prefs.easier new.prefs = true
  | _, _ => False

/-- tessd says that `u` is authenticated. -/
def SignsIn (u : Uid) (e : Entry) : Prop :=
  e.event.about u ∧ match e.out with | .signedIn _ => True | _ => False

def SignsInByFace (u : Uid) (e : Entry) : Prop := e.event.about u ∧ e.out = .signedIn .face

/-! ## The properties -/

/-- **P1 Ticket.** When `u` gets a ticket, `u`'s PIN or password was typed in the authentication window less than 10
seconds before, after the app asked for it. No other ticket was given out since that typing. -/
def P1 (e : Entry) (past : Trace) : Prop :=
  ∀ u, GotTicket u e →
    Since (fun typed before =>
        TypedInWindow false u typed ∧ e.before.now < typed.before.now + 10 * second ∧
        Since (fun e _ => AppAsked u e) Restart before)
      (TicketEnds u) past

/-- **P2 First PIN.** -/
def P2 (e : Entry) (past : Trace) : Prop := ∀ u, FirstPin u e → FromProof true u e past

/-- **P3 Change.** -/
def P3 (e : Entry) (past : Trace) : Prop :=
  ∀ u, PinReplaced u e ∨ FaceAdded u e ∨ FaceEasier u e → FromProof false u e past

/-- **P4 Other users**, as far as others can see it: the file of `u` changes, someone is told that `u` is signed in and
a ticket for `u` is given out only for a request by root or, for the file, by `u`.
`P4Memory` below adds what tessd remembers. -/
def P4 (e : Entry) (past : Trace) : Prop :=
  ∀ u,
    (e.after.disk u ≠ e.before.disk u →
      ∃ id, e.event.id? = some id ∧ Once (fun e _ => Asks id u (fun peer _ => peer = 0 ∨ peer = u) e) (e :: past)) ∧
    (SignsIn u e ∨ GotTicket u e →
      ∃ id, e.event.id? = some id ∧ Once (fun e _ => Asks id u (fun peer _ => peer = 0) e) (e :: past))

/-- **P5 Locked.** Turning tess off and removing the face still work, as they only take away. -/
def P5 (e : Entry) (_past : Trace) : Prop :=
  ∀ u, (e.before.account u).status = .locked →
    ¬ SignsIn u e ∧ ¬ FirstPin u e ∧ ¬ PinReplaced u e ∧ ¬ FaceAdded u e

/-- **P6 Face needs typing first.** -/
def P6 (e : Entry) (past : Trace) : Prop :=
  ∀ u, SignsInByFace u e →
    Since (fun typed _ => Typed false u typed ∧ e.before.now ≤ typed.before.now + 72 * hour) Restart past

/-- A look at the face of `u` started. -/
def FaceStarts (u : Uid) (e : Entry) : Prop :=
  match e.event with
  | .request _ _ (.face v _) _ _ => v = u ∧ e.out = .started
  | _ => False

/-- **P7 Typing stops face.** -/
def P7 (e : Entry) (past : Trace) : Prop :=
  ∀ u,
    (SignsInByFace u e →
      ∃ id, e.event.id? = some id ∧
        Since (fun e _ => Asks id u (fun _ r => ∃ s, r = .face u s) e ∧ FaceStarts u e) (TypingReported u) past) ∧
    (FaceStarts u e →
      ¬ Since (fun typing _ => TypingReported u typing ∧ e.before.now < typing.before.now + 4 * second)
        (FaceChosen u) past)

/-- An attempt of `u` ended with a face that did not match. -/
def Mismatch (u : Uid) (e : Entry) : Prop :=
  match e.event with
  | .camera _ v .mismatch _ => v = u
  | _ => False

/-- `u` signed in, or proved a change by typing. -/
def SignInOrProof (u : Uid) (e : Entry) : Prop :=
  SignsIn u e ∨ (e.event.about u ∧ e.out = .typed)

instance (u : Uid) (e : Entry) : Decidable (Mismatch u e) := by
  unfold Mismatch; split <;> infer_instance

instance (e : Event) (u : Uid) : Decidable (e.about u) := by
  unfold Event.about; split <;> infer_instance

instance (u : Uid) (e : Entry) : Decidable (SignsIn u e) := by
  unfold SignsIn; split <;> infer_instance

instance (u : Uid) (e : Entry) : Decidable (SignInOrProof u e) := by
  unfold SignInOrProof; infer_instance

def mismatches (u : Uid) : Trace → Nat
  | [] => 0
  | e :: past => if SignInOrProof u e then 0 else mismatches u past + if Mismatch u e then 1 else 0

/-- **P8 Five tries.** -/
def P8 (e : Entry) (past : Trace) : Prop := ∀ u, mismatches u (e :: past) ≤ 5

/-- At least two tries are left. A zero limit refuses every try. -/
def TwoTriesLeft (w : World) : Prop := w.tpmFails + 2 ≤ w.tpmMax

/-- **P9 Last TPM try.** When tessd reads the counter and sends a PIN, at least two tries are left. A step of tessd that
costs a try is the end of such a request. -/
def P9 (e : Entry) (past : Trace) : Prop :=
  (e.out = .sent → TwoTriesLeft e.before) ∧
  (∀ id, e.event.id? = some id → e.after.tpmFails ≠ e.before.tpmFails →
    Once (fun e _ => e.event.id? = some id ∧ e.out = .sent) past)

/-- **Not in the contract, but P1 to P9 lean on it.** tessd says that a PIN or password was right only if it was. -/
def Honest (e : Entry) (past : Trace) : Prop :=
  ∀ u, e.event.about u → (e.out = .typed ∨ e.out = .signedIn .pin ∨ e.out = .signedIn .password) →
    ∃ id, e.event.id? = some id ∧ Once (fun e _ => Asks id u (fun _ _ => True) e ∧ Typed false u e) past

/-- All of them. -/
def Safe (e : Entry) (past : Trace) : Prop :=
  P1 e past ∧ P2 e past ∧ P3 e past ∧ P4 e past ∧ P5 e past ∧ P6 e past ∧ P7 e past ∧ P8 e past ∧ P9 e past ∧
    Honest e past

/-- **P4 Other users**, for what tessd remembers about `u`: the sign-in, the ticket, the typing, the count of failures and
the camera work. This one has to look inside of tessd, as that is where these are. A step for a request of another
user, not root, changes none of it. -/
def P4Memory (s s' : State) (e : Event) (past : Trace) : Prop :=
  ∀ id peer u, e.id? = some id → peer ≠ 0 → peer ≠ u →
    (match e with
      | .request _ p _ _ _ => p = peer
      | _ => Once (fun e _ => ∃ v, Asks id v (fun p _ => p = peer) e) past) →
    s'.users u = s.users u ∧ (s'.attempts.filter (·.user = u)) = s.attempts.filter (·.user = u) ∧
      s'.world.disk u = s.world.disk u ∧ s'.cutoff u = s.cutoff u

end Tess
