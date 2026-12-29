import Tess.Spec

/-!
# Every state that the code can reach is safe

`Inv` ties what tessd remembers to what really happened. `inv_step` shows that every step keeps it, and
`safe_step` that it gives the properties.
-/

namespace Tess

/-! ## Since -/

theorem Since.mono {p q : Entry → Trace → Prop} {s r : Entry → Prop} (hp : ∀ e t, p e t → q e t)
    (hs : ∀ e, r e → s e) : ∀ {t : Trace}, Since p s t → Since q r t
  | [], h => h
  | _ :: _, .inl h => .inl (hp _ _ h)
  | _ :: _, .inr ⟨h, k⟩ => .inr ⟨fun x => h (hs _ x), Since.mono hp hs k⟩

theorem Since.keep {p : Entry → Trace → Prop} {s : Entry → Prop} {e : Entry} {t : Trace} (hs : ¬ s e)
    (h : Since p s t) : Since p s (e :: t) := .inr ⟨hs, h⟩

theorem Once.keep {p : Entry → Trace → Prop} {e : Entry} {t : Trace} (h : Once p t) : Once p (e :: t) :=
  .inr ⟨id, h⟩

theorem Since.once {p : Entry → Trace → Prop} {s : Entry → Prop} {t : Trace} (h : Since p s t) : Once p t :=
  h.mono (fun _ _ => id) (fun _ => False.elim)

/-! ## What must have happened -/

def TypedFact (u : Uid) (at_ : Time) : Trace → Prop :=
  Since (fun e _ => Typed false u e ∧ e.before.now = at_) Restart

def Asked (u : Uid) : Trace → Prop := Since (fun e _ => AppAsked u e) Restart

def WindowFact (op : Bool) (u : Uid) (at_ : Time) : Trace → Prop :=
  Since (fun e past => TypedInWindow op u e ∧ e.before.now = at_ ∧ Asked u past) (TicketEnds u)

def TicketFact (op : Bool) (u : Uid) (t : Secret) (at_ : Time) : Trace → Prop :=
  Since (fun e past => GotTicket u e ∧ e.out = .ticket t ∧ e.before.now = at_ ∧
      (op = true → Since (fun e _ => TypedInWindow true u e) (TicketEnds u) past)) (TicketEnds u)

def TypingFact (u : Uid) (at_ : Time) : Trace → Prop :=
  Since (fun e _ => TypingReported u e ∧ e.before.now = at_) (FaceChosen u)

def ProofFact (op : Bool) (id : ReqId) (u : Uid) : Trace → Prop :=
  Since (fun e past => Asks id u (fun _ r => Proved op u r e past) e) (fun e => TurnedOff u e ∨ Restart e)

/-- What tessd remembers of `u` is true. `n` is how many looks at their face are running. -/
structure UserInv (w : World) (t : Trace) (u : Uid) (m : User) (n : Nat) : Prop where
  session : ∀ ses, m.session = some ses → TypedFact u ses.signedIn t
  typedAt : ∀ x, m.typedAt = some x → TypedFact u x t
  window : ∀ x, m.typedForPolkit = some x → WindowFact false u x.now t ∧ (w.disk u = none → WindowFact true u x.now t)
  ticket : ∀ x, m.ticket = some x → TicketFact false u x.1 x.2 t ∧ (w.disk u = none → TicketFact true u x.1 x.2 t)
  prepared : ∀ x, m.prepared = some x → Asked u t
  typing : ∀ x, TypingFact u x t → ∃ a, (m.typing = some a ∨ m.started = some a) ∧ w.awake + x ≤ a + w.now ∧ a ≤ w.awake
  count : m.typedAt ≠ none → mismatches u t ≤ m.failures
  /-- A restart forgets the failures, but then no look can start before something is typed. -/
  untyped : m.typedAt = none → m.session = none ∧ n = 0 ∧ mismatches u t ≤ 5
  five : m.failures + n ≤ 5

/-- Request `id`, which waits for the check of what was typed, is what it seems. `op` is as in `Typed`. -/
def CheckFact (op : Bool) (id : ReqId) (u : Uid) (at_ : Time) (next : Next) (prepared : Bool) : Trace → Prop :=
  Since (fun e past =>
      Asks id u (fun peer r => match next with
        | .change _ => Proved op u r e past
        | .answer service => peer = 0 ∧ (service.polkit = true → TypedInWindow op u e)) e ∧
      Typed op u e ∧ e.before.now = at_ ∧ (prepared = true → Asked u past)) (TicketEnds u)

/-- Whose request it is, and that no other request has its number. -/
structure Owned (w : World) (t : Trace) (id : ReqId) (u : Uid) : Prop where
  old : id < w.nextId
  own : Once (fun e _ => Asks id u (fun peer _ => peer = 0 ∨ peer = u) e) t
  only : ∀ peer, Once (fun e _ => ∃ v, Asks id v (fun p _ => p = peer) e) t → peer = 0 ∨ peer = u

def WorkInv (w : World) (t : Trace) (id : ReqId) (u : Uid) (prepared : Bool) : Work → Prop
  | .check token how stamp next =>
    (how = .password → CheckFact true id u stamp.now next prepared t) ∧
    (how = .pin → w.disk u ≠ none ∧
      (IsPin w u token → CheckFact false id u stamp.now next prepared t) ∧
      Once (fun e _ => e.event.id? = some id ∧ e.out = .sent) t)
  | .change _ | .save .. => ProofFact false id u t ∧ (w.disk u = none → ProofFact true id u t)
  | .rewrap .. => True

structure AttemptInv (w : World) (t : Trace) (a : Attempt) : Prop where
  owned : Owned w t a.id a.user
  look : a.enroll = false → a.cancelled = false →
    Since (fun e _ => Asks a.id a.user (fun _ r => ∃ s, r = .face a.user s) e ∧ FaceStarts a.user e)
      (TypingReported a.user) t ∧
    Once (fun e _ => Asks a.id a.user (fun peer _ => peer = 0) e) t
  enroll : a.enroll = true → a.cancelled = false → ProofFact false a.id a.user t

structure Inv (s : State) (t : Trace) : Prop where
  user : ∀ u, UserInv s.world t u (s.users u) (running s.attempts u)
  busy : ∀ b, s.busy = some b → Owned s.world t b.id b.user ∧
    WorkInv s.world t b.id b.user (s.users b.user).prepared.isSome b.work
  attempt : ∀ a ∈ s.attempts, AttemptInv s.world t a
  fresh : ∀ id, Once (fun e _ => ∃ v, Asks id v (fun _ _ => True) e) t → id < s.world.nextId

/-! ## Facts stay true -/

/-- Entry `e` changes nothing that is remembered about `u`. -/
structure Calm (u : Uid) (e : Entry) : Prop where
  ends : ¬ TicketEnds u e
  typing : ¬ TypingReported u e
  mismatch : ¬ Mismatch u e

theorem Calm.off {u : Uid} {e : Entry} (h : Calm u e) : ¬ (TurnedOff u e ∨ Restart e) :=
  fun x => h.ends (x.elim (.inr ∘ .inl) (.inr ∘ .inr))

theorem Calm.restart {u : Uid} {e : Entry} (h : Calm u e) : ¬ Restart e := fun x => h.ends (.inr (.inr x))

theorem calm_other {u : Uid} {e : Entry} (h : ¬ e.event.about u) (hr : ¬ Restart e) : Calm u e := by
  obtain ⟨ev, o, w, w'⟩ := e
  cases ev <;> constructor <;> simp_all [TicketEnds, GotTicket, TurnedOff, TypingReported, Answered, Restart, Mismatch,
    Event.about] <;> split <;> simp_all

theorem calm_go {u v : Uid} {id io x o w w'} : Calm u ⟨.go id v io x, o, w, w'⟩ := by
  constructor <;> simp [TicketEnds, GotTicket, TurnedOff, TypingReported, Answered, Restart, Mismatch]

theorem calm_request {u : Uid} {id peer r io x o w w'} (ht : ∀ t, o ≠ .ticket t)
    (h : o = .ok → r ≠ .turnOff u ∧ r ≠ .faceCancel u) : Calm u ⟨.request id peer r io x, o, w, w'⟩ := by
  constructor
  · rintro (h1 | h1 | h1)
    · cases o <;> simp_all [GotTicket]
    · simp only [TurnedOff, Answered] at h1; exact (h h1.2.2).1 h1.2.1
    · simp [Restart] at h1
  · intro h1; simp only [TypingReported, Answered] at h1; exact (h h1.2.2).2 h1.2.1
  · simp [Mismatch]

theorem mismatches_keep {u : Uid} {e : Entry} {t : Trace} (h : ¬ Mismatch u e) :
    mismatches u (e :: t) ≤ mismatches u t := by
  simp only [mismatches, h, ite_false]; split <;> omega

/-- Time goes on, and the sleep of the computer only on one of the clocks. -/
def Later (w w' : World) : Prop := w.awake ≤ w'.awake ∧ w'.awake + w.now ≤ w.awake + w'.now

theorem Later.refl (w : World) : Later w w := ⟨Nat.le_refl _, Nat.le_refl _⟩

theorem UserInv.keep {w w' : World} {t : Trace} {u : Uid} {m : User} {n n' : Nat} {e : Entry}
    (h : UserInv w t u m n) (hc : Calm u e) (hw : Later w w') (hd : w'.disk u = none → w.disk u = none) (hn : n' ≤ n) :
    UserInv w' (e :: t) u m n' where
  session x hx := .keep hc.restart (h.session x hx)
  typedAt x hx := .keep hc.restart (h.typedAt x hx)
  window x hx := ⟨.keep hc.ends (h.window x hx).1, fun z => .keep hc.ends ((h.window x hx).2 (hd z))⟩
  ticket x hx := ⟨.keep hc.ends (h.ticket x hx).1, fun z => .keep hc.ends ((h.ticket x hx).2 (hd z))⟩
  prepared x hx := .keep hc.restart (h.prepared x hx)
  typing x hx := by
    rcases hx with hx | ⟨-, hx⟩
    · exact absurd hx.1 hc.typing
    · obtain ⟨a, h1, h2, h3⟩ := h.typing x hx
      obtain ⟨h4, h5⟩ := hw
      exact ⟨a, h1, by omega, by omega⟩
  count x := Nat.le_trans (mismatches_keep hc.mismatch) (h.count x)
  untyped x := by
    obtain ⟨h1, h2, h3⟩ := h.untyped x
    exact ⟨h1, by omega, Nat.le_trans (mismatches_keep hc.mismatch) h3⟩
  five := by have := h.five; omega

theorem Owned.keep {w w' : World} {t : Trace} {id : ReqId} {u : Uid} {e : Entry} (h : Owned w t id u)
    (hn : w.nextId ≤ w'.nextId) (he : ∀ v, ¬ Asks id v (fun _ _ => True) e) : Owned w' (e :: t) id u where
  old := Nat.lt_of_lt_of_le h.old hn
  own := h.own.keep
  only p hp := by
    rcases hp with ⟨v, hp⟩ | ⟨-, hp⟩
    · exact absurd (by unfold Asks at hp ⊢; split at hp <;> simp_all) (he v)
    · exact h.only p hp

theorem AttemptInv.keep {w w' : World} {t : Trace} {a : Attempt} {e : Entry} (h : AttemptInv w t a)
    (hn : w.nextId ≤ w'.nextId) (he : ∀ v, ¬ Asks a.id v (fun _ _ => True) e)
    (h1 : a.enroll = false → a.cancelled = false → ¬ TypingReported a.user e)
    (h2 : a.enroll = true → a.cancelled = false → ¬ (TurnedOff a.user e ∨ Restart e)) : AttemptInv w' (e :: t) a where
  owned := h.owned.keep hn he
  look x y := ⟨.keep (h1 x y) (h.look x y).1, (h.look x y).2.keep⟩
  enroll x y := .keep (h2 x y) (h.enroll x y)

theorem WorkInv.keep {w w' : World} {t : Trace} {id : ReqId} {u : Uid} {p : Bool} {work : Work} {e : Entry}
    (h : WorkInv w t id u p work) (hc : Calm u e) (hd : w'.disk u = w.disk u) : WorkInv w' (e :: t) id u p work := by
  cases work with
  | check token how stamp next =>
    refine ⟨fun x => .keep hc.ends (h.1 x), fun x => ⟨hd ▸ (h.2 x).1, fun y => ?_, (h.2 x).2.2.keep⟩⟩
    exact .keep hc.ends ((h.2 x).2.1 (by unfold IsPin at y ⊢; rwa [hd] at y))
  | change | save => exact ⟨.keep hc.off h.1, fun x => .keep hc.off (h.2 (hd ▸ x))⟩
  | rewrap => trivial

/-! ## Attempts -/

theorem running_cons (a : Attempt) (as : List Attempt) (u : Uid) :
    running (a :: as) u = running as u + if a.user = u ∧ a.enroll = false then 1 else 0 := by
  unfold running; by_cases h : a.user = u ∧ a.enroll = false <;> simp [h]

theorem running_cancel (as : List Attempt) (u v : Uid) (b : Bool) :
    running (as.map fun a => if a.user = u && a.enroll = b then { a with cancelled := true } else a) v
      = running as v := by
  induction as with
  | nil => rfl
  | cons a as ih => rw [List.map_cons, running_cons, running_cons, ih]; split <;> rfl

theorem running_drop_le (as : List Attempt) (id : ReqId) (u : Uid) :
    running (as.filter fun x => x.id ≠ id) u ≤ running as u := by
  induction as with
  | nil => exact Nat.le_refl _
  | cons a as ih =>
    rw [List.filter_cons, running_cons]
    split
    · rw [running_cons]; omega
    · omega

theorem running_drop {as : List Attempt} {a : Attempt} (h : a ∈ as) (he : a.enroll = false) :
    running (as.filter fun x => x.id ≠ a.id) a.user + 1 ≤ running as a.user := by
  induction as with
  | nil => cases h
  | cons b as ih =>
    rw [List.filter_cons, running_cons]
    rcases List.mem_cons.1 h with rfl | h
    · have := running_drop_le as a.id a.user
      simp only [ne_eq, not_true, decide_false, Bool.false_eq_true, ite_false, he, and_self, ite_true]
      simp only [ne_eq] at this
      omega
    · have := ih h
      split
      · rw [running_cons]; omega
      · omega

/-! ## From one user to all

A step for a request of `u` leaves everyone else alone, so it is enough to look at `u`. -/

theorem not_asks_other {id : ReqId} {u v : Uid} {p : Uid → Request → Prop} {e : Entry} (h : e.event.about u)
    (hv : v ≠ u) : ¬ Asks id v p e := by
  unfold Asks Event.about at *; split at h <;> simp_all <;> omega

theorem other {e : Event} {u v : Uid} (h : e.about u) (hv : v ≠ u) : ¬ e.about v := by
  unfold Event.about at *; split at h <;> simp_all <;> omega

theorem not_restart {e : Entry} {u : Uid} (h : e.event.about u) : ¬ Restart e := by
  unfold Event.about at h; unfold Restart; split at h <;> simp_all

/-- A step for `u` keeps the invariant if it does so for `u`. -/
theorem inv_of {s s' : State} {t : Trace} {e : Entry} (h : Inv s t) (u : Uid) (ha : e.event.about u)
    (hw : Later s.world s'.world) (hn : s.world.nextId ≤ s'.world.nextId)
    (hd : ∀ v, v ≠ u → s'.world.disk v = s.world.disk v) (hu : ∀ v, v ≠ u → s'.users v = s.users v)
    (hr : ∀ v, v ≠ u → running s'.attempts v ≤ running s.attempts v)
    (hi : ∀ id v, Asks id v (fun _ _ => True) e → id < s'.world.nextId)
    (U : UserInv s'.world (e :: t) u (s'.users u) (running s'.attempts u))
    (B : ∀ b, s'.busy = some b → Owned s'.world (e :: t) b.id b.user ∧
      WorkInv s'.world (e :: t) b.id b.user (s'.users b.user).prepared.isSome b.work)
    (A : ∀ a ∈ s'.attempts, AttemptInv s'.world (e :: t) a) : Inv s' (e :: t) where
  user v := by
    by_cases hv : v = u
    · exact hv ▸ U
    · rw [hu v hv]
      exact (h.user v).keep (calm_other (other ha hv) (not_restart ha)) hw (by rw [hd v hv]; exact id) (hr v hv)
  busy := B
  attempt := A
  fresh id hx := by
    rcases hx with ⟨v, hx⟩ | ⟨-, hx⟩
    · exact hi id v hx
    · exact Nat.lt_of_lt_of_le (h.fresh id hx) hn

/-- What a step may do to the file of `u`. -/
def DiskOk (u : Uid) (e : Entry) (past : Trace) : Prop :=
  (∃ id, e.event.id? = some id ∧
    Once (fun e _ => Asks id u (fun peer _ => peer = 0 ∨ peer = u) e) (e :: past)) ∧
  (FirstPin u e → FromProof true u e past ∧ (e.before.account u).status ≠ .locked) ∧
  (PinReplaced u e → FromProof false u e past ∧ (e.before.account u).status ≠ .locked) ∧
  (FaceAdded u e → FromProof false u e past ∧ (e.before.account u).status ≠ .locked) ∧
  (FaceEasier u e → FromProof false u e past)

/-- What a step may answer. -/
def OutOk (u : Uid) (e : Entry) (past : Trace) : Prop :=
  let root := ∃ id, e.event.id? = some id ∧ Once (fun e _ => Asks id u (fun peer _ => peer = 0) e) (e :: past)
  let honest := ∃ id, e.event.id? = some id ∧ Once (fun e _ => Asks id u (fun _ _ => True) e ∧ Typed false u e) past
  match e.out with
  | .signedIn .face => root ∧ (e.before.account u).status ≠ .locked ∧
    Since (fun typed _ => Typed false u typed ∧ e.before.now ≤ typed.before.now + 72 * hour) Restart past ∧
    ∃ id, e.event.id? = some id ∧
      Since (fun e _ => Asks id u (fun _ r => ∃ s, r = .face u s) e ∧ FaceStarts u e) (TypingReported u) past
  | .signedIn _ => root ∧ (e.before.account u).status ≠ .locked ∧ honest
  | .typed => honest
  | .ticket _ => root ∧
    Since (fun typed before =>
        TypedInWindow false u typed ∧ e.before.now < typed.before.now + 10 * second ∧
        Since (fun e _ => AppAsked u e) Restart before)
      (TicketEnds u) past
  | .started => FaceStarts u e →
      ¬ Since (fun typing _ => TypingReported u typing ∧ e.before.now < typing.before.now + 4 * second)
        (FaceChosen u) past
  | .sent => TwoTriesLeft e.before
  | _ => True

theorem got_ticket {u : Uid} {e : Entry} (h : GotTicket u e) : e.event.about u ∧ ∃ t, e.out = .ticket t := by
  unfold GotTicket at h; split at h <;> simp_all [Event.about]

theorem face_starts {u : Uid} {e : Entry} (h : FaceStarts u e) : e.event.about u ∧ e.out = .started := by
  unfold FaceStarts at h; split at h <;> simp_all [Event.about, Request.user]

theorem same_disk {u : Uid} {e : Entry} (h : e.after.disk u = e.before.disk u) :
    ¬ FirstPin u e ∧ ¬ PinReplaced u e ∧ ¬ FaceAdded u e ∧ ¬ FaceEasier u e := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · simp only [FirstPin, h]; simp
  · simp only [PinReplaced, h]; split <;> simp_all
  · simp only [FaceAdded, h]; split <;> simp_all
  · simp only [FaceEasier, h]; split <;> simp_all

theorem safe_of {s' : State} {t : Trace} {e : Entry} (h : Inv s' (e :: t)) (u : Uid) (ha : e.event.about u)
    (hd : ∀ v, v ≠ u → e.after.disk v = e.before.disk v)
    (D : e.after.disk u = e.before.disk u ∨ DiskOk u e t) (O : OutOk u e t)
    (T : e.after.tpmFails = e.before.tpmFails ∨
      ∀ id, e.event.id? = some id → Once (fun e _ => e.event.id? = some id ∧ e.out = .sent) t) : Safe e t := by
  have eq : ∀ v, e.event.about v → v = u := fun v hv => Classical.byContradiction fun x => other ha x hv
  have eqd : ∀ v, e.after.disk v ≠ e.before.disk v → v = u := fun v hv =>
    Classical.byContradiction fun x => hv (hd v x)
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · intro v hv
    obtain ⟨hv', x, hx⟩ := got_ticket hv
    obtain rfl := eq v hv'
    simp only [OutOk, hx] at O; exact O.2
  · intro v hv
    have : v = u := eqd v fun x => (same_disk x).1 hv
    subst this
    rcases D with D | D
    · exact absurd hv (same_disk D).1
    · exact (D.2.1 hv).1
  · intro v hv
    have : v = u := eqd v fun x => by have := same_disk x; grind
    subst this
    rcases D with D | D
    · have := same_disk D; grind
    · rcases hv with hv | hv | hv
      · exact (D.2.2.1 hv).1
      · exact (D.2.2.2.1 hv).1
      · exact D.2.2.2.2 hv
  · intro v
    constructor
    · intro hv
      obtain rfl := eqd v hv
      exact (D.resolve_left hv).1
    · rintro (⟨hv, hx⟩ | hv)
      · obtain rfl := eq v hv
        unfold OutOk at O; split at hx
        · next m hm => cases m <;> simp only [hm] at O <;> exact O.1
        · exact hx.elim
      · obtain ⟨hv', x, hx⟩ := got_ticket hv
        obtain rfl := eq v hv'
        simp only [OutOk, hx] at O; exact O.1
  · intro v hl
    refine ⟨?_, ?_, ?_, ?_⟩
    · rintro ⟨hv, hx⟩
      obtain rfl := eq v hv
      unfold OutOk at O; split at hx
      · next m hm => cases m <;> simp only [hm] at O <;> exact O.2.1 hl
      · exact hx.elim
    all_goals
      intro hv
      have : v = u := eqd v fun x => by have := same_disk x; grind
      subst this
      rcases D with D | D
      · have := same_disk D; grind
      · have := D.2; grind
  · rintro v ⟨hv, hx⟩
    obtain rfl := eq v hv
    simp only [OutOk, hx] at O; exact O.2.2.1
  · intro v
    constructor
    · rintro ⟨hv, hx⟩
      obtain rfl := eq v hv
      simp only [OutOk, hx] at O; exact O.2.2.2
    · intro hv
      obtain ⟨hv', hx⟩ := face_starts hv
      obtain rfl := eq v hv'
      simp only [OutOk, hx] at O; exact O hv
  · intro v
    have k := h.user v
    cases hv : (s'.users v).typedAt with
    | none => exact (k.untyped hv).2.2
    | some _ =>
      have := k.count (by rw [hv]; nofun)
      have := k.five
      omega
  · constructor
    · intro hx; simp only [OutOk, hx] at O; exact O
    · intro id hid hx; exact (T.resolve_left hx) id hid
  · intro v hv hx
    obtain rfl := eq v hv
    unfold OutOk at O
    rcases hx with hx | hx | hx <;> simp only [hx] at O
    · exact O
    · exact O.2.2
    · exact O.2.2

/-- Nothing happened to anyone. -/
theorem idle_safe {s' : State} {t : Trace} {e : Entry} (h : Inv s' (e :: t)) (ha : ∀ v, ¬ e.event.about v)
    (hi : e.event.id? = none) (ho : e.out = .quiet) (hd : e.after.disk = e.before.disk) : Safe e t := by
  have sd := fun v => same_disk (e := e) (u := v) (by rw [hd])
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · exact fun v hv => absurd (got_ticket hv).1 (ha v)
  · exact fun v hv => absurd hv (sd v).1
  · intro v hv; have := sd v; grind
  · exact fun v => ⟨fun y => absurd (by rw [hd]) y, fun y => absurd (y.elim (·.1) fun z => (got_ticket z).1) (ha v)⟩
  · exact fun v _ => ⟨fun y => ha v y.1, (sd v).1, (sd v).2.1, (sd v).2.2.1⟩
  · exact fun v hv => absurd hv.1 (ha v)
  · exact fun v => ⟨fun hv => absurd hv.1 (ha v), fun hv => absurd (face_starts hv).1 (ha v)⟩
  · intro v
    have k := h.user v
    cases hv : (s'.users v).typedAt with
    | none => exact (k.untyped hv).2.2
    | some _ =>
      have := k.count (by rw [hv]; nofun)
      have := k.five
      omega
  · exact ⟨fun y => absurd (ho.symm.trans y) nofun, fun id y => absurd (hi.symm.trans y) nofun⟩
  · exact fun v hv => absurd hv (ha v)

/-! ## A request comes in -/

/-- The fixed code. -/
abbrev fixed : Code := {}

/-- tessd starts on request `id`: nothing holds the lock, and the number is new. -/
structure Starts (s : State) (t : Trace) (id : ReqId) (peer : Uid) (r : Request) : Prop where
  inv : Inv s t
  free : s.busy = none
  lt : id < s.world.nextId
  new : ¬ Once (fun e _ => ∃ v, Asks id v (fun _ _ => True) e) t
  caller : peer = 0 ∨ peer = r.user
  root : rootOnly r = true → peer = 0

/-- The entry of a request that led from `s` to `s'`. -/
def reqEntry (s : State) (id : ReqId) (peer : Uid) (r : Request) (io : Io) (x : Nat) (s' : State) (o : Out) : Entry :=
  ⟨.request id peer r io x, o, { s.world with nextId := id }, s'.world⟩

def Good (s' : State) (e : Entry) (t : Trace) : Prop := Inv s' (e :: t) ∧ Safe e t

theorem asks_mono {id : ReqId} {v : Uid} {p : Uid → Request → Prop} {e : Entry} (h : Asks id v p e) :
    Asks id v (fun _ _ => True) e := by
  unfold Asks at *; split at h <;> simp_all

section Request
variable {s : State} {t : Trace} {id : ReqId} {peer : Uid} {r : Request} {io : Io} {x : Nat}

theorem Starts.fresh (h : Starts s t id peer r) {v : Uid} {p : Uid → Request → Prop}
    (hx : Once (fun e _ => Asks id v p e) t) : False :=
  h.new (hx.mono (fun _ _ hy => ⟨v, asks_mono hy⟩) (fun _ y => y))

theorem Starts.asks (_ : Starts s t id peer r) {p : Uid → Request → Prop} (hp : p peer r) (s' : State) (o : Out) :
    Asks id r.user p (reqEntry s id peer r io x s' o) := ⟨rfl, rfl, hp⟩

theorem Starts.owned (h : Starts s t id peer r) {s' : State} {o : Out} {w : World}
    (hn : s.world.nextId ≤ w.nextId) : Owned w (reqEntry s id peer r io x s' o :: t) id r.user where
  old := Nat.lt_of_lt_of_le h.lt hn
  own := .inl (h.asks (io := io) (x := x) h.caller s' o)
  only p hp := by
    rcases hp with ⟨v, hp⟩ | ⟨-, hp⟩
    · have : peer = p := hp.2.2
      exact this ▸ h.caller
    · exact (h.new (hp.mono (fun _ _ ⟨v, hv⟩ => ⟨v, asks_mono hv⟩) fun _ y => y)).elim

/-- Attempts that go on. -/
theorem Starts.attempts (h : Starts s t id peer r) {s' : State} {o : Out}
    (hn : s.world.nextId ≤ s'.world.nextId) {a : Attempt} (ha : a ∈ s.attempts)
    (h1 : a.enroll = false → a.cancelled = false → ¬ TypingReported a.user (reqEntry s id peer r io x s' o))
    (h2 : a.enroll = true → a.cancelled = false → ¬ TurnedOff a.user (reqEntry s id peer r io x s' o)) :
    AttemptInv s'.world (reqEntry s id peer r io x s' o :: t) a := by
  have k := h.inv.attempt a ha
  refine k.keep hn (fun v hv => ?_) h1 (fun z z' y => y.elim (h2 z z') (by simp [Restart, reqEntry]))
  obtain rfl : id = a.id := hv.1
  exact h.fresh k.owned.own

/-- What has to be shown when a request changed only what belongs to its user. -/
theorem Starts.good (h : Starts s t id peer r) {s' : State} {o : Out} {d : Option Disk}
    (hw : s'.world = { s.world with disk := upd s.world.disk r.user d })
    (hu : ∀ v, v ≠ r.user → s'.users v = s.users v)
    (hr : ∀ v, v ≠ r.user → running s'.attempts v ≤ running s.attempts v)
    (U : UserInv s'.world (reqEntry s id peer r io x s' o :: t) r.user (s'.users r.user) (running s'.attempts r.user))
    (B : ∀ b, s'.busy = some b → Owned s'.world (reqEntry s id peer r io x s' o :: t) b.id b.user ∧
      WorkInv s'.world (reqEntry s id peer r io x s' o :: t) b.id b.user (s'.users b.user).prepared.isSome b.work)
    (A : ∀ a ∈ s'.attempts, AttemptInv s'.world (reqEntry s id peer r io x s' o :: t) a)
    (D : d = s.world.disk r.user ∨ DiskOk r.user (reqEntry s id peer r io x s' o) t)
    (O : OutOk r.user (reqEntry s id peer r io x s' o) t) : Good s' (reqEntry s id peer r io x s' o) t := by
  have ha : (reqEntry s id peer r io x s' o).event.about r.user := rfl
  have hd : ∀ v, v ≠ r.user → s'.world.disk v = s.world.disk v := fun v hv => by rw [hw]; simp [upd, hv]
  have hdu : s'.world.disk r.user = d := by rw [hw]; simp [upd]
  have i : Inv s' (reqEntry s id peer r io x s' o :: t) :=
    inv_of h.inv r.user ha (by rw [hw]; exact Later.refl _) (by rw [hw]; exact Nat.le_refl _) hd hu hr
      (fun i v hv => by
        obtain rfl : id = i := hv.1
        rw [hw]; exact h.lt) U B A
  refine ⟨i, safe_of i r.user ha hd (D.imp_left fun y => ?_) O (.inl ?_)⟩
  · exact hdu.trans y
  · show s'.world.tpmFails = s.world.tpmFails; rw [hw]

/-- Answers that promise nothing. -/
def Plain : Out → Prop
  | .quiet | .wait | .status | .ok | .denied _ | .error => True
  | _ => False

theorem Plain.out {u : Uid} {e : Entry} (h : Plain e.out) : OutOk u e t := by
  unfold OutOk; split <;> simp_all [Plain]

theorem Plain.ticket {o : Out} (h : Plain o) (y : Secret) : o ≠ .ticket y := by rintro rfl; exact h

theorem world_same (w : World) (u : Uid) : w = { w with disk := upd w.disk u (w.disk u) } := by
  have : upd w.disk u (w.disk u) = w.disk := by funext v; unfold upd; split <;> simp_all
  rw [this]

theorem Starts.same_attempts (h : Starts s t id peer r) {s' : State} {o : Out}
    (hc : Calm r.user (reqEntry s id peer r io x s' o))
    (hn : s.world.nextId ≤ s'.world.nextId) : ∀ a ∈ s.attempts,
      AttemptInv s'.world (reqEntry s id peer r io x s' o :: t) a := fun a ha => by
  by_cases hv : a.user = r.user
  · exact h.attempts hn ha (fun _ _ => hv ▸ hc.typing) (fun _ _ y => hc.off (.inl (hv ▸ y)))
  · have := calm_other (u := a.user) (e := reqEntry s id peer r io x s' o)
      (fun y => hv (Eq.symm y)) (by simp [Restart, reqEntry])
    exact h.attempts hn ha (fun _ _ => this.typing) (fun _ _ y => this.off (.inl y))

/-- Nothing changed. -/
theorem Starts.nothing (h : Starts s t id peer r) {o : Out} (hp : Plain o) (hk : o ≠ .ok) :
    Good s (reqEntry s id peer r io x s o) t := by
  have hc : Calm r.user (reqEntry s id peer r io x s o) := calm_request hp.ticket fun y => absurd y hk
  exact h.good (d := s.world.disk r.user) (world_same _ _) (fun _ _ => rfl) (fun _ _ => Nat.le_refl _)
    ((h.inv.user _).keep hc (Later.refl _) (fun y => y) (Nat.le_refl _))
    (fun b hb => by rw [h.free] at hb; cases hb) (h.same_attempts hc (Nat.le_refl _)) (.inl rfl) hp.out

theorem start_check {u : Uid} {token : Secret} {p : Bool} {how : How}
    (h : startCheck fixed s u token p io pin = .ok how) :
    usable s.world u = true ∧ (how = .password → token = (s.world.account u).password) ∧
      (how = .pin → s.world.disk u ≠ none ∧ TwoTriesLeft s.world) := by
  unfold startCheck at h
  split at h
  · (repeat' split at h) <;> simp_all <;> subst h <;> simp_all
  · split at h
    · cases h
    split at h
    · simp_all; subst h; simp_all
    split at h
    · cases h
    split at h
    · cases h
    split at h
    · cases h
    next hx =>
    cases h
    simp [attemptAllowed] at hx
    refine ⟨by simp_all, nofun, fun _ => ⟨by simp_all, ?_⟩⟩
    unfold TwoTriesLeft; omega

/-- A background sign-in service cannot take the PIN branch, even when the token is the right PIN. -/
theorem background_no_pin (svc : Service) (hs : svc.signIn = true) (hf : s.world.seat ≠ some u) :
    startCheck fixed s u token prepared io (pinEnabled s u (.answer svc)) ≠ .ok .pin := by
  simp [pinEnabled, hs, hf, startCheck]
  intro h
  (repeat' split at h) <;> cases h

theorem start_check_refused {u : Uid} {token : Secret} {p : Bool} {out : Out}
    (h : startCheck fixed s u token p io pin = .error out) : Plain out ∧ out ≠ .ok := by
  unfold startCheck at h
  (repeat' split at h) <;> cases h <;> exact ⟨trivial, nofun⟩

/-- A request whose secret has to be checked first. -/
theorem Starts.check (h : Starts s t id peer r) {token : Secret} {p : Bool} {next : Next}
    (ht : r.typed = some token)
    (hn : ∀ op s' o, Typed op r.user (reqEntry s id peer r io x s' o) → match next with
      | .change _ => Proved op r.user r (reqEntry s id peer r io x s' o) t
      | .answer service => peer = 0 ∧
        (service.polkit = true → TypedInWindow op r.user (reqEntry s id peer r io x s' o))) :
    let q := beginCheck fixed s id r.user token p next io
    Good q.1 (reqEntry s id peer r io x q.1 q.2) t := by
  intro q
  cases hc : startCheck fixed s r.user token p io (pinEnabled s r.user next) with
  | error why =>
    have : q = (s, why) := by simp only [q, beginCheck, hc]
    obtain ⟨h1, h2⟩ := start_check_refused hc
    rw [this]; exact h.nothing h1 h2
  | ok how =>
    obtain ⟨-, hpw, hpin⟩ := start_check hc
    let b : Busy := ⟨id, r.user, .check token how ⟨s.world.now, s.world.awake⟩ next⟩
    have hq : q = (s.setBusy (some b), how.out) := by
      simp only [q, beginCheck, hc, b]
    rw [hq]
    generalize ho : how.out = o
    have hout : o = .wait ∨ o = .sent := by subst ho; cases how <;> simp [How.out]
    have hcalm : Calm r.user (reqEntry s id peer r io x (s.setBusy (some b)) o) :=
      calm_request (by rcases hout with rfl | rfl <;> nofun) (by rcases hout with rfl | rfl <;> nofun)
    have hprep : (s.users r.user).prepared.isSome = true → Asked r.user t := fun y => by
      obtain ⟨a, ha⟩ := Option.isSome_iff_exists.1 y
      exact (h.inv.user r.user).prepared a ha
    have fact : ∀ op, Typed op r.user (reqEntry s id peer r io x (s.setBusy (some b)) o) →
        CheckFact op id r.user s.world.now next (s.users r.user).prepared.isSome
          (reqEntry s id peer r io x (s.setBusy (some b)) o :: t) := fun op hty => by
      refine .inl ⟨⟨rfl, rfl, ?_⟩, hty, rfl, hprep⟩
      have := hn op _ _ hty
      cases next <;> exact this
    refine h.good (d := s.world.disk r.user) (world_same _ _) (fun _ _ => rfl) (fun _ _ => Nat.le_refl _)
      ((h.inv.user _).keep hcalm (Later.refl _) (fun y => y) (Nat.le_refl _)) ?_
      (h.same_attempts hcalm (Nat.le_refl _)) (.inl rfl) ?_
    · intro b' hb'
      obtain rfl : b = b' := Option.some.inj hb'
      refine ⟨h.owned (Nat.le_refl _), fun y => ?_, fun y => ⟨(hpin y).1, fun z => ?_, ?_⟩⟩
      · exact fact true ⟨rfl, hout, by simp only [ht]; exact .inl (hpw y)⟩
      · exact fact false ⟨rfl, hout, by simp only [ht]; exact .inr ⟨trivial, z⟩⟩
      · refine .inl ⟨rfl, ?_⟩
        rw [show how = .pin from y] at ho; exact ho.symm
    · rcases hout with rfl | rfl
      · exact trivial
      · refine (hpin ?_).2
        cases how
        · cases ho
        · rfl

/-- `u` got a good ticket and shows it now. -/
theorem ticket_fact {u : Uid} {m : User} {n : Nat} {y : Secret} (h : UserInv s.world t u m n)
    (hv : validTicket s.world m y = true) :
    GoodTicket false u y s.world.now t ∧ (s.world.disk u = none → GoodTicket true u y s.world.now t) := by
  unfold validTicket at hv
  split at hv
  · next known made hm =>
    simp only [Bool.and_eq_true, decide_eq_true_eq] at hv
    obtain ⟨hlt, rfl⟩ := hv
    have k := h.ticket _ hm
    have go : ∀ op, TicketFact op u known made t → GoodTicket op u known s.world.now t := fun op k =>
      k.mono (fun e past ⟨h1, h2, h3, h4⟩ => ⟨h1, h2, by simp only [h3]; omega, h4⟩) (fun _ y => y)
    exact ⟨go _ k.1, fun z => go _ (k.2 z)⟩
  · cases hv

/-- `faceSettings`, once it may. -/
theorem Starts.turn (h : Starts s t id peer r) {on : FacePrefs} (hr : r ≠ .turnOff r.user ∧ r ≠ .faceCancel r.user)
    (hp : ∀ s' o d, s.world.disk r.user = some d → d.prefs.easier on = true →
      FromProof false r.user (reqEntry s id peer r io x s' o) t) :
    let q := setPrefs s r.user on io
    Good q.1 (reqEntry s id peer r io x q.1 q.2) t := by
  intro q
  cases hd : s.world.disk r.user with
  | none =>
    have : q = (s, .denied .notEnrolled) := by simp only [q, setPrefs, hd]
    rw [this]; exact h.nothing trivial nofun
  | some d =>
    by_cases hio : io = .diskFails
    · have : q = (s, .error) := by simp only [q, setPrefs, hd, hio, ite_true]
      rw [this]; exact h.nothing trivial nofun
    · have : q = (s.setDisk r.user (some { d with prefs := on }) (on != d.prefs), .ok) := by
        simp only [q, setPrefs, hd, hio, ite_false]
      rw [this]
      generalize hs : s.setDisk r.user (some { d with prefs := on }) (on != d.prefs) = s'
      have hw : s'.world = { s.world with disk := upd s.world.disk r.user (some { d with prefs := on }) } := by
        rw [← hs]; rfl
      have hcalm : Calm r.user (reqEntry s id peer r io x s' .ok) := calm_request nofun fun _ => hr
      have h1 : (reqEntry s id peer r io x s' .ok).before.disk r.user = some d := hd
      have h2 : (reqEntry s id peer r io x s' .ok).after.disk r.user = some { d with prefs := on } := by
        show s'.world.disk r.user = _; rw [hw]; simp [upd]
      refine h.good hw (fun _ _ => by rw [← hs]; rfl) (fun _ _ => by rw [← hs]; exact Nat.le_refl _)
        (by
          have : UserInv s'.world (reqEntry s id peer r io x s' .ok :: t) r.user (s.users r.user) (running s.attempts r.user) :=
            (h.inv.user _).keep hcalm (by rw [hw]; exact Later.refl _) (by rw [hd]; intro y; have := h2.symm.trans y; cases this)
              (Nat.le_refl _)
          rw [← hs] at this ⊢; exact this)
        (fun b hb => by rw [← hs] at hb; have : s.busy = some b := hb; rw [h.free] at this; cases this)
        (by have := h.same_attempts hcalm (by rw [hw]; exact Nat.le_refl _); rw [← hs] at this ⊢; exact this)
        (.inr ⟨⟨id, rfl, .inl (h.asks h.caller _ _)⟩, ?_, ?_, ?_, ?_⟩) trivial
      · rintro ⟨y, -⟩; rw [h1] at y; cases y
      · intro y; simp only [PinReplaced, h1, h2, ne_eq, not_true] at y
      · intro y; simp only [FaceAdded, h1, h2] at y; simp only [Option.bind_some] at y; split at y <;> simp_all
      · intro y; simp only [FaceEasier, h1, h2] at y; exact hp _ _ d hd y

/-- An enrollment starts. -/
theorem Starts.enroll (h : Starts s t id peer r) (hr : r ≠ .turnOff r.user ∧ r ≠ .faceCancel r.user)
    (hf : ∀ v z, r ≠ .face v z)
    (hp : ∀ s' o, Proved false r.user r (reqEntry s id peer r io x s' o) t) :
    let q := startEnroll s id r.user
    Good q.1 (reqEntry s id peer r io x q.1 q.2) t := by
  intro q
  cases hd : (s.users r.user).session with
  | none =>
    have : q = (s, .denied .faceNotEstablished) := by simp only [q, startEnroll, hd]
    rw [this]; exact h.nothing trivial nofun
  | some ses =>
    let a : Attempt := ⟨id, r.user, true, s.world.now, false⟩
    have : q = ({ s with attempts := a :: s.attempts }, .started) := by simp only [q, startEnroll, hd, a]
    rw [this]
    have hcalm : Calm r.user (reqEntry s id peer r io x { s with attempts := a :: s.attempts } .started) :=
      calm_request nofun nofun
    have hrun : ∀ v, running (a :: s.attempts) v = running s.attempts v := fun v => by
      rw [running_cons]; simp [a]
    refine h.good (d := s.world.disk r.user) (world_same _ _) (fun _ _ => rfl) (fun v _ => Nat.le_of_eq (hrun v))
      ((h.inv.user _).keep hcalm (Later.refl _) (fun y => y) (Nat.le_of_eq (hrun _)))
      (fun b hb => by have : s.busy = some b := hb; rw [h.free] at this; cases this) ?_ (.inl rfl) ?_
    · intro b hb
      rcases List.mem_cons.1 hb with rfl | hb
      · exact ⟨h.owned (Nat.le_refl _), nofun, fun _ _ => .inl ⟨rfl, rfl, hp _ _⟩⟩
      · exact h.same_attempts hcalm (Nat.le_refl _) b hb
    · intro y
      unfold FaceStarts reqEntry at y
      dsimp only at y
      split at y
      · next he => cases he; exact (hf _ _ rfl).elim
      · exact y.elim

/-- What `prove` was given is what the request says. -/
def ProofOf (r : Request) (proof : Proof) : Prop :=
  match r with
  | .setPin _ p _ _ | .faceEnroll _ p | .faceSettings _ _ (some p) => p = proof
  | _ => False

theorem ProofOf.typed {token : Secret} (h : ProofOf r (.typed token)) : r.typed = some token := by
  unfold ProofOf at h; split at h <;> simp_all [Request.typed]

theorem ProofOf.proved {proof : Proof} {op : Bool} {u : Uid} {e : Entry} (h : ProofOf r proof)
    (hp : match (generalizing := false) proof with | .typed _ => Typed op u e | .ticket y => GoodTicket op u y e.before.now t) :
    Proved op u r e t := by
  unfold ProofOf at h; unfold Proved; split at h <;> cases proof <;> simp_all

theorem ProofOf.other {proof : Proof} (h : ProofOf r proof) :
    (r ≠ .turnOff r.user ∧ r ≠ .faceCancel r.user) ∧ ∀ v z, r ≠ .face v z := by
  unfold ProofOf at h; split at h <;> simp_all

/-- `prove` and what follows at once. -/
theorem Starts.change (h : Starts s t id peer r) {proof : Proof} {p : Bool} {ch : Change} (hp : ProofOf r proof) :
    let q := beginChange fixed s id r.user proof p ch io
    Good q.1 (reqEntry s id peer r io x q.1 q.2) t := by
  intro q
  cases hu : usable s.world r.user with
  | false =>
    have : q = (s, .denied .notPermitted) := by simp [q, beginChange, hu]
    rw [this]; exact h.nothing trivial nofun
  | true =>
    cases proof with
    | typed token =>
      have : q = beginCheck fixed s id r.user token p (.change ch) io := by simp [q, beginChange, hu]
      rw [this]
      exact h.check hp.typed fun op s' o hty => hp.proved hty
    | ticket y =>
      cases hv : validTicket s.world (s.users r.user) y with
      | false =>
        have : q = (s, .denied .notAuthorized) := by simp [q, beginChange, hu, hv]
        rw [this]; exact h.nothing trivial nofun
      | true =>
        obtain ⟨g1, g2⟩ := ticket_fact (h.inv.user r.user) hv
        have proved : ∀ s' o, Proved false r.user r (reqEntry s id peer r io x s' o) t := fun _ _ => hp.proved g1
        cases ch with
        | enroll =>
          have : q = startEnroll s id r.user := by simp [q, beginChange, hu, hv]
          rw [this]; exact h.enroll hp.other.1 hp.other.2 proved
        | easier prefs =>
          have : q = setPrefs s r.user prefs io := by simp [q, beginChange, hu, hv]
          rw [this]; exact h.turn hp.other.1 fun s' o d _ _ => .inl ⟨rfl, rfl, proved s' o⟩
        | setPin pin ok =>
          let b : Busy := ⟨id, r.user, .change (.setPin pin ok)⟩
          have : q = (s.setBusy (some b), .wait) := by simp [q, beginChange, hu, hv, b]
          rw [this]
          have hcalm : Calm r.user (reqEntry s id peer r io x (s.setBusy (some b)) .wait) := calm_request nofun nofun
          refine h.good (d := s.world.disk r.user) (world_same _ _) (fun _ _ => rfl) (fun _ _ => Nat.le_refl _)
            ((h.inv.user _).keep hcalm (Later.refl _) (fun y => y) (Nat.le_refl _)) ?_
            (h.same_attempts hcalm (Nat.le_refl _)) (.inl rfl) trivial
          intro b' hb'
          obtain rfl : b = b' := Option.some.inj hb'
          exact ⟨h.owned (Nat.le_refl _), .inl ⟨rfl, rfl, proved _ _⟩, fun z => .inl ⟨rfl, rfl, hp.proved (g2 z)⟩⟩

theorem Since.pick {α : Type} {p : α → Entry → Trace → Prop} {f : Entry → α} {q : α → Prop} {z : Entry → Prop} :
    ∀ {t : Trace}, Since (fun e past => p (f e) e past ∧ q (f e)) z t →
      ∃ a, q a ∧ Since (fun e past => p a e past ∧ f e = a) z t
  | [], h => h.elim
  | e :: _, .inl h => ⟨f e, h.2, .inl ⟨h.1, rfl⟩⟩
  | _ :: _, .inr ⟨h, k⟩ => by obtain ⟨a, h1, h2⟩ := Since.pick k; exact ⟨a, h1, .inr ⟨h, h2⟩⟩

theorem start_face (s : State) (id : ReqId) (u : Uid) (service : Service) :
    (∃ why, startFace fixed s id u service = (s, .denied why)) ∨
    (startFace fixed s id u service =
        ({ s with attempts := ⟨id, u, false, s.world.now, false⟩ :: s.attempts }, .started) ∧
      (s.users u).session ≠ none ∧
      (∀ a, (s.users u).typing = some a ∨ (s.users u).started = some a → ¬ s.world.awake - a < 4 * second) ∧
      (s.users u).failures + running s.attempts u < 5) := by
  simp only [startFace]
  split
  · exact .inl ⟨_, rfl⟩
  split
  · exact .inl ⟨_, rfl⟩
  split
  · exact .inl ⟨_, rfl⟩
  split
  · exact .inl ⟨_, rfl⟩
  next hty =>
  have quiet : ∀ a, (s.users u).typing = some a ∨ (s.users u).started = some a → ¬ s.world.awake - a < 4 * second := by
    intro a ha hlt
    apply hty
    rcases ha with ha | ha <;> simp [recent, ha, hlt]
  clear hty
  (repeat' split) <;>
    first
    | exact .inl ⟨_, rfl⟩
    | exact .inr ⟨rfl, by simp_all, quiet, by simp_all⟩

/-- A look at the face starts, if it may. -/
theorem Starts.face {u : Uid} {service : Service} (h : Starts s t id peer (.face u service)) :
    let q := startFace fixed s id u service
    Good q.1 (reqEntry s id peer (.face u service) io x q.1 q.2) t := by
  intro q
  rcases start_face s id u service with ⟨why, hq⟩ | ⟨hq, hses, hty, hfive⟩
  · rw [show q = _ from hq]; exact h.nothing trivial nofun
  rw [show q = _ from hq]
  let a : Attempt := ⟨id, u, false, s.world.now, false⟩
  have hcalm : Calm u (reqEntry s id peer (.face u service) io x { s with attempts := a :: s.attempts } .started) :=
    calm_request nofun nofun
  have hcons : running (a :: s.attempts) u = running s.attempts u + 1 := by rw [running_cons]; simp [a]
  refine h.good (d := s.world.disk u) (world_same _ _) (fun _ _ => rfl) (fun v hv => ?_)
    ?_ (fun b hb => by have : s.busy = some b := hb; rw [h.free] at this; cases this) ?_ (.inl rfl) ?_
  · show running (a :: s.attempts) v ≤ _
    rw [running_cons]; have : ¬ u = v := fun y => hv y.symm
    simp [a, this]
  · have k := (h.inv.user u).keep (n' := 0) hcalm (Later.refl _) (fun y => y) (Nat.zero_le _)
    exact { k with
      untyped := fun y => absurd (k.untyped y).1 hses
      five := by show (s.users u).failures + running (a :: s.attempts) u ≤ 5; omega }
  · intro b hb
    rcases List.mem_cons.1 hb with rfl | hb
    · exact ⟨h.owned (Nat.le_refl _), fun _ _ => ⟨.inl ⟨⟨rfl, rfl, service, rfl⟩, rfl, rfl⟩, .inl ⟨rfl, rfl, h.root rfl⟩⟩,
        nofun⟩
    · exact h.same_attempts hcalm (Nat.le_refl _) b hb
  · intro _ hy
    obtain ⟨a, h1, h2⟩ := Since.pick (p := fun _ e _ => TypingReported u e) (f := fun e => e.before.now)
      (q := fun z => s.world.now < z + 4 * second) hy
    obtain ⟨b, h3, h4, h5⟩ := (h.inv.user u).typing a h2
    exact hty b h3 (by omega)

theorem give_ticket (s : State) (u : Uid) (io : Io) (x : Nat) :
    let used := { s.users u with prepared := none, typedForPolkit := none }
    (∃ why, giveTicket fixed s u io x = (s, .denied why)) ∨
    (∃ o, giveTicket fixed s u io x = (s.setUser u used, o) ∧ Plain o ∧ o ≠ .ok) ∨
    (giveTicket fixed s u io x =
        (s.setUser u { used with ticket := some (.text x, s.world.now) }, .ticket (.text x)) ∧
      ∃ stamp, (s.users u).typedForPolkit = some stamp ∧ s.world.now < stamp.now + 10 * second) := by
  simp only [giveTicket]
  cases usable s.world u
  · exact .inl ⟨_, rfl⟩
  cases (s.users u).typedForPolkit with
  | none => exact .inr (.inl ⟨_, rfl, trivial, nofun⟩)
  | some stamp =>
    by_cases h : 10 * second ≤ s.world.now - stamp.now
    · exact .inr (.inl ⟨.denied .notAuthorized, by simp [h], trivial, nofun⟩)
    · by_cases hio : io = .ok
      · exact .inr (.inr ⟨by simp [h, hio], stamp, rfl, by omega⟩)
      · exact .inr (.inl ⟨.error, by simp [h, hio], trivial, nofun⟩)

/-- `Authorize`. -/
theorem Starts.authorize {u : Uid} (h : Starts s t id peer (.authorize u)) :
    let q := giveTicket fixed s u io x
    Good q.1 (reqEntry s id peer (.authorize u) io x q.1 q.2) t := by
  intro q
  have k := h.inv.user u
  -- The user is no longer prepared, and what they typed is used up.
  have used : ∀ {o}, Plain o → o ≠ .ok →
      let s' := s.setUser u { s.users u with prepared := none, typedForPolkit := none }
      Good s' (reqEntry s id peer (.authorize u) io x s' o) t := by
    intro o hp hk s'
    have hcalm : Calm u (reqEntry s id peer (.authorize u) io x s' o) := calm_request hp.ticket fun y => absurd y hk
    have k' := k.keep hcalm (Later.refl _) (fun y => y) (Nat.le_refl _)
    refine h.good (d := s.world.disk u) (world_same _ _) (fun v hv => by simp [s', State.setUser, upd]; intro y; exact absurd y hv)
      (fun _ _ => Nat.le_refl _) ?_ (fun b hb => by have : s.busy = some b := hb; rw [h.free] at this; cases this)
      (h.same_attempts hcalm (Nat.le_refl _)) (.inl rfl) hp.out
    have : s'.users u = { s.users u with prepared := none, typedForPolkit := none } := by simp [s', State.setUser, upd]
    simp only [Request.user, this]
    exact { k' with window := nofun, prepared := nofun }
  rcases give_ticket s u io x with ⟨why, hq⟩ | ⟨o, hq, hp, hk⟩ | ⟨hq, stamp, hst, hel⟩
  · rw [show q = _ from hq]; exact h.nothing trivial nofun
  · rw [show q = _ from hq]; exact used hp hk
  rw [show q = _ from hq]
  obtain ⟨w1, w2⟩ := k.window stamp hst
  generalize hs : s.setUser u _ = s'
  let e := reqEntry s id peer (.authorize u) io x s' (.ticket (.text x))
  have hr : ¬ Restart e := by simp [e, Restart, reqEntry]
  have hm : ¬ Mismatch u e := by simp [e, Mismatch, reqEntry]
  have ht : ¬ TypingReported u e := by simp [e, TypingReported, Answered, reqEntry]
  have hw : s'.world = s.world := by rw [← hs]; rfl
  refine h.good (d := s.world.disk u) (hw ▸ world_same _ _)
    (fun v hv => by rw [← hs]; simp [State.setUser, upd]; intro y; exact absurd y hv)
    (fun _ _ => by rw [← hs]; exact Nat.le_refl _) ?_
    (fun b hb => by rw [← hs] at hb; have : s.busy = some b := hb; rw [h.free] at this; cases this) ?_ (.inl rfl) ?_
  · have hu : s'.users u = { s.users u with
        prepared := none, typedForPolkit := none, ticket := some (.text x, s.world.now) } := by
      rw [← hs]; simp [State.setUser, upd]
    have ha : s'.attempts = s.attempts := by rw [← hs]; rfl
    simp only [Request.user, hu, ha, hw]
    exact {
      session := fun a b => .keep hr (k.session a b)
      typedAt := fun a b => .keep hr (k.typedAt a b)
      window := nofun
      prepared := nofun
      ticket := fun y hy => by
        cases hy
        refine ⟨.inl ⟨rfl, rfl, rfl, nofun⟩, fun z => .inl ⟨rfl, rfl, rfl, fun _ => ?_⟩⟩
        exact (w2 z).mono (fun _ _ y => y.1) (fun _ y => y)
      typing := fun a hy => by
        rcases hy with hy | ⟨-, hy⟩
        · exact absurd hy.1 ht
        · exact k.typing a hy
      count := fun y => Nat.le_trans (mismatches_keep hm) (k.count y)
      untyped := fun y => ⟨by first | rfl | exact (k.untyped y).1, (k.untyped y).2.1,
        Nat.le_trans (mismatches_keep hm) (k.untyped y).2.2⟩
      five := k.five }
  · intro a ha
    have ha : a ∈ s.attempts := by rw [← hs] at ha; exact ha
    exact h.attempts (by rw [hw]; exact Nat.le_refl _) ha
      (fun _ _ => by simp [TypingReported, Answered, reqEntry])
      (fun _ _ => by simp [TurnedOff, Answered, reqEntry])
  · refine ⟨⟨id, rfl, .inl ⟨rfl, rfl, h.root rfl⟩⟩, w1.mono (fun e past ⟨h1, h2, h3⟩ => ⟨h1, ?_, h3⟩) (fun _ y => y)⟩
    show s.world.now < _; omega

theorem setUser_other {u v : Uid} {m : User} (hv : v ≠ u) : (s.setUser u m).users v = s.users v := by
  simp [State.setUser, upd, hv]

theorem setUser_self {u : Uid} {m : User} : (s.setUser u m).users u = m := by simp [State.setUser, upd]

/-- `TurnOff`. -/
theorem Starts.off {u : Uid} (h : Starts s t id peer (.turnOff u)) :
    let q := turnOff fixed s u io
    Good q.1 (reqEntry s id peer (.turnOff u) io x q.1 q.2) t := by
  intro q
  have k := h.inv.user u
  by_cases hio : io = .diskFails
  · have : q = (s, .error) := by simp [q, turnOff, hio]
    rw [this]; exact h.nothing trivial nofun
  let m := { s.users u with session := none, password := none, ticket := none, typedForPolkit := none }
  have : q = (((s.setUser u m).setDisk u none true).cancel u true, .ok) := by simp [q, turnOff, hio, m]
  rw [this]
  generalize hs : ((s.setUser u m).setDisk u none true).cancel u true = s'
  let e := reqEntry s id peer (.turnOff u) io x s' .ok
  have hr : ¬ Restart e := by simp [e, Restart, reqEntry]
  have hm : ¬ Mismatch u e := by simp [e, Mismatch, reqEntry]
  have ht : ∀ v, ¬ TypingReported v e := fun v => by simp [e, TypingReported, Answered, reqEntry]
  have hw : s'.world = { s.world with disk := upd s.world.disk u none } := by rw [← hs]; rfl
  have hu : s'.users = (s.setUser u m).users := by rw [← hs]; rfl
  have ha : s'.attempts = s.attempts.map fun a =>
      if a.user = u && a.enroll = true then { a with cancelled := true } else a := by rw [← hs]; rfl
  have hrun : ∀ v, running s'.attempts v = running s.attempts v := fun v => by rw [ha]; exact running_cancel _ _ _ _
  have hd : s'.world.disk u = none := by rw [hw]; simp [upd]
  refine h.good hw (fun v hv => by rw [hu]; exact setUser_other hv) (fun v _ => Nat.le_of_eq (hrun v)) ?_
    (fun b hb => by rw [← hs] at hb; have : s.busy = some b := hb; rw [h.free] at this; cases this) ?_ (.inr ?_) trivial
  · simp only [Request.user, hrun, hu, setUser_self]
    exact {
      session := nofun
      typedAt := fun a b => .keep hr (k.typedAt a b)
      window := nofun
      prepared := fun a b => .keep hr (k.prepared a b)
      ticket := nofun
      typing := fun a hy => by
        rcases hy with hy | ⟨-, hy⟩
        · exact absurd hy.1 (ht u)
        · rw [hw]; exact k.typing a hy
      count := fun y => Nat.le_trans (mismatches_keep hm) (k.count y)
      untyped := fun y => ⟨by first | rfl | exact (k.untyped y).1, (k.untyped y).2.1,
        Nat.le_trans (mismatches_keep hm) (k.untyped y).2.2⟩
      five := k.five }
  · intro a hb
    rw [ha] at hb
    obtain ⟨b, hb', rfl⟩ := List.mem_map.1 hb
    clear hb; have hb := hb'
    have hn : s.world.nextId ≤ s'.world.nextId := by rw [hw]; exact Nat.le_refl _
    split
    · next hc =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have old := h.inv.attempt b hb
      have own : Owned s'.world _ b.id b.user := (h.inv.attempt b hb).owned.keep (e := e) hn fun v hv => by
        obtain rfl : id = b.id := hv.1
        exact h.fresh old.owned.own
      exact ⟨own, fun y => by simp [hc.2] at y, fun _ => nofun⟩
    · next hc =>
      refine h.attempts hn hb (fun _ _ => ht _) (fun he _ y => hc ?_)
      have : u = b.user := y.1
      simp [he, this]
  · refine ⟨⟨id, rfl, .inl ⟨rfl, rfl, h.caller⟩⟩, ?_, ?_, ?_, ?_⟩
    · rintro ⟨-, y⟩; exact absurd hd y
    · intro y; unfold PinReplaced at y; split at y
      · next h2 => exact absurd (h2.symm.trans hd) nofun
      · exact y.elim
    · intro y; unfold FaceAdded at y; split at y
      · next h2 => have : (s'.world.disk u).bind (·.face) = _ := h2; rw [hd] at this; cases this
      · exact y.elim
    · intro y; unfold FaceEasier at y; split at y
      · next h2 => exact absurd (h2.symm.trans hd) nofun
      · exact y.elim

/-- Only something that is remembered about the user changes. -/
theorem Starts.remember (h : Starts s t id peer r) {m : User} {o : Out} (hp : Plain o)
    (hr : r ≠ .turnOff r.user ∧ r ≠ .faceCancel r.user)
    (U : UserInv s.world (reqEntry s id peer r io x (s.setUser r.user m) o :: t) r.user m (running s.attempts r.user)) :
    Good (s.setUser r.user m) (reqEntry s id peer r io x (s.setUser r.user m) o) t := by
  have hc : Calm r.user (reqEntry s id peer r io x (s.setUser r.user m) o) := calm_request hp.ticket fun _ => hr
  refine h.good (d := s.world.disk r.user) (world_same _ _) (fun v hv => setUser_other hv) (fun _ _ => Nat.le_refl _) ?_
    (fun b hb => by have : s.busy = some b := hb; rw [h.free] at this; cases this)
    (h.same_attempts hc (Nat.le_refl _)) (.inl rfl) hp.out
  rw [setUser_self]; exact U

theorem Starts.cancel {u : Uid} (h : Starts s t id peer (.faceCancel u)) :
    let q := start fixed s id peer (.faceCancel u) io x
    Good q.1 (reqEntry s id peer (.faceCancel u) io x q.1 q.2) t := by
  intro q
  have k := h.inv.user u
  let m := { s.users u with typing := some s.world.awake }
  have : q = ((s.setUser u m).cancel u false, .ok) := by simp [q, Tess.start, m]
  rw [this]
  generalize hs : (s.setUser u m).cancel u false = s'
  let e := reqEntry s id peer (.faceCancel u) io x s' .ok
  have hc : ¬ TicketEnds u e := by simp [e, TicketEnds, GotTicket, TurnedOff, Answered, Restart, reqEntry]
  have hr : ¬ Restart e := by simp [e, Restart, reqEntry]
  have hm : ¬ Mismatch u e := by simp [e, Mismatch, reqEntry]
  have hw : s'.world = s.world := by rw [← hs]; rfl
  have hu : s'.users = (s.setUser u m).users := by rw [← hs]; rfl
  have ha : s'.attempts = s.attempts.map fun a =>
      if a.user = u && a.enroll = false then { a with cancelled := true } else a := by rw [← hs]; rfl
  have hrun : ∀ v, running s'.attempts v = running s.attempts v := fun v => by rw [ha]; exact running_cancel _ _ _ _
  refine h.good (d := s.world.disk u) (hw ▸ world_same _ _) (fun v hv => by rw [hu]; exact setUser_other hv)
    (fun v _ => Nat.le_of_eq (hrun v)) ?_
    (fun b hb => by rw [← hs] at hb; have : s.busy = some b := hb; rw [h.free] at this; cases this) ?_ (.inl rfl) trivial
  · simp only [Request.user, hrun, hu, setUser_self, hw]
    exact {
      session := fun a b => .keep hr (k.session a b)
      typedAt := fun a b => .keep hr (k.typedAt a b)
      window := fun a b => ⟨.keep hc (k.window a b).1, fun z => .keep hc ((k.window a b).2 z)⟩
      prepared := fun a b => .keep hr (k.prepared a b)
      ticket := fun a b => ⟨.keep hc (k.ticket a b).1, fun z => .keep hc ((k.ticket a b).2 z)⟩
      typing := fun a hy => by
        refine ⟨s.world.awake, .inl rfl, ?_, Nat.le_refl _⟩
        rcases hy with hy | ⟨-, hy⟩
        · have : s.world.now = a := hy.2
          omega
        · obtain ⟨b, -, h1, h2⟩ := k.typing a hy
          omega
      count := fun y => Nat.le_trans (mismatches_keep hm) (k.count y)
      untyped := fun y => ⟨by first | rfl | exact (k.untyped y).1, (k.untyped y).2.1,
        Nat.le_trans (mismatches_keep hm) (k.untyped y).2.2⟩
      five := k.five }
  · intro a hb
    rw [ha] at hb
    obtain ⟨b, hb', rfl⟩ := List.mem_map.1 hb
    clear hb; have hb := hb'
    have hn : s.world.nextId ≤ s'.world.nextId := by rw [hw]; exact Nat.le_refl _
    split
    · next hc =>
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      have old := h.inv.attempt b hb
      have own : Owned s'.world _ b.id b.user := (h.inv.attempt b hb).owned.keep (e := e) hn fun v hv => by
        obtain rfl : id = b.id := hv.1
        exact h.fresh old.owned.own
      exact ⟨own, fun _ => nofun, fun y => by simp [hc.2] at y⟩
    · next hc =>
      refine h.attempts hn hb (fun he _ y => hc ?_) (fun _ _ => by simp [TurnedOff, Answered, reqEntry])
      have : u = b.user := y.1
      simp [he, this]

theorem Starts.faceRemove {u : Uid} (h : Starts s t id peer (.faceRemove u)) :
    let q := start fixed s id peer (.faceRemove u) io x
    Good q.1 (reqEntry s id peer (.faceRemove u) io x q.1 q.2) t := by
  intro q
  cases hd : s.world.disk u with
  | none =>
    have : q = (s, .denied .notEnrolled) := by simp [q, Tess.start, hd]
    rw [this]; exact h.nothing trivial nofun
  | some d =>
    by_cases hio : io = .diskFails
    · have : q = (s, .error) := by simp [q, Tess.start, hd, hio]
      rw [this]; exact h.nothing trivial nofun
    have : q = (s.setDisk u (some { d with face := none }) true, .ok) := by simp [q, Tess.start, hd, hio]
    rw [this]
    generalize hs : s.setDisk u (some { d with face := none }) true = s'
    have hw : s'.world = { s.world with disk := upd s.world.disk u (some { d with face := none }) } := by rw [← hs]; rfl
    have hcalm : Calm u (reqEntry s id peer (.faceRemove u) io x s' .ok) := calm_request nofun fun _ => ⟨nofun, nofun⟩
    have h1 : (reqEntry s id peer (.faceRemove u) io x s' .ok).before.disk u = some d := hd
    have h2 : (reqEntry s id peer (.faceRemove u) io x s' .ok).after.disk u = some { d with face := none } := by
      show s'.world.disk u = _; rw [hw]; simp [upd]
    have hu : s'.users = s.users := by rw [← hs]; rfl
    have ha : s'.attempts = s.attempts := by rw [← hs]; rfl
    have hb : s'.busy = s.busy := by rw [← hs]; rfl
    refine h.good hw (fun _ _ => by rw [hu]) (fun _ _ => by rw [ha]; exact Nat.le_refl _) ?_
      (fun b y => by rw [hb, h.free] at y; cases y) ?_
      (.inr ⟨⟨id, rfl, .inl (h.asks h.caller _ _)⟩, ?_, ?_, ?_, ?_⟩) trivial
    · rw [hu, ha]
      exact (h.inv.user u).keep hcalm (by rw [hw]; exact Later.refl _)
        (by intro y; have := h2.symm.trans y; cases this) (Nat.le_refl _)
    · rw [ha]; exact h.same_attempts hcalm (by rw [hw]; exact Nat.le_refl _)
    · rintro ⟨y, -⟩; rw [show (Request.faceRemove u).user = u from rfl, h1] at y; cases y
    · intro y; simp only [PinReplaced, Request.user, h1, h2, ne_eq, not_true] at y
    · intro y; simp only [FaceAdded, Request.user, h2, Option.bind_some] at y
    · simp [FaceEasier, Request.user, h1, h2]

/-- The request guard covers every weakening of the resulting settings, including conflicting color edits. -/
theorem edit_requires_proof (p : FacePrefs) (e : FaceEdit) :
    p.easier (e.apply p) = true → e.needsProof p = true := by
  rcases p with ⟨t, c⟩
  rcases e with ⟨a, b, d⟩
  cases a <;> cases b <;> cases d <;> cases c <;> decide +revert

/-- Every request that comes in is handled safely. -/
theorem Starts.all (h : Starts s t id peer r) :
    let q := start fixed s id peer r io x
    Good q.1 (reqEntry s id peer r io x q.1 q.2) t := by
  intro q
  have k := h.inv.user r.user
  have calm : ∀ {m o}, Plain o → (r ≠ .turnOff r.user ∧ r ≠ .faceCancel r.user) →
      UserInv s.world (reqEntry s id peer r io x (s.setUser r.user m) o :: t) r.user (s.users r.user)
        (running s.attempts r.user) := fun hp hr =>
    k.keep (calm_request hp.ticket fun _ => hr) (Later.refl _) (fun y => y) (Nat.le_refl _)
  cases r with
  | status u =>
    by_cases hio : io = .tpmFails
    · have : q = (s, .error) := by simp [q, Tess.start, hio]
      rw [this]; exact h.nothing trivial nofun
    · have : q = (s, .status) := by simp [q, Tess.start, hio]
      rw [this]; exact h.nothing trivial nofun
  | authenticate u token service =>
    exact h.check rfl fun op s' o hty => ⟨h.root rfl, fun hs => ⟨hty, hs⟩⟩
  | passwordChanged u old new =>
    simp only [q, Tess.start]
    split
    · exact h.nothing trivial nofun
    · split
      · exact h.nothing trivial nofun
      · split
        · exact h.nothing trivial nofun
        · let b : Busy := ⟨id, u, .rewrap old new⟩
          have hcalm : Calm u (reqEntry s id peer (.passwordChanged u old new) io x (s.setBusy (some b)) .wait) :=
            calm_request nofun nofun
          refine h.good (d := s.world.disk u) (world_same _ _) (fun _ _ => rfl) (fun _ _ => Nat.le_refl _)
            (k.keep hcalm (Later.refl _) (fun y => y) (Nat.le_refl _)) ?_
            (h.same_attempts hcalm (Nat.le_refl _)) (.inl rfl) trivial
          intro b' hb'
          obtain rfl : b = b' := Option.some.inj hb'
          exact ⟨h.owned (Nat.le_refl _), trivial⟩
  | face u service => exact h.face
  | prepare u =>
    refine h.remember (r := .prepare u) (o := .ok) (m := { s.users u with prepared := some s.world.awake }) trivial
      ⟨nofun, nofun⟩ ?_
    have k' := calm (m := { s.users u with prepared := some s.world.awake }) (o := .ok) trivial ⟨nofun, nofun⟩
    exact { k' with prepared := fun _ _ => .inl ⟨rfl, rfl, rfl⟩ }
  | authorize u => exact h.authorize
  | setPin u proof pin ok =>
    cases hu : usable s.world u with
    | false =>
      have : q = (s, .denied .notPermitted) := by simp [q, Tess.start, beginChange, hu]
      rw [this]; exact h.nothing trivial nofun
    | true =>
      let s1 := s.setUser u { s.users u with prepared := none }
      have : q = beginChange fixed s1 id u proof true (.setPin pin ok) io := by simp [q, Tess.start, hu, s1]
      rw [this]
      have i1 : Inv s1 t := { h.inv with
        user := fun v => by
          by_cases hv : v = u
          · subst hv
            rw [show s1.users v = _ from setUser_self]
            exact { h.inv.user v with prepared := nofun }
          · rw [show s1.users v = _ from setUser_other hv]; exact h.inv.user v
        busy := fun b y => by rw [show s1.busy = none from h.free] at y; cases y }
      exact Starts.change (s := s1) { h with inv := i1 } rfl
  | turnOff u => exact h.off
  | faceEnroll u proof =>
    simp only [q, Tess.start]
    split
    · exact h.nothing trivial nofun
    · split
      · exact h.nothing trivial nofun
      · split
        · exact h.nothing trivial nofun
        · exact h.change rfl
  | faceSettings u on proof =>
    simp only [q, Tess.start]
    split
    · exact h.nothing trivial nofun
    · next d hd =>
      split
      · split
        · exact h.nothing trivial nofun
        · exact h.change rfl
      · next hc =>
        refine h.turn ⟨nofun, nofun⟩ fun s' o d' hd' he => ?_
        obtain rfl : d = d' := Option.some.inj (hd.symm.trans hd')
        simp [edit_requires_proof _ _ he] at hc
  | faceRemove u => exact h.faceRemove
  | faceCancel u => exact h.cancel
  | faceResume u =>
    refine h.remember (r := .faceResume u) (o := .ok) (m := { s.users u with typing := none }) trivial ⟨nofun, nofun⟩ ?_
    have k' := calm (m := { s.users u with typing := none }) (o := .ok) trivial ⟨nofun, nofun⟩
    refine { k' with typing := fun y hy => ?_ }
    rcases hy with hy | ⟨hy, -⟩
    · exact absurd hy.1 (by simp [TypingReported, Answered, reqEntry])
    · exact absurd ⟨rfl, rfl, rfl⟩ hy

end Request

/-! ## A request goes on after slow work -/

/-- The entry of a step of the request that holds the lock. -/
def goEntry (s : State) (b : Busy) (io : Io) (x : Nat) (s' : State) (o : Out) : Entry :=
  ⟨.go b.id b.user io x, o, s.world, s'.world⟩

/-- The file of a user changed at most in the key for the password. -/
def SameFile (d d' : Option Disk) : Prop := d' = d ∨ ∃ a p, d = some a ∧ d' = some { a with byPassword := p }

theorem SameFile.none {d d' : Option Disk} (h : SameFile d d') : d' = none → d = none := by
  rcases h with rfl | ⟨a, p, rfl, rfl⟩ <;> simp

theorem SameFile.trans {a b c : Option Disk} (h : SameFile a b) (k : SameFile b c) : SameFile a c := by
  rcases h with rfl | ⟨d, p, rfl, rfl⟩
  · exact k
  · rcases k with rfl | ⟨e, q, h1, rfl⟩
    · exact .inr ⟨d, p, rfl, rfl⟩
    · cases h1; exact .inr ⟨d, q, rfl, rfl⟩

theorem SameFile.diskOk {u : Uid} {e : Entry} {t : Trace} (h : SameFile (e.before.disk u) (e.after.disk u))
    (ho : ∃ id, e.event.id? = some id ∧
      Once (fun e _ => Asks id u (fun peer _ => peer = 0 ∨ peer = u) e) (e :: t)) : DiskOk u e t := by
  refine ⟨ho, fun y => ?_, fun y => ?_, fun y => ?_, fun y => ?_⟩
  all_goals exfalso; rcases h with h | ⟨a, p, h1, h2⟩
  · have := same_disk h; grind
  · rw [FirstPin, h1] at y; cases y.1
  · have := same_disk h; grind
  · simp only [PinReplaced, h1, h2, ne_eq, not_true] at y
  · have := same_disk h; grind
  · simp only [FaceAdded, h1, h2, Option.bind_some] at y; split at y <;> simp_all
  · have := same_disk h; grind
  · simp [FaceEasier, h1, h2] at y

theorem Typed.weaken {op : Bool} {u : Uid} {e : Entry} (h : Typed op u e) : Typed false u e := by
  unfold Typed at *; split at h
  · refine ⟨h.1, h.2.1, ?_⟩
    have h := h.2.2
    split at h
    · exact h.imp_right fun y => ⟨rfl, y.2⟩
    · exact h.elim
  · exact h

theorem TypedInWindow.weaken {op : Bool} {u : Uid} {e : Entry} (h : TypedInWindow op u e) : TypedInWindow false u e :=
  ⟨h.1.weaken, h.2⟩

theorem GoodTicket.weaken {op : Bool} {u : Uid} {y : Secret} {now : Time} {t : Trace} (h : GoodTicket op u y now t) :
    GoodTicket false u y now t :=
  h.mono (fun _ _ ⟨h1, h2, h3, _⟩ => ⟨h1, h2, h3, nofun⟩) (fun _ y => y)

theorem Proved.weaken {op : Bool} {u : Uid} {r : Request} {e : Entry} {t : Trace} (h : Proved op u r e t) :
    Proved false u r e t := by
  unfold Proved at *; split at h <;> first | exact h.elim | (split at h <;> first | exact h.weaken | exact GoodTicket.weaken h)

theorem Asks.mono {id : ReqId} {u : Uid} {p q : Uid → Request → Prop} {e : Entry} (h : Asks id u p e)
    (hpq : ∀ a r, p a r → q a r) : Asks id u q e := by
  unfold Asks at *; split at h
  · exact ⟨h.1, h.2.1, hpq _ _ h.2.2⟩
  · exact h

theorem CheckFact.weaken {op : Bool} {id : ReqId} {u : Uid} {z : Time} {n : Next} {p : Bool} {t : Trace}
    (h : CheckFact op id u z n p t) : CheckFact false id u z n p t :=
  h.mono (fun _ _ ⟨h1, h2, h3⟩ => ⟨h1.mono fun a r y => by
    cases n with
    | change _ => exact y.weaken
    | answer _ => exact ⟨y.1, fun z => (y.2 z).weaken⟩, h2.weaken, h3⟩) (fun _ y => y)

section Go
variable {s : State} {t : Trace} {b : Busy} {io : Io} {x : Nat}

theorem go_calm (v : Uid) {s' : State} {o : Out} : Calm v (goEntry s b io x s' o) := calm_go

theorem go_asks (i : ReqId) (v : Uid) {s' : State} {o : Out} : ¬ Asks i v (fun _ _ => True) (goEntry s b io x s' o) :=
  id

/-- What has to be shown when a step of the request changed only what belongs to its user. -/
theorem go_good (h : Inv s t) (hb : s.busy = some b) {s' : State} {o : Out} {m : User} {d : Option Disk} {f : Nat}
    (hw : s'.world = { s.world with disk := upd s.world.disk b.user d, tpmFails := f })
    (hu : s'.users = upd s.users b.user m)
    (hr : ∀ v, running s'.attempts v = running s.attempts v)
    (hd : d = none → s.world.disk b.user = none)
    (U : UserInv s'.world (goEntry s b io x s' o :: t) b.user (s.users b.user) (running s.attempts b.user) →
      UserInv s'.world (goEntry s b io x s' o :: t) b.user m (running s.attempts b.user))
    (B : ∀ b', s'.busy = some b' → b'.id = b.id ∧ b'.user = b.user ∧
      WorkInv s'.world (goEntry s b io x s' o :: t) b.id b.user m.prepared.isSome b'.work)
    (A : ∀ a ∈ s'.attempts, a ∈ s.attempts ∨ AttemptInv s'.world (goEntry s b io x s' o :: t) a)
    (D : d = s.world.disk b.user ∨ SameFile (s.world.disk b.user) d ∨ DiskOk b.user (goEntry s b io x s' o) t)
    (O : OutOk b.user (goEntry s b io x s' o) t)
    (T : f = s.world.tpmFails ∨ ∃ token stamp n, b.work = .check token .pin stamp n) :
    Good s' (goEntry s b io x s' o) t := by
  obtain ⟨own, work⟩ := h.busy b hb
  have ha : (goEntry s b io x s' o).event.about b.user := rfl
  have hdu : s'.world.disk b.user = d := by rw [hw]; simp [upd]
  have hdo : ∀ v, v ≠ b.user → s'.world.disk v = s.world.disk v := fun v hv => by rw [hw]; simp [upd, hv]
  have hm : s'.users b.user = m := by rw [hu]; simp [upd]
  have hn : s.world.nextId ≤ s'.world.nextId := by rw [hw]; exact Nat.le_refl _
  have hl : Later s.world s'.world := by rw [hw]; exact Later.refl _
  have i : Inv s' (goEntry s b io x s' o :: t) :=
    inv_of h b.user ha hl hn hdo (fun v hv => by rw [hu]; simp [upd, hv]) (fun v _ => Nat.le_of_eq (hr v))
      (fun i v hv => (go_asks i v hv).elim)
      (by rw [hm, hr]; exact U ((h.user b.user).keep (go_calm _) hl (by rw [hdu]; exact hd) (Nat.le_refl _)))
      (fun b' hb' => by
        obtain ⟨h1, h2, h3⟩ := B b' hb'
        rw [h1, h2, hm]
        exact ⟨own.keep hn (fun v => go_asks _ v), h3⟩)
      (fun a hy => (A a hy).elim
        (fun hy => (h.attempt a hy).keep hn (fun v => go_asks _ v) (fun _ _ => (go_calm _).typing) (fun _ _ => (go_calm _).off)) id)
  refine ⟨i, safe_of i b.user ha hdo ?_ O ?_⟩
  · rcases D with D | D | D
    · exact .inl (hdu.trans D)
    · exact .inr (SameFile.diskOk (by show SameFile _ (s'.world.disk b.user); rw [hdu]; exact D) ⟨b.id, rfl, own.own.keep⟩)
    · exact .inr D
  · rcases T with T | ⟨token, stamp, n, hc⟩
    · left; show s'.world.tpmFails = _; rw [hw]; exact T
    · right
      intro i hi
      obtain rfl : b.id = i := Option.some.inj hi
      rw [hc] at work
      exact (work.2 rfl).2.2

theorem upd_same {α : Type} (f : Uid → α) (u : Uid) : upd f u (f u) = f := by
  funext v; unfold upd; split <;> simp_all

theorem upd_upd {α : Type} (f : Uid → α) (u : Uid) (a b : α) : upd (upd f u a) u b = upd f u b := by
  funext v; unfold upd; split <;> rfl

/-- The request ends, and nothing changed except perhaps the TPM's counter. -/
theorem go_nothing (h : Inv s t) (hb : s.busy = some b) {o : Out} {f : Nat} (hp : Plain o)
    (T : f = s.world.tpmFails ∨ ∃ token stamp n, b.work = .check token .pin stamp n)
    (wrong : List Nat := s.wrong) (lastWrong : Time := s.lastWrong) :
    let s' := { s with busy := none, world := { s.world with tpmFails := f }, wrong := wrong, lastWrong := lastWrong }
    Good s' (goEntry s b io x s' o) t := by
  intro s'
  exact go_good h hb (m := s.users b.user) (d := s.world.disk b.user) (f := f) (by simp [s', upd_same]) (by simp [s', upd_same])
    (fun _ => rfl) (fun y => y) (fun y => y) nofun (fun _ y => .inl y) (.inl rfl) hp.out T

/-- `link_password` changes no more than the key for the password. -/
theorem link_same (s : State) (u : Uid) (io : Io) : ∃ d p, SameFile (s.world.disk u) d ∧
    linkPassword s u io =
      { s with
        users := upd s.users u { s.users u with password := p }
        world := { s.world with disk := upd s.world.disk u d } } := by
  unfold linkPassword
  dsimp only
  split
  · next d ses p h1 h2 h3 =>
    split
    · exact ⟨s.world.disk u, none, .inl rfl, by simp [State.setUser, upd_same]⟩
    · exact ⟨_, none, .inr ⟨d, some (p, ses.key), h1, rfl⟩, rfl⟩
  · exact ⟨s.world.disk u, (s.users u).password, .inl rfl, by simp [upd_same]⟩

theorem open_key (s : State) (u : Uid) (token : Secret) (how : How) (io : Io) :
    (∃ out f wrong lastWrong, openKey s u token how io =
      ({ s with world := { s.world with tpmFails := f }, wrong := wrong, lastWrong := lastWrong }, .error out) ∧ Plain out ∧
      (f = s.world.tpmFails ∨ how = .pin)) ∨
    (∃ key, openKey s u token how io = (s, .ok key) ∧ (how = .password ∨ IsPin s.world u token)) := by
  unfold openKey
  split
  · exact .inl ⟨.error, s.world.tpmFails, _, _, rfl, trivial, .inl rfl⟩
  · split
    · exact .inr ⟨_, rfl, .inl rfl⟩
    · split
      · exact .inr ⟨_, rfl, .inl rfl⟩
      · exact .inr ⟨_, rfl, .inl rfl⟩
    · exact .inl ⟨.error, s.world.tpmFails, _, _, rfl, trivial, .inl rfl⟩
    · next d hd =>
      split
      · exact .inl ⟨.denied .tpmLockout, s.world.tpmFails, _, _, rfl, trivial, .inl rfl⟩
      · split
        · next h => exact .inr ⟨_, rfl, .inr (by simp [IsPin, hd, h])⟩
        · exact .inl ⟨.denied .wrongCredential, s.world.tpmFails + 1, _, _, rfl, trivial, .inr rfl⟩

/-- What tessd remembers after something right was typed. -/
theorem remembered {w' : World} {e : Entry} {u : Uid} {m' : User} {n : Nat} {z : Time} {key : Option Key}
    {token : Secret} {y : Time} {p : Option Secret} (U : UserInv w' (e :: t) u (s.users u) n)
    (hr : m' = { remember fixed s u token key ⟨z, y⟩ with password := p })
    (ht : TypedFact u z (e :: t)) (hs : SignInOrProof u e) : UserInv w' (e :: t) u m' n := by
  subst hr
  have zero : mismatches u (e :: t) = 0 := by simp [mismatches, hs]
  have := U.five
  cases key with
  | some k =>
    exact { U with
      session := fun ses h => by cases h; exact ht
      typedAt := fun a h => by cases h; exact ht
      count := fun _ => by rw [zero]; exact Nat.zero_le _
      untyped := nofun
      five := by show 0 + n ≤ 5; omega }
  | none =>
    exact { U with
      typedAt := fun a h => by cases h; exact ht
      count := fun _ => by rw [zero]; exact Nat.zero_le _
      untyped := nofun
      five := by show 0 + n ≤ 5; omega }

theorem usable_not_locked {w : World} {u : Uid} (h : usable w u = true) : (w.account u).status ≠ .locked := by
  unfold usable at h; intro y; simp [y] at h

/-- The end of `authenticate`. -/
theorem go_check (h : Inv s t) (hb : s.busy = some b) {token : Secret} {how : How} {stamp : Stamp} {next : Next}
    (hw : b.work = .check token how stamp next) :
    let q := endCheck fixed s b token how stamp next io
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  obtain ⟨own, work⟩ := h.busy b hb
  rw [hw] at work
  rcases open_key (s.setBusy none) b.user token how io with ⟨out, f, wr, at_, hk, hp, hf⟩ | ⟨key, hk, hr⟩
  · have : q = ({ s with busy := none, world := { s.world with tpmFails := f }, wrong := wr, lastWrong := at_ }, out) := by
      simp only [q, endCheck, hk]; rfl
    rw [this]
    exact go_nothing h hb hp (hf.imp_right fun y => ⟨token, stamp, next, by rw [hw, show how = .pin from y]⟩) wr at_
  -- What was typed is right.
  have right : CheckFact false b.id b.user stamp.now next (s.users b.user).prepared.isSome t ∧
      (s.world.disk b.user = none → CheckFact true b.id b.user stamp.now next (s.users b.user).prepared.isSome t) := by
    cases how with
    | password => exact ⟨(work.1 rfl).weaken, fun _ => work.1 rfl⟩
    | pin => exact ⟨(work.2 rfl).2.1 (hr.resolve_left nofun), fun y => absurd y (work.2 rfl).1⟩
  cases hu : usable s.world b.user with
  | false =>
    have : q = ({ s with busy := none, world := { s.world with tpmFails := s.world.tpmFails } }, .denied .notPermitted) := by
      have hu' : usable (s.setBusy none).world b.user = false := hu
      simp only [q, endCheck, hk, hu']; rfl
    rw [this]; exact go_nothing h hb (o := .denied .notPermitted) trivial (.inl rfl)
  | true =>
    have hu' : usable (s.setBusy none).world b.user = true := hu
    generalize hm : remember fixed (s.setBusy none) b.user token key stamp = m
    obtain ⟨d, p, hd, hl⟩ := link_same ((s.setBusy none).setUser b.user m) b.user io
    have hself : ((s.setBusy none).setUser b.user m).users b.user = m := setUser_self
    rw [hself] at hl
    have hprep : m.prepared = (s.users b.user).prepared := by
      rw [← hm]; cases key <;> rfl
    have hd : SameFile (s.world.disk b.user) d := hd
    let sl : State := { s with
      busy := none, users := upd s.users b.user { m with password := p }
      world := { s.world with disk := upd s.world.disk b.user d } }
    have hl : linkPassword ((s.setBusy none).setUser b.user m) b.user io = sl := by
      rw [hl]; simp only [sl, State.setUser, State.setBusy]
      congr 1; funext v; unfold upd; split <;> rfl
    have typed : ∀ {e : Entry}, Calm b.user e → TypedFact b.user stamp.now (e :: t) := fun hc =>
      .keep hc.restart (right.1.mono (fun _ _ y => ⟨y.2.1, y.2.2.1⟩) (fun _ y => .inr (.inr y)))
    have honest : Once (fun e _ => Asks b.id b.user (fun _ _ => True) e ∧ Typed false b.user e) t :=
      right.1.mono (fun _ _ y => ⟨y.1.mono fun _ _ _ => trivial, y.2.1⟩) (fun _ => False.elim)
    cases next with
    | change ch =>
      have : q = (sl.setBusy (some { b with work := .change ch }), .typed) := by
        simp only [q, endCheck, hk, hu', hm, hl]; rfl
      rw [this]
      refine go_good h hb (m := { m with password := p }) (d := d) (f := s.world.tpmFails) rfl rfl (fun _ => rfl) hd.none
        (fun U => remembered (s := s.setBusy none) U (by rw [← hm]) (typed (go_calm _)) (.inr ⟨rfl, rfl⟩)) ?_
        (fun _ y => .inl y) (.inr (.inl hd)) ⟨b.id, rfl, honest⟩ (.inl rfl)
      intro b' hb'
      obtain rfl := Option.some.inj hb'
      have pf : ∀ op, CheckFact op b.id b.user stamp.now (.change ch) (s.users b.user).prepared.isSome t →
          ProofFact op b.id b.user (goEntry s b io x (sl.setBusy (some { b with work := .change ch })) .typed :: t) :=
        fun op y => .keep (go_calm _).off (y.mono (fun _ _ y => y.1)
          (fun _ y => y.elim (fun z => .inr (.inl z)) (fun z => .inr (.inr z))))
      refine ⟨rfl, rfl, pf false right.1, fun y => pf true (right.2 (hd.none ?_))⟩
      have : (upd s.world.disk b.user d) b.user = none := y
      simpa [upd] using this
    | answer service =>
      let got := (service.polkit && isPrepared s.world (s.users b.user))
      let m' : User := { m with password := p, typedForPolkit := if got then some stamp else m.typedForPolkit }
      have hslu : sl.users b.user = { m with password := p } := by simp [sl, upd]
      have hip : isPrepared sl.world { m with password := p } = isPrepared s.world (s.users b.user) := by
        unfold isPrepared; simp only [hprep]; rfl
      have : q = ({ sl with users := upd s.users b.user m' }, .signedIn how.method) := by
        simp only [q, endCheck, hk, hu', hm, hl, hslu, hip]
        by_cases hg : got = true
        · have hg' := hg
          simp only [got, Bool.and_eq_true] at hg'
          cases how <;> simp [hg'.1, hg'.2, m', hg, State.setUser, sl, upd_upd]
        · have hg' : (service.polkit && isPrepared s.world (s.users b.user)) = false := Bool.eq_false_iff.2 hg
          simp only [Bool.not_eq_true] at hg
          simp [hg', m', hg, sl]
      rw [this]
      generalize ho : (Out.signedIn how.method) = o
      have ho' : o = .signedIn .password ∨ o = .signedIn .pin := by subst ho; cases how <;> simp [How.method]
      have hsi : ∀ s', SignInOrProof b.user (goEntry s b io x s' o) := fun s' => .inl ⟨rfl, by
        rcases ho' with rfl | rfl <;> trivial⟩
      refine go_good h hb (m := m') (d := d) (f := s.world.tpmFails) rfl rfl (fun _ => rfl) hd.none
        (fun U => ?_) nofun (fun _ y => .inl y) (.inr (.inl hd)) ?_ (.inl rfl)
      · have R := remembered (s := s.setBusy none) (p := p) (token := token) (key := key) (y := stamp.awake) U rfl (typed (go_calm _)) (hsi _)
        rw [hm] at R
        by_cases hg : got = true
        · refine { R with window := fun y hy => ?_ }
          simp only [m', hg, ite_true] at hy
          cases hy
          simp only [got, Bool.and_eq_true] at hg
          have hsome : (s.users b.user).prepared.isSome = true := by
            have := hg.2; unfold isPrepared at this; split at this
            · next h1 => rw [h1]; rfl
            · cases this
          have wf : ∀ op, CheckFact op b.id b.user stamp.now (.answer service) (s.users b.user).prepared.isSome t →
              WindowFact op b.user stamp.now t := fun op y =>
            y.mono (fun e _ ⟨h1, h2, h3, h4⟩ => ⟨by
              unfold Asks at h1; split at h1
              · exact h1.2.2.2 hg.1
              · exact h1.elim, h3, h4 hsome⟩) (fun _ y => y)
          refine ⟨.keep (go_calm _).ends (wf _ right.1), fun z => .keep (go_calm _).ends (wf _ (right.2 (hd.none ?_)))⟩
          have : (upd s.world.disk b.user d) b.user = none := z
          simpa [upd] using this
        · refine { R with window := fun y hy => ?_ }
          simp only [m', hg] at hy
          exact R.window y hy
      · have root : Once (fun e _ => Asks b.id b.user (fun peer _ => peer = 0) e) t :=
          right.1.mono (fun _ _ y => y.1.mono fun _ _ z => z.1) (fun _ => False.elim)
        have nl := usable_not_locked hu
        rcases ho' with rfl | rfl <;> exact ⟨⟨b.id, rfl, root.keep⟩, nl, b.id, rfl, honest⟩

/-- What `prove` allowed is still allowed for the entry of a later step. -/
theorem from_proof {op : Bool} {s' : State} {o : Out} (h : ProofFact op b.id b.user t) :
    FromProof op b.user (goEntry s b io x s' o) t := .keep (go_calm _).off h

/-- `set_pin` until the new PIN is sealed. -/
theorem go_seal (h : Inv s t) (hb : s.busy = some b) {pin : Secret} {ok : Bool}
    (hw : b.work = .change (.setPin pin ok)) :
    let q := sealPin fixed (s.setBusy none) b pin ok io x
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  have work := (h.busy b hb).2
  rw [hw] at work
  let m := { s.users b.user with prepared := none }
  have no : ∀ {o}, Plain o → Good ((s.setBusy none).setUser b.user m)
      (goEntry s b io x ((s.setBusy none).setUser b.user m) o) t := fun hp =>
    go_good h hb (m := m) (d := s.world.disk b.user) (f := s.world.tpmFails) (world_same _ _) rfl (fun _ => rfl)
      (fun y => y) (fun U => { U with prepared := nofun }) nofun (fun _ y => .inl y) (.inl rfl) hp.out (.inl rfl)
  have hq : q = sealPin fixed (s.setBusy none) b pin ok io x := rfl
  unfold sealPin at hq
  rw [show { (s.setBusy none).users b.user with prepared := none } = m from rfl] at hq
  dsimp only at hq
  split at hq
  · rw [hq]; exact no trivial
  split at hq
  · rw [hq]; exact no trivial
  let b' : Busy := { b with work := .save pin x }
  obtain ⟨o, hq, ho⟩ : ∃ o, q = (((s.setBusy none).setUser b.user m).setBusy (some b'), o) ∧
      (o = .wait ∨ o = .sent ∧ attemptAllowed fixed s.world = true) := by
    refine ⟨_, hq, ?_⟩
    split
    · exact .inl rfl
    · next hc =>
      have : attemptAllowed fixed ((s.setBusy none).setUser b.user m).world = true := by simpa using hc
      exact .inr ⟨rfl, this⟩
  have hout : OutOk b.user (goEntry s b io x (((s.setBusy none).setUser b.user m).setBusy (some b')) o) t := by
    rcases ho with rfl | ⟨rfl, ho⟩
    · exact trivial
    · show TwoTriesLeft s.world
      simp only [attemptAllowed, decide_eq_true_eq] at ho
      unfold TwoTriesLeft; omega
  rw [hq]
  refine go_good h hb (m := m) (d := s.world.disk b.user) (f := s.world.tpmFails) (world_same _ _) rfl (fun _ => rfl)
    (fun y => y) (fun U => { U with prepared := nofun }) ?_ (fun _ y => .inl y) (.inl rfl) hout (.inl rfl)
  intro b2 hb2
  obtain rfl : b' = b2 := Option.some.inj hb2
  exact ⟨rfl, rfl, .keep (go_calm _).off work.1, fun y => .keep (go_calm _).off (work.2 y)⟩

/-- The end of `set_pin`. -/
theorem go_pin (h : Inv s t) (hb : s.busy = some b) {pin : Secret} {z : Nat} (hw : b.work = .save pin z) :
    let q := savePin fixed (s.setBusy none) b.user pin io z
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  have work := (h.busy b hb).2
  rw [hw] at work
  let m := s.users b.user
  have no : ∀ {o}, Plain o → Good (s.setBusy none) (goEntry s b io x (s.setBusy none) o) t := fun hp =>
    go_nothing h hb (f := s.world.tpmFails) hp (.inl rfl)
  have hq : q = savePin fixed (s.setBusy none) b.user pin io z := rfl
  unfold savePin at hq
  rw [show (s.setBusy none).users b.user = m from rfl] at hq
  dsimp only at hq
  split at hq
  · rw [hq]; exact no trivial
  cases hu : usable s.world b.user with
  | false =>
    have hu' : usable (s.setBusy none).world b.user = false := hu
    simp only [hu', Bool.not_false, Bool.and_true, ite_true] at hq
    rw [hq]; exact no trivial
  | true =>
    have hu' : usable (s.setBusy none).world b.user = true := hu
    simp only [hu', Bool.not_true, Bool.and_false, Bool.false_eq_true, ite_false, ite_true] at hq
    generalize newDisk m _ pin z _ = d at hq
    let m' : User := { m with password := none, session := m.typedAt.map (⟨d.blob.key, ·⟩) }
    have : q = ({ s with
        busy := none, users := upd s.users b.user m'
        world := { s.world with disk := upd s.world.disk b.user (some d) } }, .ok) := by
      rw [hq]
      rfl
    rw [this]
    refine go_good h hb (m := m') (d := some d) (f := s.world.tpmFails) rfl rfl (fun _ => rfl) nofun (fun U => ?_) nofun
      (fun _ y => .inl y) (.inr (.inr ⟨⟨b.id, rfl, (h.busy b hb).1.own.keep⟩, ?_, ?_, ?_, ?_⟩)) trivial (.inl rfl)
    · exact { U with
        session := fun ses hs => by
          obtain ⟨a, ha, rfl⟩ := Option.map_eq_some_iff.1 (show m.typedAt.map (⟨d.blob.key, ·⟩) = some ses from hs)
          exact U.typedAt a ha
        untyped := fun y => ⟨by show m.typedAt.map _ = _; rw [show m.typedAt = none from y]; rfl, (U.untyped y).2⟩ }
    · exact fun y => ⟨from_proof (work.2 y.1), usable_not_locked hu⟩
    · exact fun _ => ⟨from_proof work.1, usable_not_locked hu⟩
    · exact fun _ => ⟨from_proof work.1, usable_not_locked hu⟩
    · exact fun _ => from_proof work.1

/-- A proved enrollment starts. -/
theorem go_enroll (h : Inv s t) (hb : s.busy = some b) (hw : b.work = .change .enroll) :
    let q := startEnroll (s.setBusy none) b.id b.user
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  obtain ⟨own, work⟩ := h.busy b hb
  rw [hw] at work
  cases hd : (s.users b.user).session with
  | none =>
    have : q = ({ s with busy := none, world := { s.world with tpmFails := s.world.tpmFails } },
        .denied .faceNotEstablished) := by
      have hd' : ((s.setBusy none).users b.user).session = none := hd
      simp only [q, startEnroll, hd']; rfl
    rw [this]; exact go_nothing h hb (o := .denied .faceNotEstablished) trivial (.inl rfl)
  | some ses =>
    let a : Attempt := ⟨b.id, b.user, true, s.world.now, false⟩
    have : q = ({ s with busy := none, attempts := a :: s.attempts }, .started) := by
      have hd' : ((s.setBusy none).users b.user).session = some ses := hd
      simp only [q, startEnroll, hd']; rfl
    rw [this]
    refine go_good h hb (m := s.users b.user) (d := s.world.disk b.user) (f := s.world.tpmFails) (world_same _ _)
      (upd_same _ _).symm (fun v => ?_) (fun y => y) (fun y => y) nofun (fun a' y => ?_) (.inl rfl) ?_ (.inl rfl)
    · show running (a :: s.attempts) v = _
      rw [running_cons]; simp [a]
    · rcases List.mem_cons.1 y with rfl | y
      · exact .inr ⟨own.keep (Nat.le_refl _) (fun v => go_asks _ v), nofun, fun _ _ => .keep (go_calm _).off work.1⟩
      · exact .inl y
    · exact fun y => y.elim

/-- A proved change of `face_always_turn`. -/
theorem go_turn (h : Inv s t) (hb : s.busy = some b) (hw : b.work = .change (.easier prefs)) :
    let q := setPrefs (s.setBusy none) b.user prefs io
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  obtain ⟨own, work⟩ := h.busy b hb
  rw [hw] at work
  have no : ∀ {o}, Plain o → Good (s.setBusy none) (goEntry s b io x (s.setBusy none) o) t := fun hp =>
    go_nothing h hb (f := s.world.tpmFails) hp (.inl rfl)
  cases hd : s.world.disk b.user with
  | none =>
    have hd' : (s.setBusy none).world.disk b.user = none := hd
    have : q = (s.setBusy none, .denied .notEnrolled) := by simp only [q, setPrefs, hd']
    rw [this]; exact no trivial
  | some d =>
    have hd' : (s.setBusy none).world.disk b.user = some d := hd
    by_cases hio : io = .diskFails
    · have : q = (s.setBusy none, .error) := by simp only [q, setPrefs, hd', hio, ite_true]
      rw [this]; exact no trivial
    have : q = ((s.setBusy none).setDisk b.user (some { d with prefs }) (prefs != d.prefs), .ok) := by
      simp only [q, setPrefs, hd', hio, ite_false]
    rw [this]
    generalize hs : (s.setBusy none).setDisk b.user (some { d with prefs }) (prefs != d.prefs) = s'
    have h1 : (goEntry s b io x s' .ok).before.disk b.user = some d := hd
    have h2 : (goEntry s b io x s' .ok).after.disk b.user = some { d with prefs } := by
      show s'.world.disk _ = _; rw [← hs]; simp [State.setDisk, upd]
    refine go_good h hb (m := s.users b.user) (d := some { d with prefs }) (f := s.world.tpmFails)
      (by rw [← hs]; rfl) (by rw [← hs]; exact (upd_same _ _).symm) (fun _ => by rw [← hs]; rfl) nofun (fun y => y)
      (by rw [← hs]; nofun) (fun _ y => .inl (by rw [← hs] at y; exact y))
      (.inr (.inr ⟨⟨b.id, rfl, own.own.keep⟩, ?_, ?_, ?_, fun _ => from_proof work.1⟩)) trivial (.inl rfl)
    · intro y; rw [FirstPin, h1] at y; cases y.1
    · intro y; simp only [PinReplaced, h1, h2, ne_eq, not_true] at y
    · intro y; simp only [FaceAdded, h1, h2, Option.bind_some] at y; split at y <;> simp_all

/-- The end of `password_changed`. -/
theorem go_rewrap (h : Inv s t) (hb : s.busy = some b) {old new : Secret} :
    let q := endRewrap (s.setBusy none) b.user old new io
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  have no : ∀ {o}, Plain o → Good (s.setBusy none) (goEntry s b io x (s.setBusy none) o) t := fun hp =>
    go_nothing h hb (f := s.world.tpmFails) hp (.inl rfl)
  have link : let s' := linkPassword ((s.setBusy none).setUser b.user
      { (s.setBusy none).users b.user with password := some new }) b.user io
      Good s' (goEntry s b io x s' .ok) t := by
    intro s'
    obtain ⟨d, p, hd, hl⟩ := link_same ((s.setBusy none).setUser b.user
      { (s.setBusy none).users b.user with password := some new }) b.user io
    have hu : s'.users = upd s.users b.user { s.users b.user with password := p } := by
      simp only [s', hl, setUser_self]
      funext v; simp only [State.setUser, upd]; split <;> rfl
    refine go_good h hb (m := { s.users b.user with password := p }) (d := d) (f := s.world.tpmFails)
      (by simp only [s', hl]; rfl) hu (fun _ => by simp only [s', hl]; rfl) hd.none
      (fun U => { U with }) (fun b' y => by simp only [s', hl] at y; cases y) (fun _ y => .inl (by simp only [s', hl] at y; exact y))
      (.inr (.inl hd)) trivial (.inl rfl)
  have hq : q = endRewrap (s.setBusy none) b.user old new io := rfl
  unfold endRewrap at hq
  split at hq
  · rw [hq]; exact no trivial
  split at hq
  · rw [hq]; exact no trivial
  next d hd =>
  have hd : s.world.disk b.user = some d := hd
  split at hq
  · split at hq
    · split at hq
      · rw [hq]; exact no trivial
      · rw [hq]
        exact go_good h hb (m := s.users b.user) (f := s.world.tpmFails) rfl (upd_same _ _).symm (fun _ => rfl) nofun
          (fun y => y) nofun (fun _ y => .inl y) (.inr (.inl (.inr ⟨d, _, hd, rfl⟩))) trivial (.inl rfl)
    · rw [hq]; exact link
  · rw [hq]; exact link

/-- Every step of a request that holds the lock is safe. -/
theorem go_all (h : Inv s t) (hb : s.busy = some b) :
    let q := go fixed s b io x
    Good q.1 (goEntry s b io x q.1 q.2) t := by
  intro q
  have hq : q = go fixed s b io x := rfl
  unfold go at hq
  split at hq <;> rw [hq]
  · exact go_check h hb ‹_›
  · exact go_seal h hb ‹_›
  · exact go_pin h hb ‹_›
  · exact go_enroll h hb ‹_›
  · exact go_turn h hb ‹_›
  · exact go_rewrap h hb

end Go

/-! ## The camera is done -/

/-- The entry of the end of attempt `a`. -/
def camEntry (s : State) (a : Attempt) (seen : Seen) (io : Io) (s' : State) (o : Out) : Entry :=
  ⟨.camera a.id a.user seen io, o, s.world, s'.world⟩

section Camera
variable {s : State} {t : Trace} {a : Attempt} {seen : Seen} {io : Io}

theorem cam_ends (v : Uid) {s' : State} {o : Out} : ¬ TicketEnds v (camEntry s a seen io s' o) := by
  simp [TicketEnds, GotTicket, TurnedOff, Answered, Restart, camEntry]

theorem cam_typing (v : Uid) {s' : State} {o : Out} : ¬ TypingReported v (camEntry s a seen io s' o) := by
  simp [TypingReported, Answered, camEntry]

theorem cam_calm (v : Uid) {s' : State} {o : Out} (h : seen ≠ .mismatch) : Calm v (camEntry s a seen io s' o) :=
  ⟨cam_ends v, cam_typing v, by cases seen <;> simp_all [Mismatch, camEntry]⟩

theorem cam_good (h : Inv s t) (hf : s.busy = none) {s' : State} {o : Out} {m : User} {d : Option Disk}
    (hw : s'.world = { s.world with disk := upd s.world.disk a.user d })
    (hu : s'.users = upd s.users a.user m)
    (ha : s'.attempts = s.attempts.filter fun x => x.id ≠ a.id)
    (hb : s'.busy = s.busy)
    (U : UserInv s'.world (camEntry s a seen io s' o :: t) a.user m (running s'.attempts a.user))
    (D : d = s.world.disk a.user ∨ DiskOk a.user (camEntry s a seen io s' o) t)
    (O : OutOk a.user (camEntry s a seen io s' o) t) : Good s' (camEntry s a seen io s' o) t := by
  have habout : (camEntry s a seen io s' o).event.about a.user := rfl
  have hdu : s'.world.disk a.user = d := by rw [hw]; simp [upd]
  have hdo : ∀ v, v ≠ a.user → s'.world.disk v = s.world.disk v := fun v hv => by rw [hw]; simp [upd, hv]
  have hn : s.world.nextId ≤ s'.world.nextId := by rw [hw]; exact Nat.le_refl _
  have i : Inv s' (camEntry s a seen io s' o :: t) :=
    inv_of h a.user habout (by rw [hw]; exact Later.refl _) hn hdo (fun v hv => by rw [hu]; simp [upd, hv])
      (fun v _ => by rw [ha]; exact running_drop_le _ _ _) (fun _ _ hv => hv.elim)
      (by rw [show s'.users a.user = m by rw [hu]; simp [upd]]; exact U)
      (fun b y => by rw [hb, hf] at y; cases y)
      (fun b y => by
        rw [ha] at y
        exact (h.attempt b ((List.mem_filter.1 y).1)).keep hn (fun _ => id) (fun _ _ => cam_typing _)
          (fun _ _ z => cam_ends _ (z.elim (fun z => .inr (.inl z)) (fun z => .inr (.inr z)))))
  exact ⟨i, safe_of i a.user habout hdo (D.imp_left fun y => hdu.trans y) O
    (.inl (by show s'.world.tpmFails = s.world.tpmFails; rw [hw]))⟩

/-- Every end of an attempt is safe. -/
theorem cam_all (h : Inv s t) (hf : s.busy = none) (hm : a ∈ s.attempts) (hfit : fits a seen = true) :
    let q := finishFace fixed s a seen io
    Good q.1 (camEntry s a seen io q.1 q.2) t := by
  intro q
  have k := h.user a.user
  have ka := h.attempt a hm
  let s1 : State := { s with attempts := s.attempts.filter fun x => x.id ≠ a.id }
  have no : ∀ {o}, seen ≠ .mismatch → Plain o → Good s1 (camEntry s a seen io s1 o) t := fun hs hp =>
    cam_good h hf (m := s.users a.user) (d := s.world.disk a.user) (world_same _ _) (upd_same _ _).symm rfl rfl
      (k.keep (cam_calm _ hs) (Later.refl _) (fun y => y) (running_drop_le _ _ _)) (.inl rfl) hp.out
  let charged := s1.setUser a.user { s.users a.user with failures := (s.users a.user).failures + 1 }
  have charge : ∀ why, a.enroll = false → seen ≠ .mismatch → Good charged (camEntry s a seen io charged (.denied why)) t :=
    fun why he hs => by
      have k' := k.keep (e := camEntry s a seen io charged (.denied why)) (cam_calm _ hs) (Later.refl _)
        (fun y => y) (running_drop_le s.attempts a.id a.user)
      have fewer := running_drop hm he
      refine cam_good h hf (d := s.world.disk a.user) (world_same _ _) rfl rfl rfl
        { k' with count := fun ht => Nat.le_trans (k'.count ht) (Nat.le_succ _), five := ?_ } (.inl rfl) trivial
      have := k.five
      show (s.users a.user).failures + 1 + running (s.attempts.filter fun x => x.id ≠ a.id) a.user ≤ 5
      omega
  cases seen with
  | nothing => exact no (o := .denied .faceNotSeen) nofun trivial
  | comparedError => exact charge .faceUnavailable (by simpa [fits] using hfit) nofun
  | matched =>
    have he : a.enroll = false := by simpa [fits] using hfit
    have deny : ∀ why, q = (charged, .denied why) → Good q.1 (camEntry s a .matched io q.1 q.2) t := fun why hq => by
      rw [hq]
      exact charge why he nofun
    by_cases retired : a.cancelled = true ∨ a.id < s.cutoff a.user
    · exact deny .faceNotSeen (by simp [q, finishFace, s1, charged, retired])
    have hc : a.cancelled = false := by simp_all
    have hid : ¬ a.id < s.cutoff a.user := fun h => retired (.inr h)
    by_cases refused : usable s.world a.user = false ∨ s.world.seat ≠ some a.user
    · exact deny .notPermitted (by simp [q, finishFace, hc, hid, s1, charged, refused])
    have hu : usable s.world a.user = true := by simp_all
    have front : s.world.seat = some a.user := by simp_all
    cases hses : (s.users a.user).session with
    | none => exact deny .faceNotEstablished (by simp [q, finishFace, hc, hid, hu, front, hses, s1, charged])
    | some ses =>
    by_cases hage : expiry fixed s.world ≤ s.world.now - ses.signedIn
    · exact deny .faceNotEstablished (by simp [q, finishFace, hc, hid, hu, front, hses, hage, s1, charged])
    have hq : q = (s1.setUser a.user { s.users a.user with failures := 0 }, .signedIn .face) := by
      simp [q, finishFace, hc, hid, hu, front, hses, hage, s1]
    rw [hq]
    obtain ⟨look, root⟩ := ka.look he hc
    refine cam_good h hf (m := { s.users a.user with failures := 0 }) (d := s.world.disk a.user) (world_same _ _) rfl rfl rfl
      ?_ (.inl rfl) ⟨⟨a.id, rfl, root.keep⟩, usable_not_locked hu, ?_, a.id, rfl, look⟩
    · have zero : ∀ s', mismatches a.user (camEntry s a .matched io s' (.signedIn .face) :: t) = 0 := fun s' => by
        have : SignInOrProof a.user (camEntry s a .matched io s' (.signedIn .face)) := .inl ⟨rfl, trivial⟩
        simp [mismatches, this]
      have k' := k.keep (e := camEntry s a .matched io (s1.setUser a.user { s.users a.user with failures := 0 }) (.signedIn .face))
        (cam_calm _ nofun) (Later.refl _) (fun y => y) (running_drop_le s.attempts a.id a.user)
      exact { k' with
        count := fun _ => by rw [zero]; exact Nat.zero_le _
        five := by
          have := k'.five
          show 0 + running (s.attempts.filter fun x => x.id ≠ a.id) a.user ≤ 5
          omega }
    · exact (k.session ses hses).mono (fun e _ ⟨h1, h2⟩ => ⟨h1, by
        have bound : expiry fixed s.world ≤ 72 * hour := Nat.min_le_left ..
        show s.world.now ≤ _; rw [h2]; omega⟩) (fun _ y => y)
  | mismatch =>
    have he : a.enroll = false := by simpa [fits] using hfit
    have hrun := running_drop hm he
    have : q = (s1.setUser a.user { s.users a.user with failures := (s.users a.user).failures + 1 }, .denied .faceNoMatch) := by
      simp [q, finishFace, s1]
    rw [this]
    refine cam_good h hf (d := s.world.disk a.user) (world_same _ _) rfl rfl rfl ?_ (.inl rfl) trivial
    generalize hE : camEntry s a .mismatch io _ _ = e
    have ends : ¬ TicketEnds a.user e := hE ▸ cam_ends _
    have hr : ¬ Restart e := fun y => ends (.inr (.inr y))
    have ht : ¬ TypingReported a.user e := hE ▸ cam_typing _
    have more : mismatches a.user (e :: t) ≤ mismatches a.user t + 1 := by
      simp only [mismatches]; split <;> (try split) <;> omega
    exact {
      session := fun x y => .keep hr (k.session x y)
      typedAt := fun x y => .keep hr (k.typedAt x y)
      window := fun x y => ⟨.keep ends (k.window x y).1, fun z => .keep ends ((k.window x y).2 z)⟩
      ticket := fun x y => ⟨.keep ends (k.ticket x y).1, fun z => .keep ends ((k.ticket x y).2 z)⟩
      prepared := fun x y => .keep hr (k.prepared x y)
      typing := fun x hy => by
        rcases hy with hy | ⟨-, hy⟩
        · exact absurd hy.1 ht
        · exact k.typing x hy
      count := fun y => by have := k.count y; show _ ≤ (s.users a.user).failures + 1; omega
      untyped := fun y => by have := (k.untyped y).2.1; omega
      five := by
        have := k.five
        show (s.users a.user).failures + 1 + running (s.attempts.filter fun x => x.id ≠ a.id) a.user ≤ 5
        omega }
  | enrolled who =>
    have he : a.enroll = true := by simpa [fits] using hfit
    have refuse : ∀ o, Plain o → q = (s1, o) → Good q.1 (camEntry s a (.enrolled who) io q.1 q.2) t := fun o ho hq => by
      rw [hq]; exact no nofun ho
    by_cases retired : a.cancelled = true ∨ a.id < s.cutoff a.user
    · exact refuse (.denied .faceNotSeen) trivial (by simp [q, finishFace, retired, s1])
    have hc : a.cancelled = false := by simp_all
    have hid : ¬ a.id < s.cutoff a.user := fun h => retired (.inr h)
    by_cases refused : usable s.world a.user = false ∨ s.world.seat ≠ some a.user
    · exact refuse (.denied .notPermitted) trivial (by simp [q, finishFace, hc, hid, refused, s1])
    have hu : usable s.world a.user = true := by simp_all
    have front : s.world.seat = some a.user := by simp_all
    cases hd : s.world.disk a.user with
    | none => exact refuse (.denied .notEnrolled) trivial (by simp [q, finishFace, hc, hid, hu, front, hd, s1])
    | some d =>
    cases hses : (s.users a.user).session with
    | none => exact refuse (.denied .faceNotEstablished) trivial (by simp [q, finishFace, hc, hid, hu, front, hd, hses, s1])
    | some ses =>
    by_cases hio : io = .diskFails
    · exact refuse .error trivial (by simp [q, finishFace, hc, hid, hu, front, hd, hses, hio, s1])
    have hq : q = (s1.setDisk a.user (some { d with face := some ⟨ses.key, who⟩ }) true, .ok) := by
      simp [q, finishFace, hc, hid, hu, front, hd, hses, hio, s1]
    rw [hq]
    let d' : Disk := { d with face := some ⟨ses.key, who⟩ }
    generalize hs : s1.setDisk a.user _ true = s'
    have hw : s'.world = { s.world with disk := upd s.world.disk a.user (some d') } := by rw [← hs]; rfl
    have h1 : (camEntry s a (.enrolled who) io s' .ok).before.disk a.user = some d := hd
    have h2 : (camEntry s a (.enrolled who) io s' .ok).after.disk a.user = some d' := by
      show s'.world.disk _ = _; rw [hw]; simp [upd]
    refine cam_good h hf (m := s.users a.user) (d := some d') hw (by rw [← hs]; exact (upd_same _ _).symm)
      (by rw [← hs]; rfl) (by rw [← hs]; rfl) ?_ (.inr ⟨⟨a.id, rfl, ka.owned.own.keep⟩, ?_, ?_, ?_, ?_⟩) trivial
    · exact k.keep (cam_calm _ nofun) (by rw [hw]; exact Later.refl _) (fun y => by have := h2.symm.trans y; cases this)
        (by rw [← hs]; exact running_drop_le _ _ _)
    · intro y; rw [FirstPin, h1] at y; cases y.1
    · intro y; simp only [PinReplaced, h1, h2, d', ne_eq, not_true] at y
    · exact fun _ => ⟨.keep (cam_calm (seen := .enrolled who) _ nofun).off (ka.enroll he hc), usable_not_locked hu⟩
    · simp [FaceEasier, h1, h2, d']

end Camera

/-- P20 at the commit point. The job must still be current, not cancelled, and at the foreground seat. -/
theorem current_at_completion (s : State) (a : Attempt) (seen : Seen) (io : Io)
    (h : (finishFace fixed s a seen io).2 = .signedIn .face ∨ (finishFace fixed s a seen io).2 = .ok) :
    a.cancelled = false ∧ s.cutoff a.user ≤ a.id ∧ s.world.seat = some a.user := by
  cases seen <;> simp only [finishFace] at h <;>
    (repeat' split at h) <;> simp_all

/-- Keeping or replacing the key leaves this identity's preferences in place. -/
theorem replacement_keeps_prefs (m : User) (d : Disk) (ses : Option Session) (pin : Secret) (z : Nat) :
    (newDisk m (ses.map fun a => (d, a.key)) pin z d.prefs).prefs = d.prefs := by cases ses <;> rfl

/-! ## Any step -/

/-- A refused request, from whoever it came. -/
theorem nothing_at_all {s : State} {t : Trace} {id : ReqId} {peer : Uid} {r : Request} {io : Io} {x : Nat} {why : Deny}
    (h : Inv s t) (hf : s.busy = none) (hnew : ¬ Once (fun e _ => ∃ v, Asks id v (fun _ _ => True) e) t)
    (hlt : id < s.world.nextId) : Good s (reqEntry s id peer r io x s (.denied why)) t := by
  have hcalm : ∀ v, Calm v (reqEntry s id peer r io x s (.denied why)) := fun v => calm_request nofun nofun
  have ha : (reqEntry s id peer r io x s (.denied why)).event.about r.user := rfl
  have i : Inv s (reqEntry s id peer r io x s (.denied why) :: t) :=
    inv_of h r.user ha (Later.refl _) (Nat.le_refl _) (fun _ _ => rfl) (fun _ _ => rfl) (fun _ _ => Nat.le_refl _)
      (fun i v hv => by obtain rfl : id = i := hv.1; exact hlt)
      ((h.user _).keep (hcalm _) (Later.refl _) (fun y => y) (Nat.le_refl _))
      (fun b y => by rw [hf] at y; cases y)
      (fun a y => (h.attempt a y).keep (Nat.le_refl _) (fun v hv => by
        obtain rfl : id = a.id := hv.1
        exact hnew ((h.attempt a y).owned.own.mono (fun _ _ z => ⟨_, asks_mono z⟩) (fun _ z => z)))
        (fun _ _ => (hcalm _).typing) (fun _ _ => (hcalm _).off))
  exact ⟨i, safe_of i r.user ha (fun _ _ => rfl) (.inl rfl) trivial (.inl rfl)⟩

/-- The world moves on, but tessd does nothing. -/
theorem world_good {s : State} {t : Trace} {ev : Event} {w : World} {on : Bool} {cutoff : Uid → ReqId} (h : Inv s t)
    (hw : Later s.world w) (hd : w.disk = s.world.disk) (hn : w.nextId = s.world.nextId)
    (he : ev.id? = none) (hr : ev ≠ .restart) :
    Good { s with world := w, faceOn := on, cutoff := cutoff } ⟨ev, .quiet, s.world, w⟩ t := by
  have quiet : ∀ v, ¬ ev.about v := fun v => by unfold Event.about; split <;> simp_all [Event.id?]
  have calm : ∀ v, Calm v ⟨ev, .quiet, s.world, w⟩ := fun v => calm_other (quiet v) hr
  have asks : ∀ i v, ¬ Asks i v (fun _ _ => True) ⟨ev, .quiet, s.world, w⟩ := fun i v => by
    unfold Asks; split <;> simp_all [Event.id?]
  have i : Inv { s with world := w, faceOn := on, cutoff := cutoff } (⟨ev, .quiet, s.world, w⟩ :: t) := {
    user := fun u => (h.user u).keep (calm u) hw (fun y => by rwa [hd] at y) (Nat.le_refl _)
    busy := fun b hb => by
      obtain ⟨own, work⟩ := h.busy b hb
      exact ⟨own.keep (Nat.le_of_eq hn.symm) (asks _), work.keep (calm _) (by rw [hd])⟩
    attempt := fun a ha => (h.attempt a ha).keep (Nat.le_of_eq hn.symm) (asks _) (fun _ _ => (calm _).typing)
      (fun _ _ => (calm _).off)
    fresh := fun id hx => by
      rcases hx with ⟨v, hx⟩ | ⟨-, hx⟩
      · exact absurd hx (asks id v)
      · show id < w.nextId; rw [hn]; exact h.fresh id hx }
  exact ⟨i, idle_safe i quiet he rfl hd⟩

/-- `Restart`: tessd forgets everything. -/
theorem restart_good {s : State} {t : Trace} (h : Inv s t) :
    Good (freshState fixed s.world) ⟨.restart, .quiet, s.world, s.world⟩ t := by
  have i : Inv (freshState fixed s.world) (⟨.restart, .quiet, s.world, s.world⟩ :: t) := {
    user := fun u => {
      session := nofun
      typedAt := nofun
      window := nofun
      ticket := nofun
      prepared := nofun
      typing := fun x hy => by
        rcases hy with hy | ⟨-, hy⟩
        · exact hy.1.elim
        · obtain ⟨a, -, h1, h2⟩ := (h.user u).typing x hy
          exact ⟨s.world.awake, .inr rfl, by
            show s.world.awake + x ≤ s.world.awake + s.world.now; omega, Nat.le_refl _⟩
      count := fun y => absurd rfl y
      untyped := fun _ => ⟨rfl, rfl, by
        have k := h.user u
        refine Nat.le_trans (mismatches_keep (by simp [Mismatch])) ?_
        cases hv : (s.users u).typedAt with
        | none => exact (k.untyped hv).2.2
        | some _ =>
          have := k.count (by rw [hv]; nofun)
          have := k.five
          omega⟩
      five := Nat.zero_le _ }
    busy := nofun
    attempt := nofun
    fresh := fun id hx => by
      rcases hx with ⟨v, hx⟩ | ⟨-, hx⟩
      · exact hx.elim
      · exact h.fresh id hx }
  exact ⟨i, idle_safe i (fun _ => id) rfl rfl rfl⟩

/-- One step keeps the invariant and is safe. -/
theorem step_good {s s' : State} {t : Trace} {e : Event} {o : Out} (h : Inv s t) (hs : step fixed s e = some (s', o)) :
    Good s' ⟨e, o, s.world, s'.world⟩ t := by
  cases e with
  | pass d asleep =>
    cases hs
    refine world_good (on := s.faceOn) h ⟨?_, ?_⟩ rfl rfl rfl nofun <;> cases asleep <;> simp <;> omega
  | account u a => cases hs; exact world_good (on := s.faceOn) h (Later.refl _) rfl rfl rfl nofun
  | tpm fails max => cases hs; exact world_good (on := s.faceOn) h (Later.refl _) rfl rfl rfl nofun
  | seat who => cases hs; exact world_good (on := s.faceOn) h (Later.refl _) rfl rfl rfl nofun
  | restart => cases hs; exact restart_good h
  | faceReady =>
    simp only [step] at hs
    split at hs
    · cases hs
    · cases hs; exact world_good (ev := .faceReady) (w := s.world) h (Later.refl _) rfl rfl rfl nofun
  | request id peer r io x =>
    simp only [step] at hs
    split at hs
    · cases hs
    next hfree =>
    simp only [Bool.or_eq_true, decide_eq_true_eq, not_or, Option.not_isSome_iff_eq_none, ne_eq, Decidable.not_not] at hfree
    obtain ⟨hfree, rfl⟩ := hfree
    let s1 : State := { s with world := { s.world with nextId := s.world.nextId + 1 } }
    have i1 : Inv s1 t := {
      user := fun u => { h.user u with }
      busy := fun b y => by rw [show s1.busy = none from hfree] at y; cases y
      attempt := fun a ha =>
        let k := h.attempt a ha
        { owned := ⟨Nat.lt_succ_of_lt k.owned.old, k.owned.own, k.owned.only⟩, look := k.look, enroll := k.enroll }
      fresh := fun i hi => Nat.lt_succ_of_lt (h.fresh i hi) }
    have new : ¬ Once (fun e _ => ∃ v, Asks s.world.nextId v (fun _ _ => True) e) t := fun y =>
      Nat.lt_irrefl _ (h.fresh _ y)
    -- A refused request is as good as one that root sent.
    have refused : ∀ why, Good s1 (reqEntry s1 s.world.nextId peer r io x s1 (.denied why)) t := fun why =>
      nothing_at_all i1 hfree new (Nat.lt_succ_self _)
    split at hs
    · cases hs; exact refused _
    split at hs
    · cases hs; exact refused _
    next hauth =>
    have hauth : authorized fixed peer r = true := by simpa using hauth
    have st : Starts s1 t s.world.nextId peer r := {
      inv := i1, free := hfree, lt := Nat.lt_succ_self _, new := new
      caller := by
        by_cases hp : peer = 0
        · exact .inl hp
        · right; simp only [authorized, hp] at hauth; split at hauth <;> simp_all
      root := fun hr => by simpa [authorized, hr] using hauth }
    have k := st.all (io := io) (x := x)
    dsimp only at k
    rw [show start fixed s1 _ peer r io x = (s', o) from Option.some.inj hs] at k
    exact k
  | go id u io x =>
    simp only [step] at hs
    split at hs
    · cases hs
    next b hb =>
    split at hs
    · next hc => 
      obtain ⟨rfl, rfl⟩ := hc
      have k := go_all (io := io) (x := x) h hb
      dsimp only at k
      rw [Option.some.inj hs] at k
      exact k
    · cases hs
  | camera id u seen io =>
    simp only [step] at hs
    split at hs
    · cases hs
    next hfree =>
    split at hs
    · cases hs
    next a ha =>
    split at hs
    · next hf =>
      have hc := List.find?_some ha
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      obtain ⟨rfl, rfl⟩ := hc
      have k := cam_all (io := io) h (by simpa using hfree) (List.mem_of_find?_eq_some ha) hf
      dsimp only at k
      rw [Option.some.inj hs] at k
      exact k
    · cases hs

/-! ## Every state that can be reached -/

theorem inv_start (w : World) : Inv (freshState fixed w) [] where
  user _ := {
    session := nofun, typedAt := nofun, window := nofun, ticket := nofun, prepared := nofun
    typing := nofun
    count := fun y => absurd rfl y
    untyped := fun _ => ⟨rfl, rfl, Nat.zero_le _⟩
    five := Nat.zero_le _ }
  busy := nofun
  attempt := nofun
  fresh := nofun

theorem inv_reach {s : State} {t : Trace} (h : Reach fixed s t) : Inv s t := by
  induction h with
  | start w => exact inv_start w
  | step _ hs ih => exact (step_good ih hs).1

/-- **P1 to P9 hold for every entry of every history that the fixed code can have**, with any number of users, any
time and any number of steps, from any files, accounts and TPM counter at the start. -/
theorem safe {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : Safe e past := by
  cases h with
  | step h hs => exact (step_good (inv_reach h) hs).2

theorem p1 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P1 e past := (safe h).1
theorem p2 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P2 e past := (safe h).2.1
theorem p3 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P3 e past := (safe h).2.2.1
theorem p4 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P4 e past := (safe h).2.2.2.1
theorem p5 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P5 e past := (safe h).2.2.2.2.1
theorem p6 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P6 e past := (safe h).2.2.2.2.2.1
theorem p7 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P7 e past := (safe h).2.2.2.2.2.2.1
theorem p8 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P8 e past :=
  (safe h).2.2.2.2.2.2.2.1
theorem p9 {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : P9 e past :=
  (safe h).2.2.2.2.2.2.2.2.1
theorem honest {s : State} {e : Entry} {past : Trace} (h : Reach fixed s (e :: past)) : Honest e past :=
  (safe h).2.2.2.2.2.2.2.2.2

/-! ## What tessd remembers of other users -/

/-- Nothing of `v` changed. -/
def Same (v : Uid) (s s' : State) : Prop :=
  s'.users v = s.users v ∧ (s'.attempts.filter (·.user = v)) = s.attempts.filter (·.user = v) ∧
    s'.world.disk v = s.world.disk v ∧ s'.cutoff v = s.cutoff v

theorem Same.trans {v : Uid} {a b c : State} (h : Same v a b) (k : Same v b c) : Same v a c :=
  ⟨k.1.trans h.1, k.2.1.trans h.2.1, k.2.2.1.trans h.2.2.1, k.2.2.2.trans h.2.2.2⟩

section Others
variable {v u : Uid} (hv : v ≠ u) (s : State)
include hv

theorem same_user (m : User) : Same v s (s.setUser u m) := ⟨setUser_other hv, rfl, rfl, rfl⟩

theorem same_file (d : Option Disk) (retire : Bool := false) : Same v s (s.setDisk u d retire) :=
  ⟨rfl, rfl, by simp [State.setDisk, upd, hv], by cases retire <;> simp [State.setDisk, upd, hv]⟩

theorem same_cancel (b : Bool) : Same v s (s.cancel u b) := by
  refine ⟨rfl, ?_, rfl, rfl⟩
  show (s.attempts.map _).filter _ = _
  induction s.attempts with
  | nil => rfl
  | cons a as ih =>
    rw [List.map_cons, List.filter_cons, List.filter_cons, ih]
    by_cases ha : a.user = u
    · have : ¬ a.user = v := fun y => hv (y.symm.trans ha)
      by_cases hb : a.enroll = b <;> simp [ha, hb, Ne.symm hv]
    · simp [ha]

theorem same_start (id : ReqId) (on : Bool) (z : Time) (c : Bool) :
    Same v s { s with attempts := ⟨id, u, on, z, c⟩ :: s.attempts } := by
  refine ⟨rfl, ?_, rfl, rfl⟩
  have : ¬ u = v := fun y => hv y.symm
  simp [this]

omit hv in
theorem same_refl : Same v s s := ⟨rfl, rfl, rfl, rfl⟩

omit hv in
theorem same_check (id : ReqId) (token : Secret) (p : Bool) (n : Next) (io : Io) :
    Same v s (beginCheck fixed s id u token p n io).1 := by
  unfold beginCheck; split <;> exact same_refl s

theorem same_turn (on : FacePrefs) (io : Io) : Same v s (setPrefs s u on io).1 := by
  unfold setPrefs; split
  · exact same_refl s
  · split
    · exact same_refl s
    · exact same_file hv s _ _

theorem same_enroll (id : ReqId) : Same v s (startEnroll s id u).1 := by
  unfold startEnroll; split
  · exact same_refl s
  · exact same_start hv s ..

theorem same_change (id : ReqId) (proof : Proof) (p : Bool) (ch : Change) (io : Io) :
    Same v s (beginChange fixed s id u proof p ch io).1 := by
  unfold beginChange; split
  · exact same_refl s
  split
  · exact same_check s ..
  split
  · exact same_refl s
  split
  · exact same_refl s
  · exact same_enroll hv s ..
  · exact same_turn hv s ..

theorem same_link (io : Io) : Same v s (linkPassword s u io) := by
  obtain ⟨d, p, -, h⟩ := link_same s u io
  rw [h]; exact ⟨by simp [upd, hv], rfl, by simp [upd, hv], rfl⟩

theorem same_request (id : ReqId) (peer : Uid) (r : Request) (hr : r.user = u) (io : Io) (x : Nat) :
    Same v s (start fixed s id peer r io x).1 := by
  cases r <;> simp only [Request.user] at hr <;> subst hr <;> simp only [start]
  case status => exact same_refl s
  case authenticate => exact same_check s ..
  case passwordChanged => (repeat' split) <;> exact same_refl s
  case face u service =>
    rcases start_face s id u service with ⟨why, h⟩ | ⟨h, -⟩
    · rw [h]; exact same_refl s
    · rw [h]; exact same_start hv s ..
  case prepare => exact same_user hv s _
  case authorize u =>
    rcases give_ticket s u io x with ⟨why, h⟩ | ⟨o, h, -⟩ | ⟨h, -⟩
    · rw [h]; exact same_refl s
    · rw [h]; exact same_user hv s _
    · rw [h]; exact same_user hv s _
  case setPin u proof pin ok =>
    split
    · exact (same_user hv s _).trans (same_change hv _ ..)
    · exact same_change hv s ..
  case turnOff u =>
    unfold turnOff; split
    · exact same_refl s
    · exact ((same_user hv s _).trans (same_file hv _ _ true)).trans (same_cancel hv _ _)
  case faceEnroll =>
    split
    · exact same_refl s
    split
    · exact same_refl s
    split
    · exact same_refl s
    · exact same_change hv s ..
  case faceSettings =>
    split
    · exact same_refl s
    split
    · split
      · exact same_refl s
      · exact same_change hv s ..
    · exact same_turn hv s ..
  case faceRemove =>
    split
    · exact same_refl s
    split
    · exact same_refl s
    · exact same_file hv s _ true
  case faceCancel => exact (same_user hv s _).trans (same_cancel hv _ _)
  case faceResume => exact same_user hv s _

end Others

theorem same_go {v : Uid} {s : State} {b : Busy} (hv : v ≠ b.user) (io : Io) (x : Nat) :
    Same v s (go fixed s b io x).1 := by
  have free : Same v s (s.setBusy none) := same_refl s
  unfold go; split
  · next token how stamp next _ =>
    unfold endCheck
    rcases open_key (s.setBusy none) b.user token how io with ⟨out, f, wr, at_, h, -⟩ | ⟨key, h, -⟩
    · simp only [h]; exact same_refl s
    · simp only [h]
      split
      · exact same_refl s
      have k := (free.trans (same_user hv _ (remember fixed (s.setBusy none) b.user token key stamp))).trans (same_link hv _ io)
      split
      · exact k
      · show Same v s (ite _ _ _)
        split
        · exact k.trans (same_user hv _ _)
        · exact k
  · unfold sealPin; dsimp only; (repeat' split) <;> exact same_user hv _ _
  · unfold savePin
    dsimp only
    split
    · exact same_refl s
    split
    · exact same_refl s
    · exact free.trans ((same_user hv _ _).trans (same_file hv _ _))
  · exact same_enroll hv _ _
  · exact same_turn hv _ _ _
  · unfold endRewrap; (repeat' split)
    all_goals first
      | exact same_refl s
      | exact same_file hv _ _
      | exact (same_user hv (s.setBusy none) _).trans (same_link hv _ io)

theorem same_camera {v : Uid} {s : State} {a : Attempt} (hv : v ≠ a.user) (seen : Seen) (io : Io) :
    (finishFace fixed s a seen io).1.users v = s.users v ∧
    (finishFace fixed s a seen io).1.world.disk v = s.world.disk v ∧
    (finishFace fixed s a seen io).1.cutoff v = s.cutoff v ∧
    (finishFace fixed s a seen io).1.attempts = s.attempts.filter fun x => x.id ≠ a.id := by
  unfold finishFace
  cases seen <;> dsimp only <;> (repeat' split) <;>
    first
    | exact ⟨rfl, rfl, rfl, rfl⟩
    | exact ⟨setUser_other hv, rfl, rfl, rfl⟩
    | exact ⟨rfl, (same_file hv _ _ true).2.2.1, (same_file hv _ _ true).2.2.2, rfl⟩

/-- A request number belongs to one user. -/
theorem one_user {s : State} {t : Trace} (h : Reach fixed s t) {i : ReqId} {u v : Uid} {p q : Uid → Request → Prop}
    (hu : Once (fun e _ => Asks i u p e) t) (hv : Once (fun e _ => Asks i v q e) t) : u = v := by
  induction h with
  | start => exact hu.elim
  | @step s s' t e o h hs ih =>
    have new : ∀ {w} {p : Uid → Request → Prop}, Asks i w p ⟨e, o, s.world, s'.world⟩ →
        ∀ {w'} {p' : Uid → Request → Prop}, ¬ Once (fun e _ => Asks i w' p' e) t := by
      intro w p hw w' p' hw'
      have lt := (inv_reach h).fresh i (hw'.mono (fun _ _ z => ⟨w', asks_mono z⟩) (fun _ z => z))
      unfold Asks at hw
      split at hw
      · next he =>
        subst he
        obtain rfl := hw.1
        simp only [step] at hs
        split at hs
        · cases hs
        · next hx => simp at hx; omega
      · exact hw
    rcases hu with hu | ⟨-, hu⟩ <;> rcases hv with hv | ⟨-, hv⟩
    · cases e <;> first | exact hu.2.1.symm.trans hv.2.1 | exact hu.elim
    · exact (new hu hv).elim
    · exact (new hv hu).elim
    · exact ih hu hv

/-- **P4 Other users**, for what tessd remembers. -/
theorem p4_memory {s s' : State} {t : Trace} {e : Event} {o : Out} (h : Reach fixed s t)
    (hs : step fixed s e = some (s', o)) : P4Memory s s' e t := by
  intro i peer u hi h0 hu hp
  have inv := inv_reach h
  cases e with
  | pass | account | tpm | seat | restart | faceReady => cases hi
  | request id p r io x =>
    obtain rfl : p = peer := hp
    simp only [step] at hs
    split at hs
    · cases hs
    split at hs
    · cases hs; exact same_refl s
    split at hs
    · cases hs; exact same_refl s
    next ha =>
    have : u ≠ r.user := by
      have ha : authorized fixed p r = true := by simpa using ha
      rintro rfl
      simp only [authorized, h0] at ha
      split at ha <;> simp_all <;> exact hu ha
    have k := same_request this { s with world := { s.world with nextId := id + 1 } } id p r rfl io x
    rw [Option.some.inj hs] at k
    exact k
  | go id v io x =>
    simp only [step] at hs
    split at hs
    · cases hs
    next b hb =>
    split at hs
    · next hc =>
      obtain ⟨rfl, rfl⟩ := hc
      obtain rfl : b.id = i := Option.some.inj hi
      have : u ≠ b.user := fun y => hu (((inv.busy b hb).1.only peer hp).resolve_left h0 |>.trans y.symm)
      have k := same_go (s := s) (b := b) this io x
      rw [Option.some.inj hs] at k
      exact k
    · cases hs
  | camera id v seen io =>
    simp only [step] at hs
    split at hs
    · cases hs
    split at hs
    · cases hs
    next a ha =>
    split at hs
    · have hc := List.find?_some ha
      have hm := List.mem_of_find?_eq_some ha
      simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
      obtain ⟨rfl, rfl⟩ := hc
      obtain rfl : a.id = i := Option.some.inj hi
      have own := (inv.attempt a hm).owned
      have hne : u ≠ a.user := fun y => hu ((own.only peer hp).resolve_left h0 |>.trans y.symm)
      obtain ⟨k1, k2, cutoff, k3⟩ := same_camera (s := s) hne seen io
      rw [Option.some.inj hs] at k1 k2 cutoff k3
      refine ⟨k1, ?_, k2, cutoff⟩
      dsimp only at k3
      rw [k3, List.filter_filter]
      apply List.filter_congr
      intro b hb
      by_cases hbu : b.user = u
      · have : b.id ≠ a.id := fun y => hne (hbu.symm.trans (one_user h
          (y ▸ (inv.attempt b hb).owned.own) own.own))
        simp [hbu, this]
      · simp [hbu]
    · cases hs

end Tess
