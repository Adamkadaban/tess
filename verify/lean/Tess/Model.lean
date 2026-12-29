/-!
# What tessd decides, as one function

`step` follows `crates/tessd/src/engine.rs`. Each case names the Rust function it stands for.

One `step` is one stretch of code under the engine lock during which nothing outside of tessd is asked to do
slow work. Where Rust waits for the TPM or for Argon2 while it holds the lock, the model stops (`busy`) and goes on
with a later `go` event. In between the world may change, but no other request can run. Camera work runs without
the lock, so there anything can happen between `request` and `camera`.

Everything in an `Event` is chosen by an adversary. An event that cannot happen gives `none`.
-/

namespace Tess

macro "Uid" : term => `(Nat)
/-- Milliseconds. -/
macro "Time" : term => `(Nat)
/-- The number of a request. -/
macro "ReqId" : term => `(Nat)
macro "Key" : term => `(Nat)

/-- What someone types, and also a ticket. Only its shape and equality matter. -/
inductive Secret
  | digits (ds : List Nat)
  | text (n : Nat)
deriving DecidableEq, Repr

def second : Time := 1000
def minute : Time := 60 * second
def hour : Time := 60 * minute

/-! ## The world outside of tessd -/

inductive Status
  | usable
  | locked
  /-- No password in `/etc/shadow`. -/
  | elsewhere
  | missing
deriving DecidableEq, Repr

/-- A line of `/etc/shadow`. The password is the one that `shadow::verify` accepts. -/
structure Account where
  status : Status
  password : Secret
deriving DecidableEq, Repr

/-- A key that the TPM gives out for one PIN. `seal` makes each blob different. -/
structure Blob where
  pin : Secret
  key : Key
  salt : Nat
deriving DecidableEq, Repr

/-- A face that only `key` opens. -/
structure Face where
  key : Key
  who : Nat
deriving DecidableEq, Repr

inductive ColorPref
  | normal | required | skip
deriving DecidableEq, Repr

def ColorPref.strength : ColorPref → Nat
  | .required => 2
  | .normal => 1
  | .skip => 0

structure FacePrefs where
  turn : Bool := false
  color : ColorPref := .normal
deriving DecidableEq, Repr

def FacePrefs.easier (old new : FacePrefs) : Bool :=
  (old.turn && !new.turn) || new.color.strength < old.color.strength

@[simp] theorem FacePrefs.not_easier (p : FacePrefs) : p.easier p = false := by simp [FacePrefs.easier]

structure FaceEdit where
  turn : Option Bool := none
  colorOnly : Option Bool := none
  skipColor : Option Bool := none
deriving DecidableEq, Repr

def FaceEdit.apply (e : FaceEdit) (p : FacePrefs) : FacePrefs :=
  ⟨e.turn.getD p.turn,
    if e.colorOnly == some true then .required else if e.skipColor == some true then .skip
    else if e.colorOnly.getD (p.color == .required) then .required
    else if e.skipColor.getD (p.color == .skip) then .skip else .normal⟩

def FaceEdit.needsProof (e : FaceEdit) (p : FacePrefs) : Bool :=
  (p.turn && e.turn == some false) || (p.color == .required && e.colorOnly == some false) ||
    (p.color != .skip && e.skipColor == some true)

/-- `store::UserState`, the file in `/var/lib/tess/users`. -/
structure Disk where
  blob : Blob
  /-- The key, encrypted with a login password. -/
  byPassword : Option (Secret × Key)
  face : Option Face
  prefs : FacePrefs
deriving DecidableEq, Repr

structure World where
  /-- `CLOCK_BOOTTIME`: goes on while the computer sleeps. -/
  now : Time
  /-- `CLOCK_MONOTONIC`, which `Instant` reads: stands still while the computer sleeps. -/
  awake : Time
  account : Uid → Account
  disk : Uid → Option Disk
  /-- The TPM's counter and limit. A zero limit allows no try. -/
  tpmFails : Nat
  tpmMax : Nat
  /-- Failure recovery interval, in milliseconds. Zero means no timed recovery. -/
  interval : Time := 1000 * second
  /-- Enumeration of local identities, including the owners of initial disk files. -/
  uids : List Nat := []
  /-- The loaded policy may choose a shorter expiry. An invalid policy does not start face. -/
  faceLifetime : Option Time := none
  validServices : Bool := true
  /-- Whose session is in front of the screen. -/
  seat : Option Uid
  /-- Requests are numbered in the order in which tessd starts on them. -/
  nextId : ReqId

/-! ## Requests, events and answers -/

/-- What tessd wants to know about a PAM service. -/
structure Service where
  /-- `polkit-1`, the desktop's authentication window. -/
  polkit : Bool
  /-- `face.toml` lists it. -/
  face : Bool
  /-- A display manager or console that needs the password when starting a session. -/
  signIn : Bool := false
deriving DecidableEq, Repr

inductive Proof
  | typed (s : Secret)
  | ticket (t : Secret)
deriving DecidableEq, Repr

/-- `tess_proto::Request`. -/
inductive Request
  | status (u : Uid)
  | authenticate (u : Uid) (token : Secret) (service : Service)
  | passwordChanged (u : Uid) (old new : Secret)
  | face (u : Uid) (service : Service)
  | prepare (u : Uid)
  | authorize (u : Uid)
  | setPin (u : Uid) (proof : Proof) (pin : Secret) (pcrsOk : Bool)
  | turnOff (u : Uid)
  | faceEnroll (u : Uid) (proof : Proof)
  | faceSettings (u : Uid) (edit : FaceEdit) (proof : Option Proof)
  | faceRemove (u : Uid)
  | faceCancel (u : Uid)
  | faceResume (u : Uid)
deriving DecidableEq, Repr

def Request.user : Request → Uid
  | .status u | .authenticate u _ _ | .passwordChanged u _ _ | .face u _ | .prepare u | .authorize u
  | .setPin u _ _ _ | .turnOff u | .faceEnroll u _ | .faceSettings u _ _ | .faceRemove u | .faceCancel u
  | .faceResume u => u

/-- `DenyReason`. -/
inductive Deny
  | notEnrolled | wrongCredential | pinThrottled | tpmLockout | notPermitted | notAuthorized
  | faceNotEstablished | faceNoMatch | faceNotSeen | faceOutdated | faceUnavailable | badRequest
deriving DecidableEq, Repr

inductive Method
  | pin | password | face
deriving DecidableEq, Repr

/-- What the work outside of tessd came to. -/
inductive Io
  | ok
  /-- The TPM, Argon2 or the random source gave an error. Also a changed boot state or another TPM. -/
  | tpmFails
  /-- The file could not be written. -/
  | diskFails
deriving DecidableEq, Repr

/-- What the camera work came to. The model does not say when a face matches: the adversary does. -/
inductive Seen
  | matched
  /-- `FaceNoMatch` or `FaceNotTurned`. -/
  | mismatch
  /-- The worker failed after comparing a face. Its reservation must still be charged. -/
  | comparedError
  /-- Nobody in view, stopped, no camera, a crash. -/
  | nothing
  | enrolled (who : Nat)
deriving DecidableEq, Repr

inductive Event
  | pass (d : Time) (asleep : Bool)
  /-- Lock, unlock, change the password, delete: whatever root or `passwd` does to `/etc/shadow`. -/
  | account (u : Uid) (a : Account)
  /-- Someone else used the TPM, or it forgot a wrong try. -/
  | tpm (fails max : Nat)
  | seat (who : Option Uid)
  /-- The computer or tessd. -/
  | restart
  /-- `enable_face`, which runs a while after the start. -/
  | faceReady
  /-- `random` is what the random source gives. It is not assumed to be new or secret. -/
  | request (id : ReqId) (peer : Uid) (r : Request) (io : Io) (random : Nat)
  /-- The slow work of request `id`, for user `u`, is done. -/
  | go (id : ReqId) (u : Uid) (io : Io) (random : Nat)
  /-- The camera work of request `id`, for user `u`, is done. -/
  | camera (id : ReqId) (u : Uid) (seen : Seen) (io : Io)
deriving DecidableEq, Repr

inductive Out
  /-- Nobody gets an answer: an event of the world. -/
  | quiet
  /-- The request waits for slow work. -/
  | wait
  /-- The same, and tessd sends a PIN to the TPM. -/
  | sent
  /-- What was typed to prove a change was right. The request goes on. -/
  | typed
  /-- The camera starts. -/
  | started
  | status
  | signedIn (how : Method)
  | ticket (t : Secret)
  | ok
  | denied (why : Deny)
  | error
deriving DecidableEq, Repr

/-! ## What tessd remembers until it restarts -/

structure Stamp where
  now : Time
  awake : Time
deriving DecidableEq, Repr

/-- `engine::Session`. -/
structure Session where
  key : Key
  signedIn : Time
deriving DecidableEq, Repr

/-- The entries of one user in the maps of `Engine`. -/
structure User where
  /-- `established` -/
  session : Option Session := none
  /-- When they last typed something right. Not in the old code. -/
  typedAt : Option Time := none
  /-- `face_failures` -/
  failures : Nat := 0
  /-- `typing` -/
  typing : Option Time := none
  /-- `prepared` -/
  prepared : Option Time := none
  /-- `typed_for_polkit` -/
  typedForPolkit : Option Stamp := none
  /-- `tickets` -/
  ticket : Option (Secret × Time) := none
  /-- `passwords` -/
  password : Option Secret := none
  /-- When tessd started, the same for everyone. Not in the old code. -/
  started : Option Time := none
deriving DecidableEq, Repr

/-- `FaceJob` with its `cancelled` flag. -/
structure Attempt where
  id : ReqId
  user : Uid
  enroll : Bool
  started : Time
  cancelled : Bool
deriving DecidableEq, Repr

inductive How
  | password | pin
deriving DecidableEq, Repr

/-- What `prove` was asked for. -/
inductive Change
  | setPin (pin : Secret) (pcrsOk : Bool)
  | enroll
  | easier (prefs : FacePrefs)
deriving DecidableEq, Repr

inductive Next
  | answer (service : Service)
  | change (c : Change)
deriving DecidableEq, Repr

inductive Work
  /-- Inside `authenticate`: the key is being opened. -/
  | check (token : Secret) (how : How) (stamp : Stamp) (next : Next)
  /-- After `prove`. -/
  | change (c : Change)
  /-- Inside `set_pin`: the new PIN is sealed, and tried once. `random` is for the key and the blob. -/
  | save (pin : Secret) (random : Nat)
  /-- Inside `password_changed`. -/
  | rewrap (old new : Secret)
deriving DecidableEq, Repr

/-- The request that holds the engine lock. -/
structure Busy where
  id : ReqId
  user : Uid
  work : Work
deriving DecidableEq, Repr

structure State where
  world : World
  users : Uid → User
  /-- Camera work that is running. `face_running` is the part of it that is not enrolling. -/
  attempts : List Attempt
  /-- `face` and `face_policy` are set. -/
  faceOn : Bool
  busy : Option Busy
  /-- `wrong_pins.by`, oldest first, and the awake time of the last wrong PIN. -/
  wrong : List Nat := []
  lastWrong : Time := 0
  /-- Request IDs below this per-user cutoff belong to a retired face policy or enrollment. -/
  cutoff : Uid → ReqId := fun _ => 0

/-! ## The code, with a switch for each line that a property needs

The default is the fixed code. `Code.old` reintroduces historical decisions from the base commit. The switches show that
the properties notice when a check is missing. -/

structure Code where
  -- Fixes. The old code has all of these off.
  /-- `TurnOff` stops enrollments that are running. -/
  turnOffStopsEnroll : Bool := true
  /-- `authenticate` and `set_pin` look at the account again right before they succeed or save. -/
  accountAgain : Bool := true
  /-- `set_pin` keeps the time of the typing. -/
  keepTypedTime : Bool := true
  /-- `set_pin` leaves the count of failed faces alone; `authenticate` clears it for every right secret. -/
  keepFailures : Bool := true
  /-- `finish_face` counts a failure also if someone typed meanwhile. -/
  countLate : Bool := true
  /-- `finish_face` looks at the session and its age again. -/
  ageAgain : Bool := true
  /-- `typed_for_polkit` uses the clock that goes on while the computer sleeps. -/
  sleepCounts : Bool := true
  /-- What is typed counts from when tessd starts on it, not from when the check is done. -/
  stampFirst : Bool := true
  /-- A refused `SetPin` does not leave the user prepared. -/
  onlyAppPrepares : Bool := true
  /-- No look at a face in the first 4 seconds, as nobody knows what was typed just before tessd started. -/
  quietStart : Bool := true
  /-- `set_pin` tries the new PIN only while a try may be used. -/
  carefulTry : Bool := true
  /-- The camera starts only for the session in front, also when root asks. -/
  frontOnly : Bool := true
  -- Checks that the old code has too.
  polkitOnly : Bool := true
  preparedOnly : Bool := true
  ticketOnce : Bool := true
  turnOffRevokes : Bool := true
  proofForEasier : Bool := true
  ownUserOnly : Bool := true
  rootSignsIn : Bool := true
  cancelStops : Bool := true
  typingBlocks : Bool := true
  countRunning : Bool := true
  tpmReserve : Nat := 1
  /-- `reauth_after_secs` in `face.toml`. -/
  reauthAfter : Time := 72 * hour

def Code.old : Code :=
  { turnOffStopsEnroll := false, accountAgain := false, keepTypedTime := false, keepFailures := false,
    countLate := false, ageAgain := false, sleepCounts := false, stampFirst := false, onlyAppPrepares := false,
    quietStart := false, carefulTry := false, frontOnly := false }

def expiry (c : Code) (w : World) : Time := min c.reauthAfter (w.faceLifetime.getD c.reauthAfter)

/-- tessd has just started. -/
def freshState (c : Code) (w : World) : State where
  world := w
  users _ := { started := if c.quietStart then some w.awake else none }
  attempts := []
  faceOn := false
  busy := none

/-! ## Helpers -/

def upd {α : Type} (f : Uid → α) (u : Uid) (a : α) : Uid → α := fun v => if v = u then a else f v

/-- `usable` -/
def usable (w : World) (u : Uid) : Bool := (w.account u).status = .usable

/-- `valid_pin` -/
def validPin : Secret → Bool
  | .digits ds => 4 ≤ ds.length && ds.length ≤ 16
  | .text _ => false

def stepsAre (d : Nat) : List Nat → Bool
  | a :: b :: rest => (10 + b - a) % 10 = d && stepsAre d (b :: rest)
  | _ => true

/-- `obvious_pin` -/
def obviousPin : Secret → Bool
  | .digits (a :: b :: rest) => stepsAre ((10 + b - a) % 10) (a :: b :: rest)
  | _ => true

/-- `check_new_pin` -/
def goodNewPin (p : Secret) : Bool := validPin p && !obviousPin p

/-- `pin_attempt_allowed` -/
def attemptAllowed (c : Code) (w : World) : Bool := w.tpmFails + c.tpmReserve < w.tpmMax

/-- `WrongPins::counted`: keep only the suffix that both clocks and the TPM counter permit. -/
def countedWrong (s : State) : List Nat :=
  let aged := (s.world.awake - s.lastWrong) / s.world.interval
  let keep := min (s.wrong.length - aged) s.world.tpmFails
  s.wrong.drop (s.wrong.length - keep)

def usedShare (s : State) (u : Uid) : Bool :=
  (countedWrong s).count u ≥ max 2 (s.world.tpmMax / 2) &&
    (s.world.uids.eraseDups.filter fun v => (s.world.disk v).isSome && (s.world.account v).status != .missing).length > 1

/-- `is_prepared` -/
def isPrepared (w : World) (m : User) : Bool :=
  match m.prepared with
  | some t => w.awake - t < 120 * second
  | none => false

/-- Less than 4 seconds ago. -/
def recent (w : World) : Option Time → Bool
  | some t => w.awake - t < 4 * second
  | none => false

/-- `Tickets::valid` -/
def validTicket (w : World) (m : User) (t : Secret) : Bool :=
  match m.ticket with
  | some (known, made) => w.now - made < 5 * minute && known = t
  | none => false

/-- Attempts in `face_running`. -/
def running (as : List Attempt) (u : Uid) : Nat := (as.filter fun a => a.user = u && !a.enroll).length

/-- `authorize` with `Access::RootOnly` or `Access::SelfOrRoot`. -/
def rootOnly : Request → Bool
  | .authenticate .. | .passwordChanged .. | .face .. | .authorize .. => true
  | _ => false

def authorized (c : Code) (peer : Uid) (r : Request) : Bool :=
  peer = 0 || if rootOnly r then !c.rootSignsIn else (peer = r.user || !c.ownUserOnly)

namespace State

def setUser (s : State) (u : Uid) (m : User) : State := { s with users := upd s.users u m }

def setDisk (s : State) (u : Uid) (d : Option Disk) (retire : Bool := false) : State :=
  { s with world := { s.world with disk := upd s.world.disk u d }
           cutoff := if retire then upd s.cutoff u s.world.nextId else s.cutoff }

def setBusy (s : State) (b : Option Busy) : State := { s with busy := b }

/-- Set the `cancelled` flag of this user's attempts of one kind. -/
def cancel (s : State) (u : Uid) (enroll : Bool) : State :=
  { s with attempts := s.attempts.map fun a =>
      if a.user = u && a.enroll = enroll then { a with cancelled := true } else a }

end State

/-! ## Before the slow work -/

/-- The start of `authenticate`, up to the TPM or Argon2. `prepared` is what `is_prepared` says. -/
def startCheck (c : Code) (s : State) (u : Uid) (token : Secret) (prepared : Bool) (io : Io) (pin : Bool) : Except Out How :=
  match s.world.disk u with
  | none =>
    if !prepared then .error (.denied .notEnrolled)
    else if !usable s.world u then .error (.denied .notPermitted)
    else if token = (s.world.account u).password then .ok .password
    else .error (.denied .wrongCredential)
  | some _ =>
    if !usable s.world u then .error (.denied .notPermitted)
    else if token = (s.world.account u).password then .ok .password
    -- `key_from_pin`
    else if !pin || !validPin token then .error (.denied .wrongCredential)
    else if io = .tpmFails then .error .error
    else if !attemptAllowed c s.world || usedShare s u then .error (.denied .pinThrottled)
    else .ok .pin

/-- A password is checked here, a PIN by the TPM. -/
def How.out : How → Out
  | .password => .wait
  | .pin => .sent

def How.method : How → Method
  | .password => .password
  | .pin => .pin

/-- `authenticate` until it waits. -/
def pinEnabled (s : State) (u : Uid) : Next → Bool
  | .answer svc => !svc.signIn || s.world.seat == some u
  | .change _ => true

def beginCheck (c : Code) (s : State) (id : ReqId) (u : Uid) (token : Secret) (prepared : Bool) (next : Next)
    (io : Io) : State × Out :=
  match startCheck c s u token prepared io (pinEnabled s u next) with
  | .error out => (s, out)
  | .ok how =>
    (s.setBusy (some ⟨id, u, .check token how ⟨s.world.now, s.world.awake⟩ next⟩), how.out)

/-- The end of `face_enroll_job`. -/
def startEnroll (s : State) (id : ReqId) (u : Uid) : State × Out :=
  match (s.users u).session with
  | none => (s, .denied .faceNotEstablished)
  | some _ => ({ s with attempts := ⟨id, u, true, s.world.now, false⟩ :: s.attempts }, .started)

/-- Save the effective turn and color preferences. -/
def setPrefs (s : State) (u : Uid) (prefs : FacePrefs) (io : Io) : State × Out :=
  match s.world.disk u with
  | none => (s, .denied .notEnrolled)
  | some d => if io = .diskFails then (s, .error) else (s.setDisk u (some { d with prefs }) (prefs != d.prefs), .ok)

/-- `prove`, followed at once by what needs no slow work. -/
def beginChange (c : Code) (s : State) (id : ReqId) (u : Uid) (proof : Proof) (prepared : Bool) (ch : Change) (io : Io) :
    State × Out :=
  if !usable s.world u then (s, .denied .notPermitted) else
  match proof with
  | .typed token => beginCheck c s id u token prepared (.change ch) io
  | .ticket t =>
    if !validTicket s.world (s.users u) t then (s, .denied .notAuthorized) else
    match ch with
    | .setPin _ _ => (s.setBusy (some ⟨id, u, .change ch⟩), .wait)
    | .enroll => startEnroll s id u
    | .easier prefs => setPrefs s u prefs io

/-- `face_verify_job` with `face_allowed`. -/
def startFace (c : Code) (s : State) (id : ReqId) (u : Uid) (service : Service) : State × Out :=
  let m := s.users u
  match s.world.disk u with
  | none => (s, .denied .notEnrolled)
  | some d =>
    if !usable s.world u then (s, .denied .notPermitted)
    else if c.frontOnly && s.world.seat ≠ some u then (s, .denied .notPermitted)
    else if c.typingBlocks && (recent s.world m.typing || recent s.world m.started) then (s, .denied .faceNotSeen)
    else match d.face with
    | none => (s, .denied .faceUnavailable)
    | some f =>
      if !s.faceOn then (s, .denied .faceUnavailable)
      else if !service.face then (s, .denied .notPermitted)
      else match m.session with
      | none => (s, .denied .faceNotEstablished)
      | some ses =>
        if expiry c s.world ≤ s.world.now - ses.signedIn then (s, .denied .faceNotEstablished)
        else if 5 ≤ m.failures + (if c.countRunning then running s.attempts u else 0) then
          (s, .denied .faceNotEstablished)
        else if ses.key ≠ f.key then (s, .denied .faceOutdated)
        else ({ s with attempts := ⟨id, u, false, s.world.now, false⟩ :: s.attempts }, .started)

/-- `Request::Authorize` in `dispatch`, with `Tickets::issue`. -/
def giveTicket (c : Code) (s : State) (u : Uid) (io : Io) (random : Nat) : State × Out :=
  let m := s.users u
  if !usable s.world u then (s, .denied .notPermitted) else
  let kept := if c.ticketOnce then none else m.typedForPolkit
  let m' := { m with prepared := none, typedForPolkit := kept }
  match m.typedForPolkit with
  | none => (s.setUser u m', .denied .notAuthorized)
  | some typed =>
    let elapsed := if c.sleepCounts then s.world.now - typed.now else s.world.awake - typed.awake
    if 10 * second ≤ elapsed then (s.setUser u m', .denied .notAuthorized)
    else if io ≠ .ok then (s.setUser u m', .error)
    else (s.setUser u { m' with ticket := some (.text random, s.world.now) }, .ticket (.text random))

/-- `Request::TurnOff` in `dispatch`. -/
def turnOff (c : Code) (s : State) (u : Uid) (io : Io) : State × Out :=
  if io = .diskFails then (s, .error) else
  let m := s.users u
  let m' := { m with
    session := none, password := none
    ticket := if c.turnOffRevokes then none else m.ticket
    typedForPolkit := if c.turnOffRevokes then none else m.typedForPolkit }
  let s := (s.setUser u m').setDisk u none c.turnOffStopsEnroll
  (if c.turnOffStopsEnroll then s.cancel u true else s, .ok)

/-- `begin` and `dispatch`, for a caller who may ask this. -/
def start (c : Code) (s : State) (id : ReqId) (peer : Uid) (r : Request) (io : Io) (random : Nat) : State × Out :=
  match r with
  | .status _ => (s, if io = .tpmFails then .error else .status)
  | .authenticate u token service => beginCheck c s id u token (isPrepared s.world (s.users u)) (.answer service) io
  | .passwordChanged u old new =>
    match s.world.disk u with
    | none => (s, .denied .notEnrolled)
    | some _ =>
      if !usable s.world u then (s, .denied .notPermitted)
      else if new ≠ (s.world.account u).password then (s, .denied .wrongCredential)
      else (s.setBusy (some ⟨id, u, .rewrap old new⟩), .wait)
  | .face u service => startFace c s id u service
  | .prepare u => (s.setUser u { s.users u with prepared := some s.world.awake }, .ok)
  | .authorize u => giveTicket c s u io random
  | .setPin u proof pin pcrsOk =>
    let m := s.users u
    let prepared := if c.onlyAppPrepares then none
      -- The old code prepared the user for `authenticate`, and left it so when the proof was wrong.
      else match proof, s.world.disk u with | .typed _, none => some s.world.awake | _, _ => m.prepared
    let s := if usable s.world u then s.setUser u { m with prepared := prepared } else s
    beginChange c s id u proof true (.setPin pin pcrsOk) io
  | .turnOff u => turnOff c s u io
  | .faceEnroll u proof =>
    if (peer ≠ 0 || c.frontOnly) && s.world.seat ≠ some u then (s, .denied .notPermitted)
    else if !s.faceOn then (s, .denied .faceUnavailable)
    else match s.world.disk u with
    | none => (s, .denied .notEnrolled)
    | some _ => beginChange c s id u proof false .enroll io
  | .faceSettings u edit proof =>
    match s.world.disk u with
    | none => (s, .denied .notEnrolled)
    | some d =>
      let prefs := edit.apply d.prefs
      if c.proofForEasier && edit.needsProof d.prefs then
        match proof with
        | none => (s, .denied .notAuthorized)
        | some p => beginChange c s id u p false (.easier prefs) io
      else setPrefs s u prefs io
  | .faceRemove u =>
    match s.world.disk u with
    | none => (s, .denied .notEnrolled)
    | some d => if io = .diskFails then (s, .error) else (s.setDisk u (some { d with face := none }) true, .ok)
  | .faceCancel u =>
    let s := s.setUser u { s.users u with typing := some s.world.awake }
    (if c.cancelStops then s.cancel u false else s, .ok)
  | .faceResume u => (s.setUser u { s.users u with typing := none }, .ok)

/-! ## After the slow work -/

/-- `link_password`: once both are known, the password can open the key after a restart. -/
def linkPassword (s : State) (u : Uid) (io : Io) : State :=
  let m := s.users u
  match s.world.disk u, m.session, m.password with
  | some d, some ses, some p =>
    let s := s.setUser u { m with password := none }
    if io = .diskFails then s else s.setDisk u (some { d with byPassword := some (p, ses.key) })
  | _, _, _ => s

/-- What `vault::unlock_key` or `Tpm::unseal` gives. `ok none` is a right password that does not open the key.
A wrong PIN costs a try. -/
def openKey (s : State) (u : Uid) (token : Secret) (how : How) (io : Io) : State × Except Out (Option Key) :=
  if io = .tpmFails then (s, .error .error) else
  match how, s.world.disk u with
  | .password, none => (s, .ok none)
  | .password, some d =>
    match d.byPassword with
    | some (p, k) => (s, .ok (if p = token then some k else none))
    | none => (s, .ok none)
  | .pin, none => (s, .error .error)
  | .pin, some d =>
    if s.world.tpmMax ≤ s.world.tpmFails then (s, .error (.denied .tpmLockout))
    else if d.blob.pin = token then (s, .ok (some d.blob.key))
    else ({ s with world := { s.world with tpmFails := s.world.tpmFails + 1 },
                   wrong := countedWrong s ++ [u], lastWrong := s.world.awake }, .error (.denied .wrongCredential))

/-- What `authenticate` remembers when the secret was right. -/
def remember (c : Code) (s : State) (u : Uid) (token : Secret) (key : Option Key) (stamp : Stamp) : User :=
  let time := if c.stampFirst then stamp.now else s.world.now
  let m := { s.users u with typedAt := some time }
  match key with
  | some k => { m with session := some ⟨k, time⟩, failures := 0 }
  | none => { m with password := some token, failures := if c.keepFailures then 0 else m.failures }

/-- The rest of `authenticate`, and of `Request::Authenticate` in `dispatch`. -/
def endCheck (c : Code) (s : State) (b : Busy) (token : Secret) (how : How) (stamp : Stamp) (next : Next) (io : Io) :
    State × Out :=
  let u := b.user
  let s := s.setBusy none
  match openKey s u token how io with
  | (s, .error out) => (s, out)
  | (s, .ok key) =>
    if c.accountAgain && !usable s.world u then (s, .denied .notPermitted) else
    let s := linkPassword (s.setUser u (remember c s u token key stamp)) u io
    match next with
    | .change ch => (s.setBusy (some { b with work := .change ch }), .typed)
    | .answer service =>
      let m := s.users u
      let s := if (service.polkit || !c.polkitOnly) && (isPrepared s.world m || !c.preparedOnly) then
          s.setUser u { m with typedForPolkit := some (if c.stampFirst then stamp else ⟨s.world.now, s.world.awake⟩) }
        else s
      (s, .signedIn how.method)

/-- What `set_pin` writes. `kept` is the old file and the user's key, if both are there. -/
def newDisk (m : User) (kept : Option (Disk × Key)) (pin : Secret) (random : Nat) (prefs : FacePrefs) : Disk :=
  match kept with
  | some (d, k) =>
    { d with
      blob := ⟨pin, k, random⟩
      byPassword := match m.password with | some p => some (p, k) | none => d.byPassword }
  | none =>
    { blob := ⟨pin, random, random⟩
      byPassword := m.password.map (·, random)
      face := none
      prefs := prefs }

/-- `set_pin` after `prove`, until the new PIN is sealed. -/
def sealPin (c : Code) (s : State) (b : Busy) (pin : Secret) (pcrsOk : Bool) (io : Io) (random : Nat) : State × Out :=
  let s := s.setUser b.user { s.users b.user with prepared := none }
  if !goodNewPin pin || !pcrsOk then (s, .denied .badRequest)
  else if io = .tpmFails then (s, .error)
  else (s.setBusy (some { b with work := .save pin random }),
    if c.carefulTry && !attemptAllowed c s.world then .wait else .sent)

/-- The rest of `set_pin`. The new PIN is right, so trying it costs nothing. -/
def savePin (c : Code) (s : State) (u : Uid) (pin : Secret) (io : Io) (random : Nat) : State × Out :=
  let m := s.users u
  if io ≠ .ok then (s, .error)
  else if c.accountAgain && !usable s.world u then (s, .denied .notPermitted)
  else
    let kept := match s.world.disk u, m.session with
      | some d, some ses => some (d, ses.key)
      | _, _ => none
    let d := newDisk m kept pin random (((s.world.disk u).map (·.prefs)).getD {})
    let session := if c.keepTypedTime then m.typedAt.map (⟨d.blob.key, ·⟩) else some ⟨d.blob.key, s.world.now⟩
    ((s.setUser u { m with
        password := none, session := session
        failures := if c.keepFailures then m.failures else 0 }).setDisk u (some d), .ok)

/-- `password_changed` after Argon2. -/
def endRewrap (s : State) (u : Uid) (old new : Secret) (io : Io) : State × Out :=
  if io = .tpmFails then (s, .error) else
  match s.world.disk u with
  | none => (s, .error)
  | some d =>
    match d.byPassword with
    | some (p, k) =>
      if p = old then
        if io = .diskFails then (s, .error) else (s.setDisk u (some { d with byPassword := some (new, k) }), .ok)
      else (linkPassword (s.setUser u { s.users u with password := some new }) u io, .ok)
    | none => (linkPassword (s.setUser u { s.users u with password := some new }) u io, .ok)

/-- The request that holds the lock goes on. -/
def go (c : Code) (s : State) (b : Busy) (io : Io) (random : Nat) : State × Out :=
  match b.work with
  | .check token how stamp next => endCheck c s b token how stamp next io
  | .change (.setPin pin pcrsOk) => sealPin c (s.setBusy none) b pin pcrsOk io random
  | .save pin random => savePin c (s.setBusy none) b.user pin io random
  | .change .enroll => startEnroll (s.setBusy none) b.id b.user
  | .change (.easier prefs) => setPrefs (s.setBusy none) b.user prefs io
  | .rewrap old new => endRewrap (s.setBusy none) b.user old new io

/-- `finish_face`. -/
def finishFace (c : Code) (s : State) (a : Attempt) (seen : Seen) (io : Io) : State × Out :=
  let u := a.user
  let s := { s with attempts := s.attempts.filter fun x => x.id ≠ a.id }
  let m := s.users u
  match seen with
  | .matched =>
    let charged := s.setUser u { m with failures := m.failures + 1 }
    if a.cancelled || a.id < s.cutoff u then (charged, .denied .faceNotSeen)
    else if !usable s.world u || s.world.seat != some u then (charged, .denied .notPermitted)
    else if c.ageAgain && (match m.session with
      | some ses => decide (expiry c s.world ≤ s.world.now - ses.signedIn)
      | none => true) then (charged, .denied .faceNotEstablished)
    else (s.setUser u { m with failures := 0 }, .signedIn .face)
  | .mismatch =>
    let typedSince := match m.session with | some ses => decide (a.started < ses.signedIn) | none => false
    (if c.countLate || !typedSince then s.setUser u { m with failures := m.failures + 1 } else s, .denied .faceNoMatch)
  | .comparedError => (s.setUser u { m with failures := m.failures + 1 }, .denied .faceUnavailable)
  | .nothing => (s, .denied .faceNotSeen)
  | .enrolled who =>
    if a.cancelled || a.id < s.cutoff u then (s, .denied .faceNotSeen)
    else if !usable s.world u || s.world.seat != some u then (s, .denied .notPermitted)
    else match s.world.disk u, m.session with
    | none, _ => (s, .denied .notEnrolled)
    | _, none => (s, .denied .faceNotEstablished)
    | some d, some ses =>
      if io = .diskFails then (s, .error) else (s.setDisk u (some { d with face := some ⟨ses.key, who⟩ }) true, .ok)

/-! ## One step -/

/-- An enrollment never says who someone is, and a look never makes a new face. -/
def fits (a : Attempt) : Seen → Bool
  | .matched | .mismatch | .comparedError => !a.enroll
  | .enrolled _ => a.enroll
  | .nothing => true

def step (c : Code) (s : State) (e : Event) : Option (State × Out) :=
  let w := s.world
  match e with
  | .pass d asleep => some ({ s with world := { w with
      now := w.now + d, awake := if asleep then w.awake else w.awake + d } }, .quiet)
  | .account u a => some ({ s with world := { w with account := upd w.account u a, uids := w.uids.insert u } }, .quiet)
  | .tpm fails max => some ({ s with world := { w with tpmFails := fails, tpmMax := max } }, .quiet)
  | .seat who => some ({ s with world := { w with seat := who } }, .quiet)
  | .restart => some (freshState c w, .quiet)
  | .faceReady => if s.busy.isSome then none else some ({ s with
      faceOn := w.validServices && w.faceLifetime.getD c.reauthAfter ≤ c.reauthAfter
      cutoff := fun _ => w.nextId }, .quiet)
  | .request id peer r io random =>
    if s.busy.isSome || id ≠ w.nextId then none else
    let s := { s with world := { w with nextId := id + 1 } }
    if (w.account r.user).status = .missing then some (s, .denied .badRequest)
    else if !authorized c peer r then some (s, .denied .notPermitted)
    else some (start c s id peer r io random)
  | .go id u io random =>
    match s.busy with
    | none => none
    | some b => if b.id = id ∧ b.user = u then some (go c s b io random) else none
  | .camera id u seen io =>
    if s.busy.isSome then none else
    match s.attempts.find? fun a => a.id = id && a.user = u with
    | none => none
    | some a => if fits a seen then some (finishFace c s a seen io) else none

/-! ## Runs -/

/-- One line of what happened, with the world before and after it. What tessd remembers is not in here. -/
structure Entry where
  event : Event
  out : Out
  before : World
  after : World

/-- The newest entry comes first. -/
abbrev Trace := List Entry

/-- `Reach c s t`: the code `c` can get to state `s` with history `t`, from any world. -/
inductive Reach (c : Code) : State → Trace → Prop
  | start (w : World) : Reach c (freshState c w) []
  | step {s s' : State} {t : Trace} {e : Event} {o : Out} :
      Reach c s t → step c s e = some (s', o) → Reach c s' (⟨e, o, s.world, s'.world⟩ :: t)

/-- Follow a list of events, oldest first. -/
def runFrom (c : Code) : State → Trace → List Event → Option (State × Trace)
  | s, t, [] => some (s, t)
  | s, t, e :: es =>
    match step c s e with
    | some (s', o) => runFrom c s' (⟨e, o, s.world, s'.world⟩ :: t) es
    | none => none

end Tess
