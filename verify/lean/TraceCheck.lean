import Lean.Data.Json
import Tess.Model

/-!
Reads a log of tessd and says whether the model allows it. `TRACE.md` describes the format. Every line that tessd wrote
is one or more calls of `Tess.step`, the function that the proofs are about.

A log does not say whether the TPM or the disk failed, or how far a request was when the world changed. So this keeps
every state that fits what was read so far. When none is left, the model does not allow the log.
-/

open Lean Tess

/-- A state that fits, and what tessd must answer to the requests that it has finished with. -/
structure Guess where
  state : State
  replies : List (Nat × Out × Bool)

structure Checker where
  code : Code := {}
  guesses : List Guess := []
  users : List (String × Nat) := []
  services : List String := []
  /-- What each text stands for. -/
  secrets : List (String × Secret) := []
  fresh : Nat := 1
  /-- The user of each request that has no answer yet. -/
  waiting : List (Nat × Nat) := []

abbrev Run := StateT Checker (Except String)

def newNumber : Run Nat := modifyGet fun c => (c.fresh, { c with fresh := c.fresh + 1 })

def secret (s : String) : Run Secret := do
  if let some k := (← get).secrets.lookup s then return k
  if !s.isEmpty && s.all (·.isDigit) then return .digits (s.toList.map fun c => c.toNat - '0'.toNat)
  let k := Secret.text (← newNumber)
  modify fun c => { c with secrets := (s, k) :: c.secrets }
  return k

/-- Names that the log did not introduce belong to nobody. -/
def user (name : String) : Run Nat := do
  if let some u := (← get).users.lookup name then return u
  let u := 5000000000 + (← newNumber)
  modify fun c => { c with users := (name, u) :: c.users }
  return u

def str (j : Json) (key : String) : Run String := j.getObjValAs? String key
def nat (j : Json) (key : String) : Run Nat := j.getObjValAs? Nat key
def boolOr (j : Json) (key : String) (default : Bool) : Run Bool :=
  match j.getObjVal? key with
  | .ok .null | .error _ => return default
  | .ok v => v.getBool?
def optBool (j : Json) (key : String) : Run (Option Bool) :=
  match j.getObjVal? key with
  | .ok .null | .error _ => return none
  | .ok v => some <$> v.getBool?
def strOr (j : Json) (key default : String) : Run String :=
  match j.getObjVal? key with
  | .ok .null | .error _ => return default
  | .ok v => v.getStr?

def service (name : String) : Run Service :=
  return ⟨name == "polkit-1", (← get).services.contains name,
    ["gdm-password", "greetd", "lightdm", "login", "lxdm", "sddm"].contains name⟩

def proof (j : Json) : Run Proof := do
  if let .ok s := j.getObjValAs? String "typed" then return .typed (← secret s)
  return .ticket (← secret (← str j "ticket"))

def request (j : Json) : Run Request := do
  let u ← user (← str j "user")
  match ← str j "op" with
  | "status" => return .status u
  | "authenticate" => return .authenticate u (← secret (← str j "token")) (← service (← strOr j "service" ""))
  | "password_changed" => return .passwordChanged u (← secret (← str j "old")) (← secret (← str j "new"))
  | "face" => return .face u (← service (← str j "service"))
  | "prepare" => return .prepare u
  | "authorize" => return .authorize u
  | "set_pin" =>
    let pcrsOk ← match j.getObjVal? "pcrs" with
      | .ok .null | .error _ => pure true
      | .ok v => do pure ((← v.getArr?).all fun p => match p.getNat? with | .ok n => decide (n ≤ 23) | .error _ => false)
    return .setPin u (← proof (← j.getObjVal? "proof")) (← secret (← str j "pin")) pcrsOk
  | "turn_off" => return .turnOff u
  | "face_enroll" => return .faceEnroll u (← proof (← j.getObjVal? "proof"))
  | "face_settings" =>
    let p ← match j.getObjVal? "proof" with
      | .ok .null | .error _ => pure none
      | .ok v => some <$> proof v
    return .faceSettings u ⟨← optBool j "always_turn", ← optBool j "color_only", ← optBool j "skip_color"⟩ p
  | "face_remove" => return .faceRemove u
  | "face_cancel" => return .faceCancel u
  | "face_resume" => return .faceResume u
  | other => throw s!"unknown op {other}"

/-- Whether the request is done, or at least has an answer. -/
def final : Out → Bool
  | .wait | .sent | .typed | .quiet => false
  | _ => true

/-- One event for one guess, with each way in which the TPM and the disk may have done. A failure that nobody can see
in the answer is not tried. -/
def tryStep (code : Code) (g : Guess) (event : Io → Event) : List (State × Out) :=
  let ok := (step code g.state (event .ok)).toList
  let failed := [Io.tpmFails, .diskFails].filterMap fun io => step code g.state (event io)
  ok ++ failed.filter fun (_, o) => ok.all fun (_, o') => o != o'

/-- Let the request that holds the lock go on, but not to its end. -/
partial def goOn (code : Code) (random : Nat) (g : Guess) : List Guess :=
  match g.state.busy with
  | none => [g]
  | some b =>
    let more := (step code g.state (.go b.id b.user .ok random)).toList.filter fun (_, o) => !final o
    g :: more.flatMap fun (s, _) => goOn code random { g with state := s }

/-- Every way in which the request that holds the lock can end. -/
partial def finish (code : Code) (random : Nat) (g : Guess) : List Guess :=
  match g.state.busy with
  | none => [g]
  | some b => (tryStep code g fun io => .go b.id b.user io random).flatMap fun (s, o) =>
    if final o then [{ state := s, replies := (b.id, o, false) :: g.replies }]
    else finish code random { g with state := s }

/-- Whether `reply` is how tessd says `o`. `camera` is set when nothing was seen: there are many reasons for that. -/
def says (reply : Json) (o : Out) (camera : Bool) : Run Bool := do
  let result ← str reply "result"
  let reason ← strOr reply "reason" ""
  let tpm := ["boot_state_changed", "tpm_mismatch", "tpm_lockout"]
  match o with
  | .signedIn how => return result == "authenticated" && (← strOr reply "method" "") ==
      (match how with | .pin => "pin" | .password => "password" | .face => "face")
  | .status => return result == "status"
  | .started => return result == "started"
  | .ticket _ => return result == "ticket"
  | .ok => return result == "ok"
  | .error => return result == "error" || (result == "denied" && tpm.contains reason)
  | .denied why =>
    if camera && (result == "error" || (result == "denied" && ["face_unavailable", "face_outdated"].contains reason)) then
      return true
    return result == "denied" && (match why with
      | .notEnrolled => reason == "not_enrolled"
      | .wrongCredential => reason == "wrong_credential"
      | .pinThrottled => reason == "pin_throttled"
      | .tpmLockout => reason == "tpm_lockout"
      | .notPermitted => reason == "not_permitted"
      | .notAuthorized => reason == "not_authorized"
      | .faceNotEstablished => reason == "face_not_established"
      | .faceNoMatch => reason == "face_no_match" || reason == "face_not_turned"
      | .faceNotSeen => reason == "face_not_seen"
      | .faceOutdated => reason == "face_outdated"
      | .faceUnavailable => reason == "face_unavailable"
      | .badRequest => reason == "bad_request")
  | _ => return false

/-- The same state with tables for the functions, which otherwise get slower with every change. -/
def tidy (users : List Nat) (s : State) : State :=
  let m := users.map fun u => (u, s.users u)
  let d := users.map fun u => (u, s.world.disk u)
  let a := users.map fun u => (u, s.world.account u)
  let retire := (users.map fun u => (u, s.cutoff u)).toArray
  let (m, d, a) := (m.toArray, d.toArray, a.toArray)
  let find {α : Type} (t : Array (Nat × α)) (other : α) (u : Nat) := ((t.find? (·.1 == u)).map (·.2)).getD other
  let nobody := s.users 4999999999
  { s with
    users := find m nobody, cutoff := find retire 0
    world := { s.world with disk := find d none, account := find a ⟨.missing, .text 0⟩ } }

/-- All of a guess, to drop those that are the same. -/
def look (users : List Nat) (g : Guess) : String :=
  let s := g.state
  let w := s.world
  toString (repr (users.map fun u => (s.users u, w.disk u, w.account u, s.cutoff u))) ++
    toString (repr (s.attempts, s.faceOn, s.busy, s.wrong, s.lastWrong, g.replies)) ++
    toString (repr (w.now, w.awake, w.tpmFails, w.tpmMax, w.seat, w.nextId))

def setGuesses (gs : List Guess) : Run Unit := do
  if gs.isEmpty then throw "the model does not allow this"
  let users := (← get).users.map (·.2)
  let gs := gs.map fun g => { g with state := tidy users g.state }
  let gs := match gs with
    | [_] => gs
    | _ => ((gs.map fun g => (look users g, g)).foldl (init := []) fun kept (l, g) =>
        if kept.any (·.1 == l) then kept else (l, g) :: kept).reverse.map (·.2)
  modify fun c => { c with guesses := gs }

/-- Something happens outside of tessd. -/
def happens (e : Event) : Run Unit := do
  let c ← get
  let random ← newNumber
  setGuesses ((c.guesses.flatMap (goOn c.code random)).filterMap fun g =>
    (step c.code g.state e).map fun (s, _) => { g with state := s })

def status : String → Run Status
  | "usable" => return .usable
  | "locked" => return .locked
  | "elsewhere" => return .elsewhere
  | "missing" => return .missing
  | other => throw s!"unknown status {other}"

def begins (j : Json) : Run Unit := do
  let services ← match j.getObjVal? "services" with
    | .ok v => do (← v.getArr?).toList.mapM fun s => s.getStr?
    | .error _ => pure ["gdm-tess-face"]
  let mut users := []
  let mut accounts := []
  let mut files := []
  for (name, a) in (← (← j.getObjVal? "users").getObj?).toList do
    let uid ← nat a "uid"
    users := (name, uid) :: users
    let password ← secret (← str a "password")
    accounts := (uid, ⟨← status (← strOr a "status" "usable"), password⟩) :: accounts
    if let .ok pin := a.getObjValAs? String "pin" then
      let key ← newNumber
      let face := if ← boolOr a "face" false then some ⟨key, 0⟩ else none
      let known ← boolOr a "password_known" true
      let required ← boolOr a "color_only" false
      let skip ← boolOr a "skip_color" false
      let prefs : FacePrefs := ⟨← boolOr a "always_turn" false,
        if required then .required else if skip then .skip else .normal⟩
      files := (uid, (⟨⟨← secret pin, key, 0⟩, if known then some (password, key) else none, face, prefs⟩ : Disk)) :: files
  let tpm := (j.getObjVal? "tpm").toOption.getD (.mkObj [])
  let mock ← boolOr j "mock_camera" false
  let life ← match j.getObjVal? "reauth_after_secs" with
    | .error _ => pure none
    | .ok v => do pure (some ((← v.getNat?) * second))
  let validServices := services.all fun svc =>
    !svc.isEmpty && svc.toList.all (fun c => c.isAlphanum || ['-', '_', '.'].contains c) &&
      (mock || svc == "gdm-tess-face")
  let seat ← match j.getObjVal? "seat" with
    | .ok (.str name) => pure (users.lookup name)
    | _ => pure none
  let world : World := {
    now := 0, awake := 0
    account := fun u => (accounts.lookup u).getD ⟨.missing, .text 0⟩
    disk := fun u => files.lookup u
    tpmFails := (tpm.getObjValAs? Nat "fails").toOption.getD 0
    tpmMax := (tpm.getObjValAs? Nat "max").toOption.getD 32
    interval := (tpm.getObjValAs? Nat "interval_ms").toOption.getD (1000 * second)
    uids := users.map (·.2), faceLifetime := life, validServices := validServices, seat := seat, nextId := 0 }
  modify fun c => { c with users := users, services := services, guesses := [⟨freshState c.code world, []⟩] }

def line (j : Json) : Run Unit := do
  let kind ← str j "ev"
  if kind == "start" then return ← begins j
  if (← get).guesses.isEmpty then throw "the first line must be a start"
  match kind with
  | "pass" => happens (.pass (← nat j "ms") (← boolOr j "asleep" false))
  | "account" => happens (.account (← user (← str j "user")) ⟨← status (← str j "status"), ← secret (← str j "password")⟩)
  | "tpm" => happens (.tpm (← nat j "fails") (← nat j "max"))
  | "seat" => happens (.seat (← match j.getObjVal? "user" with
      | .ok (.str name) => some <$> user name
      | _ => pure none))
  | "restart" =>
    happens .restart
    modify fun c => { c with waiting := [], guesses := c.guesses.map fun g => { g with replies := [] } }
  | "face_ready" => happens .faceReady
  | "observe" =>
    let fails ← nat j "tpm"
    let mut gs := (← get).guesses.filter (·.state.world.tpmFails == fails)
    for (name, row) in (← (← j.getObjVal? "users").getObj?).toList do
      let u ← user name
      let failures ← nat row "failures"
      let wrong ← nat row "wrong"
      let looking ← nat row "looking"
      let stopped ← nat row "stopped"
      let enrolling ← nat row "enrolling"
      let voided ← nat row "voided"
      let pin ← row.getObjValAs? Bool "pin"
      let face ← row.getObjValAs? Bool "face"
      let turn ← row.getObjValAs? Bool "turn"
      gs := gs.filter fun g =>
        let s := g.state
        let jobs (enroll old : Bool) := (s.attempts.filter fun a =>
          a.user == u && a.enroll == enroll && (a.cancelled || a.id < s.cutoff u) == old).length
        let d := s.world.disk u
        d.isSome == pin && (d.bind (·.face)).isSome == face && ((d.map (·.prefs.turn)).getD false) == turn &&
          (s.users u).failures == failures && (countedWrong s).count u == wrong &&
          jobs false false == looking && jobs false true == stopped &&
          jobs true false == enrolling && jobs true true == voided
    setGuesses gs
  | "job" =>
    let logged ← nat j "id"
    let some id := (← get).waiting.lookup logged | throw "unknown camera job"
    let u ← user (← str j "user")
    let old ← j.getObjValAs? Bool "old"
    let enroll ← j.getObjValAs? Bool "enrolls"
    let look ← strOr j "look" ""
    setGuesses ((← get).guesses.filter fun g => g.state.attempts.any fun a =>
      let retired := a.cancelled || a.id < g.state.cutoff u
      a.id == id && a.user == u && a.enroll == enroll && retired == old &&
        (look == "" || look == (if !retired && g.state.world.seat == some u then "looks" else "halts")))
  | "request" =>
    let logged ← nat j "id"
    let peer ← nat j "peer"
    let r ← request j
    let random ← newNumber
    let c ← get
    setGuesses (c.guesses.flatMap fun g =>
      let id := g.state.world.nextId
      (tryStep c.code g fun io => .request id peer r io random).map fun (s, o) =>
        if final o then ⟨s, (id, o, false) :: g.replies⟩ else ⟨s, g.replies⟩)
    -- The model counts requests from 0. The log may use other numbers.
    let id := (c.guesses.head?.map (·.state.world.nextId)).getD 0
    if c.waiting.any (·.1 == logged) then throw s!"request {logged} is still open"
    modify fun c => { c with waiting := (logged, id) :: c.waiting }
  | "answer" =>
    let logged ← nat j "id"
    let some id := (← get).waiting.lookup logged | throw s!"no request {logged} is open"
    let random ← newNumber
    let c ← get
    let recorded ← strOr j "seen" ""
    let observations := match recorded with
      | "match" => [Seen.matched]
      | "enrolled" => [.enrolled random]
      | "no match" => [.mismatch]
      | "compared error" => [.comparedError]
      | "not seen" => [.nothing]
      | "" => [.matched, .mismatch, .nothing, .enrolled random, .comparedError]
      | _ => []
    let mut fits := []
    for g in c.guesses do
      let ends := if (g.replies.lookup id).isSome then [g]
        else if (g.state.busy.map (·.id)) == some id then finish c.code random g
        else match g.state.attempts.find? (·.id == id) with
          | none => []
          | some a => observations.flatMap fun seen =>
            (tryStep c.code g fun io => .camera id a.user seen io).map fun (s, o) =>
              ⟨s, (id, o, seen == .nothing && recorded == "") :: g.replies⟩
      for g in ends do
        if let some (o, camera) := g.replies.lookup id then
          if ← says j o camera then
            fits := (o, { g with replies := g.replies.filter (·.1 != id) }) :: fits
    if let some (.ticket t, _) := fits.head? then
      let text ← str j "ticket"
      if ((← get).secrets.lookup text).isSome then throw "this ticket is not new"
      modify fun c => { c with secrets := (text, t) :: c.secrets }
    setGuesses (fits.reverse.map (·.2))
    unless (← str j "result") == "started" do
      modify fun c => { c with waiting := c.waiting.filter (·.1 != logged) }
  | other => throw s!"unknown ev {other}"

/-- The switches of `Code` for what the code at hand does not fix. -/
def without (c : Code) : String → Option Code
  | "turnOffStopsEnroll" => some { c with turnOffStopsEnroll := false }
  | "accountAgain" => some { c with accountAgain := false }
  | "keepTypedTime" => some { c with keepTypedTime := false }
  | "keepFailures" => some { c with keepFailures := false }
  | "countLate" => some { c with countLate := false }
  | "ageAgain" => some { c with ageAgain := false }
  | "sleepCounts" => some { c with sleepCounts := false }
  | "stampFirst" => some { c with stampFirst := false }
  | "onlyAppPrepares" => some { c with onlyAppPrepares := false }
  | "quietStart" => some { c with quietStart := false }
  | "carefulTry" => some { c with carefulTry := false }
  | "frontOnly" => some { c with frontOnly := false }
  | _ => none

def options (c : Code) : List String → Option (Code × List String)
  | "--old" :: rest => options .old rest
  | "--without" :: name :: rest => (without c name).bind (options · rest)
  | files => some (c, files)

def checkFile (code : Code) (path : String) : IO Bool := do
  let mut c : Checker := { code := code }
  let mut n := 0
  for text in ← IO.FS.lines path do
    n := n + 1
    if text.trimAscii.isEmpty then continue
    match (Json.parse text >>= fun j => (line j).run c) with
    | .ok ((), c') => c := c'
    | .error why =>
      IO.println s!"{path}:{n}: {why}\n  {text}"
      return false
  IO.println s!"{path}: allowed, {n} lines"
  return true

def main (args : List String) : IO UInt32 := do
  let some (code, files) := options {} args | IO.eprintln "unknown option"; return 2
  if files.isEmpty then
    IO.eprintln "usage: tracecheck [--old] [--without SWITCH]... FILE..."
    return 2
  let mut good := true
  for f in files do
    good := (← checkFile code f) && good
  return if good then 0 else 1
