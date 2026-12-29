-------------------------------- MODULE Tess --------------------------------
(***************************************************************************)
(* The decisions of tessd, for P1 to P9, P16 and P17 of PROPERTIES.md.      *)
(*                                                                         *)
(* One step is one section under the engine lock (crates/tessd/src/engine.rs)*)
(* or something that happens around tessd. A face attempt has two sections,  *)
(* begin and finish_face, and anything may happen between them. Root does    *)
(* not wait for the engine lock, so an account may also be locked while      *)
(* tessd checks what was typed or uses the TPM.                              *)
(*                                                                         *)
(* Any request may come at any time from anyone, with any content. What a    *)
(* request does depends only on what it says and on the state when its turn  *)
(* comes, so this includes every delay and every order of requests. One that *)
(* never arrives is a step that is not taken.                                *)
(*                                                                         *)
(* Times are ages: how long ago something happened, or None. An age that     *)
(* can no longer matter becomes None too, which keeps the model finite.      *)
(***************************************************************************)
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS
    \* @type: Set(Str);
    Users,
    \* A ticket has to be fetched this soon after typing (10 s).
    \* @type: Int;
    Fetch,
    \* How long someone may take to type after the app asked (120 s).
    \* @type: Int;
    Prepared,
    \* How long a ticket is good for (300 s).
    \* @type: Int;
    Lifetime,
    \* No face for this long after typing at the lock screen (4 s).
    \* @type: Int;
    Quiet,
    \* How long face works after typing (72 h).
    \* @type: Int;
    Reauth,
    \* Face attempts that may fail (5).
    \* @type: Int;
    MaxMisses,
    \* Failures after which the TPM locks. The Azure vTPM has 3.
    \* @type: Int;
    MaxTries,
    \* How long the TPM takes to forget a failure. The Azure vTPM: 1000 s.
    \* @type: Int;
    Interval,
    \* Only so that TLC can finish: how many enrollments may run at once.
    \* @type: Int;
    MaxEnrolls,
    \* The jumps in time that TLC tries.
    \* @type: Set(Int);
    Jumps,
    \* Who sends requests: any of Users, and "root".
    \* @type: Set(Str);
    Askers,
    \* What the environment may do: "passwords", "locks", "seat", "suspend", "tpm", "boot",
    \* "slow" (checks take time), "tries" (whose failures the TPM counts, for P17), and only for Tries.tla
    \* "others" (another program fails with the TPM) and "restarts".
    \* @type: Set(Str);
    World,
    \* Mistakes to put back in. Empty for the code as it is.
    \* @type: Set(Str);
    Bugs

VARIABLES
    \* @typeAlias: person = {
    \*   pin: Bool, face: Bool, turn: Bool, color: Int, linked: Str, fits: Bool, mends: Bool,
    \*   pw: Str, locked: Bool,
    \*   session: Int, typedAt: Int, pending: Str, failures: Int, typing: Int, prepared: Int,
    \*   typedFor: Int, ticket: Int,
    \*   looking: Int, stopped: Int, enrolling: Int, voided: Int,
    \*   asked: Bool, window: Int, windowPw: Bool, given: Int, givenPw: Bool,
    \*   misses: Int, report: Int, forgiven: Int };
    \* @type: Str -> $person;
    s,
    \* The TPM's failure counter, shared with everyone who uses the TPM.
    \* @type: Int;
    tpm,
    \* How long ago the TPM last counted or forgot a failure.
    \* @type: Int;
    healing,
    \* @type: Bool;
    tpmUp,
    \* wrong_pins of tessd: whose they were, oldest first, and how long ago the last one was.
    \* @type: Seq(Str);
    wrong,
    \* @type: Int;
    lastWrong,
    \* Only for P17: who the failures came from that the TPM counts, oldest first. "other" is another program.
    \* @type: Seq(Str);
    whose,
    \* Only for P17: since the TPM counted nothing, only wrong PINs in tessd were counted, always while several
    \* users had a PIN, and tessd did not restart.
    \* @type: Bool;
    fair,
    \* How long tessd has been running, up to Quiet.
    \* @type: Int;
    upFor,
    \* Who is in front of the screen.
    \* @type: Str;
    front,
    \* What the last step was and what tessd answered. The properties read it.
    \* @type: { op: Str, peer: Str, user: Str, ans: Str, proof: Str, old: Bool, sent: Bool, n: Int };
    last

tries == <<healing, wrong, lastWrong, whose, fair>>
vars == <<s, tpm, tries, tpmUp, upFor, front, last>>

(* The fields of one person:
   On disk:       pin, face, turn (always ask for a head turn), linked (the password that opens the
                  key), fits (the PIN is good for this boot state), mends (it is not, and what changed
                  since lets nothing new start)
   Set by root:   pw, locked
   In tessd:      session (age of the sign-in that face builds on), typedAt, pending (a password not
                  linked yet), failures, typing, prepared, typedFor (typed_for_polkit), ticket
   Attempts:      looking, stopped (typing was reported while it ran), enrolling, voided (the PIN was
                  turned off while it ran)
   Only for the properties, kept without looking at tessd's own fields:
                  asked       the app asked for a ticket that was not given out yet
                  window      age of the last typing in the desktop's window after that
                  windowPw    ... and it was the login password
                  given       age of the latest ticket, None once a restart or turning off ended it
                  givenPw     ... and it came from the login password
                  misses      attempts that ended without a match since the last sign-in
                  report      age of the last report of typing, None once face was chosen again
   Only for one of the Bugs: forgiven *)

None == -1
Root == "root"
Nobody == "nobody"
Passwords == {"pw1", "pw2"}
Tokens == {"pin", "digits", "text"} \union Passwords
Tickets == {"latest", "older"}
SignIns == {"pin", "password", "face"}
SignInServices == {"gdm-password", "greetd", "lightdm", "login", "lxdm", "sddm"}
\* One representative of each authentication decision class for exhaustive exploration.
AuthServices == {"sudo", "polkit-1", "login"}

Bug(b) == b \in Bugs

\* @type: $person;
Fresh == [
    pin |-> FALSE, face |-> FALSE, turn |-> FALSE, color |-> 1, linked |-> "none", fits |-> TRUE, mends |-> FALSE,
    pw |-> "pw1", locked |-> FALSE,
    session |-> None, typedAt |-> None, pending |-> "none", failures |-> 0, typing |-> None,
    prepared |-> None, typedFor |-> None, ticket |-> None,
    looking |-> 0, stopped |-> 0, enrolling |-> 0, voided |-> 0,
    asked |-> FALSE, window |-> None, windowPw |-> FALSE, given |-> None, givenPw |-> FALSE,
    misses |-> 0, report |-> None, forgiven |-> 0]

Init ==
    /\ s = [u \in Users |-> Fresh]
    /\ tpm = 0 /\ healing = 0 /\ wrong = <<>> /\ lastWrong = 0 /\ whose = <<>> /\ fair = TRUE
    /\ tpmUp = TRUE
    /\ upFor = 0
    /\ front = Nobody
    /\ last = [op |-> "Init", peer |-> Root, user |-> Nobody, ans |-> "none", proof |-> "none",
               old |-> FALSE, sent |-> FALSE, n |-> 0]

-----------------------------------------------------------------------------
(* Helpers *)

\* @type: (Int, Int, Int) => Int;
Aged(age, d, limit) == IF age = None \/ age + d >= limit THEN None ELSE age + d

\* Whose request is allowed. `who` is "root" or "self", which includes root.
Allowed(peer, u, who) == peer = Root \/ (who = "self" /\ peer = u)

PinTry == IF Bug("last try") THEN tpm < MaxTries ELSE tpm + 1 < MaxTries

Several == Cardinality({u \in Users: s[u].pin}) > 1

\* The part of `wrong` that the TPM still counts, as tessd reckons.
Counted ==
    LET left == Len(wrong) - lastWrong \div Interval
        n == IF left < 0 THEN 0 ELSE IF left > tpm THEN tpm ELSE left
    IN SubSeq(wrong, Len(wrong) - n + 1, Len(wrong))

\* @type: Str => Int;
Wrong(u) == Cardinality({i \in DOMAIN Counted: Counted[i] = u})

Share == IF MaxTries \div 2 < 2 THEN 2 ELSE MaxTries \div 2

\* used_their_share()
\* @type: Str => Bool;
Paused(u) == "tries" \in World /\ Several /\ Wrong(u) >= Share /\ ~Bug("nobody shares")

\* A wrong PIN of this user reached the TPM.
\* @type: Str => Bool;
WrongPin(u) ==
    IF "tries" \in World
    THEN /\ whose' = Append(whose, u) /\ wrong' = Append(Counted, u) /\ lastWrong' = 0 /\ healing' = 0
         /\ fair' = (Several /\ (fair \/ tpm = 0))
    ELSE UNCHANGED tries

\* The TPM forgets, and tessd's clock goes on, by the time that is awake.
\* @type: Int => Bool;
Heals(d) ==
    IF "tries" \in World
    THEN LET n == (healing + d) \div Interval
             most == Interval * MaxTries
         IN /\ tpm' = IF n > tpm THEN 0 ELSE tpm - n
            /\ healing' = IF n >= tpm THEN 0 ELSE (healing + d) % Interval
            /\ lastWrong' = IF lastWrong + d > most THEN most ELSE lastWrong + d
            /\ wrong' = wrong
            /\ whose' = SubSeq(whose, (IF n > tpm THEN tpm ELSE n) + 1, tpm)
            /\ fair' = (fair \/ n >= tpm)
    ELSE UNCHANGED <<tpm, tries>>

\* What was typed or shown, by what it is and not by what tessd thinks of it.
\* @type: ($person, Str) => Str;
Truth(r, tok) == IF tok = r.pw THEN "password" ELSE tok

\* authenticate(): what it finds. `asking` is is_prepared().
\* @type: (Str, Str, Bool) => Str;
Check(u, tok, asking) ==
    LET r == s[u] IN
    IF ~r.pin /\ ~asking THEN "not_enrolled"
    ELSE IF r.locked THEN "not_permitted"
    ELSE IF tok = r.pw THEN "password"
    ELSE IF ~r.pin THEN (IF Bug("any first password") THEN "password" ELSE "wrong_credential")
    ELSE IF tok \notin {"pin", "digits"} THEN "wrong_credential"
    ELSE IF ~tpmUp THEN "error"
    ELSE IF ~PinTry \/ Paused(u) THEN "pin_throttled"
    ELSE IF ~r.fits THEN "boot_state_changed"
    ELSE IF tok = "digits" THEN "wrong_credential"
    ELSE "pin"

\* Whether that check sent a PIN to the TPM, and whether that cost a try.
\* @type: (Str, Str) => Bool;
Costs(u, tok) ==
    tok = "digits" /\ s[u].pin /\ ~s[u].locked /\ tpmUp /\ PinTry /\ ~Paused(u) /\ s[u].fits
\* @type: (Str, Str, Bool) => Bool;
Sends(u, tok, asking) == Costs(u, tok) \/ Check(u, tok, asking) = "pin"

\* link_password()
\* @type: ($person) => $person;
Link(r) ==
    IF r.pin /\ r.session # None /\ r.pending # "none"
    THEN [r EXCEPT !.linked = r.pending, !.pending = "none"]
    ELSE r

\* What a right PIN or password changes.
\* @type: ($person, Str) => $person;
Typed(r, tok) ==
    LET key == tok # r.pw \/ (r.pin /\ r.linked = tok) IN
    Link([r EXCEPT
        !.session = IF key THEN 0 ELSE @,
        !.pending = IF key THEN @ ELSE tok,
        !.typedAt = 0,
        !.failures = 0,
        !.misses = 0,
        !.forgiven = IF Bug("typing forgives running") THEN r.looking + r.stopped ELSE 0])

\* When root locks the account in the middle of a request: "check" is while tessd checks what was typed,
\* "seal" while the TPM seals a new PIN, "no" is not at all.
Moments == IF "locks" \in World THEN {"no", "check", "seal"} ELSE {"no"}

\* What was typed was right, but the account may be locked by now.
\* @type: (Str, Str) => Str;
Still(c, lock) ==
    IF c \in SignIns /\ lock = "check" /\ ~Bug("lock slips through") THEN "not_permitted" ELSE c

\* Whether tessd gets as far as checking what was typed.
\* @type: ($person, Str, Bool) => Bool;
Checks(r, tok, asking) == tok \in Tokens /\ ~r.locked /\ (r.pin \/ asking)

\* @type: ($person, Str) => $person;
Locking(r, lock) == IF lock = "no" THEN r ELSE [r EXCEPT !.locked = TRUE]

\* prove(): "ok" or why not.
\* @type: (Str, Str, Bool, Str) => Str;
Prove(u, proof, asking, lock) ==
    IF s[u].locked THEN "not_permitted"
    ELSE IF proof \in Tickets THEN
        (IF proof = "latest" /\ s[u].ticket # None THEN "ok" ELSE "not_authorized")
    ELSE LET c == Still(Check(u, proof, asking), lock) IN IF c \in SignIns THEN "ok" ELSE c

\* @type: ($person, Str) => $person;
Proven(r, proof) == IF proof \in Tickets THEN r ELSE Typed(r, proof)

\* face_allowed(), without the service.
\* @type: ($person) => Bool;
Recent(r) == r.session # None /\ (r.session < Reauth \/ Bug("face for ever"))
\* @type: ($person) => Bool;
FaceAllowed(r) ==
    /\ Recent(r)
    /\ r.failures + (IF Bug("running is free") THEN 0 ELSE r.looking + r.stopped) < MaxMisses

\* The PIN goes to the TPM only as a try here. Sealing it is not one.
\* @type: (Str, Str, Str, $person, Str, Str, Bool, Bool, Bool) => Bool;
Answer(op, peer, u, r, ans, proof, old, sent, costs) ==
    /\ s' = [s EXCEPT ![u] = r]
    /\ IF costs THEN tpm' = tpm + 1 /\ WrongPin(u)
       ELSE IF Bug("signing in clears wrong pins") /\ ans \in SignIns
       THEN wrong' = <<>> /\ UNCHANGED <<tpm, healing, lastWrong, whose, fair>>
       ELSE UNCHANGED <<tpm, tries>>
    /\ last' = [op |-> op, peer |-> peer, user |-> u, ans |-> ans, proof |-> proof,
                old |-> old, sent |-> sent, n |-> 1 - last.n]
    /\ UNCHANGED <<tpmUp, upFor, front>>

\* @type: (Str, Str, Str, $person, Str) => Bool;
Say(op, peer, u, r, ans) == Answer(op, peer, u, r, ans, "none", FALSE, FALSE, FALSE)

\* An answer to a request that held a proof.
\* @type: (Str, Str, Str, $person, Str, Str, Bool, Bool) => Bool;
SayProof(op, peer, u, r, ans, proof, asking, again) ==
    LET typed == proof \in Tokens /\ ~s[u].locked IN
    Answer(op, peer, u, r, ans, Truth(s[u], proof), FALSE,
        (typed /\ Sends(u, proof, asking)) \/ again, typed /\ Costs(u, proof))

\* `awake`: the computer runs. Otherwise it sleeps, and one of the two clocks of tessd stands still.
\* @type: ($person, Int, Bool) => $person;
Later(r, d, awake) ==
    LET w == IF awake THEN d ELSE 0 IN
    [r EXCEPT
        !.session = IF @ = None THEN None ELSE IF @ + d > Reauth THEN Reauth ELSE @ + d,
        !.typedAt = Aged(@, d, Reauth + 1),
        !.typing = Aged(@, w, Quiet),
        !.prepared = Aged(@, w, Prepared),
        !.typedFor = Aged(@, IF Bug("sleep stops the clock") THEN w ELSE d, Fetch),
        !.ticket = Aged(@, d, IF Bug("ticket for ever") THEN 1000000 ELSE Lifetime),
        !.window = Aged(@, d, Fetch + 1),
        !.given = Aged(@, d, Lifetime),
        !.report = Aged(@, d, Quiet)]

-----------------------------------------------------------------------------
(* Requests *)

\* approve_boot(). The key that approves comes from typing, and a restart takes it away.
\* @type: ($person) => Bool;
Approves(r) ==
    /\ r.pin /\ ~r.fits /\ (r.mends \/ Bug("any boot state"))
    /\ r.session # None /\ ~r.locked /\ tpmUp

Status(peer, u) ==
    LET r == s[u] IN
    IF ~Allowed(peer, u, "self") THEN Say("Status", peer, u, r, "not_permitted")
    ELSE IF ~r.pin /\ ~tpmUp THEN Say("Status", peer, u, r, "error")
    ELSE Say("Status", peer, u, IF Approves(r) THEN [r EXCEPT !.fits = TRUE, !.mends = FALSE] ELSE r, "status")

Authenticate(peer, u, tok, service, lock) ==
    LET r == s[u]
        polkit == service = "polkit-1"
        login == service \in SignInServices /\ front # u
        op == IF login THEN "SessionAuthenticate" ELSE "Authenticate"
        asking == r.prepared # None
        c == IF login /\ r.pin /\ ~r.locked /\ tok # r.pw THEN "wrong_credential"
             ELSE Still(Check(u, tok, asking), lock)
        t == Typed(r, tok)
        w == IF polkit /\ asking THEN [t EXCEPT !.typedFor = 0] ELSE t
        g == IF polkit /\ r.asked
             THEN [w EXCEPT !.window = 0, !.windowPw = (tok = r.pw)] ELSE w
    IN
    /\ lock = "check" => Allowed(peer, u, "root") /\ Checks(r, tok, asking)
    /\ IF ~Allowed(peer, u, "root") THEN Say(op, peer, u, r, "not_permitted")
       ELSE Answer(op, peer, u, Locking(IF c \in SignIns THEN g ELSE r, lock), c, Truth(r,tok),
                   FALSE, ~login /\ Sends(u,tok,asking), ~login /\ Costs(u,tok))

\* The same, if it goes well and the check takes a while. The time of typing is the one before that.
SlowAuthenticate(peer, u, tok, service, took) ==
    LET r == s[u]
        polkit == service = "polkit-1"
        login == service \in SignInServices /\ front # u
        t == Typed(r, tok)
        g == IF polkit /\ r.asked
             THEN [t EXCEPT !.window = 0, !.windowPw = (tok = r.pw)] ELSE t
        c == Check(u, tok, r.prepared # None)
        \* @type: Str -> $person;
        after == [v \in Users |-> Later(IF v = u THEN g ELSE s[v], took, TRUE)]
        w == IF polkit /\ after[u].prepared # None
             THEN [after[u] EXCEPT !.typedFor = IF Bug("check takes no time") THEN 0 ELSE Aged(0, took, Fetch)]
             ELSE after[u]
    IN
    /\ "slow" \in World
    /\ Allowed(peer, u, "root") /\ c \in SignIns /\ (~login \/ c = "password")
    /\ s' = [after EXCEPT ![u] = w]
    /\ Heals(took)
    /\ upFor' = IF upFor + took > Quiet THEN Quiet ELSE upFor + took
    /\ last' = [op |-> IF login THEN "SessionAuthenticate" ELSE "SlowAuthenticate", peer |-> peer, user |-> u, ans |-> c, proof |-> Truth(r, tok),
                old |-> FALSE, sent |-> (c = "pin"), n |-> 1 - last.n]
    /\ UNCHANGED <<tpmUp, front>>

\* A lock in the middle does not stop this. It changes neither the PIN nor the face.
PasswordChanged(peer, u, before, now, lock) ==
    LET r == s[u]
        allowed == Allowed(peer, u, "root")
        n == Locking(IF now # r.pw THEN r
                     ELSE IF r.linked = before THEN [r EXCEPT !.linked = now]
                     ELSE Link([r EXCEPT !.pending = now]), lock)
    IN
    /\ lock = "check" => allowed /\ r.pin /\ ~r.locked
    /\ IF ~allowed THEN Say("PasswordChanged", peer, u, r, "not_permitted")
       ELSE IF ~r.pin THEN Say("PasswordChanged", peer, u, r, "not_enrolled")
       ELSE IF r.locked THEN Say("PasswordChanged", peer, u, r, "not_permitted")
       ELSE Say("PasswordChanged", peer, u, n, IF now # r.pw THEN "wrong_credential" ELSE "ok")

Prepare(peer, u) ==
    IF ~Allowed(peer, u, "self") THEN Say("Prepare", peer, u, s[u], "not_permitted")
    ELSE Say("Prepare", peer, u, [s[u] EXCEPT !.prepared = 0, !.asked = TRUE], "ok")

\* polkit was content, with a password or with a fingerprint, so root's helper asks for a ticket.
Authorize(peer, u) ==
    LET r == s[u]
        q == [r EXCEPT !.prepared = None, !.typedFor = IF Bug("typed counts twice") THEN @ ELSE None]
    IN
    IF ~Allowed(peer, u, "root") \/ r.locked THEN Say("Authorize", peer, u, r, "not_permitted")
    ELSE IF r.typedFor = None THEN Say("Authorize", peer, u, q, "not_authorized")
    ELSE Say("Authorize", peer, u,
        [q EXCEPT !.ticket = 0, !.given = 0, !.givenPw = r.windowPw,
                  !.asked = FALSE, !.window = None, !.windowPw = FALSE], "ticket")

\* `good`: the new PIN is long enough and not obvious.
SetPin(peer, u, proof, good, lock) ==
    LET r == s[u]
        first == ~r.pin /\ proof \in Tokens
        asking == first \/ r.prepared # None
        p == Prove(u, proof, asking, lock)
        q == [Proven(r, proof) EXCEPT !.prepared = None]
        kept == r.pin /\ q.session # None
        again == Bug("new pin always tried") \/ tpm + 1 < MaxTries
        done == [q EXCEPT
            !.pin = TRUE, !.fits = TRUE, !.mends = FALSE,
            !.face = kept /\ @,
            !.linked = IF q.pending # "none" THEN q.pending ELSE IF kept THEN @ ELSE "none",
            !.pending = "none",
            !.session = IF Bug("ticket renews face") THEN 0 ELSE q.typedAt,
            !.failures = IF Bug("ticket forgives misses") THEN 0 ELSE @]
        failed == IF Bug("set pin asks") THEN (IF first THEN [r EXCEPT !.prepared = 0] ELSE r)
                  ELSE [r EXCEPT !.prepared = None]
        allowed == Allowed(peer, u, "self")
        seals == allowed /\ p = "ok" /\ good /\ tpmUp
    IN
    /\ lock = "check" => allowed /\ Checks(r, proof, asking)
    /\ lock = "seal" => seals
    /\ IF ~allowed \/ r.locked THEN Say("SetPin", peer, u, r, "not_permitted")
       ELSE IF p # "ok" THEN SayProof("SetPin", peer, u, Locking(failed, lock), p, proof, asking, FALSE)
       ELSE IF ~good THEN SayProof("SetPin", peer, u, Locking(q, lock), "bad_request", proof, asking, FALSE)
       ELSE IF ~tpmUp THEN SayProof("SetPin", peer, u, Locking(q, lock), "error", proof, asking, FALSE)
       ELSE IF lock = "seal" /\ ~Bug("lock slips through")
       THEN SayProof("SetPin", peer, u, Locking(q, lock), "not_permitted", proof, asking, again)
       ELSE SayProof("SetPin", peer, u, Locking(done, lock), "ok", proof, asking, again)

\* All older jobs for this user are retired, including enrollments yet to be saved.
\* @type: $person => $person;
Retire(r) == [r EXCEPT !.voided = @ + r.enrolling, !.enrolling = 0, !.stopped = @ + r.looking, !.looking = 0]

TurnOff(peer, u) ==
    LET r == s[u] IN
    IF ~Allowed(peer, u, "self") /\ ~Bug("anyone turns off") THEN Say("TurnOff", peer, u, r, "not_permitted")
    ELSE Say("TurnOff", peer, u, [Retire(r) EXCEPT
        !.pin = FALSE, !.face = FALSE, !.turn = FALSE, !.color = 1, !.linked = "none", !.fits = TRUE, !.mends = FALSE,
        !.session = None, !.pending = "none",
        !.ticket = IF Bug("ticket outlives pin") THEN @ ELSE None, !.typedFor = None,
        !.given = None, !.givenPw = FALSE], "ok")

FaceRemove(peer, u) ==
    LET r == s[u] IN
    IF ~Allowed(peer, u, "self") THEN Say("FaceRemove", peer, u, r, "not_permitted")
    ELSE IF ~r.pin THEN Say("FaceRemove", peer, u, r, "not_enrolled")
    ELSE Say("FaceRemove", peer, u, [Retire(r) EXCEPT !.face = FALSE], "ok")

\* Color preference: 0 skip, 1 normal, 2 required. An edit is -1 unchanged, 0 off, 1 on.
NewColor(old, required, skip) ==
    IF required = 1 THEN 2 ELSE IF skip = 1 THEN 0
    ELSE IF old = 2 /\ required = -1 THEN 2 ELSE IF old = 0 /\ skip = -1 THEN 0 ELSE 1

FaceSettingsEdit(peer, u, changeTurn, required, skip, proof, lock) ==
    LET r == s[u]
        turn == IF changeTurn = -1 THEN r.turn ELSE changeTurn = 1
        color == NewColor(r.color, required, skip)
        easier == (r.turn /\ changeTurn = 0) \/ (r.color = 2 /\ required = 0) \/ (r.color # 0 /\ skip = 1)
        p == Prove(u, proof, FALSE, lock)
        allowed == Allowed(peer, u, "self")
        \* @type: $person => $person;
        saved(q) == [(IF turn # r.turn \/ color # r.color THEN Retire(q) ELSE q) EXCEPT !.turn = turn, !.color = color]
    IN
    /\ lock = "check" => allowed /\ easier /\ Checks(r, proof, FALSE)
    /\ IF ~allowed THEN Say("FaceSettings", peer, u, r, "not_permitted")
       ELSE IF ~r.pin THEN Say("FaceSettings", peer, u, r, "not_enrolled")
       ELSE IF ~easier \/ Bug("anyone makes it easier")
            THEN Say("FaceSettings", peer, u, saved(r), "ok")
       ELSE IF proof = "none" THEN Say("FaceSettings", peer, u, r, "not_authorized")
       ELSE SayProof("FaceSettings", peer, u,
            Locking(IF p = "ok" THEN saved(Proven(r, proof)) ELSE r, lock), p, proof,
            FALSE, FALSE)

FaceSettings(peer, u, turn, proof, lock) ==
    FaceSettingsEdit(peer, u, IF turn THEN 1 ELSE 0, -1, -1, proof, lock)

FaceCancel(peer, u) ==
    LET r == s[u] IN
    IF ~Allowed(peer, u, "self") THEN Say("FaceCancel", peer, u, r, "not_permitted")
    ELSE Say("FaceCancel", peer, u, [r EXCEPT
        !.typing = 0, !.report = 0, !.stopped = @ + r.looking, !.looking = 0], "ok")

FaceResume(peer, u) ==
    IF ~Allowed(peer, u, "self") THEN Say("FaceResume", peer, u, s[u], "not_permitted")
    ELSE Say("FaceResume", peer, u, [s[u] EXCEPT !.typing = None, !.report = None], "ok")

\* begin() for a new face.
FaceEnroll(peer, u, proof, lock) ==
    LET r == s[u]
        p == Prove(u, proof, FALSE, lock)
        q == Proven(r, proof)
        allowed == Allowed(peer, u, "self") /\ (front = u \/ (peer = Root /\ Bug("root looks anywhere")))
    IN
    /\ lock = "check" => allowed /\ Checks(r, proof, FALSE)
    /\ IF ~allowed THEN Say("FaceEnroll", peer, u, r, "not_permitted")
       ELSE IF ~r.pin THEN Say("FaceEnroll", peer, u, r, "not_enrolled")
       ELSE IF p # "ok" THEN SayProof("FaceEnroll", peer, u, Locking(r, lock), p, proof, FALSE, FALSE)
       ELSE IF q.session = None
       THEN SayProof("FaceEnroll", peer, u, Locking(q, lock), "face_not_established", proof, FALSE, FALSE)
       ELSE /\ r.enrolling + r.voided < MaxEnrolls
            /\ SayProof("FaceEnroll", peer, u, Locking([q EXCEPT !.enrolling = @ + 1], lock), "started",
                    proof, FALSE, FALSE)

\* finish_face() for a new face. `old`: the PIN was turned off since it began.
FinishEnroll(u, old, seen) ==
    LET r == s[u]
        q == IF old THEN [r EXCEPT !.voided = @ - 1] ELSE [r EXCEPT !.enrolling = @ - 1]
        \* @type: ($person, Str) => Bool;
        end(new, ans) == Answer("FinishEnroll", u, u, new, ans, "none", old, FALSE, FALSE)
    IN
    /\ IF old THEN r.voided > 0 ELSE r.enrolling > 0
    /\ IF ~seen THEN end(q, "face_not_seen")
       ELSE IF old /\ ~Bug("face outlives pin") THEN end(q, "face_not_seen")
       ELSE IF r.locked \/ front # u THEN end(q, "not_permitted")
       ELSE IF ~r.pin THEN end(q, "not_enrolled")
       ELSE IF r.session = None THEN end(q, "face_not_established")
       ELSE end([Retire(q) EXCEPT !.face = TRUE], "ok")

\* begin() for a sign-in. `listed`: face is allowed for the PAM service.
Face(peer, u, listed) ==
    LET r == s[u] IN
    IF ~Allowed(peer, u, "root") THEN Say("Face", peer, u, r, "not_permitted")
    ELSE IF ~r.pin THEN Say("Face", peer, u, r, "not_enrolled")
    ELSE IF r.locked THEN Say("Face", peer, u, r, "not_permitted")
    ELSE IF front # u /\ ~Bug("camera for anyone") THEN Say("Face", peer, u, r, "not_permitted")
    ELSE IF r.typing # None \/ (upFor < Quiet /\ ~Bug("restart forgets typing"))
    THEN Say("Face", peer, u, r, "face_not_seen")
    ELSE IF ~r.face THEN Say("Face", peer, u, r, "face_unavailable")
    ELSE IF ~listed THEN Say("Face", peer, u, r, "not_permitted")
    ELSE IF ~FaceAllowed(r) THEN Say("Face", peer, u, r, "face_not_established")
    ELSE Say("Face", peer, u, [r EXCEPT !.looking = @ + 1], "started")

\* finish_face() for a sign-in. `old`: typing was reported since it began.
FinishFace(u, old, result) ==
    LET r == s[u]
        q == IF old THEN [r EXCEPT !.stopped = @ - 1] ELSE [r EXCEPT !.looking = @ - 1]
        free == r.forgiven > 0
        miss == [q EXCEPT !.misses = IF @ > MaxMisses THEN @ ELSE @ + 1,
                          !.failures = IF free \/ @ > MaxMisses THEN @ ELSE @ + 1,
                          !.forgiven = IF free THEN @ - 1 ELSE @]
        charged == [q EXCEPT !.failures = @ + 1, !.misses = @ + 1]
        \* @type: ($person, Str) => Bool;
        end(new, ans) == Answer("FinishFace", Root, u, new, ans, "none", old, FALSE, FALSE)
    IN
    /\ IF old THEN r.stopped > 0 ELSE r.looking > 0
    /\ CASE result = "no match" -> end(miss, "face_no_match")
         [] result = "not seen" -> end(q, "face_not_seen")
         [] result = "compared error" -> end(charged, "face_unavailable")
         [] result = "match" ->
            IF old /\ ~Bug("typing ignored") THEN end(charged, "face_not_seen")
            ELSE IF (r.locked /\ ~Bug("lock ignored")) \/ front # u THEN end(charged, "not_permitted")
            ELSE IF ~Recent(r) /\ ~Bug("face ends late") THEN end(charged, "face_not_established")
            ELSE end([q EXCEPT !.failures = 0, !.misses = 0], "face")

\* The camera takes one more picture for an attempt, unless `halt` in main.rs says to stop.
\* `old`: as in the two above, whichever kind of attempt it is.
Look(u, old) ==
    LET on == front = u \/ (Bug("camera stays on") /\ s[u].looking > 0) IN
    /\ IF old THEN s[u].stopped + s[u].voided > 0 ELSE s[u].looking + s[u].enrolling > 0
    /\ Say("Look", Root, u, s[u], IF ~old /\ on THEN "looks" ELSE "halts")

-----------------------------------------------------------------------------
(* What happens around tessd *)

\* @type: (Str, Str) => Bool;
Happens(op, u) ==
    last' = [op |-> op, peer |-> Root, user |-> u, ans |-> "none", proof |-> "none",
             old |-> FALSE, sent |-> FALSE, n |-> 1 - last.n]

\* Something that was so already.
\* @type: (Str) => Bool;
Same(op) == Happens(op, Nobody) /\ UNCHANGED <<s, tpm, tries, tpmUp, upFor, front>>

RootChangesPassword(u, pw) ==
    /\ "passwords" \in World /\ pw # s[u].pw
    /\ s' = [s EXCEPT ![u].pw = pw]
    /\ Happens("RootChangesPassword", u) /\ UNCHANGED <<tpm, tries, tpmUp, upFor, front>>

RootLocks(u, on) ==
    /\ "locks" \in World /\ on # s[u].locked
    /\ s' = [s EXCEPT ![u].locked = on]
    /\ Happens("RootLocks", u) /\ UNCHANGED <<tpm, tries, tpmUp, upFor, front>>

SitsDown(who) ==
    /\ "seat" \in World /\ who # front
    /\ front' = who
    /\ Happens("SitsDown", who) /\ UNCHANGED <<s, tpm, tries, tpmUp, upFor>>

\* tessd or the computer. What it kept in memory and every attempt is gone.
Restart ==
    /\ s' = [u \in Users |-> [s[u] EXCEPT
        !.session = None, !.typedAt = None, !.pending = "none", !.failures = 0, !.typing = None,
        !.prepared = None, !.typedFor = None, !.ticket = None,
        !.looking = 0, !.stopped = 0, !.enrolling = 0, !.voided = 0,
        !.given = None, !.givenPw = FALSE, !.forgiven = 0]]
    /\ upFor' = 0
    /\ wrong' = <<>> /\ lastWrong' = 0 /\ fair' = (tpm = 0)
    /\ Happens("Restart", Nobody) /\ UNCHANGED <<tpm, healing, whose, tpmUp, front>>

Tick(d) ==
    /\ s' = [u \in Users |-> Later(s[u], d, TRUE)]
    /\ upFor' = IF upFor + d > Quiet THEN Quiet ELSE upFor + d
    /\ Heals(d)
    /\ Happens("Tick", Nobody) /\ UNCHANGED <<tpmUp, front>>

Sleep(d) ==
    /\ "suspend" \in World
    /\ s' = [u \in Users |-> Later(s[u], d, FALSE)]
    /\ Happens("Sleep", Nobody) /\ UNCHANGED <<tpm, tries, tpmUp, upFor, front>>

\* The TPM counts n failures now, and those that are new are not from users of tess.
\* @type: Int => Bool;
Blame(n) ==
    LET \* @type: Seq(Str);
        others == <<"other", "other", "other", "other", "other", "other", "other", "other">> IN
    whose' = IF "tries" \notin World THEN whose
             ELSE IF n < tpm THEN SubSeq(whose, tpm - n + 1, tpm)
             ELSE whose \o SubSeq(others, 1, n - tpm)

\* Someone else gets something wrong with the TPM, or clears its counter, or it forgets some while it sleeps.
OthersUseTpm(n) ==
    /\ Blame(n)
    /\ n >= 0 /\ n <= MaxTries /\ n # tpm
    /\ tpm' = n
    /\ healing' = (IF n > tpm \/ n = 0 THEN 0 ELSE healing) /\ fair' = (n = 0 \/ (fair /\ n < tpm))
    /\ Happens("OthersUseTpm", Nobody) /\ UNCHANGED <<s, wrong, lastWrong, tpmUp, upFor, front>>

TpmBreaks(up) ==
    /\ "tpm" \in World /\ up # tpmUp
    /\ tpmUp' = up
    /\ Happens("TpmBreaks", Nobody) /\ UNCHANGED <<s, tpm, tries, upFor, front>>

\* To any other, or back. Whether that is harmless depends on when each PIN was last good.
BootStateChanges ==
    /\ "boot" \in World
    /\ \E fits \in SUBSET Users: \E mends \in SUBSET (Users \ fits):
        s' = [u \in Users |-> [s[u] EXCEPT !.fits = ~s[u].pin \/ u \in fits, !.mends = s[u].pin /\ u \in mends]]
    /\ Happens("BootStateChanges", Nobody) /\ UNCHANGED <<tpm, tries, tpmUp, upFor, front>>

-----------------------------------------------------------------------------

\* "pin" is the right PIN, so there has to be one.
\* @type: (Str, Str) => Bool;
Real(u, tok) == tok = "pin" => s[u].pin

Decide ==
    \E u \in Users:
        \/ \E peer \in Askers:
            \/ Status(peer, u)
            \/ \E tok \in Tokens, service \in AuthServices:
                \E lock \in Moments \ {"seal"}: Real(u, tok) /\ Authenticate(peer, u, tok, service, lock)
            \/ \E tok \in Tokens, service \in AuthServices, took \in Jumps:
                Real(u, tok) /\ SlowAuthenticate(peer, u, tok, service, took)
            \/ \E before \in Passwords, now \in Passwords, lock \in Moments \ {"seal"}:
                PasswordChanged(peer, u, before, now, lock)
            \/ Prepare(peer, u)
            \/ Authorize(peer, u)
            \/ \E proof \in Tokens \union Tickets, good \in BOOLEAN, lock \in Moments:
                Real(u, proof) /\ SetPin(peer, u, proof, good, lock)
            \/ TurnOff(peer, u)
            \/ FaceRemove(peer, u)
            \/ \E proof \in Tokens \union Tickets \union {"none"}, turn \in BOOLEAN,
                  lock \in Moments \ {"seal"}:
                Real(u, proof) /\ FaceSettings(peer, u, turn, proof, lock)
            \/ "color" \in World /\ \E proof \in Tokens \union Tickets \union {"none"}, turn, required, skip \in -1..1,
                  lock \in Moments \ {"seal"}:
                Real(u, proof) /\ FaceSettingsEdit(peer, u, turn, required, skip, proof, lock)
            \/ FaceCancel(peer, u)
            \/ FaceResume(peer, u)
            \/ \E proof \in Tokens \union Tickets, lock \in Moments \ {"seal"}:
                Real(u, proof) /\ FaceEnroll(peer, u, proof, lock)
            \/ \E listed \in BOOLEAN: Face(peer, u, listed)
        \/ \E old \in BOOLEAN, seen \in BOOLEAN: FinishEnroll(u, old, seen)
        \/ \E old \in BOOLEAN, result \in {"match", "no match", "not seen", "compared error"}: FinishFace(u, old, result)
        \/ \E old \in BOOLEAN: Look(u, old)

Around ==
    \/ \E u \in Users, pw \in Passwords: RootChangesPassword(u, pw)
    \/ \E u \in Users, on \in BOOLEAN: RootLocks(u, on)
    \/ \E who \in Users \union {Nobody}: SitsDown(who)
    \/ Restart
    \/ \E n \in {tpm - 1, tpm + 1, 0}: OthersUseTpm(n)
    \/ \E up \in BOOLEAN: TpmBreaks(up)
    \/ BootStateChanges

Next ==
    \/ Decide
    \/ Around
    \/ \E d \in Jumps: Tick(d) \/ Sleep(d)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* The properties. Each reads what the step did (last') and how things stood before it (s). *)

\* The person that the last step was about, before it. Only for steps with a user.
Was == s[last'.user]
Is == s'[last'.user]
About(op, ans) == last'.op = op /\ last'.ans = ans

\* Something typed, or the latest ticket while it counts.
Shown ==
    \/ last'.proof \in {"pin", "password"}
    \/ last'.proof = "latest" /\ Was.given # None

Easier == \E u \in Users: ((s[u].turn /\ ~s'[u].turn) \/ s'[u].color < s[u].color) /\ s'[u].pin

P1Step == last'.ans = "ticket" => Was.window # None

P2Step ==
    About("SetPin", "ok") /\ ~Was.pin =>
        \/ last'.proof = "password"
        \/ last'.proof = "latest" /\ Was.given # None /\ Was.givenPw

P3Step ==
    /\ About("SetPin", "ok") /\ Was.pin => Shown
    /\ About("FaceEnroll", "started") => Shown
    /\ Easier => Shown
    \* A face comes only from an enrollment that began that way, and not from before turning off.
    /\ \A u \in Users: ~s[u].face /\ s'[u].face => About("FinishEnroll", "ok")
    /\ About("FinishEnroll", "ok") => ~last'.old

P4Step ==
    last'.peer \in Users =>
        /\ \A u \in Users: u # last'.peer => s'[u] = s[u]
        /\ last'.ans \notin SignIns

\* Turning off and removing a face need no proof and are not attempts. P5Literal below is stricter.
\* The account counts as it is when the answer is there.
P5Step ==
    last'.user \in Users /\ Is.locked =>
        /\ last'.ans \notin SignIns
        /\ ~About("SetPin", "ok") /\ ~About("FinishEnroll", "ok")
        /\ ~Easier

P6Step == last'.ans = "face" => Was.typedAt # None

P7Step ==
    /\ last'.ans = "face" => ~last'.old
    /\ About("Face", "started") => Was.report = None

P9Step == last'.sent => MaxTries - tpm >= 2

P16Step ==
    /\ last'.ans = "looks" => front = last'.user
    /\ About("Face", "started") \/ About("FaceEnroll", "started") => front = last'.user
    /\ last'.ans = "face" \/ About("FinishEnroll", "ok") => front = last'.user

P19Step == last'.op = "SessionAuthenticate" => ~last'.sent /\ last'.ans \notin {"pin", "face"}
P19_SignIn == [][P19Step]_vars

P20Step ==
    /\ (About("TurnOff", "ok") \/ About("FaceRemove", "ok") \/ About("FinishEnroll", "ok")
       \/ (About("FaceSettings", "ok") /\ (Was.turn # Is.turn \/ Was.color # Is.color)))
       => Is.looking = 0 /\ Is.enrolling = 0
    /\ About("FinishEnroll", "ok") \/ About("FinishFace", "face") => ~last'.old
P20_Revocation == [][P20Step]_vars

\* The engine portion of P21. Replacing a PIN does not reset saved face preferences.
P21Step == About("SetPin", "ok") /\ Was.pin => Is.turn = Was.turn /\ Is.color = Was.color
P21_Settings == [][P21Step]_vars

\* What makes a PIN good again without setting a new one: the old boot state is back, or its user typed something since
\* the restart, and nothing new can start.
P31Step ==
    \A u \in Users:
        s[u].pin /\ s'[u].pin /\ ~s[u].fits /\ s'[u].fits =>
            \/ last'.op = "BootStateChanges"
            \/ last'.op = "SetPin" /\ last'.user = u /\ last'.ans = "ok"
            \/ /\ last'.op = "Status" /\ last'.user = u /\ s[u].mends /\ s[u].session # None /\ ~s[u].locked
               \* It costs no try, signs nobody in, and changes nothing else.
               /\ last'.ans = "status" /\ ~last'.sent /\ tpm' = tpm
               /\ s'[u] = [s[u] EXCEPT !.fits = TRUE, !.mends = FALSE]
P31_BootState == [][P31Step]_vars

\* How many of the failures that the TPM counts are this user's.
\* @type: Str => Int;
Used(u) == Cardinality({i \in DOMAIN whose: whose[i] = u})

P17_SharedTries ==
    fair /\ Several /\ MaxTries >= 5 => \A u \in Users: 2 * Used(u) <= MaxTries

P1_Ticket == [][P1Step]_vars
P2_FirstPin == [][P2Step]_vars
P3_Change == [][P3Step]_vars
P4_OtherUsers == [][P4Step]_vars
P5_Locked == [][P5Step]_vars
P6_FaceNeedsTyping == [][P6Step]_vars
P7_TypingStopsFace == [][P7Step]_vars
P8_FiveTries == \A u \in Users: s[u].misses <= MaxMisses
P9_LastTpmTry == [][P9Step]_vars
P16_Camera == [][P16Step]_vars

\* What P5 says if removing counts as changing. Not true: see README.md.
P5Literal ==
    [][\A u \in Users: s[u].locked => s'[u].pin = s[u].pin /\ s'[u].face = s[u].face
                                       /\ s'[u].turn = s[u].turn]_vars

\* For Cover.cfg and Pair.cfg: only this many steps.
Short == TLCGet("level") <= 7

\* TLC tells states apart without `last`. It checks [][...]_vars on every step, also into a known state.
Seen == <<s, tpm, tries, tpmUp, upFor, front>>
=============================================================================
