------------------------------- MODULE Proof -------------------------------
(* An inductive invariant of Tess.tla, for Apalache. It holds at the start, every step keeps it, and from any
   state that has it no step breaks a property. So P1 to P9 and P16 hold after any number of steps, with the real
   limits, any jump in time and any number of attempts at once, for two users. P17 is not part of this: here the
   TPM forgets whenever it likes, and tessd may pause anyone's PIN. *)
EXTENDS Tess, Apalache

CONSTANT
    \* @type: Set(Str);
    MaybePaused

\* Apalache puts these in the place of the ones in Tess.tla.
\* @type: Str => Bool;
OVERRIDE_Paused(u) == u \in MaybePaused
\* @type: Str => Bool;
OVERRIDE_WrongPin(u) == UNCHANGED tries
\* @type: Int => Bool;
OVERRIDE_Blame(n) == whose' = whose
\* @type: Int => Bool;
OVERRIDE_Heals(d) == \E n \in Int: n >= 0 /\ n <= tpm /\ tpm' = n /\ UNCHANGED tries

\* @type: Int => Bool;
Age(a) == a >= None

\* @type: $person => Bool;
Good(r) ==
    /\ r.pw \in Passwords
    /\ r.color \in 0..2
    /\ r.linked \in Passwords \union {"none"} /\ r.pending \in Passwords \union {"none"}
    /\ Age(r.session) /\ Age(r.typedAt) /\ Age(r.typing) /\ Age(r.prepared) /\ Age(r.typedFor)
    /\ Age(r.ticket) /\ Age(r.window) /\ Age(r.given) /\ Age(r.report)
    /\ r.session <= Reauth /\ r.typedAt <= Reauth
    /\ r.typing < Quiet /\ r.prepared < Prepared /\ r.typedFor < Fetch /\ r.ticket < Lifetime
    /\ r.window <= Fetch /\ r.given < Lifetime /\ r.report < Quiet
    /\ r.looking >= 0 /\ r.stopped >= 0 /\ r.enrolling >= 0 /\ r.voided >= 0
    /\ r.failures >= 0 /\ r.misses >= 0 /\ r.forgiven = 0
    \* P1
    /\ r.prepared # None => r.asked
    /\ r.typedFor # None => r.window # None /\ r.window <= r.typedFor
    \* P2
    /\ ~r.pin /\ r.typedFor # None => r.windowPw
    /\ ~r.pin /\ r.ticket # None => r.givenPw
    \* P3
    /\ r.ticket # None => r.given = r.ticket
    \* P6
    /\ r.session # None /\ r.session < Reauth => r.typedAt # None /\ r.typedAt <= r.session
    /\ r.typedFor # None => r.typedAt # None /\ r.typedAt <= r.typedFor
    /\ r.ticket # None => r.typedAt # None /\ r.typedAt < r.ticket + Fetch
    \* P7
    /\ r.report # None => (r.typing # None /\ r.typing <= r.report) \/ upFor <= r.report
    \* P8
    \* A restart forgets the failures, but then face needs typing first.
    /\ r.misses <= r.failures \/ (r.typedAt = None /\ r.looking + r.stopped = 0)
    /\ r.misses <= MaxMisses
    /\ r.failures + r.looking + r.stopped <= MaxMisses

IndInv ==
    /\ \A u \in Users: Good(s[u])
    /\ tpm >= 0 /\ upFor >= 0 /\ upFor <= Quiet
    /\ front \in Users \union {Nobody}

\* Any state with the invariant. Whatever `last` was does not matter.
AnyInit ==
    /\ s = Gen(2) /\ DOMAIN s = Users
    /\ healing = 0 /\ wrong = <<>> /\ lastWrong = 0 /\ whose = <<>> /\ fair = TRUE
    /\ tpm \in Int /\ tpmUp \in BOOLEAN /\ upFor \in Int /\ front \in Users \union {Nobody}
    /\ last = [op |-> "Any", peer |-> Root, user |-> Nobody, ans |-> "none", proof |-> "none",
               old |-> FALSE, sent |-> FALSE, n |-> 0]
    /\ IndInv

\* As shipped. A TPM may allow any number of tries.
Shipped ==
    /\ Users = {"ann", "bob"} /\ Askers = {"ann", "bob", "root"}
    /\ Fetch = 10 /\ Prepared = 120 /\ Lifetime = 300 /\ Quiet = 4 /\ Reauth = 259200
    /\ MaxMisses = 5 /\ MaxTries \in Int /\ MaxTries >= 0 /\ MaxEnrolls \in Int
    /\ Interval = 1000 /\ Jumps = {1} /\ MaybePaused \in SUBSET {"ann", "bob"}
    /\ World = {"passwords", "locks", "seat", "suspend", "tpm", "boot", "slow", "tries", "color"}
    /\ Bugs = {}

AnyTime == \E d \in Int:
    /\ d >= 1
    /\ \/ Tick(d)
       \/ Sleep(d)
       \/ \E u \in Users, tok \in Tokens, service \in AuthServices:
            Real(u, tok) /\ SlowAuthenticate(Root, u, tok, service, d)
\* The TPM counter may become anything.
AnyTpm == \E n \in Int: n >= 0 /\ OthersUseTpm(n)
AnyNext == Decide \/ Around \/ AnyTime \/ AnyTpm

\* Must fail, or nothing was replaced: someone is paused although the TPM has tries left.
NeverPaused == last'.ans = "pin_throttled" => tpm + 1 >= MaxTries

Safe == P1Step /\ P2Step /\ P3Step /\ P4Step /\ P5Step /\ P6Step /\ P7Step /\ P9Step /\ P16Step /\ P19Step
        /\ P20Step /\ P21Step
=============================================================================
