------------------------------- MODULE Tries -------------------------------
(* Tess.tla with only the steps that matter for P17, so that TLC can go through all of them. *)
EXTENDS Tess

NextTries ==
    \/ \E u \in Users:
        \/ \E tok \in {"digits", "pin", "pw1"}: Real(u, tok) /\ Authenticate(Root, u, tok, "sudo", "no")
        \/ SetPin(u, u, "pw1", TRUE, "no")
        \/ \E peer \in Users: TurnOff(peer, u)
    \/ "restarts" \in World /\ Restart
    \/ \E n \in 0..MaxTries: ("others" \in World \/ n < tpm) /\ OthersUseTpm(n)
    \/ \E d \in Jumps: Tick(d)

SpecTries == Init /\ [][NextTries]_vars

\* P17 as it is worded, without `fair`. Not true: see README.md.
\* `Early` leaves out of the ways in which it breaks, to see another.
Early == tpm > 0 => Several
P17Literal == Several /\ MaxTries >= 5 => \A u \in Users: 2 * Used(u) <= MaxTries
\* The words "if it allows 5 or more" are needed: 3 is too few, but 4 would do.
P17Any == fair /\ Several => \A u \in Users: 2 * Used(u) <= MaxTries
\* The last try is one that tessd never uses. Without it, less than half is left.
P17Usable == fair /\ Several /\ MaxTries >= 5 => \A u \in Users: 2 * (MaxTries - 1 - Used(u)) >= MaxTries
=============================================================================
