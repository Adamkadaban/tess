------------------------------- MODULE Claims -------------------------------
(* Each says that something never happens. TLC must refute all of them. If one holds, the model cannot do what
   it should, and the properties say less than they seem to. *)
EXTENDS Tess

NoTicketFromPin == [][~(last'.ans = "ticket" /\ ~Was.windowPw)]_vars
NoFirstPinByTicket == [][~(About("SetPin", "ok") /\ ~Was.pin /\ last'.proof = "latest")]_vars
NoChangeByTicket == [][~(About("SetPin", "ok") /\ Was.pin /\ last'.proof = "latest")]_vars
NoNewFaceByTicket == [][~(About("FaceEnroll", "started") /\ last'.proof = "latest")]_vars
NoEasierFace == [][~(Easier /\ last'.proof = "pin")]_vars
NoTicketRefused == [][~(last'.ans = "not_authorized" /\ last'.proof = "latest" /\ s[last'.user].pin)]_vars
NoFaceSignIn == [][~(last'.ans = "face")]_vars
NoFaceEndsLocked == [][~(last'.op = "FinishFace" /\ last'.ans = "not_permitted")]_vars
NoFaceEndsLate == [][~(last'.op = "FinishFace" /\ Was.session # None /\ last'.ans = "face_not_established")]_vars
NoEnrollEndsLate == [][~(last'.op = "FinishEnroll" /\ last'.old)]_vars
NoFaceStoppedByTyping == [][~(last'.op = "FinishFace" /\ last'.old)]_vars
NoFaceTooSoon == [][~(About("Face", "face_not_seen") /\ Was.report # None)]_vars
NoLastMiss == [][~(\E u \in Users: s'[u].misses = MaxMisses)]_vars
NoPinOnSecondLastTry == [][~(last'.sent /\ MaxTries - tpm = 2)]_vars
NoPinThrottled == [][~(last'.ans = "pin_throttled")]_vars
NoLockDuringCheck == [][~(last'.ans = "not_permitted" /\ ~Was.locked /\ Is.locked)]_vars
NoCameraHalts == [][~(About("Look", "halts") /\ ~last'.old)]_vars
\* run.sh also has P5Literal of Tess.tla refuted: turning off works for a locked account.
\* An update would end every PIN. Shows that P31 is about something that happens.
P31Never == [][~(\E u \in Users: last'.op = "Status" /\ ~s[u].fits /\ s'[u].fits)]_vars
=============================================================================
