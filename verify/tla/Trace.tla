------------------------------- MODULE Trace -------------------------------
(* Compares what the real engine did, step by step, with Tess.tla. The file comes from random_steps in
   crates/tessd/src/engine/conformance.rs. Each line has a step, the answer, and the engine's state after it.
   TLC finds a deadlock at the first line that the model would not allow. *)
EXTENDS Tess, Json, IOUtils

VARIABLE at

Steps == ndJsonDeserialize(IOEnv.TESS_TRACE_FILE)
Tries == Steps[1].maxTries

\* What the line says, in the model.
Step(e) ==
    LET u == e.user p == e.peer IN
    CASE e.op = "Status" -> Status(p, u)
      [] e.op = "Authenticate" /\ e.took > 0 -> SlowAuthenticate(p, u, e.proof, e.polkit, e.took)
      [] e.op = "Authenticate" /\ e.took = 0 -> Authenticate(p, u, e.proof, e.polkit, e.lock)
      [] e.op = "PasswordChanged" -> PasswordChanged(p, u, e.before, e.now, e.lock)
      [] e.op = "Prepare" -> Prepare(p, u)
      [] e.op = "Authorize" -> Authorize(p, u)
      [] e.op = "SetPin" -> SetPin(p, u, e.proof, e.good, e.lock)
      [] e.op = "TurnOff" -> TurnOff(p, u)
      [] e.op = "FaceRemove" -> FaceRemove(p, u)
      [] e.op = "FaceSettings" -> FaceSettings(p, u, e.turn, e.proof, e.lock)
      [] e.op = "FaceCancel" -> FaceCancel(p, u)
      [] e.op = "FaceResume" -> FaceResume(p, u)
      [] e.op = "FaceEnroll" -> FaceEnroll(p, u, e.proof, e.lock)
      [] e.op = "Face" -> Face(p, u, e.listed)
      [] e.op = "Finish" /\ e.enrolls -> FinishEnroll(u, e.old, e.result = "match")
      [] e.op = "Finish" /\ ~e.enrolls -> FinishFace(u, e.old, e.result)
      [] e.op = "Look" -> Look(u, e.old)
      [] e.op = "RootChangesPassword" -> RootChangesPassword(u, e.pw)
      [] e.op = "RootLocks" -> RootLocks(u, e.on) \/ (s[u].locked = e.on /\ Same(e.op))
      [] e.op = "SitsDown" -> SitsDown(e.front) \/ (front = e.front /\ Same(e.op))
      [] e.op = "Restart" -> Restart
      [] e.op = "Tick" -> Tick(e.d)
      [] e.op = "Sleep" -> Sleep(e.d)
      [] e.op = "OthersUseTpm" -> OthersUseTpm(e.n) \/ (tpm = e.n /\ Same(e.op))
      [] e.op = "TpmBreaks" -> TpmBreaks(e.up) \/ (tpmUp = e.up /\ Same(e.op))
      [] e.op = "BootStateChanges" -> BootStateChanges

\* The engine keeps times that no longer matter. The model does not.
Until(age, limit) == IF age >= limit THEN None ELSE age

\* `m` is the model's person and `r` the engine's.
Agrees(m, r) ==
    /\ m.locked = r.locked /\ m.pin = r.pin /\ m.face = r.face /\ m.turn = r.turn /\ m.linked = r.linked /\ m.fits = r.fits
    /\ m.session = (IF r.session > Reauth THEN Reauth ELSE r.session)
    /\ m.typedAt = Until(r.typedAt, Reauth + 1)
    /\ m.pending = r.pending /\ m.failures = r.failures
    /\ m.typing = Until(r.typing, Quiet) /\ m.prepared = Until(r.prepared, Prepared)
    /\ m.typedFor = Until(r.typedFor, Fetch) /\ m.ticket = Until(r.ticket, Lifetime)
    /\ m.looking = r.looking /\ m.stopped = r.stopped
    /\ m.enrolling = r.enrolling /\ m.voided = r.voided

TraceInit == Init /\ at = 1

TraceNext ==
    \/ /\ at <= Len(Steps)
       /\ at' = at + 1
       /\ LET e == Steps[at] IN
          /\ Step(e)
          /\ last'.ans = e.ans
          /\ \A u \in Users: Agrees(s'[u], e.s[u]) /\ Wrong(u)' = e.s[u].wrong /\ Used(u)' = e.s[u].used
          /\ tpm' = e.tpm /\ tpmUp' = e.tpmUp /\ front' = e.front
          /\ upFor' = (IF e.upFor > Quiet THEN Quiet ELSE e.upFor)
    \/ at > Len(Steps) /\ UNCHANGED <<vars, at>>

TraceSpec == TraceInit /\ [][TraceNext]_<<vars, at>>
=============================================================================
