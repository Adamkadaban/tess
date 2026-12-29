------------------------------- MODULE Trace -------------------------------
(* Compares what the real engine did, step by step, with Tess.tla. The file comes from random_steps in
   crates/tessd/src/engine/conformance.rs. Each line has a step, the answer, and the engine's state after it.
   TLC finds a deadlock at the first line that the model would not allow. *)
EXTENDS Tess, Json, IOUtils

VARIABLES at, jobs, nextJob

Steps == ndJsonDeserialize(IOEnv.TESS_TRACE_FILE)
Tries == Steps[1].maxTries

\* What the line says, in the model.
Step(e) ==
    LET u == e.user p == e.peer IN
    CASE e.op = "Status" -> Status(p, u)
      [] e.op = "Authenticate" /\ e.took > 0 -> SlowAuthenticate(p, u, e.proof, e.service, e.took)
      [] e.op = "Authenticate" /\ e.took = 0 -> Authenticate(p, u, e.proof, e.service, e.lock)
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
      [] e.op = "Face" -> Face(p, u, e.service = "gdm-tess-face")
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
    /\ m.locked = r.locked /\ m.pin = r.pin /\ m.face = r.face /\ m.turn = r.turn /\ m.linked = r.linked /\ m.fits = r.fits /\ m.mends = r.mends
    /\ m.session = (IF r.session > Reauth THEN Reauth ELSE r.session)
    /\ m.typedAt = Until(r.typedAt, Reauth + 1)
    /\ m.pending = r.pending /\ m.failures = r.failures
    /\ m.typing = Until(r.typing, Quiet) /\ m.prepared = Until(r.prepared, Prepared)
    /\ m.typedFor = Until(r.typedFor, Fetch) /\ m.ticket = Until(r.ticket, Lifetime)
    /\ m.looking = r.looking /\ m.stopped = r.stopped
    /\ m.enrolling = r.enrolling /\ m.voided = r.voided

\* A concrete camera worker has an identity, not just a count. Correlate it with its own
\* start; the result/retirement transition in Tess still determines the modeled answer.
Jobs(e) ==
    LET ending == e.op = "Finish"
        uses == ending \/ e.op = "Look"
        starts == last'.ans = "started"
        retire == About("TurnOff", "ok") \/ About("FaceRemove", "ok") \/ About("FinishEnroll", "ok")
                  \/ (About("FaceSettings", "ok") /\ (Was.turn # Is.turn \/ Was.color # Is.color))
        kept == IF ending THEN {j \in jobs: j.id # e.job} ELSE jobs
    IN /\ IF uses THEN [id |-> e.job, user |-> e.user, enroll |-> e.enrolls, old |-> e.old] \in jobs ELSE TRUE
       /\ IF starts THEN e.job = nextJob /\ e.enrolls = (e.op = "FaceEnroll") ELSE TRUE
       /\ nextJob' = IF starts THEN nextJob + 1 ELSE nextJob
       /\ jobs' = IF e.op = "Restart" THEN {}
                  ELSE IF starts THEN jobs \union {[id |-> e.job, user |-> e.user, enroll |-> e.enrolls, old |-> FALSE]}
                  ELSE {[j EXCEPT !.old = @ \/ (j.user = e.user /\ (retire \/ (~j.enroll /\ About("FaceCancel", "ok"))))]:
                          j \in kept}

traceVars == <<vars, at, jobs, nextJob>>
TraceInit == Init /\ at = 1 /\ jobs = {} /\ nextJob = 0

TraceNext ==
    \/ /\ at <= Len(Steps)
       /\ at' = at + 1
       /\ LET e == Steps[at] IN
          /\ Step(e)
          /\ last'.ans = e.ans
          /\ Jobs(e)
          /\ e.maxTries = MaxTries
          /\ IF e.op = "Authenticate" THEN e.polkit = (e.service = "polkit-1") ELSE TRUE
          /\ IF e.op = "Face" THEN e.listed = (e.service = "gdm-tess-face") ELSE TRUE
          /\ \A u \in Users: Agrees(s'[u], e.s[u]) /\ Wrong(u)' = e.s[u].wrong /\ Used(u)' = e.s[u].used
          /\ tpm' = e.tpm /\ tpmUp' = e.tpmUp /\ front' = e.front
          /\ upFor' = (IF e.upFor > Quiet THEN Quiet ELSE e.upFor)
    \/ at > Len(Steps) /\ UNCHANGED traceVars

TraceSpec == TraceInit /\ [][TraceNext]_traceVars
=============================================================================
