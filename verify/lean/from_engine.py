#!/usr/bin/env python3
"""Turns a trace of the test that drives the real Engine (crates/tessd/src/engine/conformance.rs with TESS_TRACE set)
into a log for tracecheck. Observations constrain the model; they never update its daemon state."""

import argparse
import json
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--expect-maximum", type=int)
args = parser.parse_args()

UIDS = {"root": 0, "ann": 1000, "bob": 1001}
PASSWORDS = {"pw1": "Correct-Horse-9", "pw2": "Battery-Staple-7"}
OPS = {
    "Status": "status", "Authenticate": "authenticate", "PasswordChanged": "password_changed", "Prepare": "prepare",
    "Authorize": "authorize", "SetPin": "set_pin", "TurnOff": "turn_off", "FaceRemove": "face_remove",
    "FaceSettings": "face_settings", "FaceCancel": "face_cancel", "FaceResume": "face_resume",
    "FaceEnroll": "face_enroll", "Face": "face",
}


def out(**fields):
    print(json.dumps(fields))


password = {"ann": "pw1", "bob": "pw1"}
status = {"ann": "usable", "bob": "usable"}
pin = {"ann": None, "bob": None}
ticket = {"ann": "", "bob": ""}
jobs = {}
next_job = 0
pins = tickets = number = 0
maximum = None
awake = counted_at = counter = 0
INTERVAL = 1000  # seconds in the Rust fake


def account(user):
    out(ev="account", user=user, status=status[user], password=PASSWORDS[password[user]])


def shown(what, user):
    if what in PASSWORDS:
        return PASSWORDS[what]
    return {"pin": pin[user], "digits": "90210", "text": "not it", "latest": ticket[user], "older": "made up"}[what]


def proof(what, user):
    return {"ticket" if what in ("latest", "older") else "typed": shown(what, user)}


def reply(ans):
    if ans in ("pin", "password", "face"):
        return {"result": "authenticated", "method": ans}
    if ans in ("ok", "error", "status", "started", "ticket"):
        return {"result": ans}
    return {"result": "denied", "reason": ans}


def pass_time(d, asleep):
    global awake, counted_at, counter
    out(ev="pass", ms=1000 * d, asleep=asleep)
    if not asleep:
        awake += d
        healed = min(counter, (awake - counted_at) // INTERVAL)
        if healed:
            counted_at += healed * INTERVAL
            counter -= healed
            out(ev="tpm", fails=counter, max=maximum)


for text in sys.stdin:
    s = json.loads(text)
    op, user, ans = s["op"], s["user"], s["ans"]
    if maximum is None:
        maximum = s["maxTries"]
        if args.expect_maximum is not None and maximum != args.expect_maximum:
            sys.exit(f"expected maximum {args.expect_maximum}, not {maximum}")
        out(ev="start", tpm={"fails": 0, "max": maximum, "interval_ms": INTERVAL * 1000},
            services=["gdm-tess-face"], users={u: {"uid": UIDS[u], "password": PASSWORDS["pw1"]} for u in pin})
        out(ev="face_ready")
    if s["maxTries"] != maximum:
        sys.exit("TPM limit changed without an environment event")
    if op in OPS:
        number += 1
        r = {"ev": "request", "id": number, "peer": UIDS[s["peer"]], "op": OPS[op], "user": user}
        if op == "Authenticate":
            if s["polkit"] != (s["service"] == "polkit-1"):
                sys.exit("inconsistent authentication service")
            r |= {"token": shown(s["proof"], user), "service": s["service"]}
        elif op == "PasswordChanged":
            r |= {"old": PASSWORDS[s["before"]], "new": PASSWORDS[s["now"]]}
        elif op == "SetPin":
            pins += s["good"]
            new = f"99{1000 + pins % 8000:04}" if s["good"] else "1234"
            r |= {"proof": proof(s["proof"], user), "pin": new}
        elif op == "FaceSettings":
            r |= {"always_turn": s["turn"], "proof": None if s["proof"] == "none" else proof(s["proof"], user)}
        elif op == "FaceEnroll":
            r |= {"proof": proof(s["proof"], user)}
        elif op == "Face":
            if s["listed"] != (s["service"] == "gdm-tess-face"):
                sys.exit("inconsistent face service")
            r |= {"service": s["service"]}
        out(**r)
        if s["took"]:
            pass_time(s["took"], False)
        if s["lock"] != "no":
            status[user] = "locked"
            account(user)
        a = reply(ans)
        if ans == "ticket":
            tickets += 1
            ticket[user] = a["ticket"] = f"ticket {tickets}"
        out(ev="answer", id=number, **a)
        if ans == "started":
            if s["job"] != next_job or s["enrolls"] != (op == "FaceEnroll"):
                sys.exit("invalid job start")
            jobs[next_job] = number
            next_job += 1
        if ans == "ok" and op == "SetPin":
            pin[user] = new
        if ans == "ok" and op == "TurnOff":
            pin[user] = None
    elif op in ("Look", "Finish"):
        rid = jobs[s["job"]]
        out(ev="job", id=rid, user=user, enrolls=s["enrolls"], old=s["old"], look=ans if op == "Look" else "")
        if op == "Finish":
            del jobs[s["job"]]
            seen = s["result"]
            if s["enrolls"]:
                seen = "enrolled" if seen == "match" else "not seen"
            out(ev="answer", id=rid, seen=seen, **reply(ans))
    elif op == "RootChangesPassword":
        password[user] = s["pw"]
        account(user)
    elif op == "RootLocks":
        status[user] = "locked" if s["on"] else "usable"
        account(user)
    elif op == "SitsDown":
        out(ev="seat", user=None if s["front"] == "nobody" else s["front"])
    elif op == "Restart":
        jobs.clear()
        out(ev="restart")
        out(ev="face_ready")
    elif op in ("Tick", "Sleep"):
        pass_time(s["d"], op == "Sleep")
    elif op == "OthersUseTpm":
        out(ev="tpm", fails=s["n"], max=maximum)
    elif op not in ("TpmBreaks", "BootStateChanges"):
        sys.exit(f"unknown step {op}")
    fields = ("pin", "face", "turn", "wrong", "failures", "looking", "stopped", "enrolling", "voided")
    out(ev="observe", tpm=s["tpm"], users={u: {k: s["s"][u][k] for k in fields} for u in pin})
    if s["tpm"] > counter:
        counted_at = awake
    counter = s["tpm"]
if maximum is None:
    sys.exit("empty Rust trace")
