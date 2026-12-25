#!/usr/bin/env python3
"""Turns a trace of the test that drives the real Engine (crates/tessd/src/engine/conformance.rs with TESS_TRACE set)
into a log for tracecheck. Reads standard input, writes standard output. The engine's own state in there is left out."""

import json
import sys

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
running = []  # [id, user, enrolls, old]
pins = tickets = number = 0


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


out(ev="start", tpm={"fails": 0, "max": 3}, services=["gdm-tess-face"],
    users={u: {"uid": UIDS[u], "password": PASSWORDS["pw1"]} for u in ("ann", "bob")})
out(ev="face_ready")
for text in sys.stdin:
    s = json.loads(text)
    op, user, ans = s["op"], s["user"], s["ans"]
    if op in OPS:
        number += 1
        r = {"ev": "request", "id": number, "peer": UIDS[s["peer"]], "op": OPS[op], "user": user}
        if op == "Authenticate":
            r |= {"token": shown(s["proof"], user), "service": "polkit-1" if s["polkit"] else "gdm-password"}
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
            r |= {"service": "gdm-tess-face" if s["listed"] else "sudo"}
        out(**r)
        if s["lock"] != "no":
            status[user] = "locked"
            account(user)
        a = reply(ans)
        if ans == "ticket":
            tickets += 1
            ticket[user] = a["ticket"] = f"ticket {tickets}"
        out(ev="answer", id=number, **a)
        if ans == "started":
            running.append([number, user, op == "FaceEnroll", False])
        if ans == "ok" and op == "SetPin":
            pin[user] = new
        if ans == "ok" and op == "TurnOff":
            pin[user] = None
        if ans == "ok" and op in ("TurnOff", "FaceCancel"):
            for a in running:
                a[3] |= a[1] == user and a[2] == (op == "TurnOff")
    elif op == "Finish":
        a = next(a for a in running if a[1:] == [user, s["enrolls"], s["old"]])
        running.remove(a)
        out(ev="answer", id=a[0], **reply(ans))
    elif op == "RootChangesPassword":
        password[user] = s["pw"]
        account(user)
    elif op == "RootLocks":
        status[user] = "locked" if s["on"] else "usable"
        account(user)
    elif op == "SitsDown":
        out(ev="seat", user=None if s["front"] == "nobody" else s["front"])
    elif op == "Restart":
        running = []
        out(ev="restart")
        out(ev="face_ready")
    elif op in ("Tick", "Sleep"):
        out(ev="pass", ms=1000 * s["d"], asleep=op == "Sleep")
    elif op == "OthersUseTpm":
        out(ev="tpm", fails=s["n"], max=3)
    elif op not in ("Look", "TpmBreaks", "BootStateChanges"):
        sys.exit(f"unknown step {op}")
