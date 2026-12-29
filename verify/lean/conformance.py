#!/usr/bin/env python3
"""Check each allowed history, then require refusal at the exact altered answer."""
import json
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
CHECK = HERE / ".lake/build/bin/tracecheck"
LOG = HERE / ".lake/conformance.jsonl"


def check(events, allowed):
    LOG.write_text("".join(json.dumps(e) + "\n" for e in events))
    result = subprocess.run([CHECK, LOG], capture_output=True, text=True)
    marker = "allowed," if allowed else f":{len(events)}: the model does not allow this"
    if result.returncode != (0 if allowed else 1) or marker not in result.stdout:
        raise SystemExit(f"unexpected result for {events[-1]}\n{result.stdout}{result.stderr}")


def start(maximum=8, **fields):
    return [{"ev": "start", "users": {u: {"uid": i, "pin": "4829", "face": True, "password": "word"}
             for u, i in [("ann", 1000), ("bob", 1001)]}, "seat": "ann",
             "tpm": {"max": maximum, "interval_ms": 1000}, **fields},
            {"ev": "face_ready"}, {"ev": "pass", "ms": 4000}]


def request(i, op, user="ann", **fields):
    return {"ev": "request", "id": i, "peer": 0, "op": op, "user": user, **fields}


def answer(i, result, **fields):
    return {"ev": "answer", "id": i, "result": result, **fields}


def denied(i, reason, **fields):
    return answer(i, "denied", reason=reason, **fields)


def auth(i, user="ann", token="4829", service="sudo"):
    return request(i, "authenticate", user, token=token, service=service)


def signed(i, method="pin", **fields):
    return answer(i, "authenticated", method=method, **fields)


def pair(prefix, good, bad):
    check(prefix + [good], True)
    check(prefix + [bad], False)


pair(start(0) + [auth(1)], denied(1, "pin_throttled"), signed(1))
pair(start(2) + [auth(1)], signed(1), denied(1, "pin_throttled"))
base = start()
for i in range(4):
    base += [auth(i, token="1928"), denied(i, "wrong_credential")]
pair(base + [auth(4)], denied(4, "pin_throttled"), signed(4))
pair(base + [auth(4, "bob")], signed(4), denied(4, "pin_throttled"))
pair(base + [{"ev": "pass", "ms": 999}, auth(4)], denied(4, "pin_throttled"), signed(4))
pair(base + [{"ev": "pass", "ms": 1000}, auth(4)], signed(4), denied(4, "pin_throttled"))
pair(base + [{"ev": "pass", "ms": 10000, "asleep": True}, auth(4)], denied(4, "pin_throttled"), signed(4))
pair(base + [{"ev": "tpm", "max": 8, "fails": 1}, auth(4)], signed(4), denied(4, "pin_throttled"))
pair(base + [{"ev": "restart"}, auth(4)], signed(4), denied(4, "pin_throttled"))
pair(base + [auth(4, token="word"), signed(4, "password"), auth(5)], denied(5, "pin_throttled"), signed(5))
pair(base + [{"ev": "account", "user": "bob", "status": "missing", "password": "word"}, auth(4)],
     signed(4), denied(4, "pin_throttled"))
fifo = start()
for i, user in enumerate(["bob", "ann", "ann", "ann", "ann"]):
    fifo += [auth(i, user, token="1928"), denied(i, "wrong_credential")]
# The first forgotten failure belongs to Bob. Only the second gives Ann another try.
pair(fifo + [{"ev": "pass", "ms": 1000}, auth(5)], denied(5, "pin_throttled"), signed(5))
pair(fifo + [{"ev": "pass", "ms": 2000}, auth(5)], signed(5), denied(5, "pin_throttled"))

for svc in ("gdm-password", "greetd", "lightdm", "login", "lxdm", "sddm"):
    pair(start() + [auth(1, "bob", service=svc)], denied(1, "wrong_credential"), signed(1))
    pair(start() + [auth(1, service=svc)], signed(1), denied(1, "wrong_credential"))
    check(start() + [auth(1, "bob", "word", svc), signed(1, "password")], True)


def camera(i, **fields):
    return request(i, "face", service=fields.get("service", "gdm-tess-face"))


def ready(**fields):
    return start(**fields) + [auth(1), signed(1)]


pair(ready() + [camera(2)], answer(2, "started"), denied(2, "face_not_established"))
pair(ready(reauth_after_secs=0) + [camera(2)], denied(2, "face_not_established"), answer(2, "started"))
pair(ready(reauth_after_secs=259201) + [camera(2)], denied(2, "face_unavailable"), answer(2, "started"))
pair(ready(services=["sudo"]) + [camera(2, service="sudo")], denied(2, "face_unavailable"), answer(2, "started"))
pair(ready(mock_camera=True, services=["custom"]) + [camera(2, service="custom")], answer(2, "started"),
     denied(2, "not_permitted"))
pair(ready() + [camera(2, service="sudo")], denied(2, "not_permitted"), answer(2, "started"))
open_job = ready() + [camera(2), answer(2, "started")]
for op, fields in (("face_remove", {}), ("turn_off", {}), ("face_settings", {"always_turn": True}),
                   ("face_settings", {"color_only": True})):
    pair(open_job + [request(3, op, **fields), answer(3, "ok")], denied(2, "face_not_seen", seen="match"),
         signed(2, "face", seen="match"))
pair(open_job + [request(3, "face_settings", always_turn=False), answer(3, "ok")],
     signed(2, "face", seen="match"), denied(2, "face_not_seen", seen="match"))
pair(open_job + [{"ev": "seat", "user": "bob"}], denied(2, "not_permitted", seen="match"),
     signed(2, "face", seen="match"))
pair(ready() + [request(2, "face_enroll", proof={"typed": "word"}), answer(2, "started"),
                {"ev": "seat", "user": "bob"}], denied(2, "not_permitted", seen="enrolled"),
     answer(2, "ok", seen="enrolled"))
pair(open_job + [request(3, "face_enroll", proof={"typed": "word"}), answer(3, "started"),
                 answer(3, "ok", seen="enrolled")], denied(2, "face_not_seen", seen="match"), signed(2, "face"))
pair(ready() + [request(2, "face_enroll", proof={"typed": "word"}), answer(2, "started"),
                request(3, "face_remove"), answer(3, "ok")], denied(2, "face_not_seen", seen="enrolled"),
     answer(2, "ok", seen="enrolled"))
for change in ({"color_only": False}, {"skip_color": True}):
    history = ready() + [request(2, "face_settings", color_only=True), answer(2, "ok")]
    pair(history + [request(3, "face_settings", **change)], denied(3, "not_authorized"), answer(3, "ok"))
    check(history + [request(3, "face_settings", proof={"typed": "word"}, **change), answer(3, "ok")], True)

# A late comparison consumes its reserved try even though the caller only sees a refusal.
base = ready()
for i in range(2, 7):
    base += [camera(i), answer(i, "started")]
base += [{"ev": "seat", "user": "bob"}]
base += [denied(i, "not_permitted", seen="match") for i in range(2, 7)]
pair(base + [{"ev": "seat", "user": "ann"}, camera(7)], denied(7, "face_not_established"), answer(7, "started"))
base = ready()
for i in range(2, 7):
    base += [camera(i), answer(i, "started"), denied(i, "face_unavailable", seen="compared error")]
pair(base + [camera(7)], denied(7, "face_not_established"), answer(7, "started"))
LOG.unlink()
print("conformance: positive and negative decisions agree")
