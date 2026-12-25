#!/usr/bin/env python3
"""Turns a trace of random_steps into a log for `tracecheck` of verify/lean, with its from_engine.py.
from_engine.py does not know checks that take time, a TPM that forgets, or one that allows more than 3 tries.

  ./for_lean.py verify/lean/from_engine.py <trace.ndjson >log.jsonl"""

import json
import subprocess
import sys

steps = [json.loads(line) for line in sys.stdin]
lines, took, requests, tpm = [], {}, 0, 0
for s in steps:
    lines.append(s)
    asks = s["op"] in ("Status", "Authenticate", "PasswordChanged", "Prepare", "Authorize", "SetPin", "TurnOff",
                       "FaceRemove", "FaceSettings", "FaceCancel", "FaceResume", "FaceEnroll", "Face")
    requests += asks
    if s["took"]:
        took[requests] = s["took"]
    if s["tpm"] < tpm and s["op"] != "OthersUseTpm":
        lines.append(s | {"op": "OthersUseTpm", "n": s["tpm"]})
    tpm = s["tpm"]
log = subprocess.run([sys.executable, sys.argv[1]], input="".join(json.dumps(s) + "\n" for s in lines), text=True,
                     stdout=subprocess.PIPE, check=True).stdout
for line in log.splitlines():
    e = json.loads(line)
    if e["ev"] == "start":
        e["tpm"]["max"] = steps[0]["maxTries"]
    if e["ev"] == "tpm":
        e["max"] = steps[0]["maxTries"]
    print(json.dumps(e))
    if e["ev"] == "request" and e["id"] in took:
        print(json.dumps({"ev": "pass", "ms": 1000 * took[e["id"]], "asleep": False}))
