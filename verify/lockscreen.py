#!/usr/bin/env python3
"""P12 and P18 for sequences of any length: a small model of the field, the chosen way and the timer, proven by induction.

  verify/lockscreen.py [STEPS.json...]

Each STEPS.json holds steps that the real ways.js took while tests/lockscreen-model explored it. Every one of them must
be a step of this model, which allows more than the real code does. P12 is in PROPERTIES.md. P18: after 3 wrong PINs in
a row, nothing is sent without Enter until the screen was unlocked."""

import json
import multiprocessing
import os
import sys

from z3 import (And, Bool, BoolVal, Function, If, Implies, Int, IntSort, IntVal, Not, Or, BoolSort, Real, RealVal,
                Solver, sat, unsat)

GRACE = 200
MAX_WRONG = 3
NONE, FACE, PIN, PASSWORD = range(4)
WAYS = {"none": NONE, "face": FACE, "pin": PIN, "password": PASSWORD}

# A text is a number. All that matters is whether it is all digits, and how long it is. 0 is the empty text.
digits = Function("digits", IntSort(), BoolSort())
length = Function("length", IntSort(), IntSort())
TEXTS = And(Not(digits(0)), length(0) == 0)

BOOLS = ["timer", "foreign", "pin_asked", "shown", "known", "reactive", "querying", "open", "own"]
# Since the screen was unlocked: `wrong` is what ways.js counts, `sent_pins` is how many PINs GNOME took. Without an unlock
# each of them was wrong, whether or not anyone heard of it.
INTS = ["text", "way", "snap", "pin_length", "wrong", "sent_pins"]
# When the text changed, PIN was chosen and the timer started, and the time now, in ms.
TIMES = ["changed", "pin_since", "started", "now"]


class State:
    def __init__(self, suffix):
        for name in BOOLS:
            setattr(self, name, Bool(name + suffix))
        for name in INTS:
            setattr(self, name, Int(name + suffix))
        for name in TIMES:
            setattr(self, name, Real(name + suffix))


def same(a, b, *names):
    return And([getattr(a, n) == getattr(b, n) for n in names])


OURS = ["foreign", "pin_asked", "shown", "known", "pin_length"]
SENT = ["wrong", "sent_pins"]
GNOMES = ["reactive", "querying", "open", "own"]


def sends_soon(s):
    """When the timer runs after the extension looked at the text."""
    return And(s.shown, s.known, Not(s.foreign), s.way == PIN, digits(s.text), length(s.text) == s.pin_length,
               s.wrong < MAX_WRONG)


def looked(b):
    return And(b.timer == sends_soon(b), Implies(b.timer, And(b.snap == b.text, b.started == b.now)))


def ghosts(a, b):
    """Time goes on. A text that changed and a way that was chosen begin anew."""
    return And(b.now >= a.now,
               b.changed == If(b.text == a.text, a.changed, b.now),
               Implies(And(b.way == PIN, a.way != PIN), b.pin_since == b.now),
               Or(b.pin_since == a.pin_since, b.pin_since == b.now))


def timer_kept(a, b):
    return And(b.timer == a.timer, same(a, b, "snap", "started", "pin_since"))


def chooses(a, b):
    """choose(): stops the timer. Face empties the field."""
    return And(Not(b.timer), b.text == If(b.way == FACE, 0, a.text), b.way != NONE, b.pin_since == b.now)


def maybe_chooses(a, b):
    return Or(chooses(a, b), And(b.way == a.way, b.text == a.text, timer_kept(a, b)))


def step(op, a, b, own, early, sent):
    """Whether the model can go from a to b."""
    ours, gnomes = same(a, b, *OURS), same(a, b, *GNOMES)
    if op == "env":  # GNOME, PAM and time.
        body = And(ours, b.text == a.text, b.way == a.way, timer_kept(a, b), b.own == a.own,
                   Or(b.open == a.open, And(Not(b.open), Not(And(b.reactive, b.querying)))),
                   Implies(b.querying, a.querying),
                   Implies(And(b.reactive, b.querying), And(a.reactive, a.querying)))
    elif op == "text":  # Any new text. Its first character may choose another way.
        body = And(ours, gnomes, looked(b),
                   Or(b.way == a.way, And(b.text != 0, b.way == PASSWORD),
                      And(b.text != 0, a.way == FACE, b.way == PIN)))
    elif op == "_apply":  # tessd answered.
        body = And(gnomes, same(a, b, "foreign", "pin_asked"),
                   If(b.text != 0, And(b.text == a.text, looked(b)), maybe_chooses(a, b)))
    elif op == "begin":
        body = And(gnomes, Not(b.foreign), Not(b.pin_asked), same(a, b, "known", "pin_length"),
                   If(b.text != 0, And(b.text == a.text, looked(b)), Not(b.timer)))
    elif op in ("choose", "faceOff", "_onKey", "faceDone"):
        body = And(ours, gnomes, maybe_chooses(a, b))
    elif op == "asks":
        body = BoolVal(False)  # Only as a part of `ask`.
    elif op == "ask":  # GNOME empties the field if something was asked before, unless there is an answer already.
        body = And(same(a, b, "shown", "known", "pin_length"), b.querying, b.own == own,
                   b.open == Not(early), b.reactive == If(early, a.reactive, True),
                   b.pin_asked == And(own, Not(early)), Implies(own, Not(b.foreign)),
                   Or(b.text == a.text, b.text == 0),
                   If(b.foreign, Not(b.timer), If(b.text != 0, looked(b), Not(b.timer))))
    elif op in ("sent", "failed", "succeeded"):
        # Part of what GNOME does when it sends the text, or hears that it was wrong or right.
        body = And(ours, gnomes, same(a, b, "text", "way"),
                   Or(Not(b.timer), And(op == "succeeded", timer_kept(a, b))))
    elif op == "fire":  # The timer. It does not run any more, whatever comes of it.
        may = And(a.shown, a.known, Not(a.foreign), a.way == PIN, a.pin_asked, a.querying, a.reactive,
                  a.snap == a.text, a.timer, a.now >= a.started + GRACE)
        body = And(ours, same(a, b, "own", "querying", "text", "way"), Not(b.timer), sent == may,
                   If(sent, And(Not(b.reactive), Not(b.open)), same(a, b, "reactive", "open")))
    elif op == "destroy":
        body = And(gnomes, same(a, b, "text", "pin_asked"), Not(b.timer), Not(b.shown))
    elif op == "other":  # A change of the field that is not shown.
        body = And(ours, gnomes, b.text == a.text, b.way == a.way, timer_kept(a, b))
    else:
        raise ValueError(op)
    return And(body, counts_pins(op, a, b, sent), ghosts(a, b))


def counts_pins(op, a, b, sent):
    """A PIN counts from the moment it is sent. A refusal, a new prompt or none at all changes nothing."""
    if op == "succeeded":
        return And(b.wrong == 0, b.sent_pins == 0)
    pin = {"sent": And(a.shown, Not(a.foreign), a.way == PIN), "fire": sent}.get(op)
    if pin is None:
        return same(a, b, *SENT)
    return And([getattr(b, name) == getattr(a, name) + If(pin, 1, 0) for name in SENT])


OPS = ["env", "text", "_apply", "begin", "choose", "faceOff", "faceDone", "_onKey", "ask", "sent", "failed",
       "succeeded", "fire", "destroy", "other"]


def start(s):
    return And(Not(s.timer), s.wrong == 0, s.sent_pins == 0, Not(s.pin_asked), Not(s.querying), s.changed <= s.now, s.pin_since <= s.now)


def invariant(s):
    return And(Implies(s.timer, And(sends_soon(s), s.snap == s.text, s.changed <= s.started,
                                    s.pin_since <= s.started, s.started <= s.now)),
               Implies(And(s.pin_asked, s.reactive, s.querying), s.open),
               Implies(And(s.pin_asked, s.querying), s.own),
               s.sent_pins <= s.wrong, s.changed <= s.now, s.pin_since <= s.now)


def p12(s):
    """What must be true when the timer sends the text."""
    return And(digits(s.text), length(s.text) == s.pin_length, s.now - s.changed >= GRACE,
               s.way == PIN, s.now - s.pin_since >= GRACE, s.open, s.own)


def p18(s):
    return s.sent_pins < MAX_WRONG


def prove():
    a, b = State("0"), State("1")
    own, early, sent = Bool("own"), Bool("early"), Bool("sent")

    def holds(name, *facts):
        solver = Solver()
        solver.add(TEXTS, *facts)
        result = solver.check()
        if result != unsat:
            sys.exit(f"NOT PROVEN: {name}\n{solver.model() if result == sat else result}")

    holds("start", start(a), Not(invariant(a)))
    for op in OPS:
        holds(f"{op} keeps the invariant", invariant(a), step(op, a, b, own, early, sent), Not(invariant(b)))
    holds("P12", invariant(a), step("fire", a, b, own, early, sent), sent, Not(p12(a)))
    holds("P18", invariant(a), step("fire", a, b, own, early, sent), sent, Not(p18(a)))

    # The proof says something only if the timer can send at all, and if it needs what the code checks.
    solver = Solver()
    solver.add(TEXTS, start(a))
    states = [a]
    for op in ("_apply", "ask", "text", "env", "fire"):
        states.append(State(f"_{len(states)}"))
        solver.add(step(op, states[-2], states[-1], own, early, sent))
    solver.add(sent)
    if solver.check() != sat:
        sys.exit("the timer never sends anything in the model")
    solver = Solver()
    solver.add(TEXTS, invariant(a), sends_soon(a), a.timer, a.now >= a.started + GRACE, a.reactive, Not(p12(a)))
    if solver.check() != sat:
        sys.exit("P12 would hold without looking at the question")
    print(f"P12 and P18 are proven for sequences of any length ({len(OPS)} kinds of steps)")


def plain(step):
    """The same step with texts that differ only where the model can see it: digits or not, how long, and which are equal."""
    op, args, before, after = step
    names = {"": ""}

    def name(text):
        if text not in names:
            digit = text.isascii() and text.isdigit()
            names[text] = ("1" if digit else "a") * len(text) + "'" * len(names)
        return names[text]

    before, after = ({**s, "text": name(s["text"]), "snap": name(s["snap"])} for s in (before, after))
    return json.dumps([op, {k: v for k, v in args.items() if k != "snap"}, before, after])


def agree(files):
    """Every step of the real code is one of the model, and keeps the invariant."""
    real = {json.dumps(s) for file in files for s in json.load(open(file))}
    steps = sorted({plain(json.loads(s)) for s in real})
    workers = os.cpu_count() or 1
    # Each step is checked on its own, so it does not matter which process does it.
    parts = [steps[i::workers] for i in range(workers)]
    with multiprocessing.get_context("spawn").Pool(workers) as pool:
        results = pool.map(outside, parts, chunksize=1)
    counts = {}
    for step in steps:
        op = json.loads(step)[0]
        counts[op] = counts.get(op, 0) + 1
    checked = sum(n for n, _ in results)
    bad = [note for _, notes in results for note in notes]
    for note in bad[:5]:
        print(note)
    if bad:
        sys.exit(f"{len(bad)} of {len(steps)} different steps of the real code are not in the model")
    if checked != len(steps):
        sys.exit(f"only {checked} of {len(steps)} steps were checked")
    if not {"fire", "ask", "text", "choose"} <= counts.keys():
        sys.exit("the exploration did not reach every kind of step")
    print(f"the real code agrees with the model in all {len(real)} different steps, {len(steps)} kinds: {counts}")


def outside(steps):
    """How many of these steps were checked, and those that are not in the model."""
    texts = {"": 0}
    a, b = State("0"), State("1")
    own, early, sent = Bool("own"), Bool("early"), Bool("sent")
    solver = Solver()
    solver.add(TEXTS)
    checked, bad = 0, []

    def is_state(s, seen):
        text, snap = (texts.setdefault(seen[k], len(texts)) for k in ("text", "snap"))
        facts = [s.text == text, s.way == WAYS[seen["way"]], s.known == (seen["length"] is not None),
                 s.pin_length == (seen["length"] or 0),
                 # 3 stands for more as well.
                 s.wrong == seen["wrong"] if seen["wrong"] < MAX_WRONG else s.wrong >= MAX_WRONG]
        if seen["timer"]:
            facts.append(s.snap == snap)
        for ours, theirs in (("timer",) * 2, ("foreign",) * 2, ("pin_asked", "pinAsked"), ("shown",) * 2,
                             ("reactive",) * 2, ("querying",) * 2, ("open",) * 2, ("own",) * 2):
            facts.append(getattr(s, ours) == seen[theirs])
        for t in (seen["text"], seen["snap"]):
            word = t.rstrip("'")
            facts += [digits(texts[t]) == word.isdigit(), length(texts[t]) == len(word)]
        return facts

    for op, args, before, after in map(json.loads, steps):
        checked += 1
        # The timer has just called, so its time is over.
        time = [a.now >= a.started + GRACE] if op == "fire" else []
        solver.push()
        solver.add(invariant(a), step(op, a, b, own, early, sent), *is_state(a, before), *is_state(b, after), *time)
        solver.add(own == args.get("own", False), early == args.get("early", False))
        if op == "fire":
            solver.add(sent == args["sent"])
        if solver.check() != sat:
            bad.append(f"NOT IN THE MODEL: {op} {args}\n  before {before}\n  after  {after}")
        solver.pop()
    return checked, bad


if __name__ == "__main__":
    prove()
    if len(sys.argv) > 1:
        agree(sys.argv[1:])
