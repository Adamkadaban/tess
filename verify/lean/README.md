# tessd in Lean

Proves P1 to P9 of `../PROPERTIES.md` for a model of `crates/tessd`, for any number of users, any time and any number of
steps. It needs [elan](https://github.com/leanprover/elan) and no other library.

```sh
./run.sh              # builds all, checks the axioms and the sample logs
./run.sh LOG...       # also checks logs of tessd, see TRACE.md
```

| File | What it is |
| --- | --- |
| `Tess/Spec.lean` | The properties. **Read this one.** |
| `Tess/Model.lean` | What tessd does, as a function `step`. Each case names its Rust function |
| `Tess/Proofs.lean` | The invariant and the theorems |
| `Tess/Examples.lean` | Runs that show that the theorems are not empty, and runs that break the old code |
| `TraceCheck.lean` | `tracecheck`, which compares a log with `step` |
| `from_engine.py` | Turns traces of the test that drives the real engine into such logs |
| `fixes.patch` | Fixes for the problems below that nobody else had yet, against the base commit |

## What is proven

`Reach fixed s (e :: past)` says that the fixed code can have the history `past` and then the entry `e`. The theorems are
`p1` to `p9` in `Tess/Proofs.lean`, and `safe` is all of them. Two more are not in the contract:

- `honest`: tessd says that a PIN or password was right only if it was. The contract takes that for granted.
- `p4_memory`: what tessd remembers of a user changes only through root and that user. It is the only one that looks inside
  of tessd, because the ticket and the sign-in are nowhere else.

**They are about the fixed code** (`Code` with its defaults), not the code at the base commit (`Code.old`).

## What the code at the base commit breaks

Line numbers are of `engine.rs` at the base commit. Each run is in `Tess/Examples.lean`, and Lean checks that it breaks the
property. The runs are short, but nobody searched for the shortest.

| | Run | What happens | Lines | Switch |
| --- | --- | --- | --- | --- |
| P1 | `ticketAfterSleep` | Type, let the computer sleep for 8 hours, `Authorize`: a ticket. `Instant` stands still meanwhile | 386, 409 | `sleepCounts` |
| P1 | `slowCheck` | The 10 seconds start after the check. If that takes 5, they are 15 | 386 | `stampFirst` |
| P1 | `refusedSetPinPrepares` | `SetPin` with a wrong password leaves the user prepared, so a ticket needs no `Prepare` | 733 to 736 | `onlyAppPrepares` |
| P3 | `enrollOutlivesTurnOff` | Enroll, `TurnOff`, new PIN, the enrollment ends: its face is saved | 331, 427 | `turnOffStopsEnroll` |
| P5 | `lockDuringPin` | The account is locked while the TPM checks the PIN: signed in | 612 | `accountAgain` |
| P5 | `lockDuringSetPin` | The account is locked while the TPM seals: the PIN is saved | 730, 763 | `accountAgain` |
| P6 | `ticketStartsAgain` | `SetPin` with a ticket starts the 72 hours again | 776 | `keepTypedTime` |
| P6 | `lateLook` | A look starts before the 72 hours end, and signs in after them, also after days of sleep | 331 | `ageAgain` |
| P7 | `restartForgetsTyping` | Typing, restart of tessd, PIN, face: it starts within 4 seconds | 859 | `quietStart` |
| P8 | `ticketForgetsFailures` | `SetPin` with a ticket forgets the failures: a sixth attempt fails | 777 | `keepFailures` |
| P8 | `lateFailure` | A look that ran while someone typed does not count when it fails: a sixth attempt fails | 320, 341 | `countLate` |
| P9 | `newPinOnLastTry` | `set_pin` tries the new PIN without reading the counter. It is right, so it costs no try | 756 | `carefulTry` |

`fixes.patch` has all of these but the fixes for `turnOffStopsEnroll`, `accountAgain`, `keepTypedTime` and `keepFailures`,
which belong to the TLA+ work.

## How the words were read

A person should check these.

- **Typed (P1, P6)** counts from when tessd starts on the request that holds the right secret. It cannot know when the keys
  were pressed, or how long the request waited for the lock.
- **The app asked (P1)** means `Prepare` for that user since the last restart. Any program of the user can send that.
- **P3** also wants no restart and no `TurnOff` between the proof and the change, for something typed too.
- **P4** is about files, answers and memory. It does not cover the TPM's counter, which everyone shares: with wrong PINs of
  their own, one user can pause the PIN of another. The password still works.
- **P5** is about new PINs and faces. A program of a locked user can still remove them.
- **P9** holds when tessd reads the counter. Someone else may use a try before the PIN gets there, and then a wrong PIN takes
  the last one. tessd alone cannot rule that out. Better words: "sends a PIN only if at least two tries were left when it
  looked just before".

## What is assumed

- **TPM**: gives out the key only for the PIN it was sealed with, a wrong PIN costs one try, and a right one none. Anyone else
  may change the counter at any time.
- **PAM and root**: a request from root with the service `polkit-1` holds what was typed in the authentication window. Root is
  trusted.
- **Clocks**: `CLOCK_BOOTTIME` never goes back, and `CLOCK_MONOTONIC` never goes faster than it.
- **`/etc/shadow`, Argon2, ChaCha20**: a password check says yes only to the password, and only the right key opens something.
- **Camera**: nothing. The model lets any look match.
- **Tickets and keys**: they need not be random for these theorems. Whoever guesses a ticket has it.
- **Settings**: `reauth_after_secs` is 72 hours. More breaks P6, and tessd does not refuse it.

## Where the model is simpler than the code

- One user is one number. In the code the file belongs to a name and a number, but what tessd remembers belongs to the
  number alone. **Nothing is proven for an account that is deleted, with its number given to a new one, while tessd runs.**
- `authenticate` checks the account and the password at one moment, then waits once, for the TPM and Argon2 together.
- The files change only through tessd. A file that cannot be read, or is from another version, is left out.
- `Status` changes nothing, so only that it is answered is modeled. So are `Progress`, messages, and `face_in_color`.
- The threads, the socket, the limit of open requests and a caller who gives up are left out. They only make fewer things
  happen, or lose an answer.
- `frontOnly` is there to match the fixed code. P16 is **not** proven: when the camera stops is not in the model.

The proofs are about the model. That the model is right is not proven, only tested: on 2026-12-24, `tracecheck` allowed
three random runs of the real engine with fixes that were not final yet, 90,000 steps in all (`traces/engine.jsonl` is the
start of one). There, checks take no time, so those runs say nothing about `stampFirst`. No log of the code at the base
commit and none of a running daemon was checked.
