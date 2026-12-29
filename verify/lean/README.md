# tessd in Lean

Proves P1 to P9 of `../PROPERTIES.md` for a model of `crates/tessd`, for any number of users, any time and any number of
steps. It needs [elan](https://github.com/leanprover/elan) and no other library.

```sh
./run.sh              # builds all, checks the axioms and the sample logs
./run.sh LOG...       # also checks logs of tessd, see TRACE.md
../tla/run.sh replay  # generate all three fake-engine traces and require both models to agree
```

| File | What it is |
| --- | --- |
| `Tess/Spec.lean` | The properties. **Read this one.** |
| `Tess/Model.lean` | What tessd does, as a function `step`. Each case names its Rust function |
| `Tess/Proofs.lean` | The invariant and the theorems |
| `Tess/Examples.lean` | Runs that show that the theorems are not empty, and runs that break the old code |
| `TraceCheck.lean` | `tracecheck`, which compares a log with `step` |
| `from_engine.py` | Turns traces of the test that drives the real engine into such logs |
| `conformance.py` | Paired examples. A wrong decision must be rejected at the changed line |
| `fixes.patch` | Fixes for the problems below that nobody else had yet, against the base commit |

## What is proven

`Reach fixed s (e :: past)` says that the fixed code can have the history `past` and then the entry `e`. The theorems are
`p1` to `p9` in `Tess/Proofs.lean`, and `safe` is all of them. Two more are not in the contract:

- `honest`: tessd says that a PIN or password was right only if it was. The contract takes that for granted.
- `p4_memory`: what tessd remembers of a user changes only through root and that user. It is the only one that looks inside
  of tessd, because the ticket and the sign-in are nowhere else.

These are proofs about the model (`Code` with its defaults), not the compiled daemon. The per-user PIN budget is
executable and checked by replay, not an unbounded Lean proof of P17. `edit_requires_proof` covers every partial
edit of the turn and color settings. `current_at_completion` checks the final seat, cancellation and revocation
cutoff on a successful face result or enrollment. `background_no_pin` rules out the PIN branch for session starts.
`replacement_keeps_prefs` checks the engine part of P21, not package upgrades.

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
- **Settings**: the default age limit is 72 hours. A shorter limit takes effect at start and completion. Invalid
  service or age settings disable face, not PIN or password. The model does not load the biometric models.

## Where the model is simpler than the code

- One model user is one number. The daemon also checks the account name. Reassignment of a number to a different
  name while the daemon runs is covered by separate Rust tests, not by this model.
- The initial world's `uids` enumerates the owners of initial disk files. The per-user budget counts distinct enrolled
  identities that still exist. The wrong-PIN list retains its newest entries, bounded by both awake-time decay and
  the TPM counter. Signing in does not reset it. Restarting the daemon does.
- `authenticate` checks the account and the password at one moment, then waits once, for the TPM and Argon2 together.
- The files change only through tessd. A file that cannot be read, or is from another version, is left out.
- `Status` changes nothing, so only that it is answered is modeled. So are `Progress`, messages, and `face_in_color`.
- The model begins at the engine. The transport's `FaceControl` request, its peer checks, socket lifetime and a caller
  who gives up are outside it. A transport refusal creates no engine transition.
- `frontOnly` is there to match the fixed code. P16 is **not** proven: when the camera stops is not in the model.
- Revocation guarantees are for acknowledged operations. A real write error can retire pending jobs before the caller
  receives an error. Disk crash recovery and storage contents after a failed write are not proved.

`traces/engine.jsonl` is the first 400 steps of seed 2. The previous sample is retained as a negative control: it
committed an enrollment after the user left the foreground. The release check generates fresh traces. It does not
contact a real camera, account database or TPM.
