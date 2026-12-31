# tessd in TLA+

A model of what `tessd` decides, checked against P1 to P9, P16 and P17 of `../PROPERTIES.md`, and a test that compares it
with the real engine step by step.

```sh
./run.sh                        # everything, about an hour and a half
./run.sh model claims           # only some parts: model claims mistakes proof code
./run.sh replay                 # only fresh fake Rust traces: 3 seeds, both models, negative controls
./run.sh replay-traces /absolute/path/to/seeds  # recheck previously generated complete traces
ONLY="last try" ./run.sh code   # one mistake of mutants.txt
```

It needs Java 21, Rust, and in `~/tla` (or `$TLA`): `tla2tools.jar` and `CommunityModules-deps.jar` from TLA+, which
`./tools.sh ~/tla` puts there, and [Apalache](https://apalache-mc.org) 0.63 as `apalache-*/`. It fails on any problem.
Logs are in `out/`.

| File | What it is |
| --- | --- |
| `Tess.tla` | The model. One action per section under the engine lock, then the properties at the end |
| `Tess.cfg`, `Pair.cfg`, `Cover.cfg` | For TLC: one user, two users, and whether every action can happen |
| `Tries.tla` | Only the steps that matter for P17, and what P17 does not say |
| `Proof.tla` | An inductive invariant, for Apalache |
| `Claims.tla` | Things that must be possible. TLC has to refute that they never happen |
| `mutants.txt`, `mutants/` | One mistake per line, for the model (`Bugs`) and for the code (a patch) |
| `Trace.tla` | Compares a log of the real engine with the model |
| `for_lean.py` | Turns such a log into one for `tracecheck` of `verify/lean` |

The link to the code is `crates/tessd/src/engine/conformance.rs`. It drives the real `Engine`, with a made-up TPM, accounts,
seat and clocks behind the trait in `system.rs`. After each random step it checks the properties by itself. `run.sh code`
requires both TLC and Lean to accept all three 40,000-step traces. It rejects missing or truncated seeds. Each checker
must also refuse a changed observation. `replay` runs the same gate without the other daemon tests and code mutants.
Put `lake` for the pinned Lean version on `PATH` for these commands. `WORKERS=1` limits TLC to one worker.
The historical Rust controls must match the current source context exactly. The runner does not drop context lines
to make a patch fit a different request.

## What was checked

- **Proof.** The induction checks P1 to P9, P16, PIN decisions for P19, retirement at completion (P20), and the
  preservation of preferences when replacing a PIN (part of P21), with the real limits (10 s, 120 s, 300 s, 4 s,
  72 h, 5 attempts), any jumps in time, any number of attempts at once and any number of TPM tries, for two users.
- **All states.** TLC goes through every state for one user with short times, two users for 7 steps, and P17 with 5, 6 and 7
  tries. P17 has no proof for more tries than that.
- **Code.** 120,000 random steps of the real engine. That is a test, not a proof.
- **Mistakes.** Each breaks its property in the model, and in the code during random steps.

## What the code at the base commit broke

`old` in `mutants.txt`. Times in the runs are examples.

| | Short run | What went wrong |
| --- | --- | --- |
| P1 | `SetPin` with a wrong password, type in the window, `Authorize` | The refused `SetPin` counted as the app asking |
| P1 | `Prepare`, type in the window, sleep an hour, `Authorize` | The 10 seconds stood still during sleep |
| P1 | `Prepare`, type, the check takes 6 s, 5 s later `Authorize` | The 10 seconds began after the check |
| P3 | Set a PIN, enroll, `TurnOff`, set a PIN, the enrollment ends | The face was saved for the new PIN |
| P5 | Type, and root locks the account during the check | The attempt went through, also in `SetPin` |
| P6 | Set PIN and face, start face just before the 72 h end, it matches after them | Nobody looked at the time again |
| P6 | Get a ticket, wait, `SetPin` with it, face 72 h after the typing | The ticket started the 72 h again |
| P7 | Typing is reported, `tessd` restarts, sign in, face within 4 s | The restart forgot the typing |
| P8 | Start face, sign in, that attempt fails, 5 more fail | The first did not count |
| P8 | Get a ticket, an attempt fails, `SetPin` with it, 5 more fail | The ticket forgave the first |
| P9 | One try is left, `SetPin` with the password | It tried the new PIN, which is right and costs nothing |
| P16 | Face for a user who is not in front, or who leaves while it runs, or whom root enrolls | Only enrolling by the user was checked |
| P17 | Two users have a PIN, one types wrong ones | One user could use up the tries of all |

## How the words were read

A person should check these.

- **Typed** counts from when `tessd` starts on the request. How long it waited for the lock before that is unknown.
- **P2** is checked with the 5 minutes of P3 too, which is stricter than its words.
- **P3** looks at the proof when an enrollment begins. It may end more than 5 minutes after the ticket was given out.
- **P5** is not about `TurnOff`, `FaceRemove` and making face stricter. They need no proof, and a locked account can still do
  them. If "changes" means those too, P5 is **not** true (`P5Literal`: set a PIN, lock, `TurnOff`).
- **P8** counts typing in any request that needs it as a sign-in.
- **P9** is about tries. Sealing a new PIN also sends it to the TPM, but is not one.
- **P16** has no exception for root. Root used to be able to enroll someone who is not at the screen.
- **P17** is not true in these cases (`run.sh claims`, `P17Literal`):
  - `tessd` restarts. It forgets whose tries they were, the TPM does not. Half the tries, a restart, and one more.
  - The wrong PINs came before a second user had a PIN.
  - Another program also fails with the TPM. The TPM then forgets later than `tessd` thinks.

  The tries that are left include the last one, which `tessd` never uses. So of 5 tries the others can still use 2, and of 32
  they can use 15. "5 or more" could be "4 or more". With 3, one user can take both usable ones.

## What is assumed

- **TPM**: gives out the key only for the right PIN, a wrong one costs a try and a right one none, and it forgets one failure
  per interval, counted from the last. `max_auth_fail` zero permits no try.
- **Reading the counter and trying the PIN is one step.** Another program could fail in between and leave only one try. The TPM
  has no way to do both at once.
- **The account is checked again right before the answer or saving.** Root can lock it in the moment after that.
- **PAM and root** are honest: `polkit-1` means the desktop's window.
- **Files** change only through `tessd`, and saving works. A model user is a stable identity. Account renaming and
  reassignment are checked separately in Rust.
- **Settings**: this TLA configuration uses the shipped age limit. Configuration loading and refusal of longer
  lifetimes are checked separately. Induction includes edits to turn, required color and skipped color. Face service
  names in fake traces are checked against the fake policy, which lists only `gdm-tess-face`.
- **The camera** stops when `halt` says so, which is asked between pictures. `main.rs`, with its threads and socket, is not
  driven by the test, and neither are the PAM module and the lock screen. A request that they lose never arrives in the model.
- `FaceControl` belongs to the transport. The model and the Rust engine trace start after transport admission; neither
  proves that a control socket belongs to the right prompt.
- `Status` changes nothing, and only that it is answered is compared.
- In tests, Argon2 uses less memory, so that they are fast.
