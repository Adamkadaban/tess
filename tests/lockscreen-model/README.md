# The lock screen extension, event by event

`ways.js` and `extension.js` run here unchanged, in Node, inside GNOME Shell 48.7's own prompt. No packages are needed,
and nothing on the computer is touched.

```sh
tests/lockscreen-model/fetch-gnome.sh              # once
node --test tests/lockscreen-model/                # half a minute
node tests/lockscreen-model/check.js prompt        # one of the longer explorations
verify/lockscreen.sh                               # everything
```

- `loader.js` decides which modules are GNOME's own: the prompt, the verifier, the dialog, the screen shield, and the
  small ones they need. They are under the GPL, so they are downloaded and not kept here.
- `gi.js` and `shell.js` stand in for the rest.
- `room.js` is one locked computer. It knows what can happen next, and looks for anything that must never be.
- `explore.js` runs all sequences of events, or long random ones. `check.js` says from where and how far.
- `mutants.js` breaks the extension on purpose. The tests must notice.

## What is checked

After every event: P7, P12 and P13 of `verify/PROPERTIES.md`, and

- **P15.** After someone locked the screen on purpose, or the computer slept, face starts only after a key press, click
  or swipe.
- **P18.** After 3 wrong PINs in a row, nothing is sent without Enter until the screen was unlocked. Here every
  PIN that reached PAM counts as wrong until then, whether or not its refusal is ever seen.
- P7 also for someone who chose PIN or password.
- After 3 wrong PINs, the note says that Enter is needed while someone types a PIN.
- No exception, no use of anything that was destroyed, no timer left after the prompt, no service started twice.
- The ring turns exactly while the extension looks, and does not go on turning when the camera is off for good.

For P7, tessd is a few lines in `room.js` that follow `engine.rs`: after `face_cancel` no attempt starts for 4 seconds, or
until `face_resume`.

`verify/lockscreen.py` proves P12 and P18 for sequences of any length, in a small model. It also checks that every step the
real code took here is a step of that model.

## Where this is not GNOME

- Timers of the extension fire at any time after they were started, in any order, and never by themselves.
- Animations reach their end at once. Only what waits for the end waits. The prompt is hidden at the end.
- The caret is always at the end of the text, and nothing is ever selected. Input methods do not exist.
- Nothing has a size, a style or a picture.
- There is no fingerprint reader, smart card, list of choices or second user, and the greeter is not covered.
- PAM may ask again before anyone answered. GDM never does that.
- Messages of GDM arrive in order. What belongs to one ending, such as the message and the end itself, arrives at once.
- GNOME 48.7 itself throws an exception if something else unlocks the screen while a message of PAM is still shown.
  That is ignored.

## Known and accepted

The last tests show some of these. The exploration leaves them out.

- P7 needs tessd to hear `face_cancel`, which is sent once. If tessd is too busy to take it, face may still unlock while
  someone types: `space open 1 face_cancel:0:lost`.
- GNOME may disable the extension, or disable and enable it again, while the prompt is open. Until that prompt is closed:
  - typing does not stop face (P7): `space open rebase 1`
  - a timer of up to 1.8 seconds may stay: `space open disable face:looks face:ends`
  - face may go on after someone locked the screen (P15): `space open face disable lock face_resume:0:ok`
  - a notification may start face, because the old code sees the notification and the new code the wake-up.
