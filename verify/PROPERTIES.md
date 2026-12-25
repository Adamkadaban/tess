# What must always be true

The contract for everything in this folder. Models, proofs and harnesses refer to these names. Changing a statement here
is a change of what tess promises, so it needs a person to review it.

"Typed" means that someone typed that user's right PIN or login password. A restart is one of the computer or of `tessd`.

## tessd

- **P1 Ticket.** `tessd` gives out a ticket for a user only if that user's PIN or password was typed in the desktop's
  authentication window, after the app asked for it, at most 10 seconds before. Every such answer gives at most one ticket.
- **P2 First PIN.** A user without a PIN gets one only with a typed login password, or with a ticket that came from one.
- **P3 Change.** An existing PIN is replaced, a face is added, and face is made easier to fool only with something typed,
  or with that user's latest ticket, which is less than 5 minutes old and was given out since the last restart and
  since the PIN was last turned off.
- **P4 Other users.** Nothing that one user does (other than root) changes another user's PIN, face, ticket or sign-in, or
  signs anyone in.
- **P5 Locked.** While an account is locked, no attempt that ends then signs in, or sets a PIN or a face. Turning
  them off still works.
- **P6 Face needs typing first.** Face signs someone in only if they typed their PIN or password since the last restart, and
  at most 72 hours ago.
- **P7 Typing stops face.** No face attempt that was running when typing was reported signs anyone in, and none starts
  within 4 seconds of it, unless the user chose face again.
- **P8 Five tries.** Since the last sign-in, typed or by face, at most 5 attempts ended with a face that did not match,
  however many run at the same time.
- **P9 Last TPM try.** `tessd` sends a PIN to the TPM only while at least two tries are left.
- **P16 Camera.** The camera looks for a user only while that user's session is in front of the screen.
- **P17 Shared tries.** Wrong PINs that one user types while others have a PIN too leave those others at least half of the
  TPM's allowed tries, if it allows 5 or more. The last of these tries is never used (P9). `tessd` counts them from
  its last start.

- **P19 Signing in.** When a display manager or the text console asks and the user's session is
  not in front, only the password counts, and nothing goes to the TPM. The tests check this, not the models.

## PAM module

- **P10 Never open.** It returns success only after `tessd` answered that this user is authenticated. With `face_only`,
  everything else is a refusal. Without it, everything else lets the password module decide.
- **P11 Never stuck.** Each question to `tessd` ends by its deadline, whatever `tessd` sends or does not send.

## Lock screen

- **P12 Sent by itself.** Text is sent without Enter only if it is all digits, as many as the PIN has, unchanged for the
  whole grace period, with PIN selected all that time, and in answer to tess's own question.
- **P13 Never lost.** Whatever the user does, GNOME's field accepts typing and Enter, or accepts them again after the answer
  that is being waited for.
- **P15 Locked on purpose.** After someone locked the screen on purpose, or the computer slept, face starts only after a
  key press, click or swipe.
- **P18 Wrong three times.** After 3 wrong PINs in a row, nothing is sent without Enter until the screen was unlocked. A PIN
  that was sent counts as wrong if its answer never came.

## Memory

- **P14 Unsafe code.** The `unsafe` code in `pam-tess/src/ffi.rs`, `tessd/src/shadow.rs` and `tess-face/src/v4l2_sys.rs` has no
  undefined behavior for any input that the C side may give it, if the C side keeps its documented promises.
