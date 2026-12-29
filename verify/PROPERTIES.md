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
  not in front, only the password counts, and nothing goes to the TPM. The models check the decision.
  The Rust tests also count calls, including preparation.

- **P20 Revocation.** Once removing a face or turning Tess off succeeds, an older face check cannot sign anyone in or
  put the face back. A pending check cannot succeed against superseded face settings. The account must still be usable
  and in front when the daemon accepts the result.
- **P21 Updates.** Reading or saving older enrollment data must not turn on a weaker face setting. If Tess cannot
  preserve the old requirements, it refuses the old face. The password still works.
- **P24 Identity.** A change of account name or UID does not transfer enrollment, a ticket, recent typing, or unfinished
  work to the new identity. Recreating both the same name and UID requires clearing the old enrollment first.
- **P25 Settings.** Mandatory color and head-turn checks apply in every supported mode. An invalid face configuration
  cannot authorize face or prevent ordinary password authentication.

- **P31 Boot state.** The TPM checks the PIN only in a boot state that `tessd` approved. Setting a PIN approves the present
  one. Another takes its place only if its user typed their PIN or password since the restart, the log of what was measured
  is the one that the TPM knows, nobody altered the record of the last one, and nothing can start that could not before,
  except with a certificate of Microsoft that replaces one which was trusted. No change of the boot state costs a try of
  the PIN, and approving one signs nobody in.

## PAM module

- **P10 Never open.** It returns success only after `tessd` answered that this user is authenticated. With `face_only`,
  everything else is a refusal. Without it, everything else lets the password module decide.
- **P11 Never stuck.** Each question to `tessd` ends by its deadline, whatever `tessd` sends or does not send.
- **P22 Fallback.** For a supported local account and the shipped ordinary PAM profile, a failure of Tess, its state,
  or the TPM must not stop the normal password stack from deciding. This is not the face-only service.
- **P23 Keyring.** A PIN must not open the login keyring, change its password, or become the password of a new keyring.
  Ordinary removal and purge must leave existing keyring items accessible with the same password as without Tess.
- **P30 One question.** When `tessd` says that what was typed is neither the PIN nor the password, the ordinary PAM
  stack judges that same text and does not ask a second question in that attempt. So the next PIN goes to `tessd` again.
  Digits that `tessd` gave no verdict on may be the PIN, and are not shared (P23). If libpam cannot store the text, for
  example without memory, the attempt is still refused by Tess, and the password module may ask once more.
- **P26 Locality.** If PAM reports a remote host, or cannot read its service or host metadata, Tess does not offer
  authentication. A missing or empty remote host is normal for a local PAM transaction.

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

- **P27 Privacy.** The installed authentication service does not write the PIN, login password, or camera pictures to
  persistent state or logs. An enrollment template is not a picture. The settings app asks for a proposed new PIN,
  not the current credential.

## Release evidence

- **P28 Release identity.** A verified release names the source commit, architecture, package digest, tool versions,
  configuration and successful checks. A development `.deb` and a checksum alone are not a verified release.

## Availability

- **P29 Capacity.** At most eight face or enrollment requests occupy camera work slots. Ordinary client connections
  cannot use the places reserved for root PAM callers. Each incoming request has one ten-second read budget.
  This bounds work in Tess, not the operating system's scheduling or a PAM conversation.

## What checks the newer promises

- **P20/P25:** `verify/refinement/run.sh` regenerates the Rust completion and reserve functions. Lean compares the
  actual completion decision and whether it charges a failure with `Tess.finishFace`. Rust conformance tests check
  which job, identity, seat and camera observations reach the decision. GNOME's live control socket is checked
  separately, not assumed to be a mathematical proof about GNOME or logind.
- **P21:** store tests exercise missing fields, normalization, write failures, retries and old-reader behavior.
  `tests/upgrade.sh` runs a released reader before and after installing the candidate. Once converted to v5, an old
  reader must refuse the record, not reinterpret it.
- **P22/P23/P26/P30:** Kani checks the PAM decision with stand-ins. The VM checks the real stack, with saved items already
  in the keyring. For P30, `tests/e2e.sh` offers the password as a second answer, which must never be asked for, and
  `tests/lockscreen.sh` types the right PIN right after a wrong one. `tests/package-lifecycle.sh` checks removal, reinstall and purge after reboot.
- **P31:** `tess_tpm`'s test has a software TPM refuse forged approvals. Kani checks the comparison for all lists of up
  to two entries, and its tests use the log of a real computer. The TLA+ model and the random steps of the engine check
  when an approval happens. `tests/secure-boot.sh` updates the real Secure Boot blocklist of a VM. That the log describes
  what the firmware enforces is up to the firmware.
- **P24/P27/P29:** directed Rust tests cover account replacement, bounded slots and timeouts. The VM checks synthetic
  credential markers in daemon logs. A marker scan is not a proof of all possible information flows.
- **P28:** `verify/release.sh`, `tools/sign-release.sh` and the draft publication workflow link checks and the tested
  package to a single commit and architecture. Model builds alone do not constitute release evidence.

`Tess.shared_charge_bound` also checks a part of P17 beyond the small TLC configurations: for any maximum of five or
more, charging an admitted attempt while several users are enrolled does not put more than half the allowed failures
in that user's current accounting window. It does not make a counter read atomic with other TPM clients, or recover
per-user TPM history lost at restart.
