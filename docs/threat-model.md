# Threat model

This document says what tess protects and where the protection stops. `verify/PROPERTIES.md` names the promises.
Some decisions are proved in models, selected Rust functions are checked directly, and integration is tested on a VM.
A test is not proof of all executions.

## What is being protected

**Unlocking without the password.** A PIN is short, so on its own anyone could try them all. tess makes the TPM check
it, which works only on this computer and stops after a few wrong tries.

tess never stores the login password, not even encrypted. In `/var/lib/tess`, readable only by root, it keeps:

1. a random 256-bit key `K`, sealed in the TPM under the **PIN**
2. `K`, encrypted with the login password (Argon2id, 64 MiB), so that a password sign-in can turn on face too
3. the face, if there is one, encrypted with a key derived from `K`

`K` opens nothing but the face. The GNOME keyring, with the passwords that apps keep, stays encrypted with the login
password. tess neither changes nor opens it.

After a restart or logging out, only the password signs anyone in, which also opens the keyring. The PIN
unlocks a session that is running, and works for `sudo` and the like. On a display manager that `tessd` does not know (it
knows GDM, SDDM, LightDM, LXDM, greetd and the text console), the PIN signs in too.

The first PIN needs the login password. The PIN is good for `sudo`, so otherwise any program running as the user could
choose a PIN and become root with it. Replacing the PIN, adding a face or making face easier to fool needs the current PIN
or the password.

The Tess app asks for the proposed new PIN, never the current PIN or password. It starts a small helper with `pkexec`,
so the desktop asks in its own window. The helper
then gets a random ticket from `tessd` and hands it to the app. Only root can ask for a ticket, and only right after the
PIN or password was typed in that window, so a fingerprint is not enough. A ticket is good for one user and five minutes,
and only the latest one counts. Someone who gets to an unlocked computer in that time, with Tess still open, can change
the PIN or add a face.

## The TPM gate

The sealed key uses the authorization policy `PolicyAuthorize(approval key) AND PolicyAuthValue`, and the approval key
signs one `PolicyPCR(selected PCRs)`. It is a keyedhash object with `userWithAuth` clear and dictionary-attack
protection on. Concretely:

- The TPM releases `K` only if the caller proves the PIN. The proof is an HMAC inside
  a policy session; the PIN is never sent in the clear.
- Every wrong PIN increments the TPM's dictionary-attack counter. The TPM, not software, enforces
  the lockout. On the Azure vTPM that is 3 failures, recovering one attempt every 1000 seconds. Windows sets
  32 failures and one attempt every 10 minutes.
- Whoever knows the TPM's lockout password can reset that counter or raise the limit from another system. Often nobody
  set one, and then anyone can. tess says so, but does not set one, because Windows shares the TPM. If the limit got
  weaker, the PIN stops until a new one is set. If only the counter was reset, tess cannot tell. A disk password stops a
  thief from getting to the PIN prompt at all.
- The TPM refuses to release `K` if the boot state recorded in the PCRs differs from enrollment.
  The default is PCR 7, which records Secure Boot policy and keys. Disabling Secure Boot or
  enrolling different keys therefore stops the PIN until a new one is set with the password. A PCR
  mismatch is detected before any authorization is attempted and does not cost a lockout attempt.
- After an update that lets nothing new start, `tessd` has the approval key sign the new boot state, so the same PIN
  goes on. The approval key never leaves the TPM. Its password is made from `K`, so after a restart only the login
  password can use it, and the PIN is never stored. See below for which updates count.
- All commands carrying secrets run in sessions salted to an ECC P-256 storage primary with
  AES-128-CFB parameter encryption in both directions, so a passive bus sniffer sees nothing
  useful. The primary's Name is pinned at enrollment and checked before every unseal, so an active
  interposer that substitutes its own salt key is detected.

## Updates of Secure Boot

The kernel keeps a log of what was measured into PCR 7. `tessd` believes it only if replaying it gives the value that the
TPM has. It then compares it with the log of the boot state that the PIN is good for. That one is on the disk, with a MAC
whose key is made from `K`, so nobody without the PIN or password can make up another. The change is accepted only if all
of this holds:

- Secure Boot was on and still is, with the same owner key.
- Every trusted certificate was trusted before, or is one of Microsoft's of 2023 where the one of 2011 that it replaces
  was trusted. The old ones ran out in 2026. The same goes for what was used to start this computer.
- Everything that was blocked still is, also by shim, whose own blocklist has a date and the oldest version of each
  program that may start.
- Everything else is the same, including the certificate that shim has for the rest of the system. That is the one of
  the distribution, not of a single kernel, so kernel updates do not count as a change. A kernel that you signed yourself
  does, and so does going back from it.

Otherwise the PIN needs to be set again. So someone who weakens Secure Boot and waits for the user to sign in gains
nothing. Whoever can sign with a key that was trusted all along could start another system before the update too, and that
one still faces the PIN and the lockout. A PIN that was set up with other PCRs than 7 is never carried over.

## Avoiding self-inflicted lockouts

A TPM that allows three failures would lock out a user who makes a few typos. tess avoids that:

- One prompt accepts the PIN or the login password. `tessd` checks the typed text against
  `/etc/shadow` first; a correct password never reaches the TPM as a guess.
- PINs are digits only, so a mistyped password (almost never all digits) is rejected without
  touching the TPM.
- `tessd` never uses the last TPM attempt. The lockout is shared with everything else on the computer that uses
  the TPM, such as Windows and disk encryption.
- The password never goes to the TPM, so it works while the PIN is paused, and without a TPM at all.

The lock screen checks a PIN after its last digit, so anyone there can find out how long it is. Windows does the same.
Tries are limited, so this helps little. Programs running as the user can ask `tessd` for the length too, but only while
that user's session is on screen.

## Who is defended against

**A thief with the powered-off laptop.** Guessing the PIN goes through the TPM, at its speed. **tess does not
replace disk encryption.** Without it, the thief can read everything else on the disk, and can guess the login
password without any limit, from `/etc/shadow`, the keyring, or the second item above. All three take the same
guess. With LUKS, none of them can be read.

**Not: someone who changes the computer and gives it back.** On a usual Debian system `/boot` is not encrypted, and
Secure Boot does not check the initrd there. Whoever can write to that disk can put a program into the initrd that keeps
the disk password when you type it next. PCR 7 stays the same, and by the time `tessd` starts, such a program could
already control it. No PIN check can help against that. What does is a kernel and initrd that are signed as one file, with
a disk key that the TPM gives only to that file and a PIN.

**A thief who also knows the PIN** can unlock a computer that is on and locked, and use `sudo`. After a restart they need
the password. They cannot learn it from tess, or open the keyring with the PIN. Do not use a PIN that others see you type.

**An attacker who boots a different OS on the laptop.** If that changes PCR 7 (Secure Boot off,
other keys), the TPM refuses to unseal at all. A different OS that boots under the same Secure Boot
chain does not change PCR 7; it can talk to the TPM but still faces the PIN and the lockout.

**A passive or active TPM bus attacker.** Parameter encryption and primary Name pinning, above.

**Someone whose account was locked or deleted.** A locked account (`usermod -L`, `passwd -l`) cannot use its PIN or face,
and an expired one is refused by PAM as usual. A PIN belongs to a user name and ID together, so a new account that gets
the ID of a deleted one does not inherit it. If the name is the same as well, it does: when you delete an account, run
`tessctl turn-off` as that user first, or remove `/var/lib/tess/users/<user ID>.json`.

**Someone signed in over the network.** The PIN is refused when PAM knows that a sign-in is remote, as with `sshd`. `sudo`
and `su` inside such a session accept it. GDM marks GNOME Remote Login as remote in its source code, but this has not been
tried.

**Another local user.** Cannot change or use someone else's PIN or face: `tessd` decides who is asking by `SO_PEERCRED`,
not by anything in the message, and only root can ask it to sign someone in. Cannot use `tessd` to look
through the camera either: it looks for a user only while that user's session is in front of the screen, as logind also
demands for the camera itself. Cannot drive the TPM directly: `/dev/tpmrm0` is not granted to users.

Another local user who has a PIN can use up the TPM's tries with wrong PINs of their own, through PAM or by asking `tessd`.
When several users have a PIN, `tessd` therefore pauses the PIN of a user whose wrong PINs make up half of the tries that
the TPM allows, until the TPM forgets one. Signing in does not clear them. The PINs of the others go on working, and so do
all passwords. This has limits:

- On a TPM that allows 3 tries, one user can still take both usable ones, which pauses everyone's PIN for a while.
- `tessd` forgets whose tries they were when it or the computer restarts. The TPM does not forget them.
- Wrong PINs from before a second user had a PIN count too, and so does everything else that uses the TPM.

**Root on a running machine** is not defended against. It can read a PIN or password as it is typed, and sign in as anyone
without either.

**Malware that already runs as the user** can read every saved password through the unlocked keyring, with or without tess.
On its own it cannot choose a PIN, make `tessd` accept a weaker face setting or a new face, or get past the PIN after a restart.

`pam_tess` prompts without putting the answer in the PAM token. It shares a confirmed password, or an answer that
cannot be a PIN, with the normal password stack. If Tess loses the reply about a 4-to-16-digit password, that stack can
ask for it again.
If a previous module supplied a token and it cannot be detached, Tess leaves it alone and lets the password stack
decide. Tess does not let a successful PIN become the password of a new keyring.

## Face

Face is a **re-authentication convenience**, not a credential:

- It works only within 72 hours of a PIN or password sign-in since the last restart of the computer or `tessd`, because
  that is what decrypts the stored face. The file on disk reveals nothing about it.
- After 5 consecutive face failures, face is disabled until the next PIN or password sign-in. Everything
  after someone was compared counts, including attempts that are cancelled, and so do attempts that are
  still running.
- Typing at the lock screen stops face at the first character, also one that only just woke the screen, and keeps it off
  for the next few seconds. Otherwise it could unlock halfway through a PIN, and the rest would go to whatever window is
  behind the lock screen. Picking PIN or password stops it too.
- After someone locked the screen on purpose, or the computer slept, face waits for a key press, a click or a swipe. The
  mouse alone, or a charger, does not start it. A screen that locked itself starts it as soon as
  someone wakes it. Face only starts by itself if it also unlocked the last time.
- It is only offered at the lock screen, through its own PAM service, which GNOME runs next to the one
  asking for the PIN. That service cannot open a session. Any program running as the user can call `sudo` or trigger
  polkit, and the user's face would approve that while they simply sit there. Windows asks for a
  click after recognizing you; a terminal has no equivalent a program could not fake.
- Adding a face needs the PIN or password, so a moment at an unlocked session is not enough.
- The camera looks for a user only while their session is in front of the screen. It stops when another one comes to
  the front.
- Only the camera used at enrollment is accepted, and only a USB camera on the kernel's own driver.
  This stops a plugged-in device that plays back an infrared recording (CVE-2021-34466 on Windows).
  Someone who has learned the camera's USB serial number can build a device that copies it. A camera
  without a serial number is only tied to its model and USB port.
- In the mock evaluation about 1 in 375,000 attempts by another person was accepted, from 197 people.
  With the color check, when the color sensor sees the face well enough, it must not contradict that. Someone who darkens the
  room or covers the color lens avoids this check and faces the head turn instead.
  See `docs/face-evaluation.md` for what that does and does not show. Close relatives are more likely
  to pass.
- The models and all of this code are public, so an attacker can compute a disguise against them. Ones
  that cover a single part of the face rarely work. Glasses together with a mouth mask succeeded in
  about a third of simulated cases, and a picture covering the whole face nearly always matches, which leaves only the head turn in the
  way, if that is asked for. **Do not enable face if someone with a photo of you, time, and
  access to your locked computer is a threat you worry about.** The PIN, checked by the TPM, does not
  depend on any of this.
- With Enhanced Sign-in Security, Windows Hello's face path runs inside VBS with a protected camera link.
  External cameras such as the Logitech Brio are excluded from that even on Windows.
  On Linux the camera frames and the matcher run in ordinary root userspace.
- Presentation attacks: a phone screen, a visible-light photo print, and an empty scene were
  rejected in 100% of evaluated sessions. A near-infrared print passes the single-view checks about
  1 time in 10. **That can be enough with "Skip Color Check" on.** New enrollments check color by default.
  With the color check, a print also has to look like the user
  in color, where such prints are gray, or pass the head turn, which it does only at a lucky angle or bent like a head.
  Someone who overprints one picture for both infrared and color, or swaps two prints at the right moment, gets past the
  look in color. "Always Ask for a Head Turn" demands the turn as well, but in the dark, or without the color check, only
  that. An infrared video of someone turning their head may pass it. Such videos fooled Windows Hello cameras in 2025
  (Red Bleed, USENIX Security). "Always Check in Color" refuses face in the dark instead. There is no depth sensor, so a
  determined attacker with a good print or a mask may succeed.
- Windows Hello has had the same gap: in 2017 an infrared print unlocked it (SYSS-2017-027), and since
  April 2025 it requires the color camera to see a face as well. tess does so only with "Skip Color Check" off.
  This is why face is limited to re-authentication after a knowledge-factor sign-in.

## When something breaks

Nothing that happens to tess or the TPM can lock anyone out or lose saved passwords, because the login password
opens both on its own.

- Forgotten PIN: set a new one with the login password.
- Secure Boot was updated by firmware, `fwupd` or Windows: the PIN works again after the next password sign-in, if the
  update let nothing new start.
- Secure Boot was turned off or trusts something new, or the TPM was cleared or replaced: the PIN stops working. The
  prompt says why, and a new PIN fixes it.
- Password changed with `passwd` or in the settings: PIN and face go on as before.
- Password changed without tess noticing, usually by root: the PIN goes on working. After a restart, face waits for
  the PIN until both the new password and the PIN were used once without a restart in between.
- `/var/lib/tess` lost, or tess removed: sign in with the password.
- `tessd` down or hung: PAM gives up after a few seconds and `pam_unix` handles the password.
