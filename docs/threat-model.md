# Threat model

This document says exactly what tess protects, against whom, and where the protection stops. Every
claim here is backed by a test in `tests/` that runs against a real TPM (Azure Trusted Launch vTPM).

## What is being protected

The **login password**. Whoever has it can sign in, and can decrypt the GNOME login keyring with the passwords
and tokens that apps keep there. tess does not change the keyring: it stays encrypted with the login password,
as GNOME creates it.

To open the keyring after a PIN, tess has to know the password. It stores, in `/var/lib/tess`, readable only by
root:

1. a random 256-bit key `K`, sealed in the TPM under the **PIN**
2. the login password, encrypted with `K` (ChaCha20-Poly1305)
3. `K`, encrypted with the login password (Argon2id, 64 MiB), so that a password change or a new PIN does not
   need the old PIN

## The TPM gate

The sealed key uses the authorization policy `PolicyPCR(selected PCRs) AND PolicyAuthValue`,
on a keyedhash object with `userWithAuth` clear and dictionary-attack protection on. Concretely:

- The TPM releases `K` only if the caller proves the PIN. The proof is an HMAC inside
  a policy session; the PIN is never sent in the clear.
- Every wrong PIN increments the TPM's dictionary-attack counter. The TPM, not software, enforces
  the lockout. On the Azure vTPM that is 3 failures, recovering one attempt every 1000 seconds; on
  laptop TPMs it is typically 32.
- The TPM refuses to release `K` if the boot state recorded in the PCRs differs from enrollment.
  The default is PCR 7, which records Secure Boot policy and keys. Disabling Secure Boot or
  enrolling different keys therefore stops the PIN until a new one is set with the password. A PCR
  mismatch is detected before any authorization is attempted and does not cost a lockout attempt.
- All commands carrying secrets run in sessions salted to an ECC P-256 storage primary with
  AES-128-CFB parameter encryption in both directions, so a passive bus sniffer sees nothing
  useful. The primary's Name is pinned at enrollment and checked before every unseal, so an active
  interposer that substitutes its own salt key is detected.

## Avoiding self-inflicted lockouts

A TPM that allows three failures would lock out a user who makes a few typos. tess avoids that:

- One prompt accepts the PIN or the login password. `tessd` checks the typed text against
  `/etc/shadow` first; a correct password never reaches the TPM as a guess.
- PINs are digits only, so a mistyped password (almost never all digits) is rejected without
  touching the TPM.
- `tessd` never uses the last TPM attempt. The lockout is shared with everything else on the computer that uses
  the TPM, such as Windows and disk encryption.
- The password never goes to the TPM, so it works while the PIN is paused, and without a TPM at all.

## Who is defended against

**A thief with the powered-off laptop.** Guessing the PIN goes through the TPM, at its speed. **tess does not
replace disk encryption.** Without it, the thief can read everything else on the disk, and can guess the login
password without any limit, from `/etc/shadow`, the keyring, or the third item above. All three take the same
guess. With LUKS, none of them can be read.

**A thief who also knows the PIN**, and has the computer, can sign in, and with effort can get the login password
itself out of tess. Do not use a PIN that others see you type, and do not reuse the login password elsewhere.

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

**Another local user.** Cannot obtain a password from `tessd`, which hands it only to the keyring daemon of the
user who signed in, and decides who is asking by `SO_PEERCRED`, not by anything in the message. Cannot
use `tessd` to look through the camera either: setting up a face needs the session in front of the
screen, as logind also demands for the camera itself. Cannot drive the TPM directly: `/dev/tpmrm0` is not granted to users.
Can burn PIN attempts only by going through PAM, which is rate-limited by the TPM.

**A root process on a running machine, with the hardened profile.** See the next section.

**Malware that already runs as the user** is not kept from the saved passwords. It can read every saved password through
the unlocked keyring anyway, and it can also wait for the next sign-in and pose as the keyring daemon,
for example by starting the real one with a connection it shares. tess refuses the simple versions of
this, but Linux has no way to rule it out for processes of the same user. What such malware cannot do is
get past the PIN after a restart, or make `tessd` accept a weaker face setting or a new face.

## Where the password goes

After a PIN, the login password leaves `tessd` only towards the user's genuine `gnome-keyring-daemon`. tessd
re-executes itself as the user (the daemon only accepts its own uid), the helper makes itself non-dumpable, checks
that the control socket is owned by the user, asks the kernel which process accepted this very connection, and
sends the password only if that is the installed `/usr/bin/gnome-keyring-daemon` and no other process it can see
holds the connection too. It is never sent back to PAM, `tessctl` or the app, not even to root: a sign-in answers
only "authenticated", and after a PIN sign-in `pam_tess` clears the typed PIN from the PAM stack so it is not
passed on as a password.

Face templates are encrypted with a key derived from `K`. They can only be decrypted after a PIN or
password sign-in, so the file on disk reveals nothing about the user's face.

## Root on a running machine

Without the optional guard, root can read `tessd` or `gnome-keyring-daemon` memory, so the login password is
exposed to root while someone is signed in. With `tess-guard` armed at boot (it refuses to arm
unless `lockdown=confidentiality` is set, which blocks kernel memory reads through `/dev/mem`,
`/proc/kcore`, kprobes, perf, and tracefs), root additionally cannot:

- open `/dev/tpm0` or `/dev/tpmrm0` (only the `tessd` binary can),
- read or write the memory of `tessd`, its helper, `gnome-keyring-daemon`, or PID 1 (ptrace,
  `/proc/<pid>/mem`, `process_vm_readv`, `pidfd_getfd`),
- start `tessd` or `gnome-keyring-daemon` under a tracer,
- make them run foreign code: they may only map executable code from `/usr`, so `LD_PRELOAD`,
  memfd, and anonymous executable memory are refused,
- change `/usr` at all (writes, creates, renames, deletes, chmod, xattrs), write to any block device, send raw SCSI,
  eMMC or NVMe commands to a disk, or change a device mapping,
- send them a signal that would produce a core dump, lower their resource limits so that they run into one, or kill
  `tessd` (only systemd can stop it),
- open, empty, replace, or delete the tess state in `/var/lib/tess`,
- pass as `tessd` by changing which executable a process claims to run,
- call `bpf()` (only PID 1 can), so the guard cannot be inspected or detached; unpin or unmount it,
- kexec into another kernel.

`tests/guard.sh` tries these on a real VM, most of them also before arming, to prove that root could do it.

Treat the guard as experimental. It blocks the ways around it that we know, and two reviews each found some that were
missing. Root has many ways to reach a disk or a process, so expect more. The guard refuses to arm on Btrfs, where it
could not recognize the files it protects.

What root **can still do**:

- Prepare before a sign-in: as the user, pose as the keyring daemon (see above) and receive the password
  when the user next signs in. Or start the user's session with a low resource limit, so that the real daemon
  crashes later and dumps its memory. The guard protects what is already in place, not how it came to be there.
- Read the tess state from the raw disk. Its contents still need the PIN and the TPM, or the login password.
- Hide `/var/lib/tess`, or a folder above it, behind another mount or by moving it. That can break sign-in, but gives
  no access to what is stored.
- Mount another program over `/usr/bin/gnome-keyring-daemon` and receive the password at the next sign-in.
- Send commands that only one maker's disk controller understands.
- Use the keyring as the user: impersonate them on D-Bus and ask `gnome-keyring-daemon` for
  stored items. That API never exposes the login password.
- Capture the PIN or password as it is typed (keylogging input devices, or changing the PAM configuration in
  `/etc`).
- Use a captured PIN offline: with the stolen laptop, boot another operating system that leaves
  PCR 7 unchanged (one signed by the same Secure Boot authorities) and use the PIN there to get the login password. To
  close this, encrypt the disk with a TPM-bound key (`systemd-cryptenroll --tpm2-device=auto
  --tpm2-with-pin=yes`) and enroll tess with more PCRs (for example `--pcrs 4,7,8,9`, which also
  pin the boot loader, kernel, initrd, and kernel command line), accepting that kernel
  updates stop the PIN until a new one is set.
- Exploit the kernel. A kernel compromise defeats every Linux security module, including this one.
- Obtain a core dump from a genuine crash of `gnome-keyring-daemon`. `--hardened` installs a
  systemd-coredump drop-in that stops storing core dumps.

Windows protects equivalent material with Virtualization-Based Security, which also survives a
kernel compromise. Linux has no production equivalent on commodity hardware; Microsoft's Hyper-V
"LVBS" patches (RFC, September 2026) boot a secure kernel but provide no services yet.

## Face

Face is a **re-authentication convenience**, not a credential:

- It never releases the login password. It can only answer "this is the enrolled person", after a PIN or password
  sign-in this boot and within the last 72 hours. After a reboot (or `tessd` restart) the
  first sign-in must be the PIN or password, because that is what opens the keyring.
- After 5 consecutive face failures, face is disabled until the next PIN or password sign-in. Everything
  after someone was compared counts, including attempts that are cancelled, and so do attempts that are
  still running.
- Typing at the lock screen stops face at the first character, also one that only just woke the screen, and keeps it off
  for the next few seconds. Otherwise it could unlock halfway through
  a PIN, and the rest would go to whatever window is behind the lock screen.
- It is only offered at the lock screen, through its own PAM service, which GNOME runs next to the one
  asking for the PIN. That service cannot open a session. Any program running as the user can call `sudo` or trigger
  polkit, and the user's face would approve that while they simply sit there. Windows asks for a
  click after recognizing you; a terminal has no equivalent a program could not fake.
- Adding a face needs the PIN or password, so a moment at an unlocked session is not enough.
- Only the camera used at enrollment is accepted, and only a USB camera on the kernel's own driver.
  This stops a plugged-in device that plays back an infrared recording (CVE-2021-34466 on Windows).
  Someone who has learned the camera's USB serial number can build a device that copies it. A camera
  without a serial number is only tied to its model and USB port.
- In the mock evaluation about 1 in 375,000 attempts by another person was accepted, from 197 people.
  When the color sensor sees the face well enough, it must not contradict that. Someone who darkens the room
  or covers the color lens avoids this check and faces the head turn instead.
  See `docs/face-evaluation.md` for what that does and does not show. Close relatives are more likely
  to pass.
- The models and all of this code are public, so an attacker can compute a disguise against them. Ones
  that cover a single part of the face rarely work. Glasses together with a mouth mask succeeded in
  about a third of simulated cases, and a picture covering the whole face nearly always matches, which
  leaves only the head turn in the way. **Do not enable face if someone with a photo of you, time, and
  access to your locked computer is a threat you worry about.** The PIN, checked by the TPM, does not
  depend on any of this.
- Windows Hello's face path runs inside VBS with a protected camera link (Enhanced Sign-in
  Security). External cameras such as the Logitech Brio are excluded from that even on Windows.
  On Linux the camera frames and the matcher run in ordinary root userspace.
- Presentation attacks: a phone screen, a visible-light photo print, and an empty scene were
  rejected in 100% of evaluated sessions. A near-infrared print passes the single-view checks about
  1 time in 10. It then has to look like the user in color too, where such prints are gray, or pass the
  head turn, which it does only at a lucky angle or bent like a head. Someone who overprints one picture
  for both infrared and color, or swaps two prints at the right moment, gets past the look in color.
  "Always ask for a head turn" demands both. There is no depth sensor, so a determined attacker with a
  good print or a mask may succeed.
- Windows Hello has had the same gap: in 2017 an infrared print unlocked it (SYSS-2017-027), and since
  April 2025 it requires the color camera to see a face as well.
  This is why face is limited to re-authentication after a knowledge-factor sign-in.

## When something breaks

Nothing that happens to tess or the TPM can lock anyone out or lose saved passwords, because the login password
opens both on its own. The one way to lose saved passwords exists without tess too: root resets the password, and the
old one is forgotten. tess even helps there, as long as the PIN works.

- Forgotten PIN: set a new one with the login password.
- Secure Boot keys or settings changed (for example by a firmware, `fwupd` or Windows update), or the TPM was cleared
  or replaced: the PIN stops working. The prompt says so, and a new PIN fixes it.
- Password changed with `passwd` or in the settings: the PIN follows.
- Password changed without tess noticing, usually by root: the PIN goes on working and still opens the keyring, and tess
  refuses to replace it until PIN sign-in is turned off. After signing in with the new password,
  GNOME asks for the old one to open the keyring, as it does without tess.
- `/var/lib/tess` lost, or tess removed: sign in with the password.
- `tessd` down or hung: PAM gives up after a few seconds and `pam_unix` handles the password.
- While the guard is armed `/usr` is read-only for everyone, so package updates fail by design.
  Disable `tess-guard.service`, reboot, update, re-enable, reboot.
