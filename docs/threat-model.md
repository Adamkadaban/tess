# Threat model

This document says exactly what tess protects, against whom, and where the protection stops. Every
claim here is backed by a test in `tests/` that runs against a real TPM (Azure Trusted Launch vTPM).

## What is being protected

The asset is the **keyring secret** `K`: 32 random bytes (OS randomness XORed with TPM randomness)
that is the master password of the GNOME login keyring. Whoever has `K` can decrypt every password,
token, and SSH passphrase in that keyring.

`K` is never stored on disk in usable form. It exists in three wrapped forms:

1. Sealed in the TPM under the **PIN**.
2. Sealed in the TPM under the **login password**.
3. Encrypted under a 160-bit **recovery code** that the user writes down at enrollment.

## The TPM gate

Both TPM-sealed copies use the authorization policy `PolicyPCR(selected PCRs) AND PolicyAuthValue`,
on a keyedhash object with `userWithAuth` clear and dictionary-attack protection on. Concretely:

- The TPM releases `K` only if the caller proves the PIN (or password). The proof is an HMAC inside
  a policy session; the PIN is never sent in the clear.
- Every wrong PIN increments the TPM's dictionary-attack counter. The TPM, not software, enforces
  the lockout. On the Azure vTPM that is 3 failures, recovering one attempt every 1000 seconds; on
  laptop TPMs it is typically 32.
- The TPM refuses to release `K` if the boot state recorded in the PCRs differs from enrollment.
  The default is PCR 7, which records Secure Boot policy and keys. Disabling Secure Boot or
  enrolling different keys therefore blocks the TPM path until the recovery code is used. A PCR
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
- `tessd` always keeps the last TPM attempt in reserve. When only one remains, PIN attempts are
  refused and the password path, which by construction never guesses wrong, still works.
- If root resets the password with `passwd user`, the password binding becomes stale. `tessd`
  notices because the shadow hash changed and does not try the stale binding.

## Who is defended against

**A thief with the powered-off laptop or its disk.** The disk holds only TPM-encrypted blobs and
the recovery ciphertext. Without the TPM the blobs are useless. With the TPM, the attacker must
guess the PIN at hardware-limited speed. The recovery ciphertext needs a 160-bit code to open.
GNOME Keyring's own weak key derivation no longer matters because its password is random.

**An attacker who boots a different OS on the laptop.** If that changes PCR 7 (Secure Boot off,
other keys), the TPM refuses to unseal at all. A different OS that boots under the same Secure Boot
chain does not change PCR 7; it can talk to the TPM but still faces the PIN and the lockout.

**A passive or active TPM bus attacker.** Parameter encryption and primary Name pinning, above.

**Another local user.** Cannot obtain `K` from `tessd`, which hands it only to the keyring daemon of the
user who signed in, and decides who is asking by `SO_PEERCRED`, not by anything in the message. Cannot
use `tessd` to look through the camera either: setting up a face needs the session in front of the
screen, as logind also demands for the camera itself. Cannot drive the TPM directly: `/dev/tpmrm0` is not granted to users.
Can burn PIN attempts only by going through PAM, which is rate-limited by the TPM.

**A root process on a running machine, with the hardened profile.** See the next section.

**Malware that already runs as the user** is not kept from `K`. It can read every saved password through
the unlocked keyring anyway, and it can also wait for the next sign-in and pose as the keyring daemon,
for example by starting the real one with a connection it shares. tess refuses the simple versions of
this, but Linux has no way to rule it out for processes of the same user. What such malware cannot do is
get past the PIN after a restart, or make `tessd` accept a weaker face setting or a new face.

## Where the keyring secret goes

`K` leaves the TPM only into `tessd`, and leaves `tessd` only towards the user's genuine
`gnome-keyring-daemon`. tessd re-executes itself as the user (the daemon only accepts its own uid),
the helper makes itself non-dumpable, checks that the control socket is owned by the user, asks the
kernel which process accepted this very connection, and sends the unlock or re-key command only if that
is the installed `/usr/bin/gnome-keyring-daemon` and no other process it can see holds the connection
too. PAM, `tessctl`, and the tessd socket never carry `K`, not even to
root: a sign-in answers only "authenticated", and after a PIN sign-in `pam_tess` clears the typed
PIN from the PAM stack so it is not passed on as a password.

Face templates are encrypted with a key derived from `K`. They can only be decrypted after a PIN or
password sign-in, so the file on disk reveals nothing about the user's face.

## Root on a running machine

Without the optional guard, root can read `tessd` or `gnome-keyring-daemon` memory, so `K` is
exposed to root while the keyring is unlocked. With `tess-guard` armed at boot (it refuses to arm
unless `lockdown=confidentiality` is set, which blocks kernel memory reads through `/dev/mem`,
`/proc/kcore`, kprobes, perf, and tracefs), root additionally cannot:

- open `/dev/tpm0` or `/dev/tpmrm0` (only the `tessd` binary can),
- read or write the memory of `tessd`, its helper, `gnome-keyring-daemon`, or PID 1 (ptrace,
  `/proc/<pid>/mem`, `process_vm_readv`, `pidfd_getfd`),
- start `tessd` or `gnome-keyring-daemon` under a tracer,
- make them run foreign code: they may only map executable code from `/usr`, so `LD_PRELOAD`,
  memfd, and anonymous executable memory are refused,
- change `/usr` at all (writes, creates, renames, deletes, chmod, xattrs), or write the root block
  device underneath it,
- send them a signal that would produce a core dump, or kill `tessd` (only systemd can stop it),
- read, replace, or delete the tess state in `/var/lib/tess`,
- call `bpf()` (only PID 1 can), so the guard cannot be inspected or detached; unpin or unmount it,
- kexec into another kernel.

Each of these is tested twice on the real VM: once before arming to prove root can do it, and once
after to prove it cannot (`tests/guard.sh`, `tests/reboot.sh`).

What root **can still do**:

- Prepare before a sign-in: as the user, pose as the keyring daemon (see above) and receive `K` when the
  user next signs in. The guard protects a `K` that is already in place, not the choice of who gets it.
- Use the keyring as the user: impersonate them on D-Bus and ask `gnome-keyring-daemon` for
  stored items. Those items are not tess secrets, and `K` itself is never exposed by that API.
- Capture the PIN as it is typed (keylogging input devices, or changing the PAM configuration in
  `/etc`). With the PIN, root can sign in as the user on this boot, which it could already do, but
  still cannot extract `K` while the guard is armed.
- Use a captured PIN offline: with the stolen laptop, boot another operating system that leaves
  PCR 7 unchanged (one signed by the same Secure Boot authorities) and unseal `K` with the PIN. To
  close this, encrypt the disk with a TPM-bound key (`systemd-cryptenroll --tpm2-device=auto
  --tpm2-with-pin=yes`) and enroll tess with more PCRs (for example `--pcrs 4,7,8,9`, which also
  pin the boot loader, kernel, initrd, and kernel command line), accepting a `tessctl recover` after
  kernel updates.
- Exploit the kernel. A kernel compromise defeats every Linux security module, including this one.
- Obtain a core dump from a genuine crash of `gnome-keyring-daemon`. `--hardened` installs a
  systemd-coredump drop-in that stops storing core dumps.

Windows protects equivalent material with Virtualization-Based Security, which also survives a
kernel compromise. Linux has no production equivalent on commodity hardware; Microsoft's Hyper-V
"LVBS" patches (RFC, September 2026) boot a secure kernel but provide no services yet.

## Face

Face is a **re-authentication convenience**, not a credential:

- It never releases `K`. It can only answer "this is the enrolled person", after a PIN or password
  sign-in this boot and within the last 72 hours. After a reboot (or `tessd` restart) the
  first sign-in must be the PIN or password, because that is the moment `K` is needed.
- After 5 consecutive face failures, face is disabled until the next PIN or password sign-in. Everything
  after someone was compared counts, including attempts that are cancelled, and so do attempts that are
  still running.
- Typing at the lock screen stops face at the first character. Otherwise it could unlock halfway through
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

## Recovery and failure modes

- Forgotten PIN, changed Secure Boot state, or a password reset by root: `tessctl recover` with the
  recovery code and the login password re-seals both bindings to the current boot state.
- Lost recovery code and forgotten PIN: sign in with the password. If the password binding is
  intact, `tessctl unenroll` hands the keyring back to the password.
- Password reset by root and lost recovery code: the PIN still opens the keyring, and
  `tessctl unenroll --with-pin` hands it to the new password.
- Lost recovery code after the Secure Boot state changed or the TPM was cleared: the saved passwords are gone, because nothing
  else can decrypt the login keyring. A firmware, `fwupd` or Windows update of the Secure Boot keys can
  change that state. `tessctl start-over`, or **Start Over** in Tess, turns tess off and puts the
  unreadable keyring aside. It needs the login password and is refused while the right PIN could still open
  the keyring. `tessctl start-over --give-up-passwords` skips that check, for a lost PIN or a dead TPM.
- `tessd` down or hung: PAM gives up after 3 seconds and `pam_unix` handles the password. The
  keyring stays locked for that session (GNOME will prompt for it).
- While the guard is armed `/usr` is read-only for everyone, so package updates fail by design.
  Disable `tess-guard.service`, reboot, update, re-enable, reboot.
