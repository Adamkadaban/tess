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

**A local unprivileged user or malware running as the user.** Cannot obtain `K` from `tessd`: only
root peers (PAM running inside gdm, sudo, polkit, su) receive it, decided by `SO_PEERCRED`, not by
anything in the message. Cannot drive the TPM directly: `/dev/tpmrm0` is not granted to users.
Can burn PIN attempts only by going through PAM, which is rate-limited by the TPM.

**A root process on a running machine, with the hardened profile.** See the next section.

## Root on a running machine

Without the optional guard, root can do anything, including reading `tessd` memory while it holds
`K`, so this is out of scope. With `tess-guard` (BPF-LSM, armed at boot, `lockdown=confidentiality`
recommended) root additionally cannot:

- open `/dev/tpm0` or `/dev/tpmrm0` (only the `tessd` binary can),
- ptrace `tessd` or PID 1, or read their memory through `/proc`,
- kill `tessd` (only systemd can stop it),
- call `bpf()` at all (only PID 1 can), so the guard cannot be inspected or detached,
- unpin or unmount the guard, modify, rename, or delete the `tessd` binary,
- kexec into another kernel.

What root **can still do**, and why this is not Windows VBS:

- Read the keyring secret from the memory of `gdm-session-worker` or `gnome-keyring-daemon`, which
  are not protected. More simply, root can impersonate the user on D-Bus and ask
  `gnome-keyring-daemon` for every secret. The secrets themselves live in an ordinary process.
- Edit the PAM configuration to record the PIN the next time it is typed, then sign in with it.
- Reboot with different kernel parameters (for example without the bpf LSM). This does not change
  PCR 7, so the TPM still releases `K`, but only with the PIN.

Windows protects equivalent material with Virtualization-Based Security: a separate hypervisor
partition that the normal kernel cannot read. Linux has no production equivalent on commodity
hardware. Microsoft's Hyper-V "LVBS" patches (RFC, September 2026) boot a secure kernel but provide
no services yet; Heki is research. When one of these lands, `tessd` and the TPM path are the natural
things to move into it. Until then the honest claim is: the guard raises the cost of runtime attacks
on the credential path, and the TPM gives a hard at-rest and anti-hammering guarantee.

## Face

Face is a **re-authentication convenience**, not a credential:

- It never releases `K`. It can only answer "this is the enrolled person" at the lock screen,
  sudo, or polkit after a PIN or password sign-in this boot. After a reboot (or `tessd` restart) the
  first sign-in must be the PIN or password, because that is the moment `K` is needed.
- After 5 consecutive face failures, face is disabled until the next PIN or password sign-in.
- In the mock evaluation another person was accepted in 2 of 10,000 attempts (about 1 in 1,000
  per PIN sign-in with the attempt limit). That is far weaker than a PIN.
- Windows Hello's face path runs inside VBS with a protected camera link (Enhanced Sign-in
  Security). External cameras such as the Logitech Brio are excluded from that even on Windows.
  On Linux the camera frames and the matcher run in ordinary root userspace.
- Presentation attacks: a phone screen, a visible-light photo print, and an empty scene were
  rejected in 100% of evaluated sessions. A print of a near-infrared photo of the user was accepted
  in 10.6% of held-out attempts in the mock evaluation (see `docs/face-evaluation.md`). There is no
  depth sensor, so a determined attacker with a good NIR print or a mask may succeed. This is why
  face is limited to re-authentication after a knowledge-factor sign-in.

## Recovery and failure modes

- Forgotten PIN, changed Secure Boot state, or a password reset by root: `tessctl recover` with the
  recovery code and the login password re-seals both bindings to the current boot state.
- Lost recovery code and forgotten PIN: sign in with the password. If the password binding is
  intact, `tessctl unenroll` hands the keyring back to the password.
- `tessd` down or hung: PAM gives up after 3 seconds and `pam_unix` handles the password. The
  keyring stays locked for that session (GNOME will prompt for it).
- Updating `tessd` while the guard is armed is refused by design. Disable `tess-guard.service`,
  reboot, update, re-enable, reboot.
