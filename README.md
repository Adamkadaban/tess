# tess

Windows-Hello-style sign-in for Linux, backed by the TPM.

At the login screen, lock screen, `sudo`, or a polkit prompt you type a short PIN (or your normal
password). The TPM decides whether it is right, limits wrong guesses in hardware, and only then
releases the secret that unlocks your GNOME login keyring. After that first sign-in, your face can
unlock the lock screen without typing.

## Features

- **PIN sign-in checked by the TPM.** The keyring secret is sealed in the TPM under your PIN and
  bound to your Secure Boot state. Wrong guesses are counted and locked out by the TPM itself.
- **One prompt for PIN or password.** Your password keeps working everywhere, also unlocks the
  keyring through the TPM, and is checked before the TPM so typos never cost lockout attempts.
- **Keyring unlocks with no extra step**, through GNOME's own `pam_gnome_keyring`.
- **Never freezes login.** If the daemon is slow or stopped, PAM falls back to the password within
  3 seconds.
- **Offline recovery code** for a forgotten PIN or a Secure Boot change.
- **Optional face re-authentication** with an IR camera (calibrated against a Logitech Brio
  profile), after a PIN or password sign-in.
- **The keyring secret never leaves tessd** except into your own, verified `gnome-keyring-daemon`.
  PAM, the CLI, and the daemon socket never see it, not even as root.
- **Optional runtime guard** (BPF-LSM) that keeps even root away from the TPM, from the memory of
  tessd and gnome-keyring, and from the tess state, until the next reboot.

## How it works

`tessd` is a small root daemon and the only program that talks to the TPM. It runs in a tight
systemd sandbox whose only capabilities are switching to your uid. `pam_tess.so` sits first in the
PAM `auth` stack. When you type at the prompt, it asks `tessd` over a Unix socket. On success
`tessd` unlocks your login keyring itself, by talking to your `gnome-keyring-daemon` over its
control socket after checking that it really is the installed daemon. `tessctl` is the command line
for enrolling and managing your PIN.

Read `docs/threat-model.md` for exactly what is and is not protected, and
`docs/face-evaluation.md` for how face recognition was calibrated.

## Requirements

- Debian 13 with GNOME (other PAM-based distributions should work but are untested)
- TPM 2.0 (`/dev/tpmrm0`) and Secure Boot
- For the guard: the `bpf` LSM active (`cat /sys/kernel/security/lsm`); Debian 13 enables it
- For face: an IR camera that exposes an 8-bit `GREY` V4L2 node

Build dependencies: `build-essential pkg-config clang libtss2-dev libpam0g-dev libcrypt-dev
libbpf-dev libelf-dev zlib1g-dev bpftool` and a Rust toolchain.

## Install

    git clone https://github.com/Adamkadaban/LinuxTPMKeyring-v2.git
    cd LinuxTPMKeyring-v2
    ./deploy/install.sh              # or ./deploy/install.sh --hardened to arm the guard at boot

The installer builds everything, installs `tessd` as a systemd service, and adds `pam_tess` to the
`auth` and `password` stacks with `pam-auth-update`.

## Enroll

Run this as yourself while signed in to the desktop (your `gnome-keyring-daemon` must be running):

    tessctl enroll

It asks for your login password and a new PIN (4 to 16 digits), re-keys your existing login keyring
in place (every item is kept), and prints a **recovery code**. Write it down and keep it offline.

Then sign out and back in with your PIN.

## Everyday use

    tessctl status          # enrollment, boot state, TPM failure count, face state
    tessctl change-pin
    tessctl recover         # recovery code + password: new PIN, re-bind to current boot state
    tessctl unenroll        # hand the keyring back to your password and remove tess data

Changing your password with `passwd` updates the TPM binding automatically. If an administrator
resets your password, run `tessctl recover` once.

## Face

1. Fetch the models and install the example configuration:

       sudo ./tools/fetch-models.sh /usr/share/tess/models
       sudo install -D -m 0644 deploy/face.toml.example /etc/tess/face.toml
       sudo systemctl restart tessd

2. Sign in with your PIN or password, then enroll: look straight at the camera, then turn your head a
   little left, right, up and down, with and without glasses if you wear them:

       tessctl face enroll

To try face unlock with your camera before installing anything, run `tools/camera-test.sh`. It opens a
window that guides you through enrolling and unlocking, with the scores behind each decision. It needs
the Rust toolchain, enrolls you in memory, and saves scores and timings but no pictures.

Enrolling asks for your PIN or password. Afterwards face unlocks the lock screen: look at the camera,
then turn your head a little to show you are not a photo. It works once you have signed in with your
PIN or password since the last restart and within the last 72 hours, only with the camera you enrolled
with, and it never releases the keyring secret on its own.

Face is a convenience, weaker than the PIN. Someone with a photo of you and enough preparation may be
able to fool it, as `docs/face-evaluation.md` measures. It is off until you set it up; leave it off if
that worries you.

`/etc/tess/face.toml` has switches for the head turn, the time limit, and which services may use face.
Leave `sudo` out: any program running as you could then get root whenever you are at your desk.

## Hardened profile

Add `lockdown=confidentiality` to the kernel command line, then run
`./deploy/install.sh --hardened`. It enables `tess-guard.service`, which arms a BPF-LSM policy at
boot (and refuses to without confidentiality lockdown). While armed, nobody, root included, can
open the TPM device except `tessd`, read or inject into `tessd` or `gnome-keyring-daemon`, touch the
tess state, use `bpf()`, or change anything under `/usr`. See `docs/threat-model.md` for the exact
list and what root can still do.

Because `/usr` is read-only while armed, updates need a disarmed boot:
`sudo systemctl disable tess-guard`, reboot, update, `sudo systemctl enable tess-guard`, reboot.

## Uninstall

Every user runs `tessctl unenroll` first, then:

    ./deploy/install.sh --uninstall

## Testing

Tests that touch a TPM, PAM, or a keyring run only on a dedicated test machine, never on your
own computer. `deploy/azure/provision.sh` creates a Debian 13 Trusted Launch VM with a real vTPM.
On it:

    ./deploy/install.sh
    tests/e2e.sh        # 53 checks: enrollment, PIN and password sign-in, lockout handling, recovery
    tests/face.sh SESSIONS MODELS   # 46 checks through PAM with a mock IR camera
    tests/camera.sh SESSIONS        # 13 checks with a software USB IR camera (needs linux-image-amd64)
    tests/guard.sh      # 42 checks: arms the guard, root denied (each with a control), sign-in works
    tests/reboot.sh     # after a reboot with the guard enabled

`cargo test --workspace` runs the unit tests and needs no hardware.

## License

MIT. The face models are downloaded separately and carry their own licenses (YuNet MIT, EdgeFace
BSD-3, SFace Apache-2.0, FRIR MIT, FLIR MIT).
