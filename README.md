# tess

Windows-Hello-style sign-in for Linux, backed by the TPM.

At the login screen, lock screen, `sudo`, or a polkit prompt you type a short PIN (or your normal
password). The TPM decides whether it is right, limits wrong guesses in hardware, and only then
releases the secret that unlocks your GNOME login keyring. After that first sign-in, you can unlock
the lock screen by looking at the camera, while the PIN field stays ready.

## Features

- **PIN sign-in checked by the TPM.** The keyring secret is sealed in the TPM under your PIN and
  bound to your Secure Boot state. Wrong guesses are counted and locked out by the TPM itself.
- **One prompt for PIN or password.** Your password keeps working everywhere, also unlocks the
  keyring through the TPM, and is checked before the TPM so typos never cost lockout attempts.
- **Keyring unlocks with no extra step**, through GNOME's own `pam_gnome_keyring`.
- **Never freezes login.** If the daemon is slow or stopped, PAM falls back to the password within
  3 seconds.
- **Offline recovery code** for a forgotten PIN or a Secure Boot change.
- **An app**, "Tess", to set up and change everything. `tessctl` does the same in the terminal.
- **Optional face unlock** at the GNOME lock screen with an infrared camera, after a PIN or password
  sign-in. It runs next to the PIN field, and typing stops the camera.
- **The keyring secret never leaves tessd** except into your own, verified `gnome-keyring-daemon`.
  PAM, the CLI, and the daemon socket never see it, not even as root.
- **Optional runtime guard** (BPF-LSM) that keeps even root away from the TPM, from the memory of
  tessd and gnome-keyring, and from the tess state, until the next reboot.

<p>
  <img src="docs/images/start.png" width="49%" alt="The Tess app before a PIN is set up">
  <img src="docs/images/settings.png" width="49%" alt="The Tess app with a PIN and a face set up">
</p>

## How it works

`tessd` is a small root daemon and the only program that talks to the TPM. It runs in a tight
systemd sandbox whose only capabilities are switching to your uid. `pam_tess.so` sits first in the
PAM `auth` stack. When you type at the prompt, it asks `tessd` over a Unix socket. On success
`tessd` unlocks your login keyring itself, by talking to your `gnome-keyring-daemon` over its
control socket after checking that it is the installed daemon. A small GNOME Shell extension starts
face at the lock screen; it takes no decisions.

Read `docs/threat-model.md` for exactly what is and is not protected, and
`docs/face-evaluation.md` for how face recognition was calibrated.

## Requirements

- Debian 13 with GNOME (other PAM-based distributions should work but are untested)
- TPM 2.0 (`/dev/tpmrm0`) and Secure Boot
- For the guard: the `bpf` LSM active (`cat /sys/kernel/security/lsm`); Debian 13 enables it
- For face: GNOME 48 and an infrared camera that exposes an 8-bit `GREY` V4L2 node, such as the
  Logitech Brio. With a color sensor in the same camera, the head turn can usually be skipped

Build dependencies: `build-essential debhelper pkg-config clang libtss2-dev libpam0g-dev libcrypt-dev
libbpf-dev libelf-dev zlib1g-dev bpftool` and a Rust toolchain.

## Install

    git clone https://github.com/Adamkadaban/LinuxTPMKeyring-v2.git
    cd LinuxTPMKeyring-v2
    ./deploy/install.sh              # or ./deploy/install.sh --hardened to arm the guard at boot

This builds two Debian packages with `tools/build-deb.sh` and installs them: `tess`, and `tess-face-models`,
which is only needed for face. With packages that someone built already, all it takes is

    sudo apt install ./tess_*.deb ./tess-face-models_*.deb

The package runs `tessd` as a systemd service and adds `pam_tess` to the `auth` and `password` stacks with
`pam-auth-update`. Nothing changes for anyone until they set up a PIN. Sign out and back in once so that
GNOME finds the extension.

## Enroll

Open **Tess** from the app overview while signed in to the desktop, or run this as yourself:

    tessctl enroll

It asks for your login password and a new PIN (4 to 16 digits, nothing like 1234), re-keys your existing login keyring
in place (every item is kept), and prints a **recovery code**. Write it down and keep it offline. An update
of the Secure Boot keys, by the firmware, `fwupd` or Windows on the same computer, locks your saved passwords
until you enter it.

Then sign out and back in with your PIN.

## Everyday use

    tessctl status          # enrollment, boot state, TPM failure count, face state
    tessctl change-pin
    tessctl recover         # recovery code + password: new PIN, re-bind to current boot state
    tessctl unenroll        # hand the keyring back to your password and remove tess data
    tessctl start-over      # recovery code lost and nothing else works: give up the saved passwords

Changing your password with `passwd` updates the TPM binding automatically. If an administrator
resets your password, run `tessctl recover` once.

## Face

Set it up in **Tess**, or with `tessctl face enroll`. It asks for your PIN or password, then you
look straight at the camera and turn your head a little left, right, up and down. If you sometimes wear
glasses, try both; set it up the way you usually look.

At the lock screen, press a key or wake the screen and look at the camera. tess recognizes you in
infrared, then takes a quick look in color. If it is too dark for that, or the colors are not
convincing, it asks for a slight head turn; if it clearly sees someone else in color, it refuses. Start typing at any time to use the PIN instead.

**Always ask for a head turn** in the settings (`tessctl face always-turn true`) asks every time and
insists on both checks. It is slower and harder to fool with a picture of you. Switching it off again
needs the PIN.

Face works once you have signed in with your PIN or password since the last restart and within the last
72 hours, only with the camera you set it up with, and stops after five failed tries. It never signs you
in at the login screen and never releases the keyring secret.

Face is a convenience, weaker than the PIN. Someone with a photo of you and enough preparation may be
able to fool it, as `docs/face-evaluation.md` measures. It is off until you set it up; leave it off if
that worries you.

`/etc/tess/face.toml` has switches for all of this. Leave `sudo` out of `services`: any program running
as you could then get root whenever you are at your desk. On other desktops, add the PAM service of your
lock screen there; face then runs before the PIN prompt instead of next to it.

To try face with your camera before installing anything, run `tools/camera-test.sh`. It opens a window
that guides you through setting up and unlocking, with the scores behind each decision. It needs the
Rust toolchain, keeps your face in memory only, and saves scores and timings but no pictures.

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

Everyone who set up a PIN first chooses **Turn Off PIN Sign-In** in Tess, or runs `tessctl unenroll`. That
gives their saved passwords back to the login password. Until then the package refuses to go. Then:

    sudo apt remove tess && sudo apt remove tess-face-models

## Testing

Tests that touch a TPM, PAM, or a keyring run only on a dedicated test machine, never on your
own computer. `deploy/azure/provision.sh` creates a Debian 13 Trusted Launch VM with a real vTPM.
On it:

    ./deploy/install.sh
    tests/e2e.sh        # 84 checks: enrollment, PIN and password sign-in, lockout handling, recovery
    tests/face.sh SESSIONS MODELS   # 57 checks through PAM with a mock IR camera
    tests/camera.sh SESSIONS        # 13 checks with a software USB IR camera (needs linux-image-amd64)
    tests/guard.sh      # 42 checks: arms the guard, root denied (each with a control), sign-in works
    tests/reboot.sh     # after a reboot with the guard enabled
    tests/lockscreen.sh SCENES MODELS   # 26 checks: the real GNOME greeter and lock screen (needs a desktop)

`cargo test --workspace` runs the unit tests and needs no hardware.

## License

MIT. The face models are downloaded separately and carry their own licenses: YuNet, FRIR and FLIR are MIT,
SFace is Apache-2.0. EdgeFace is BSD-3-Clause in its authors' code repository but CC-BY-NC-SA-4.0 on their
Hugging Face page, so assume it is not for commercial use. `debian/tess-face-models.copyright` has the
sources.
