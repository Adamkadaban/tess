# Guide

The Tess app does the everyday things. `tessctl` does the same in a terminal, and a little more.

## Commands

```sh
tessctl enroll        # set up a PIN
tessctl status        # what is set up, and whether it works right now
tessctl change-pin
tessctl recover       # new PIN, using the recovery code
tessctl unenroll      # turn tess off and give the keyring back to your password
tessctl face remove
```

A PIN has 4 to 16 digits. Easy ones like 1234 are refused.

## Recovery

- **Forgot the PIN:** sign in with your password, then use the recovery code to set a new PIN.
- **Secure Boot changed or the TPM was cleared:** use the recovery code. Your password still signs you in, but
  your saved passwords stay locked until then.
- **You changed your password:** nothing to do.
- **An administrator changed your password:** use the recovery code, or run `tessctl unenroll --with-pin`.
- **Lost the recovery code while the PIN works:** turn PIN sign-in off and set it up again to get a new one.
- **Lost the code and nothing else works:** `tessctl start-over` turns tess off and gives you an empty keyring.
  The old saved passwords are gone.

## Face

Choose **Set Up Face** in Tess. The first time, it downloads the recognition models (68 MB), which an administrator
has to approve. Then look straight at the camera and turn your head as it asks. No pictures are stored.

At the lock screen, wake the screen and look at the camera. tess checks you in infrared, then in color. If the
room is too dark for color, it asks you to turn your head a little. Start typing to use the PIN instead.

You need your PIN or password once after each restart, and again after 72 hours. Five failed tries turn face off
until then.

**Always Ask for a Head Turn** is slower and harder to fool with a picture.

Settings for administrators are in `/etc/tess/face.toml`. Do not add `sudo` to `services`: any program you run
could then become root while you sit in front of the camera.

To try your camera without installing tess, run `tools/camera-test.sh` from the source. It needs a Rust
toolchain and saves scores, but no pictures.

## Other desktops

On KDE Plasma 6.3 (Debian 13, SDDM):

- Works: setting up a PIN in Tess, the login screen, `sudo`, and opening the GNOME keyring.
- **The lock screen takes only your password.** KDE checks it without root rights, and tess accepts sign-in
  requests only from root.
- **KWallet stays locked after a PIN sign-in**, because it needs your real password.
- No face unlock. It relies on an extension for the GNOME lock screen.

There is only a Debian package. tess connects to sign-in through `pam-auth-update`, which only Debian and its
relatives have, so an `.rpm` would install without doing anything.

## Runtime guard

Optional, and not in the app. The guard is a set of kernel rules that keep even root away from the TPM, the
memory of tess and the keyring, and everything under `/usr`, until the next restart. The
[threat model](threat-model.md) lists what it stops and what it does not.

It needs the `bpf` security module, which Debian 13 turns on.

1. Add `lockdown=confidentiality` to the kernel command line and restart.
2. Run `sudo systemctl enable tess-guard` and restart again.
3. Stop the system from storing core dumps, which could contain the keyring secret. Put this in
   `/etc/systemd/coredump.conf.d/tess.conf`:

   ```ini
   [Coredump]
   Storage=none
   ```

While the guard is on, nothing can be installed or updated. To update, run
`sudo systemctl disable tess-guard`, restart, update, enable it again and restart.

## Uninstall

Everyone with a PIN turns it off first, in Tess or with `tessctl unenroll`. The package refuses to go until then,
because their saved passwords would stay locked. Then run `sudo apt remove tess`.
