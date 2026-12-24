# Guide

The Tess app does the everyday things. `tessctl` does the same in a terminal, and a little more.

## Commands

```sh
tessctl set-pin       # set up a PIN, or replace it
tessctl status
tessctl turn-off      # forget the PIN and the face
tessctl face remove
```

A PIN has 4 to 16 digits. Easy ones like 1234 are refused.

## If something goes wrong

Your password always signs you in and opens your saved passwords.

- **Your home folder is encrypted with your password** (fscrypt, eCryptfs or pam_mount): use the password at the login
  screen, because a PIN cannot unlock those files. The PIN is fine for the lock screen and `sudo`.
- **Tess says that your account has no password on this computer:** accounts from a company server (LDAP, SSSD) and
  systemd-homed are not supported.
- **You forgot the PIN:** choose **Change PIN** in Tess. It asks for your password, not the old PIN.
- **The PIN stopped working after an update:** set a new one the same way. This happens when an update changes the Secure
  Boot keys, or when the TPM was cleared.
- **You changed your password:** the PIN keeps working.
- **An administrator changed your password:** the PIN keeps working too. If you sign in with the new password, GNOME asks
  for the old one to open your saved passwords, as it always does. Do not turn the PIN off if you forgot the old
  password: only the PIN still opens them. After a restart, face waits for the PIN.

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

If setup says that the camera sees only darkness, its infrared light did not turn on. Some laptops need extra setup on
Linux for that, for example with [linux-enable-ir-emitter](https://github.com/EmixamPP/linux-enable-ir-emitter), which we
have not tested.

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

Optional, experimental, and not in the app. The guard is a set of kernel rules that keep even root away from the TPM, the
memory of tess and the keyring, and everything under `/usr`, until the next restart. The
[threat model](threat-model.md) lists what it stops and what it does not.

It needs the `bpf` security module, which Debian 13 turns on, and does not work on Btrfs.

1. Add `lockdown=confidentiality` to the kernel command line and restart.
2. Run `sudo systemctl enable tess-guard` and restart again.
3. Stop the system from storing core dumps, which could contain your password. Put this in
   `/etc/systemd/coredump.conf.d/tess.conf`:

   ```ini
   [Coredump]
   Storage=none
   ```

While the guard is on, nothing can be installed or updated, USB drives cannot be formatted, encrypted external drives
cannot be unlocked, folders cannot be shared over NFS, drives cannot be resized with LVM, and tools that read a disk's
health with raw commands fail. To update, run `sudo systemctl disable tess-guard`, restart, update, enable it again and
restart.

## Uninstall

Run `sudo apt remove tess`. Your password and saved passwords stay as they are.
