# Guide

Use the Tess app for everyday setup, or `tessctl` in the terminal for the same options and more.

## Commands

```sh
tessctl set-pin       # set up a PIN, or replace it
tessctl status
tessctl turn-off      # forget the PIN and the face
tessctl face remove
```

A PIN has 4 to 16 digits. Use 6 or more if you can. Easy ones like 1234 are refused.

Before the app changes how you sign in, your desktop asks for your PIN or password in its own window, never in Tess. One
answer is good for five minutes. `tessctl` asks in the terminal.

## The lock screen

Click **Face**, **PIN** or **Password**, use the arrow keys, or just start typing. Digits go to the PIN, unless you used
your password last time. No Enter needed for the PIN, unless you got it wrong 3 times. The camera stops when you type, or
pick PIN or Password.

After too many wrong PINs, use your password for a while. The login screen and `sudo` have one field for both, and need
Enter.

A fingerprint reader works next to Tess. Where both are on, such as `sudo`, the reader goes first.

## If something goes wrong

Your login password always signs you in and unlocks your saved passwords.

- **GNOME asks for your password after you signed in with the PIN:** it needs that to open your saved passwords. Type it
  once, or sign in with the password after a restart.
- **Your home folder is encrypted with your password** (fscrypt, eCryptfs or pam_mount): use the password at the login
  screen, because a PIN cannot unlock those files. The PIN is fine for the lock screen and `sudo`.
- **Tess says that your account has no password on this computer:** accounts from a company server (LDAP, SSSD) and
  systemd-homed are not supported.
- **You forgot the PIN:** choose **Change PIN** in Tess. When your desktop asks for your PIN or password, use the password.
- **The PIN stopped working after an update:** set a new one with your password. This happens when an update
  changes the Secure Boot keys, or when the TPM was cleared.
- **You changed your password:** the PIN keeps working.
- **An administrator changed your password:** the PIN keeps working too. The first time after a restart, face waits for the
  PIN and not for the new password. GNOME asks for the old password to open your saved passwords, as it does without tess.

## Face

Choose **Set Up Face** in Tess. The first time, it downloads the recognition models (68 MB).
Then look straight at the camera and turn your head as it asks. No pictures are stored.

If the screen locked itself, wake it and look at the camera. If you locked it, or the computer slept, press a key or click
first. Otherwise it could unlock while you walk away. tess checks you in infrared, then in color. If the
room is too dark for color, it asks you to turn your head a little. Start typing to use the PIN instead.

You need your PIN or password once after each restart, and again after 72 hours. Five failed tries turn face off
until then.

**Always Ask for a Head Turn** is slower, but harder to fool with a photo.

**Always Check in Color** is harder to fool with a video, but won't work in the dark.

Settings for administrators are in `/etc/tess/face.toml`. Do not add `sudo` to `services`: any program you run
could then become root while you sit in front of the camera.

If setup says that the camera sees only darkness, its infrared light did not turn on. Some laptops need extra setup on
Linux for that, for example with [linux-enable-ir-emitter](https://github.com/EmixamPP/linux-enable-ir-emitter), which we
have not tested.

To try your camera without installing tess, run `tools/camera-test.sh` from the source. It needs a Rust
toolchain and saves scores, but no pictures.

## Other desktops

On KDE Plasma 6.3 (Debian 13, SDDM):

- Works: setting up a PIN in Tess, the login screen and `sudo`.
- **The lock screen takes only your password.** KDE checks it without root rights, and tess accepts sign-in
  requests only from root.
- **KWallet stays locked after a PIN sign-in**, because it needs your password.
- No face unlock. It relies on an extension for the GNOME lock screen.

There is only a Debian package. tess connects to sign-in through `pam-auth-update`, which only Debian and its
relatives have, so an `.rpm` would install without doing anything.

## Uninstall

Run `sudo apt remove tess`. Your password and saved passwords stay as they are.
