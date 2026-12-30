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

The lock screen starts with whatever you unlocked with last. To switch, click **Face**, **PIN** or **Password**, use the
arrow keys, or just start typing. Digits go to the PIN, unless your password was the last thing you typed there. No Enter
needed for the PIN, unless you got it wrong 3 times. The camera stops when you type, or pick PIN or Password.

After too many wrong PINs, use your password for a while. `sudo` has one field for both, and needs Enter.

The login screen takes only your password, after a restart and after logging out. Your PIN and face work once you are
signed in.

A fingerprint reader works next to Tess. Where both are on, such as `sudo`, the reader goes first.

## If something goes wrong

Your login password always signs you in and unlocks your saved passwords.

- **Tess says that your account has no password on this computer:** accounts from a company server (LDAP, SSSD) and
  systemd-homed are not supported.
- **You forgot the PIN:** choose **Change PIN** in Tess. When your desktop asks for your PIN or password, use the password.
- **After an update:** your PIN keeps working if the update only made Secure Boot stricter, or replaced Microsoft's old
  keys with their new ones. Sign in with your password once, as you do after every restart. Kernel updates from Debian
  do not change anything for the PIN.
- **The PIN stopped working:** the lock screen and Tess say why. Set a new one with your password. This happens when
  Secure Boot was turned off or trusts something new, when you start a kernel that is signed with a different key, or when
  the TPM was cleared. If Secure Boot was only turned off, turning it on again brings the PIN back.
- **You changed your password:** the PIN keeps working.
- **An administrator changed your password:** the PIN keeps working too. Face waits until you typed the PIN once. GNOME asks for the old password to open your saved passwords, as it does without tess.

## Face

Choose **Set Up Face** in Tess. The first time, an administrator approves installing the recognition models (68 MB).
Then look straight at the camera and turn your head as it asks. No pictures are stored.

If the screen locked itself, and you used your face last time, wake it and look at the camera. If you locked it, or the computer slept, press a key or click
first. Otherwise it could unlock while you walk away. Start typing to use the PIN instead.

Face works after you signed in with your password. It asks for your PIN or password again after 72 hours, or after five
failed tries.

New setups check color by default. If the room is too dark for color, tess asks you to turn your head a little.
**Skip Color Check** is faster and works in the dark, but someone with an infrared photo of you may get in.
Turning it on needs your PIN or password. Updating keeps your saved choice.
After this version uses your enrollment, versions 0.6 and 0.7 no longer use it. Your normal password still works
if you go back. Reinstalling this version recognizes the enrollment again if it was not removed or replaced.

**Always Ask for a Head Turn** is slower, but harder to fool with a photo.

**Always Check in Color** is harder to fool with a video, but won't work in the dark.

Settings for administrators are in `/etc/tess/face.toml`. Hardware face recognition is for `gdm-tess-face` only.
Invalid settings disable face, not password sign-in.
Hardware frame waits check for cancellation at least once per 50 ms of polling. This is not a bound on a blocked
driver call or on model inference. Capture deadlines may be at most 30 seconds for verification and 5 minutes for setup.

If setup says that the camera sees only darkness, its infrared light did not turn on. Some laptops need extra setup on
Linux for that, for example with [linux-enable-ir-emitter](https://github.com/EmixamPP/linux-enable-ir-emitter), which we
have not tested.

To try your camera without installing tess, run `tools/camera-test.sh` from the source. It needs a Rust
toolchain and saves scores, but no pictures.

## Other desktops

On KDE Plasma 6.3 (Debian 13, SDDM):

- Works: setting up a PIN in Tess, and `sudo`.
- **The lock screen takes only your password.** KDE checks it without root rights, and tess accepts sign-in
  requests only from root.
- No face unlock. It relies on an extension for the GNOME lock screen.

There is only a Debian package. tess connects to sign-in through `pam-auth-update`, which only Debian and its
relatives have, so an `.rpm` would install without doing anything.

## Uninstall

Run `sudo apt remove tess`. Your password and saved passwords stay as they are. Your Tess enrollment stays on disk
and works again if you reinstall. To remove the enrollment too, use `sudo apt purge tess`.
