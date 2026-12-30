# Changelog

Versions follow [Semantic Versioning](https://semver.org).

## 0.8.1 (2026-12-30)

- After updating from 0.7 or earlier, face works again once you sign out and back in. The lock screen now says so, and not
  "No face found".
- What the camera says on the lock screen no longer moves onto your picture.
- Face asks for your PIN once after Tess was updated. The lock screen now mentions the update, and drops the note once
  you typed it.
- If the PIN stops because the kernel is signed with a different key, the lock screen and Tess say so.

## 0.8.0 (2026-12-29)

- Your PIN keeps working after most Secure Boot updates. Until now, each of them ended it. For a PIN you already have,
  this starts once you have used it with this version. If it stopped already, set a new one.
- When the PIN does stop, the lock screen and Tess say why.
- Removing a face or changing its settings stops older checks. Updating does not turn on Skip Color Check for you.
- Always Ask for a Head Turn applies even if the computer is set to passive checks. Face cannot extend the 72-hour limit.
- The lock screen retires old camera requests when you type or when the extension is disabled.
- A failed check after a face was compared counts, even if the color view was too dark. A check that never compared
  anyone does not. Unsupported PAM services or an age above 72 hours disable face, not password sign-in.
- Updating preserves the setting stored by 0.7, which may have enabled Skip Color Check by default. You can turn it off
  without entering a credential. Earlier records with no such setting keep checking color.

## 0.7.1 (2026-12-25)

- The lock screen starts with what you unlocked with last, also after signing out. If that was your PIN, the camera stays off
  until you pick Face.

## 0.7.0 (2026-12-25)

- After a restart or logging out, you sign in with your password as usual. That opens your saved passwords too. The PIN and
  face work once you are signed in.
- The PIN is faster, because tess asks the TPM for less. The camera starts sooner too.
- New setting: Skip Color Check. Face is faster and works in the dark, but is easier to fool with an infrared photo. It is on
  unless you turn it off, also if you already use face. Always Check in Color stays on if you had it on.

## 0.6.0 (2026-12-24)

- Pick face, PIN or password at the lock screen, or just start typing.
- No Enter needed for the PIN there, unless you got it wrong 3 times.
- The camera stops when you type, or pick PIN or password.
- Press Enter to try face again.
- If you lock the screen yourself, face waits for a key press or click. Moving the mouse is not enough.
- New setting: Always Check in Color. Harder to fool, but won't work in the dark.
- Use at least 4 digits for a PIN. 6 or more is better.
- If several people have a PIN, one of them can no longer use up the tries of the others.
- The camera only looks for you while your session is on screen.
- The PIN stops working if someone makes the TPM allow more guesses.
- Many small fixes from security reviews and formal checks. See `verify`.
- A dark room no longer uses up face tries.
- With a fingerprint reader set up for `sudo`, the reader goes first and Tess second.
- After updating, set up your PIN and face again.

## 0.5.1 (2026-12-24)

- Setting up a face shows the camera picture and which way to turn again. In 0.5.0 the window stayed empty.
- Shorter text in the app.

## 0.5.0 (2026-12-24)

- Tess no longer has fields for your current PIN or password. Your desktop asks for them in its own window, and one
  answer is good for five minutes, so setting up a PIN and then your face asks only once.
- Downloading the face models no longer needs an administrator.
- After an administrator changed your password, face no longer has to be set up again.
- Shorter, clearer text throughout the app.

## 0.4.0 (2026-12-24)

- tess no longer stores your login password, not even encrypted. Upgrading removes the copy that 0.3 kept. Your PIN and
  face stay.
- So a PIN sign-in no longer opens your saved passwords. GNOME asks for your password when an app first needs one.
- Changing the PIN takes the current PIN. Your password works too, for example if you forgot the PIN.
- The runtime guard is gone. Its main purpose was to protect the stored password.

## 0.3.1 (2026-12-24)

Fixes from security and reliability reviews.

- A new account no longer inherits the PIN of a deleted one that had the same user ID.
- Locking an account now stops its PIN and face too.
- Face stops reliably when you type, also with the digit that wakes the screen.
- A camera without a serial number can no longer be imitated by one whose serial number looks like a USB port.
- Computers without a TPM no longer wait 90 seconds at every start, and people without a PIN never wait for the TPM.
- A busy or stuck tessd cannot hold up a sign-in, and one user cannot use it up for the others.
- A camera that is plugged in after starting works without a restart. With two infrared cameras, Tess uses the right one.
- Tess says so when the PIN is not connected to sign-in, when settings are damaged, when an account is not supported, and
  when a camera's infrared light stays off.
- The PIN is refused for SSH through a tunnel too.
- The runtime guard also covers whole disks, raw disk commands, device mapper, files opened by handle, signals from files,
  resource limits, and processes that claim to be tessd. It refuses to arm on Btrfs, and is now marked as experimental.
- Faces set up with 0.3.0 have to be set up again.

## 0.3.0 (2026-12-24)

- There is no recovery code any more. The GNOME keyring stays encrypted with your login password, and the TPM keeps
  that password for the PIN. Whatever happens to the PIN, the TPM or tess, your password opens everything.
- Changing the PIN asks for your password, so it also works if you forgot the PIN.
- tess can be removed at any time.
- `tessctl set-pin` and `tessctl turn-off` replace `enroll`, `change-pin`, `recover`, `unenroll` and `start-over`.
- Turn PIN sign-in off before upgrading from 0.2.0, then set it up again.

## 0.2.0 (2026-12-23)

First release.

- PIN sign-in, checked by the TPM, that also opens the GNOME keyring
- Face unlock at the GNOME 48 lock screen with an infrared camera
- The Tess app and `tessctl` to set both up
- A recovery code
- An optional runtime guard against root
- A Debian package for amd64
