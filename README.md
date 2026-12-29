<div align="center">

<img src="ui/icons/io.github.adamkadaban.Tess.svg" width="112" alt="">

# tess

Unlock Linux with a PIN or your face.

[Install](#install) · [Guide](docs/guide.md) · [Security](docs/threat-model.md) · [Contributing](CONTRIBUTING.md)

<img src="docs/images/lock.png" width="720" alt="The GNOME lock screen looking for a face, with buttons for face, PIN and password">

</div>

- **PIN.** Works at the lock screen, for `sudo` and in password dialogs. Your TPM checks it and limits guessing.
- **Face.** Look at an infrared camera to unlock the GNOME lock screen.
- **Pick one.** Use face, PIN or password at the lock screen. No Enter needed for the PIN.
- **Your password always works**, even if the PIN, the TPM or tess itself breaks. tess does not store it.

## Install

You need Debian 13, a TPM 2.0 and Secure Boot. Any computer that supports Windows 11 has both. Face also needs GNOME
48 and an infrared USB camera (tested with the Logitech Brio).

Download the `.deb` from [Releases](https://github.com/Adamkadaban/tess/releases/latest), then:

```sh
sudo apt install ./tess_*_"$(dpkg --print-architecture)".deb
```

Sign out and back in, open **Tess**, and choose **Set Up PIN**. To uninstall, run `sudo apt remove tess`.

After a restart or logging out, sign in with your password as usual. That also unlocks your saved passwords (the login
keyring). From then on, use your PIN or face.

<div align="center">
<img src="docs/images/settings.png" width="460" alt="Tess with a PIN and face set up">
</div>

## Other desktops

tess is made for GNOME. On [KDE Plasma 6](docs/guide.md#other-desktops) the PIN works for `sudo`, but not at the lock
screen, and there is no face unlock. Other desktops and distributions
are untested.

## How safe is it?

Your PIN only works on your computer, and the TPM in it blocks repeated guesses. tess does not replace disk
encryption, so use LUKS if your computer could get stolen.

Face is weaker. In simulated tests, 3 of about 1.1 million attempts by strangers got in, and about 1 in 10 with a good
infrared photo of you with the color check skipped. New setups check color by default. Face is off until you set it up, never works
right after a restart, and turns off after five failed tries.

No outside audit has been done. See the [threat model](docs/threat-model.md) and
[how face was tested](docs/face-evaluation.md). Please report problems [privately](SECURITY.md).

## Why "tess"?

Short for *tessera*, a token Romans showed to get in.

## License

[MIT](LICENSE). The face models are downloaded separately, and one of them may not allow commercial use. See
[docs/models.md](docs/models.md).
