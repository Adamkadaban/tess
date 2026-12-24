# Changelog

Versions follow [Semantic Versioning](https://semver.org).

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
