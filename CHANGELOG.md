# Changelog

Versions follow [Semantic Versioning](https://semver.org).

## 0.2.0 (2026-12-23)

First packaged release.

### Added

- Debian packages `tess` and `tess-face-models` (`tools/build-deb.sh`). `tess` refuses to be removed while
  someone still has a PIN, because their saved passwords could not be unlocked any more, and refuses to be
  changed while the runtime guard is armed.
- The settings window is now an app called Tess, with its own icon, that the GNOME search finds.
- Face refuses someone who is clearly another person in color, instead of asking for a head turn.
- `tessctl start-over`, and the same in Tess, for a lost recovery code after the Secure Boot state changed.
  Before, nothing could turn tess off in that state.
- `face-eval color` measures the look in color on a folder of photos.
- A clear message when the TPM has an owner password, is missing, or is switched off.

### Changed

- Skipping the head turn takes a closer match in color (4.0 instead of 3.5).
- The face models are loaded only if someone uses face, which saves about 150 MB for everyone else.

### Fixed

- A look in color that was cut short by typing no longer counts as "too dark", which skipped color for 20 seconds.
- `tessctl unenroll --with-pin` works after an administrator changed the login password.
- `docs/face-evaluation.md` counted one volunteer who is in the test data twice as two people who look alike.
