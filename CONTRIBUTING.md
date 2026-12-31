# Contributing

## Build

On Debian 13, with a [Rust toolchain](https://rustup.rs):

```sh
sudo apt install build-essential debhelper pkg-config libtss2-dev libpam0g-dev libcrypt-dev
tools/build-deb.sh      # writes dist/tess_*.deb
```

## Layout

- `crates/tessd`: root daemon, the only program that uses the TPM
- `crates/tess-tpm`: sealing and unsealing
- `crates/tess-proto`: messages between tessd and everything else
- `crates/pam-tess`: the PAM module
- `crates/tessctl`: command line
- `crates/tess-face`: face recognition, and `face-eval` to measure it
- `ui`: the Tess app
- `gnome`: the lock screen extension
- `verify`: what must always be true, and what checks it

## Test

These are safe anywhere:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

So are these. They check that tess keeps the promises in `verify/PROPERTIES.md`. Run the one for what you changed:

```sh
verify/tla/run.sh       # what tessd decides, with TLA+
verify/lean/run.sh      # the same, proven in Lean
verify/kani.sh          # Rust code that decides or is unsafe, with Kani and Miri. Takes about an hour
verify/lockscreen.sh    # the lock screen, with Node and Z3. CI runs its two parts side by side
verify/refinement/run.sh # the Rust reserve decision and its Lean contract, with cargo-hax 0.5.1
verify/tla/run.sh replay # three fresh Rust engine traces through both Lean and TLA+
```

The rest changes users, PAM and the TPM. **Never run it on a computer you use.** `deploy/azure/provision.sh` creates a
VM with a virtual TPM for it, which also needs
`pamtester tpm2-tools libsecret-tools gnome-keyring libpam-gnome-keyring gnupg gpgv rsync`.

```sh
export TESS_TEST_VM=yes           # inside the disposable VM only
deploy/install.sh
tests/e2e.sh
tests/upgrade.sh OLD.deb NEW.deb  # repeat for 0.6.0, 0.7.1 and 0.8.0
tests/face.sh SESSIONS MODELS       # recordings made with tools/mockir
tests/camera.sh SESSIONS            # needs the linux-image-amd64 kernel
tests/lockscreen.sh SCENES MODELS   # needs GNOME
tests/app.sh SCENES MODELS          # after lockscreen.sh
tests/upgrade-session.sh OLD.deb NEW.deb SCENES MODELS # with someone signed in. Repeat for 0.7.1 and 0.8.0
tests/reboot.sh prepare             # restart, then:
tests/reboot.sh
tests/secure-boot.sh                # says how. Updates the VM's Secure Boot, so once per VM
```

CI runs device-free Rust checks, ABI comparisons on amd64 and arm64, and implementation-linked proof checks.
Use the dedicated VM for the TPM, PAM, camera and desktop tests.

For a release, use a clean checkout on the disposable VM with the verification tools and test fixtures installed.
It needs 16 GB of memory, a 128 GB disk, a desktop and the `linux-image` kernel of its architecture.
The dependency gate uses `cargo-audit` 0.23.0 and records the advisory database revision and a CycloneDX inventory
of every Rust package in `Cargo.lock`, including build and test dependencies.
Set `TESS_TEST_VM=yes`, then run `verify/release.sh prepare SESSIONS SCENES MODELS V0.6_DEB V0.7_DEB V0.8_DEB`. Supply
verified historical packages for the target architecture. Reboot and run
`verify/release.sh finish`. It writes the tested package, commit, tool versions, logs and SHA-256 manifest under
`dist/verified/`. A development build is not release evidence. On a separate trusted machine, run
`tools/sign-release.sh DIRECTORY EXPECTED_COMMIT SIGNING_FINGERPRINT`. Use output obtained directly from your trusted
builder. Publish the signed manifest with the matching package, `checksums`, `release.txt`, and the public tool,
fixture and configuration records,
not the `private` directory of raw test logs. The signing key does not belong on the test VM.

For the release workflow, put both `.deb` files and their signed `.evidence.tar.gz` files in a draft release.
Configure the armored public verification key in `TESS_RELEASE_PUBLIC_KEY` and require approval on the `release`
environment. Run **Publish a verified draft** from `main` for the existing tag. It rejects missing signatures,
unexpected assets, the wrong source or architecture, and assets changed since review. No signing key goes to GitHub.

## Rules

Sign-in must keep working:

- Every call from the PAM module has a timeout, connecting included, and every failure returns `PAM_IGNORE` so the password still works.
- The exception is `gdm-tess-face`. No password module follows it, so there anything but success must be a refusal.
- tess never opens or changes the keyring. Losing the TPM, `/var/lib/tess` or the package must never cost
  anyone a saved password.

Secrets stay put:

- Neither the PIN nor the login password is ever stored, not even encrypted.
- The first PIN needs the login password. The PIN is good for `sudo`, so no program may choose one.
- A lock on the account stops the PIN and the face. State counts only for the user name and ID it was made for.
- Weakening a setting needs the PIN or password. An unlocked session is not enough.
- The app asks for the new PIN, not the current PIN or password. The desktop asks for the current credential through
  `pkexec` and `crates/tessctl/src/bin/authorize.rs`.
- The app and the extension decide nothing. tessd does.

Face stays a convenience:

- It works only after a PIN or password sign-in since the last restart.
- Once a face was compared, the attempt counts, however it ends. Typing stops face at once.
- It is for the lock screen, and accepts only the camera it was set up with.
- Attackers have this code and the models. Do not rely on either being secret.

Code:

- `unsafe` is allowed only in `pam-tess/src/ffi.rs`, `tessd/src/shadow.rs` and `tess-face/src/v4l2_sys.rs`, and in
  their fakes and the proofs, which are never shipped. After changing one of them, run `verify/kani.sh`.
- Use [Conventional Commits](https://www.conventionalcommits.org).
- A release changes the version in `Cargo.toml`, `debian/changelog`, `CHANGELOG.md` and the AppStream file in `ui`.
