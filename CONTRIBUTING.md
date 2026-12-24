# Contributing

## Build

On Debian 13, with a [Rust toolchain](https://rustup.rs):

```sh
sudo apt install build-essential debhelper pkg-config clang bpftool libtss2-dev libpam0g-dev libcrypt-dev \
  libbpf-dev libelf-dev zlib1g-dev
tools/build-deb.sh      # writes dist/tess_*.deb
```

## Layout

- `crates/tessd`: root daemon, the only program that uses the TPM
- `crates/tess-tpm`: sealing and unsealing
- `crates/tess-proto`: messages between tessd and everything else
- `crates/pam-tess`: the PAM module
- `crates/tessctl`: command line
- `crates/tess-face`: face recognition, and `face-eval` to measure it
- `crates/tess-guard`: the optional runtime guard
- `ui`: the Tess app
- `gnome`: the lock screen extension

## Test

These are safe anywhere:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The rest changes users, PAM and the TPM. **Never run it on a computer you use.** `deploy/azure/provision.sh` creates a
VM with a virtual TPM for it, which also needs `pamtester tpm2-tools libsecret-tools`.

```sh
deploy/install.sh
tests/e2e.sh
tests/face.sh SESSIONS MODELS       # recordings made with tools/mockir
tests/camera.sh SESSIONS            # needs the linux-image-amd64 kernel
tests/lockscreen.sh SCENES MODELS   # needs GNOME
tests/guard.sh                      # blocks changes to /usr until the next restart
sudo systemctl enable tess-guard    # restart, then:
tests/reboot.sh
```

Run all of it before every push. There is no CI, because hosted runners have no TPM or desktop.

## Rules

Sign-in must keep working:

- Every call from the PAM module has a timeout, connecting included, and every failure returns `PAM_IGNORE` so the password still works.
- The exception is `gdm-tess-face`. No password module follows it, so there anything but success must be a refusal.
- The login password opens the keyring without tess. Losing the TPM, `/var/lib/tess` or the package must never cost
  anyone a saved password, so tess never changes the keyring.

Secrets stay put:

- A PIN is never stored. The login password is stored only encrypted with a key that the TPM releases for the PIN,
  and leaves tessd only to the user's own `gnome-keyring-daemon`.
- A lock on the account stops the PIN and the face. State counts only for the user name and ID it was made for.
- Weakening a setting needs the PIN or password. An unlocked session is not enough.
- The app and the extension decide nothing. tessd does.

Face stays a convenience:

- It never releases the login password, and works only after a PIN or password sign-in since the last restart.
- Once a face was compared, the attempt counts, however it ends. Typing stops face at once.
- It is for the lock screen, and accepts only the camera it was set up with.
- Attackers have this code and the models. Do not rely on either being secret.

Code:

- `unsafe` is allowed only in `pam-tess/src/ffi.rs`, `tessd/src/shadow.rs`, `tess-face/src/v4l2_sys.rs` and the
  generated code in `tess-guard`.
- Use [Conventional Commits](https://www.conventionalcommits.org).
- A release changes the version in `Cargo.toml`, `debian/changelog`, `CHANGELOG.md` and the AppStream file in `ui`.
