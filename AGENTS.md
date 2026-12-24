# AGENTS.md

## Project

tess v2: TPM-backed PIN/password/face sign-in for Linux that unlocks the GNOME login keyring.
Design and limits: `docs/threat-model.md`. Face calibration: `docs/face-evaluation.md`.
Journal of solved problems: `NOTES.md` (read before non-trivial work, append after).

Crates: `tess-tpm` (sealing), `tess-proto` (socket protocol), `tessd` (root daemon, sole TPM user),
`pam-tess` (`pam_tess.so`), `tessctl` (CLI), `tess-face` (IR face pipeline, `face-eval`),
`tess-guard` (BPF-LSM guard).

## Hard rules

- **Nothing touching a TPM, PAM, keyring, or camera runs on the developer's laptop.** Build and
  test on the Azure test VM (`deploy/azure/provision.sh`; Trusted Launch, real vTPM). Deallocate it
  whenever idle (`deploy/azure/deallocate.sh`) and delete it when done (`deploy/azure/teardown.sh`).
  The one exception is `tools/camera-test.sh`, which a person runs on themselves. Agents never run it
  against a real camera; set `TESS_CAMERA_CONFIG` to a config with a `mock:` camera to test it.
- No GitHub Actions CI. Quality gates run on the test VM before every push:

      cargo fmt --all --check
      cargo clippy --workspace --all-targets -- -D warnings
      cargo test --workspace
      deploy/install.sh   # builds and installs the packages
      tests/e2e.sh && tests/face.sh SESSIONS MODELS && tests/camera.sh SESSIONS && tests/guard.sh   # then reboot, tests/reboot.sh

- `unsafe` only in: `pam-tess/src/ffi.rs`, `tessd/src/shadow.rs`, `tess-face/src/v4l2_sys.rs`, and
  the generated BPF skeleton in `tess-guard`. Everything else is `forbid`/`deny(unsafe_code)`.
- The PAM module must never block login: every daemon call has a timeout and every failure returns
  `PAM_IGNORE` so `pam_unix` still runs.
- Never persist `K`, a PIN, or anything derived from them outside the TPM, except the
  recovery-code ciphertext.
- Face never releases `K` and is only offered after a PIN/password sign-in this boot.
- `gdm-tess-face` has no password module behind it: `pam_tess` must never return `PAM_IGNORE` there, and
  its PAM line must treat everything but success as failure.
- Once a face was compared, the attempt counts, whatever ends it. Typing must stop face at once.
- Lowering a security setting needs the PIN or password; an unlocked session is not enough.
- The GNOME extension and the settings window decide nothing. Test the extension in a real session with
  `tests/lockscreen.sh`; it patches private GNOME Shell functions and is tied to `shell-version`.
- Face is lock screen only by default, enrolling it needs the PIN or password, and only the enrolled
  camera is accepted. Do not weaken these for convenience.
- Assume attackers have the code and the models. Never rely on something in the repository staying
  secret, and never describe face as proof against a prepared attacker.
- The version is in `Cargo.toml`, `debian/changelog`, `CHANGELOG.md` and the AppStream metainfo. The package must
  never be removable while someone is enrolled (`debian/tess.prerm`).
- `face-eval` on mock data touches no TPM, PAM, or camera and may run anywhere. The test VM is
  burstable and becomes very slow once its CPU credits run out.
- Do not copy code from GPL projects (for example GunduLabs/gaze); learning interface facts is fine.

## Style

- Conventional Commits. Small, complete commits.
- Comments only for non-obvious reasons (TPM policy, security invariants, hardware quirks).
- Errors propagate with context (`thiserror` in libraries, `anyhow` in binaries); never swallowed
  on a security path.
- User-facing prose: no em dashes, no emojis.
