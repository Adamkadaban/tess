# Notes

Append-only journal of solved problems and surprises. Newest at the bottom.

## 2026-12-08: Azure Trusted Launch vTPM allows only 3 dictionary-attack failures
**Resolution:** `max_auth_fail=3`, `lockout_interval=1000s`. `tessd` checks typed text against shadow
before the TPM, enforces digit-only PINs, and keeps the last TPM attempt for the password path.
`crates/tessd/src/engine.rs` (`pin_attempt_allowed`, `authenticate`).

## 2026-12-08: tessd could not open /dev/tpmrm0 inside its sandbox
**Resolution:** installing tpm2-tools re-owns the node `tss:tss 0660`; with
`CapabilityBoundingSet=` root has no DAC override, so the unit adds `SupplementaryGroups=tss`.
`deploy/systemd/tessd.service`.

## 2026-12-08: pam_tess.so failed to load ("undefined symbol: pam_info")
**Resolution:** `pam_info`/`pam_error` are macros in `<security/pam_ext.h>`; call `pam_prompt`.
libpam's error then names its fallback path `/usr/lib/security/`, which is misleading; the module
directory on Debian 13 is `/usr/lib/x86_64-linux-gnu/security`. `crates/pam-tess/src/ffi.rs`.

## 2026-12-08: pamtester chauthtok never exercised the password rebind
**Resolution:** as root, `pam_unix` skips the old-password prompt, so `PAM_OLDAUTHTOK` is unset.
Tests run the real `passwd` as the user under `script` for a pty. `tests/lib.sh` (`user_passwd`).

## 2026-12-08: tess-guard.service silently never ran at boot
**Resolution:** there is no `sys-fs-bpf.mount` unit (PID 1 mounts bpffs itself); `Requires=` on it
dropped the job without a log line. Order after `tpm2.target` instead so device nodes exist.
`deploy/systemd/tess-guard.service`.

## 2026-12-08: reinstall failed with "cannot remove /usr/libexec/tess/tessd"
**Resolution:** working as intended: the armed guard denies unlink of the tessd binary. Updates on a
guarded machine need: disable `tess-guard`, reboot, update, enable, reboot. Documented in README.

## 2026-12-08: tract 0.23 tensor access
**Resolution:** `TValue::as_slice` is gone; use `into_tensor().try_as_plain_ram()?.as_slice::<f32>()`.
The Hugging Face YuNet export has a fixed 1x3x640x640 input. `crates/tess-face/src/models.rs`.

## 2026-12-08: first mock IR renderer made faces over-exposed
**Resolution:** normalizing whole-frame brightness to the Brio's ~91 pushed CBSR faces (dark
backgrounds) to ~236, and YuNet found faces in 38% of frames. Exposure is now set from the face
region (target 135 to 185, real Brio ~157) plus a dim emitter-lit room. `tools/mockir/make_mock.py`.

## 2026-12-08: FLIR anti-spoofing cannot separate synthetic NIR prints
**Resolution:** both real and synthetic-print faces score ~1.0, because the synthetic print is a
real NIR face. Added a bright-surround check (paper reflects NIR) which cut print acceptance from
55% to 23% on calibration identities. Needs real print captures to validate.
`crates/tess-face/src/pipeline.rs` (`surround_ratio`).

## 2026-12-08: enrollment refused genuine users ("a different face appeared")
**Resolution:** the identity-consistency check reused the 0.66 match threshold; glasses on/off
lowers same-person similarity. It now uses 0.45. `crates/tess-face/src/pipeline.rs`.

## 2026-12-08: `pkill -f <script>` over ssh killed its own session
**Resolution:** the remote `bash -c` command line contains the pattern. Kill by PID instead.

## 2026-12-09: keeping the keyring secret away from PAM and root
**Resolution:** tessd now unlocks and re-keys the login keyring itself through gnome-keyring's
control socket (`/run/user/<uid>/keyring/control`; one credentials byte, big-endian u32 length and
op, length-prefixed args; reply length 8 plus result). The daemon only accepts its own uid, so tessd
re-execs itself as the user (`Command::uid/gid`, needs CAP_SETUID/CAP_SETGID) and verifies the peer
via SO_PEERCRED and `/proc/<pid>/exe`. `crates/tessd/src/keyring.rs`.

## 2026-12-09: ProtectHome=yes hid the keyring control socket
**Resolution:** ProtectHome also covers `/run/user`. The unit uses `InaccessiblePaths=-/home -/root`.
`deploy/systemd/tessd.service`.

## 2026-12-09: guard must deny only attach-mode ptrace access
**Resolution:** denying all modes broke the helper's `/proc/<pid>/exe` check of gnome-keyring.
Memory access (`/proc/<pid>/mem`, process_vm_readv, pidfd_getfd) is attach mode, so the guard denies
`PTRACE_MODE_ATTACH` only. `crates/tess-guard/src/bpf/guard.bpf.c` (`guard_ptrace`).

## 2026-12-09: gnome-keyring-daemon never sets itself non-dumpable
**Resolution:** it holds the keyring secret for the whole session, so the guard treats it as a
protected process (no attach, no core-dump signals, exec only from /usr) and `--hardened` disables
systemd-coredump storage.

## 2026-12-09: test VM disk filled up
**Resolution:** 12 GB of mock sessions plus 8.6 GB of debug build output filled the 30 GB disk.
Keep only the sessions `tests/face.sh` uses; regenerate with `tools/mockir/make_mock.py` when needed.

## 2026-12-22: false accepts at 2e-4, twenty times the Windows Hello limit
**Resolution:** average five aligned frames, compare once, and average three recognizers' scores in
standard deviations. 0 of 2,071,236. `crates/tess-face/src/pipeline.rs` (`Average`, `score`).

## 2026-12-22: CBSR identities 19 and 101 are the same person
**Resolution:** they caused nearly all false accepts. Excluded from stranger counts and reported
separately. `docs/face-evaluation.md`.

## 2026-12-22: any infrared camera was trusted, and face could approve sudo
**Resolution:** the template records the camera (`camera_id.rs`), face is limited to listed PAM
services, and enrolling needs the PIN or password (`engine.rs`, `face_allowed`, `face_enroll_job`).

## 2026-12-22: the head-turn rule looked perfect in theory and leaked in practice
**Resolution:** landmark detectors misplace points on tilted prints. Rules must be tested by running
the detector on warped photos frame by frame, not on ideal points. `liveness.rs`.

## 2026-12-22: emulating a USB camera
**Resolution:** `dummy_hcd` has no isochronous endpoints, so the kernel's UVC gadget cannot bind to
it. A USB/IP device in Python with a bulk endpoint works with `uvcvideo`. `tools/mockir/usbcam.py`.

## 2026-12-22: tessd answered late after starting
**Resolution:** it loaded the face models before binding its socket, which grew noticeable with three
recognizers. It now listens first and loads them in a thread. `crates/tessd/src/main.rs`.

## 2026-12-22: disguises computed against the public models
**Resolution:** a patterned eye band matched in 14% of cases within five tries. Three more comparisons,
each with one band of the face blanked out, bring that to 0.5%. Covering two bands still works about a
third of the time. `crates/tess-face/src/pipeline.rs` (`View`), `docs/face-evaluation.md`.

## 2026-12-22: "items survive rekey" failed once
**Resolution:** gnome-keyring-daemon crashed on its own assertion when a D-Bus client left mid-request.
The items were safe on disk under the new secret; `tests/e2e.sh` now crashes it on purpose to prove it.

## 2026-12-23: a real Logitech Brio was recognized but never accepted
**Resolution:** it lights only every other frame. The head-turn check counted each dark frame as a
missing face, which also restarted the hold, so no turn could pass; with frames dropped on top it gave
up after a second. One dark frame after a lit one is now ignored (`Tracking::missed` in `pipeline.rs`).
The simulated camera stayed lit; `tools/mockir/flash.py` makes sessions flash.

## 2026-12-23: enrolling on a real camera finished at once
**Resolution:** small changes in exposure made near-identical views count as different, so eight of them
arrived within seconds. Enrolling now wants one view per direction, measured from the first straight
one (`Enrollment` in `pipeline.rs`). Nodding shifts the nose far less than turning, so it has its own
limit. Someone who cannot move that way still gets enrolled when the time is up.

## 2026-12-23: tess could not talk to the keyring in a real GNOME session
**Resolution:** systemd listens on the control socket and hands it to gnome-keyring-daemon, so
`SO_PEERCRED` named systemd and tess refused. The kernel's socket diagnostics tell who accepted a
connection (`peer_inode` in `keyring.rs`); the inode is 0 until someone has. The artificial test session
had started the daemon by hand. Only a real desktop shows such things: `tests/lockscreen.sh`.

## 2026-12-23: a second PAM service next to the PIN field
**Resolution:** GDM runs any service name a client asks for, in parallel, as GNOME does for fingerprints.
A background service that fails is restarted forever unless it returns `PAM_AUTHINFO_UNAVAIL`, or the
extension handles `_onConversationStopped` itself.

## 2026-12-23: the Logitech Brio delivers infrared or color, never both
**Resolution:** with both streams open, only infrared arrives. tess closes one before opening the other;
the first color picture comes 0.2 to 1 second later, and is dark or bright until the exposure settles.

## 2026-12-23: identities 19 and 101 were mistaken for lookalikes
**Resolution:** a later evaluation counted them as strangers again, and the documents then claimed 1 false accept
in 115,000. `face-eval sessions` now reports them on their own, so nobody has to remember.

## 2026-12-23: removing tess would have locked people out of their saved passwords
**Resolution:** the login keyring is encrypted with a secret only the TPM and tessd can produce. `debian/tess.prerm`
refuses removal while anyone in `/var/lib/tess/users` still has an account. dpkg skips prerm for a package that
was unpacked but never configured, so `tess.postrm` keeps that state as well.

## 2026-12-23: an interrupted look in color was remembered as darkness
**Resolution:** typing during the look made tess skip color for the next 20 seconds. Only a look that ran to its
end now says anything about the light (`look` in `pipeline.rs`).
