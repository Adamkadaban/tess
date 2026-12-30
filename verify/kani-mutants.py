#!/usr/bin/env python3
"""Breaks the code in one place at a time, and checks that the proof or test meant for it fails.

A proof that still holds for broken code proves nothing. Works on a copy in target/.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COPY = ROOT / "target/kani-mutants/tree"
PROTO = "crates/tess-proto/src/lib.rs"
DECIDE = "crates/pam-tess/src/decide.rs"
MODULE = "crates/pam-tess/src/lib.rs"
ENGINE = "crates/tessd/src/engine.rs"
TICKET = "crates/tessd/src/ticket.rs"
BOOT = "crates/tessd/src/boot.rs"
V4L2 = "crates/tess-face/src/v4l2_sys.rs"

# name, file, proof, before, after
MUTANTS = [
    ("line-one-too-long", PROTO, "only_whole_short_lines_are_read",
     "if line.len() > limit {", "if line.len() > limit + 1 {"),
    ("cut-off-line-accepted", PROTO, "only_whole_short_lines_are_read",
     "if line.last() != Some(&b'\\n') {", "if line.is_empty() {"),
    ("no-answer-signs-in", DECIDE, "each_answer_has_its_result",
     "_ => (PAM_IGNORE, false, None),", "_ => (PAM_SUCCESS, false, None),"),
    ("face-ignored-instead-of-refused", DECIDE, "each_answer_has_its_result",
     "_ => (None, PAM_AUTHINFO_UNAVAIL),", "_ => (None, PAM_IGNORE),"),
    ("face-only-asks-for-pin", DECIDE, "success_only_if_tessd_said_so",
     "(face_only || result == PAM_SUCCESS)", "(result == PAM_SUCCESS)"),
    ("pin-left-for-the-keyring", MODULE, "success_only_if_tessd_said_so",
     "if typed.forget {", "if false {"),
    ("wrong-pin-asked-again", MODULE, "success_only_if_tessd_said_so",
     "ffi::PAM_SUCCESS | ffi::PAM_AUTH_ERR)", "ffi::PAM_SUCCESS)"),
    ("other-text-handed-over", MODULE, "success_only_if_tessd_said_so",
     "pam.remember_password(token)", "pam.remember_password(prompt)"),
    ("possible-pin-shared", MODULE, "success_only_if_tessd_said_so",
     "ffi::PAM_SUCCESS | ffi::PAM_AUTH_ERR)", "_)"),
    ("remote-users-asked", MODULE, "success_only_if_tessd_said_so",
     "h != \"localhost\" && h != \"::1\" && h != \"127.0.0.1\"", "h.is_empty()"),
    ("face-only-ignored", MODULE, "success_only_if_tessd_said_so",
     "let skip = decide::no_help(opts.face_only);", "let skip = decide::no_help(false);"),
    ("last-try-used", ENGINE, "the_last_try_is_never_used",
     "l.counter.saturating_add(1) < l.max_auth_fail", "l.counter < l.max_auth_fail"),
    ("no-tries-means-no-limit", ENGINE, "the_last_try_is_never_used",
     "l.counter.saturating_add(1) < l.max_auth_fail",
     "l.max_auth_fail == 0 || l.counter.saturating_add(1) < l.max_auth_fail"),
    ("pin-of-17-digits", ENGINE, "a_pin_is_4_to_16_digits",
     "const PIN_MAX: usize = 16;", "const PIN_MAX: usize = 17;"),
    ("letters-in-pin", ENGINE, "a_pin_is_4_to_16_digits",
     "b.is_ascii_digit()", "b.is_ascii_alphanumeric()"),
    ("9012-not-obvious", ENGINE, "an_obvious_pin_has_equal_steps",
     "(10 + w[1] - w[0]) % 10", "10 + w[1] - w[0]"),
    ("one-equal-step-is-obvious", ENGINE, "an_obvious_pin_has_equal_steps",
     "digits.windows(2).all(", "digits.windows(2).skip(1).any("),
    ("ticket-lives-too-long", TICKET, "a_ticket_is_good_for_less_than_five_minutes",
     "now.saturating_sub(made) < LIFETIME", "now.saturating_sub(made) <= LIFETIME"),
    ("any-ticket-of-that-length", TICKET, "a_ticket_is_good_for_less_than_five_minutes",
     "known.ct_eq(ticket).into()", "known.len() == ticket.len()"),
    ("unblocking-is-harmless", BOOT, "a_harmless_change_lets_nothing_new_start",
     "!before.blocked.iter().all(|b| now.blocked.contains(b))", "false"),
    ("any-certificate-is-harmless", BOOT, "a_harmless_change_lets_nothing_new_start",
     "!now.allowed.iter().all(|c| known(&before.allowed, c))", "false"),
    ("anything-else-is-harmless", BOOT, "a_harmless_change_lets_nothing_new_start",
     "if !before.on || before.rest != now.rest {", "if !before.on {"),
    ("shim-forgets-a-program", BOOT, "a_harmless_change_lets_nothing_new_start",
     "p == program && f >= from", "f >= from"),
    ("shim-starts-older-programs", BOOT, "a_harmless_change_lets_nothing_new_start",
     "p == program && f >= from", "p == program"),
    ("successor-of-nothing", BOOT, "a_harmless_change_lets_nothing_new_start",
     "n == new && old.contains(o)", "n == new"),
    ("read-past-the-mapping", V4L2, "only_mapped_memory_is_read",
     "bytesused == expected_len && expected_len <= len", "bytesused == expected_len"),
    ("short-frame-accepted", V4L2, "only_mapped_memory_is_read",
     "bytesused == expected_len && expected_len <= len", "expected_len <= len"),
    ("frame-length-wraps", V4L2, "a_frame_length_is_right_or_impossible",
     "width.saturating_mul(height).saturating_mul(bytes_per_pixel)",
     "width.wrapping_mul(height).wrapping_mul(bytes_per_pixel)"),
    ("other-format-accepted", V4L2, "a_format_is_as_asked_for_or_refused",
     "if granted.pixelformat != pixelformat {", "if false {"),
    ("last-try-used-to-check-a-pin", ENGINE, "tpm.sh",
     "if !pin_attempt_allowed(&lockout) || self.used", "if self.used"),
    ("password-typo-costs-a-try", ENGINE, "tpm.sh",
     "if !valid_pin(pin) {\n            return", "if pin.is_empty() {\n            return"),
]


def copy_tree():
    shutil.rmtree(COPY, ignore_errors=True)
    listed = ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    for name in subprocess.check_output(listed, cwd=ROOT, text=True).split("\0"):
        if name and (ROOT / name).is_file():
            (COPY / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, COPY / name)


def main():
    wanted = sys.argv[1:]
    copy_tree()
    env = os.environ | {
        "CARGO_TARGET_DIR": str(COPY.parent / "build"),
        "TESS_SWTPM_DIR": str(ROOT / "target/swtpm"),
    }
    bad = 0
    for name, file, proof, before, after in MUTANTS:
        if wanted and name not in wanted:
            continue
        source = (ROOT / file).read_text()
        if source.count(before) != 1:
            print(f"FAIL  {name}: the code to break is not there exactly once in {file}", flush=True)
            bad += 1
            continue
        (COPY / file).write_text(source.replace(before, after))
        package = file.split("/")[1]
        command = ["cargo", "kani", "-Z", "stubbing", "-p", package, "--harness", proof]
        if proof == "tpm.sh":
            command = ["verify/tpm.sh"]
        run = subprocess.run(
            command,
            cwd=COPY, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (COPY / file).write_text(source)
        if proof == "tpm.sh":
            failed = re.findall(r"panicked at .*\n(.*)$", run.stdout, re.M)
            caught = "test result: FAILED" in run.stdout and failed
        else:
            failed = re.findall(r"^Failed Checks: (.*)$", run.stdout, re.M)
            caught = "VERIFICATION:- FAILED" in run.stdout and failed
        caught = caught and not any("unwinding" in f or "not currently supported" in f for f in failed)
        if not caught:
            bad += 1
            print(run.stdout[-3000:])
        print(f"{'caught' if caught else 'FAIL  '}  {name}: {proof}: {'; '.join(failed)}", flush=True)
    print(f"{bad} mutants were not caught" if bad else "every mutant was caught")
    return bool(bad)


sys.exit(main())
