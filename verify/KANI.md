# What is checked about the Rust code

`verify/kani.sh` reruns all of it except cargo-mutants, which is `verify/mutants.sh`. The names P9, P10, P11 and P14 are
from `PROPERTIES.md`. It needs `cargo-kani` 0.69.0, `nightly-2026-12-28` with Miri, and Debian for the software TPM.

## Proven by Kani

| Proof | What holds | For |
| --- | --- | --- |
| `the_last_try_is_never_used` | P9, the arithmetic: a try is allowed exactly if two or more are left | every counter and maximum |
| `a_harmless_change_lets_nothing_new_start` | P31: whatever `harmless` accepts keeps the owner, trusts nothing new but a successor, and unblocks nothing. What did not change is accepted | Two setups with lists of up to two entries each, and any one successor |
| `success_only_if_tessd_said_so` | P10/P22/P23/P30: success requires the matching daemon method. An accepted PIN, and digits without a verdict, are never published as a PAM password. What `tessd` refused always is, so that no second question follows. An existing token must be detached before it can authorize a PIN. A non-PIN password can still go to the password stack after a disconnect. Failure to cache a password falls back. With `face_only`, nothing asks for a PIN. | Every answer, reason and method, short text and digit candidates, service/host metadata, and success/failure of PAM token calls |
| `each_answer_has_its_result` | the same for each decision by itself | the same answers |
| `only_whole_short_lines_are_read` | A message is exactly one line within the limit. A long or cut off one is an error. What follows is left alone. | a limit of 2, streams of up to 4 bytes, pieces of any size, a failure at any point, one interruption |
| `a_pin_is_4_to_16_digits` | `valid_pin` | everything of 0 to 17 bytes |
| `an_obvious_pin_has_equal_steps` | `obvious_pin` refuses exactly the PINs whose digits differ by the same step | every PIN of 4 to 16 digits |
| `a_ticket_is_good_for_less_than_five_minutes` | only the very same ticket is good, and only for less than 5 minutes | every known ticket of 64 bytes, given ones of 0, 63, 64 and 65 bytes, all times |
| `only_mapped_memory_is_read` | P14: a frame is read only from inside its mapping and has the expected length. Everything is unmapped once. | up to 2 buffers, mappings of up to 3 bytes, any index, length and error from the driver, one frame |
| `a_frame_length_is_right_or_impossible` | a size that does not fit never gives a length that a frame can have | every width and height, 1 or 2 bytes per pixel |
| `a_format_is_as_asked_for_or_refused` | `set_format` | anything the driver may write |

Every proof also shows that its interesting cases can happen. `verify/kani-mutants.py` breaks the code in 22 ways, one at
a time. Each has to make its proof, or `verify/tpm.sh`, fail. On 2026-12-24 all of them did:

| Must fail | When the code is broken like this |
| --- | --- |
| `only_whole_short_lines_are_read` | `line-one-too-long`, `cut-off-line-accepted` |
| `each_answer_has_its_result` | `no-answer-signs-in`, `face-ignored-instead-of-refused` |
| `success_only_if_tessd_said_so` | `face-only-asks-for-pin`, `pin-left-for-the-keyring`, `remote-users-asked`, `face-only-ignored` |
| `the_last_try_is_never_used` | `last-try-used`, `no-tries-means-no-limit` |
| `a_pin_is_4_to_16_digits` | `pin-of-17-digits`, `letters-in-pin` |
| `an_obvious_pin_has_equal_steps` | `9012-not-obvious`, `one-equal-step-is-obvious` |
| `a_ticket_is_good_for_less_than_five_minutes` | `ticket-lives-too-long`, `any-ticket-of-that-length` |
| `only_mapped_memory_is_read` | `read-past-the-mapping`, `short-frame-accepted` |
| `a_frame_length_is_right_or_impossible` | `frame-length-wraps` |
| `a_format_is_as_asked_for_or_refused` | `other-format-accepted` |
| `tpm.sh` | `last-try-used-to-check-a-pin`, `password-typo-costs-a-try` |

## Checked by running it

- **P14, Miri:** `ffi.rs`, `shadow.rs` and `v4l2_sys.rs` with a libpam, libcrypt and driver written in Rust: null
  pointers, empty, long and non-text values, failures half way, wrong indexes and lengths, up to 4294967295 buffers. For
  each file there is also a test that breaks a promise of the C side, such as a missing NUL, which Miri has to notice.
- **P11:** one question to a tessd that accepts nobody, says nothing, sends single bytes, sends progress without end, reads
  slowly or closes early. The whole module with one that says nothing, sends single bytes, progress or junk, or closes early.
- **P9 in `key_from_pin`**, which checks a PIN: against a software TPM, up to the last try, in `verify/tpm.sh`. Setting one
  is covered by `verify/tla`.
- The step from bytes to an answer: 100,000 damaged messages.

## Assumed

- What stands in for libpam, libcrypt, the kernel and tessd can do everything that the real ones do.
- libpam and libcrypt end their text with a NUL, and keep it until the next call. `crypt_ra` tells a size that is not more
  than it allocated. A mapping is as long as was asked for.
- Nothing else uses up a try between reading the counter and sending the PIN. The TPM is shared, so P9 does not hold
  against another program at the very same moment.
- `serde_json`, `subtle` and the standard library do what they say. Kani ran the parts of the last two that it met.
- The framing does not depend on the size of the limit. Tests cover the real one, at the limit and one byte above.

## What neither tool sees

- The real C libraries. `verify/abi.py` separately compares the headers with Rust sizes, alignments, field offsets,
  constants and foreign signatures on amd64 and arm64. This is not a proof of driver behavior or pointer lifetimes.
- The kernel writing to a buffer while it is copied. It promises not to until the buffer is queued again.
- `catch_unwind`, sockets and time. Kani has none of them, so P11 is tested and not proven.
- Time that libpam or the application takes to show a message. A deadline is checked again after each message, but
  cannot interrupt one.
- Native format discovery refuses a driver that returns more than 256 formats. A fake driver checks both sides of
  the limit. The time the kernel spends inside one ioctl is outside the proof.

## Mutants that no test notices

`verify/mutants.sh` runs cargo-mutants, and ends with an error because of these:

- **tess-proto:** `flush` does nothing for a socket. `|` and `^` are the same for flags that do not overlap, and `<` and
  `<=` for a deadline. With a limit of one byte less, a message that is too long is called cut off, and refused all the
  same. The constant `MAX_MESSAGE` may be anything that fits a message.
- **pam-tess:** only a function that is just for the proofs.
- **tess-face:** finding the camera in `/dev` and `/sys`, which needs one. That includes the check that color comes from
  the same camera as infrared (`color` in `v4l2.rs`), which matters for security. `tests/camera.sh` has a camera, but
  only an infrared one. In `fourcc` and `poll_readable`, again `|` and `^`.
- **tessd, `key_from_pin`:** needs a TPM. `verify/tpm.sh` notices when the check for the last try is left out, or when
  something other than a PIN is tried. That is part of `verify/kani-mutants.py`.
- **tessd, `status`:** what it says while someone sets up a first PIN. `tests/e2e.sh` does that.
- **tessd, `shadow.rs`:** reading the real `/etc/shadow` needs root, and `tests/e2e.sh` does it. `hash_matches` refuses a
  locked hash twice, once by itself and once because `crypt` never answers with one. Not freeing the memory of
  `crypt_ra` is noticed by Miri only.
