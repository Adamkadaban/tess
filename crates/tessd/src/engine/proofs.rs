//! P9 and the rules for a PIN, checked by Kani: see `verify/kani.sh`.

use super::*;

/// P9, for every state a TPM can report.
#[kani::proof]
fn the_last_try_is_never_used() {
    let (counter, max_auth_fail) = (kani::any(), kani::any());
    let allowed = pin_attempt_allowed(&LockoutState {
        counter,
        max_auth_fail,
        interval_secs: kani::any(),
        recovery_secs: kani::any(),
        resettable: kani::any(),
    });
    let left = max_auth_fail.saturating_sub(counter);
    kani::cover!(allowed && left == 2, "two left");
    kani::cover!(!allowed && left == 1, "one left");
    kani::cover!(!allowed && max_auth_fail == 0, "no tries at all");
    assert_eq!(allowed, left >= 2);
}

/// Text of these bytes. Without the check for UTF-8, which is far too much work for Kani, so the proofs hold for
/// more than text.
#[allow(unsafe_code)]
pub fn text(bytes: &[u8]) -> &str {
    // SAFETY: what is proven here looks at nothing but the bytes.
    unsafe { std::str::from_utf8_unchecked(bytes) }
}

fn digit(b: &u8) -> bool {
    matches!(b, b'0'..=b'9')
}

/// For everything of up to 17 bytes. Kani is much faster if it knows the length, so it goes through all of them.
#[kani::proof]
#[kani::unwind(19)]
fn a_pin_is_4_to_16_digits() {
    for len in 0..=17 {
        let bytes: [u8; 17] = kani::any();
        let pin = text(&bytes[..len]);
        let digits = pin.as_bytes().iter().all(digit);
        let valid = valid_pin(pin);
        kani::cover!(valid && len == 4, "shortest");
        kani::cover!(valid && len == 16, "longest");
        kani::cover!(!valid && digits && len == 17, "too long");
        kani::cover!(!valid && !digits && len == 8, "not only digits");
        assert_eq!(valid, digits && len >= 4 && len <= 16);
    }
}

/// Obvious is exactly: each digit differs from the one before by the same step, 9 being followed by 0.
#[kani::proof]
#[kani::unwind(19)]
fn an_obvious_pin_has_equal_steps() {
    for len in 4..=16 {
        let d: [u8; 17] = kani::any();
        kani::assume(d[..len].iter().all(digit));
        let obvious = obvious_pin(text(&d[..len]));

        let first = (d[1] + 10 - d[0]) % 10;
        let equal = (2..len).all(|i| (d[i] + 10 - d[i - 1]) % 10 == first);
        kani::cover!(obvious && first == 0 && len == 16, "repeated");
        kani::cover!(obvious && first == 9 && d[0] == b'0', "down, past 0");
        kani::cover!(!obvious && len == 4, "allowed");
        assert_eq!(obvious, equal);
    }
}
