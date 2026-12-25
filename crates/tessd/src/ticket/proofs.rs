//! Checked by Kani, see `verify/kani.sh`.

use std::time::Duration;

use super::good;
use crate::engine::proofs::text;

const LEN: usize = 64;

fn any_time() -> Duration {
    let nanos: u32 = kani::any();
    kani::assume(nanos < 1_000_000_000);
    Duration::new(kani::any(), nanos)
}

/// Only the very same text is good, and only for less than five minutes. The real tickets are 64 digits long, and one byte
/// less or more and nothing at all are tried too.
#[kani::proof]
#[kani::unwind(67)]
fn a_ticket_is_good_for_less_than_five_minutes() {
    let (made, now) = (any_time(), any_time());
    // The clock counts from the start of the computer, and never goes back.
    kani::assume(made <= now);
    let (known, ticket): ([u8; LEN], [u8; LEN + 1]) = (kani::any(), kani::any());
    let len = match kani::any() {
        0u8 => 0,
        1 => LEN - 1,
        2 => LEN,
        _ => LEN + 1,
    };
    let (known, ticket) = (text(&known), text(&ticket[..len]));
    let is_good = good(known, made, ticket, now);
    let same = known.as_bytes() == ticket.as_bytes();
    let age = now - made;

    kani::cover!(is_good && age.as_secs() == 299, "just in time");
    kani::cover!(
        !is_good && same && age == Duration::from_secs(300),
        "just too late"
    );
    kani::cover!(
        !is_good && ticket.len() == LEN && age.is_zero(),
        "wrong ticket"
    );
    kani::cover!(!is_good && ticket.is_empty() && age.is_zero(), "no ticket");

    assert_eq!(is_good, same && age.as_secs() < 5 * 60);
}
