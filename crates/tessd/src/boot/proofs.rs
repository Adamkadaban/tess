//! P31, checked by Kani: see `verify/kani.sh`.

use super::*;

/// Searching bytes would take a shortcut that Kani is slow with.
#[derive(Clone, Copy, PartialEq, kani::Arbitrary)]
struct Id(u8);

fn any_list() -> Vec<Id> {
    match kani::any() {
        0u8 => vec![],
        1 => vec![kani::any()],
        _ => vec![kani::any(), kani::any()],
    }
}

fn any_setup() -> Setup<Id> {
    Setup {
        on: kani::any(),
        owner: kani::any(),
        updaters: any_list(),
        allowed: any_list(),
        blocked: any_list(),
        used: any_list(),
        shim_blocks: if kani::any() {
            vec![(kani::any(), kani::any())]
        } else {
            vec![]
        },
        rest: if kani::any() {
            vec![kani::any()]
        } else {
            vec![]
        },
    }
}

/// Whether `list` had `x`, or the one that it takes the place of.
fn had(list: &[Id], x: Id, old: Id, new: Id) -> bool {
    list.contains(&x) || (x == new && list.contains(&old))
}

/// For all lists of up to two entries, and any one successor.
#[kani::proof]
#[kani::unwind(4)]
fn a_harmless_change_lets_nothing_new_start() {
    let (before, now) = (any_setup(), any_setup());
    let (old, new) = (kani::any(), kani::any());
    let found = harmless(&before, &now, &[(old, new)]);

    // Any entry at all, chosen by Kani.
    let x: Id = kani::any();
    let newly_trusted = (now.updaters.contains(&x) && !had(&before.updaters, x, old, new))
        || (now.allowed.contains(&x) && !had(&before.allowed, x, old, new))
        || (now.used.contains(&x) && !had(&before.used, x, old, new));
    let newly_free = before.blocked.contains(&x) && !now.blocked.contains(&x);

    kani::cover!(
        found.is_ok() && now.blocked.len() > before.blocked.len(),
        "an update"
    );
    kani::cover!(
        found.is_ok() && now.allowed.contains(&new) && !before.allowed.contains(&new),
        "a successor"
    );
    kani::cover!(found == Err(Reason::Off), "off");
    kani::cover!(found == Err(Reason::Certificate), "a new certificate");
    kani::cover!(found == Err(Reason::Unblocked), "unblocked");
    if found.is_ok() {
        assert!(before.on && now.on);
        assert!(before.owner == now.owner && before.rest == now.rest);
        assert!(!newly_trusted && !newly_free);
        // Whatever shim refused to start, it still refuses.
        let version: u64 = kani::any();
        let refused = |s: &Setup<Id>| {
            s.shim_blocks
                .iter()
                .any(|(p, from)| *p == x && version < *from)
        };
        assert!(!refused(&before) || refused(&now));
    }
    // Nothing changed, so there is nothing to refuse.
    if before.on && before == now {
        assert!(found.is_ok());
    }
}
