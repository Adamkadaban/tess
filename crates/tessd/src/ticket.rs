//! Proof that someone authenticated with polkit a moment ago, so that setting up a PIN and then a face asks
//! only once.

use std::collections::HashMap;
use std::time::Duration;

use subtle::ConstantTimeEq as _;
use tess_proto::Secret;
use zeroize::Zeroizing;

const LIFETIME: Duration = Duration::from_secs(5 * 60);

/// The latest ticket of each user, and when it was made.
#[derive(Default)]
pub struct Tickets(HashMap<u32, (String, Secret, Duration)>);

impl Tickets {
    pub fn issue(&mut self, uid: u32, user: &str, now: Duration) -> anyhow::Result<Secret> {
        let mut random = Zeroizing::new([0u8; 32]);
        getrandom::fill(random.as_mut())?;
        let ticket: Secret = Zeroizing::new(random.iter().map(|b| format!("{b:02x}")).collect());
        self.0.insert(uid, (user.to_owned(), ticket.clone(), now));
        Ok(ticket)
    }

    #[cfg(test)]
    pub fn made(&self, uid: u32, user: &str) -> Option<Duration> {
        self.0
            .get(&uid)
            .filter(|(name, _, _)| name == user)
            .map(|(_, _, made)| *made)
    }

    pub fn revoke(&mut self, uid: u32) {
        self.0.remove(&uid);
    }

    pub fn valid(&self, uid: u32, user: &str, ticket: &str, now: Duration) -> bool {
        self.0.get(&uid).is_some_and(|(name, known, made)| {
            name == user && good(known.as_bytes(), *made, ticket.as_bytes(), now)
        })
    }
}

fn good(known: &[u8], made: Duration, ticket: &[u8], now: Duration) -> bool {
    now.saturating_sub(made) < LIFETIME && known.ct_eq(ticket).into()
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ticket_is_for_one_user_and_a_few_minutes() {
        let mut tickets = Tickets::default();
        let start = Duration::from_secs(1000);
        assert!(!tickets.valid(1000, "ann", "", start));
        let first = tickets.issue(1000, "ann", start).unwrap();
        assert!(tickets.valid(1000, "ann", &first, start + Duration::from_secs(299)));
        assert!(!tickets.valid(1000, "ann", &first, start + LIFETIME));
        assert!(!tickets.valid(1001, "ann", &first, start));
        assert!(!tickets.valid(1000, "bob", &first, start));
        assert!(!tickets.valid(1000, "ann", "", start));
        let second = tickets.issue(1000, "ann", start).unwrap();
        assert!(
            tickets.valid(1000, "ann", &second, start)
                && !tickets.valid(1000, "ann", &first, start)
        );
        tickets.revoke(1000);
        assert!(!tickets.valid(1000, "ann", &second, start));
    }
}
