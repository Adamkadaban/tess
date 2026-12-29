//! What the engine asks the computer it runs on. Tests put a made-up computer in its place.

use std::io::Read as _;
use std::time::Duration;

use nix::time::{ClockId, clock_gettime};
use tess_tpm::{LockoutState, Result, SealedBlob, Tpm};
use zeroize::Zeroizing;

use crate::boot;
use crate::seat;
use crate::shadow::{self, Account};

pub trait System: Send + Sync {
    fn uid(&self, user: &str) -> Option<u32>;
    fn account(&self, user: &str) -> Account;
    /// Whether this is the user's login password.
    fn verify(&self, user: &str, password: &[u8]) -> bool;
    /// Whether the user's session is the one in front of the screen.
    fn is_active(&self, uid: u32) -> bool;
    /// Time since boot including suspend, which [`System::awake`] leaves out.
    fn since_boot(&self) -> Duration;
    fn awake(&self) -> Duration;
    fn open_tpm(&self) -> Result<Box<dyn Sealer>>;
    /// What was measured about Secure Boot, if the kernel says. The TPM has the last word on it.
    fn boot_log(&self) -> Option<Vec<boot::Event>>;
}

/// The part of [`Tpm`] that the engine uses.
pub trait Sealer: Send {
    fn lockout_state(&mut self) -> Result<LockoutState>;
    fn primary_name(&mut self) -> Result<Vec<u8>>;
    fn pcr_digest(&mut self, pcrs: &[u8]) -> Result<Vec<u8>>;
    fn random_key(&mut self) -> Result<Zeroizing<Vec<u8>>>;
    fn seal(
        &mut self,
        secret: &[u8],
        auth: &[u8],
        pcrs: &[u8],
        approver: &[u8],
    ) -> Result<SealedBlob>;
    fn approve(
        &mut self,
        blob: &SealedBlob,
        approver: &[u8],
        pcr_digest: &[u8],
    ) -> Result<SealedBlob>;
    /// Everything that [`Sealer::unseal`] can do before the PIN is known.
    fn prepare(&mut self, blob: &SealedBlob) -> Result<bool>;
    fn relax(&mut self);
    fn forget(&mut self);
    fn unseal(&mut self, blob: &SealedBlob, auth: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

impl Sealer for Tpm {
    fn lockout_state(&mut self) -> Result<LockoutState> {
        self.lockout_state()
    }

    fn primary_name(&mut self) -> Result<Vec<u8>> {
        self.primary_name()
    }

    fn pcr_digest(&mut self, pcrs: &[u8]) -> Result<Vec<u8>> {
        self.pcr_digest(pcrs)
    }

    fn random_key(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        self.random_key()
    }

    fn seal(
        &mut self,
        secret: &[u8],
        auth: &[u8],
        pcrs: &[u8],
        approver: &[u8],
    ) -> Result<SealedBlob> {
        self.seal(secret, auth, pcrs, approver)
    }

    fn approve(
        &mut self,
        blob: &SealedBlob,
        approver: &[u8],
        pcr_digest: &[u8],
    ) -> Result<SealedBlob> {
        self.approve(blob, approver, pcr_digest)
    }

    fn prepare(&mut self, blob: &SealedBlob) -> Result<bool> {
        self.prepare(blob)
    }

    fn relax(&mut self) {
        self.relax();
    }

    fn forget(&mut self) {
        self.forget();
    }

    fn unseal(&mut self, blob: &SealedBlob, auth: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        self.unseal(blob, auth)
    }
}

/// The real one.
pub struct Computer;

impl System for Computer {
    fn uid(&self, user: &str) -> Option<u32> {
        let user = nix::unistd::User::from_name(user).ok().flatten()?;
        Some(user.uid.as_raw())
    }

    fn account(&self, user: &str) -> Account {
        shadow::account(user)
    }

    fn verify(&self, user: &str, password: &[u8]) -> bool {
        shadow::verify(user, password)
    }

    fn is_active(&self, uid: u32) -> bool {
        seat::is_active(uid)
    }

    fn since_boot(&self) -> Duration {
        read(ClockId::CLOCK_BOOTTIME)
    }

    fn awake(&self) -> Duration {
        read(ClockId::CLOCK_MONOTONIC)
    }

    fn open_tpm(&self) -> Result<Box<dyn Sealer>> {
        Ok(Box::new(Tpm::open()?))
    }

    fn boot_log(&self) -> Option<Vec<boot::Event>> {
        let mut log = Vec::new();
        let file = std::fs::File::open(boot::LOG).ok()?;
        file.take(boot::MAX_LOG as u64 + 1)
            .read_to_end(&mut log)
            .ok()?;
        (log.len() <= boot::MAX_LOG)
            .then(|| boot::read(&log))
            .flatten()
    }
}

fn read(clock: ClockId) -> Duration {
    clock_gettime(clock)
        .map(Duration::from)
        .expect("every supported kernel has this clock")
}
