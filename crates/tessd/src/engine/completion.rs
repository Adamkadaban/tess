//! The decision at the end of a face verification, under the engine lock.

pub struct Guards {
    pub current_job: bool,
    pub same_identity: bool,
    pub cancelled: bool,
    pub usable: bool,
    pub in_front: bool,
    pub recent: bool,
}

pub enum Scan {
    Match,
    Mismatch,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Retired,
    IdentityChanged,
    CameraError,
    Cancelled,
    Account,
    Seat,
    Expired,
}

/// The second result charges one failure to this identity. Only acceptance clears failures.
pub fn verify(g: Guards, scan: Scan, compared: bool) -> (Decision, bool) {
    if !g.current_job {
        return (Decision::Retired, false);
    }
    if !g.same_identity {
        return (Decision::IdentityChanged, false);
    }
    match scan {
        Scan::Mismatch => (Decision::CameraError, true),
        Scan::Other => (Decision::CameraError, compared),
        Scan::Match if g.cancelled => (Decision::Cancelled, true),
        Scan::Match if !g.usable => (Decision::Account, true),
        Scan::Match if !g.in_front => (Decision::Seat, true),
        Scan::Match if !g.recent => (Decision::Expired, true),
        Scan::Match => (Decision::Accept, false),
    }
}
