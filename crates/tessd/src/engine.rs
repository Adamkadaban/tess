//! Request handling. Every decision about who may do what lives here and is keyed off the peer uid
//! the kernel reported for the socket, never off message contents.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tess_proto::{DenyReason, Method, Proof, Request, Response, Status};
use tess_tpm::{Error as TpmError, LockoutState};
use zeroize::Zeroizing;

use crate::boot::{self, Event, Reason, Record};
use crate::face::{
    Client, FaceEngine, FaceError, FacePolicy, FaceTemplate, Strict, open_template, seal_template,
    template_key,
};
use crate::shadow::Account;
use crate::store::{LoadError, STATE_VERSION, Store, UserState};
use crate::system::{Sealer, System};
use crate::ticket::Tickets;
use crate::vault::{self, PasswordKey};

mod completion;

pub const DEFAULT_PCRS: &[u8] = &[7];
const MAX_FACE_FAILURES: u32 = 5;
const MAX_REAUTH: Duration = Duration::from_secs(tess_face::pipeline::MAX_REAUTH_SECS);
const PIN_MIN: usize = 4;
const PIN_MAX: usize = 16;
/// After someone started typing, no new look at their face for this long. GDM may only now be starting the
/// one that the typing was meant to stop.
const TYPING: Duration = Duration::from_secs(4);

/// PAM services that start a session, unless they unlock the one in front.
const SIGN_IN: [&str; 6] = ["gdm-password", "greetd", "lightdm", "login", "lxdm", "sddm"];

/// How long someone may take to authenticate for their first PIN.
const PREPARED: Duration = Duration::from_secs(120);
/// The PAM service of the authentication window.
const POLKIT: &str = "polkit-1";
/// How soon after typing their PIN or password there someone gets a ticket.
const TYPED: Duration = Duration::from_secs(10);

/// A PIN or password sign-in this boot. Only such a sign-in gives the user's key, which their face is
/// encrypted with.
struct Session {
    key: Zeroizing<Vec<u8>>,
    signed_in: Duration,
}

pub type SharedFace = Arc<Mutex<Box<dyn FaceEngine>>>;

/// Camera work runs outside the engine lock so a slow or wedged camera can never hold up PIN or
/// password sign-in.
pub struct FaceJob {
    pub face: SharedFace,
    /// Set when this job's authority is withdrawn.
    pub cancelled: Arc<AtomicBool>,
    pub uid: u32,
    pub user: String,
    pub kind: FaceJobKind,
    system: Arc<dyn System>,
}

pub enum FaceJobKind {
    Verify {
        template: FaceTemplate,
        strict: Strict,
    },
    Enroll {
        samples: u32,
        pictures: bool,
    },
}

pub enum Step {
    Done(Response),
    Face(FaceJob),
}

impl FaceJob {
    /// Tells while the job runs whether the camera has to stop, whatever the client wants.
    pub fn stopped(&self) -> impl Fn() -> bool + use<> {
        let (cancelled, system, uid) = (
            Arc::clone(&self.cancelled),
            Arc::clone(&self.system),
            self.uid,
        );
        let user = self.user.clone();
        move || {
            cancelled.load(Ordering::Relaxed)
                || system.uid(&user) != Some(uid)
                || !system.is_active(uid)
        }
    }

    pub fn run(self, client: Client) -> FaceResult {
        // A panicking verifier cannot reliably tell us how far it got.
        let verifies = matches!(self.kind, FaceJobKind::Verify { .. });
        let mut compared = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.capture(client, &mut compared)
        }))
        .unwrap_or_else(|_| {
            compared = verifies;
            Err(error("face check failed"))
        });
        FaceResult { result, compared }
    }

    fn capture(
        self,
        client: Client,
        compared: &mut bool,
    ) -> Result<Option<FaceTemplate>, Response> {
        // An attempt that was just cancelled may need a moment to let go of the camera, and right after
        // starting the models are still loading.
        let give_up = Instant::now() + Duration::from_secs(3);
        let mut face = loop {
            match self.face.try_lock() {
                Ok(face) => break face,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(deny(DenyReason::FaceUnavailable, "face check unavailable"));
                }
                Err(_) if Instant::now() >= give_up => {
                    return Err(deny(DenyReason::FaceUnavailable, "camera busy"));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        match self.kind {
            FaceJobKind::Verify { template, strict } => face
                .verify(&template, strict, client, compared)
                .map(|()| None)
                .map_err(face_response),
            FaceJobKind::Enroll { samples, pictures } => face
                .enroll(samples, pictures, client)
                .map(Some)
                .map_err(face_response),
        }
    }
}

pub struct FaceResult {
    result: Result<Option<FaceTemplate>, Response>,
    compared: bool,
}

/// Whose wrong PINs the TPM still counts, oldest first. It forgets one per interval.
#[derive(Default)]
struct WrongPins {
    by: Vec<Option<u32>>,
    /// When the last one was, by [`System::awake`]. A TPM may stand still while the computer sleeps.
    last: Duration,
}

impl WrongPins {
    fn counted(&self, tpm: &LockoutState, now: Duration) -> &[Option<u32>] {
        let passed = now.saturating_sub(self.last).as_secs();
        let forgotten = passed.checked_div(tpm.interval_secs.into()).unwrap_or(0);
        // The TPM knows best, for example after someone cleared its counter.
        let left = (self.by.len() as u64).saturating_sub(forgotten);
        let left = left.min(tpm.counter.into()) as usize;
        &self.by[self.by.len() - left..]
    }

    fn add(&mut self, uid: u32, tpm: &LockoutState, now: Duration) {
        self.by = [self.counted(tpm, now), &[Some(uid)]].concat();
        self.last = now;
    }
}

pub struct Engine {
    store: Store,
    system: Arc<dyn System>,
    /// By [`System::awake`].
    started: Duration,
    tpm: Option<Box<dyn Sealer>>,
    /// How long the computer had slept in all when the TPM was last made ready for a PIN.
    slept: Duration,
    face: Option<SharedFace>,
    face_policy: Option<FacePolicy>,
    /// All UID-indexed entries below belong to this name. Switching owners discards the lot.
    owners: HashMap<u32, String>,
    /// Users who proved PIN or password since tessd started (i.e. this boot). Face is only
    /// accepted for them, so a cold boot always needs a knowledge factor that the TPM checks.
    established: HashMap<u32, Session>,
    /// When a user last typed their PIN or password.
    typed: HashMap<u32, Duration>,
    /// Consecutive failed face attempts since the last PIN/password sign-in.
    face_failures: HashMap<u32, u32>,
    /// Attempts that are still running. Each may yet fail, so they count towards the limit.
    face_running: HashMap<u32, Vec<Arc<AtomicBool>>>,
    /// New faces that the camera is still looking at.
    enrolling: HashMap<u32, Vec<Arc<AtomicBool>>>,
    /// When a user last started typing at the lock screen, by [`System::awake`].
    typing: HashMap<u32, Duration>,
    /// When a user without a PIN said that they will authenticate to set one up, by [`System::awake`].
    prepared: HashMap<u32, Duration>,
    typed_for_polkit: HashMap<u32, Duration>,
    tickets: Tickets,
    wrong_pins: WrongPins,
    /// Made from a correct password that did not open the user's key, until that is known.
    passwords: HashMap<u32, PasswordKey>,
}

fn deny(reason: DenyReason, message: impl Into<String>) -> Response {
    Response::Denied {
        reason,
        message: message.into(),
    }
}

fn error(message: impl std::fmt::Display) -> Response {
    Response::Error {
        message: message.to_string(),
    }
}

/// Distinct TPM authValues per factor and per user, fixed-length regardless of input length.
fn auth_value(kind: &str, uid: u32, secret: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = Hmac::<Sha256>::new_from_slice(format!("tess-v2/authvalue/{kind}").as_bytes())
        .expect("HMAC accepts any key length");
    mac.update(&uid.to_le_bytes());
    mac.update(secret);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// Lets the TPM accept another boot state for the user's PIN. Only their key makes it, so after a restart only
/// someone who typed the login password can.
fn approver(uid: u32, key: &[u8]) -> Zeroizing<Vec<u8>> {
    auth_value("boot-state", uid, key)
}

/// Binds what was measured to the PIN that is good for it, and to everything else that approving goes by.
fn record_mac(state: &UserState, key: &[u8], events: &[Event]) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(&auth_value("boot-record", state.uid, key))
        .expect("HMAC accepts any key length");
    let limits = [state.limits.max_auth_fail, state.limits.interval_secs].map(u32::to_le_bytes);
    let name = state.pin.approval.as_ref().map_or(&[][..], |a| &a.name);
    for part in [
        state.user.as_bytes(),
        &limits.concat(),
        &state.pin.public,
        &state.pin.private,
        &state.pin.primary_name,
        &state.pin.pcrs,
        &state.pin.pcr_digest,
        name,
        &boot::bytes(events),
    ] {
        mac.update(&(part.len() as u64).to_le_bytes());
        mac.update(part);
    }
    mac
}

fn record(state: &UserState, key: &[u8], events: Vec<Event>) -> Record {
    let mac = record_mac(state, key, &events).finalize().into_bytes();
    Record {
        events,
        mac: mac.to_vec(),
    }
}

/// Why the right PIN would not open the user's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopped {
    /// Another TPM, or this one was cleared.
    Tpm,
    /// Guessing got easier.
    Limits,
    /// The TPM did not answer.
    Silent,
    Boot(Reason),
    /// Harmless, but nobody typed the password since.
    Unapproved,
}

impl Stopped {
    fn note(self) -> &'static str {
        match self {
            Self::Tpm => {
                "Your PIN stopped working because the TPM was reset or replaced. Use your password, then set a new PIN in Tess."
            }
            Self::Limits => {
                "Your PIN stopped working because the TPM allows more guesses now. Use your password, then set a new PIN in Tess."
            }
            Self::Silent => {
                "Your PIN stopped working because the TPM does not answer. Use your password."
            }
            Self::Boot(Reason::Off) => {
                "Your PIN stopped working because Secure Boot is off. Use your password. Turn Secure Boot on again, or set a new PIN in Tess."
            }
            Self::Boot(Reason::Owner | Reason::Certificate) => {
                "Your PIN stopped working because Secure Boot has a new key. Use your password, then set a new PIN in Tess."
            }
            Self::Boot(Reason::Unblocked) => {
                "Your PIN stopped working because Secure Boot blocks less than before. Use your password, then set a new PIN in Tess."
            }
            Self::Boot(Reason::Kernel) => {
                "Your PIN stopped working because the kernel or boot loader is signed with a different key. Use your password, then set a new PIN in Tess."
            }
            Self::Boot(Reason::Unknown) => {
                "Your PIN stopped working. Use your password, then set a new PIN in Tess."
            }
            Self::Unapproved => {
                "Your PIN stopped working after an update. Use your password once, and it works again."
            }
        }
    }
}

/// Digits only: a mistyped password (almost never all digits) is then never sent to the TPM as a
/// PIN guess, which matters when the TPM allows as few as three failures.
pub fn valid_pin(pin: &str) -> bool {
    valid_pin_bytes(pin.as_bytes())
}

fn valid_pin_bytes(pin: &[u8]) -> bool {
    (PIN_MIN..=PIN_MAX).contains(&pin.len()) && pin.iter().all(|b| b.is_ascii_digit())
}

/// The first PINs anyone would try: 0000, 1234, 9876, 2468.
fn obvious_pin(digits: &[u8]) -> bool {
    let step = |w: &[u8]| (10 + w[1] - w[0]) % 10;
    digits.windows(2).all(|w| step(w) == step(&digits[..2]))
}

fn check_new_pin(pin: &str) -> Result<(), Response> {
    if !valid_pin(pin) {
        return Err(deny(
            DenyReason::BadRequest,
            format!("PIN must be {PIN_MIN}-{PIN_MAX} digits"),
        ));
    }
    if obvious_pin(pin.as_bytes()) {
        return Err(deny(
            DenyReason::BadRequest,
            "that PIN is too easy to guess; avoid repeated or counting digits",
        ));
    }
    Ok(())
}

fn map_tpm(e: TpmError) -> Response {
    match e {
        TpmError::WrongAuth => deny(DenyReason::WrongCredential, "incorrect PIN"),
        TpmError::Lockout => deny(
            DenyReason::TpmLockout,
            "TPM is locked out after too many failures",
        ),
        TpmError::BootStateChanged => deny(
            DenyReason::BootStateChanged,
            "the PIN stopped working because the computer starts differently now; set a new PIN",
        ),
        TpmError::PrimaryMismatch => deny(
            DenyReason::TpmMismatch,
            "the PIN stopped working because the TPM was reset or replaced; set a new PIN",
        ),
        other => error(other),
    }
}

impl Engine {
    pub fn new(store: Store, system: Arc<dyn System>) -> Self {
        Self {
            store,
            started: system.awake(),
            system,
            tpm: None,
            slept: Duration::ZERO,
            face_policy: None,
            face: None,
            owners: HashMap::new(),
            established: HashMap::new(),
            typed: HashMap::new(),
            face_failures: HashMap::new(),
            face_running: HashMap::new(),
            enrolling: HashMap::new(),
            typing: HashMap::new(),
            prepared: HashMap::new(),
            typed_for_polkit: HashMap::new(),
            tickets: Tickets::default(),
            wrong_pins: WrongPins::default(),
            passwords: HashMap::new(),
        }
    }

    /// Returns the engine to warm up, if someone here uses face.
    pub fn enable_face(&mut self, face: Box<dyn FaceEngine>) -> Option<SharedFace> {
        for &uid in self.owners.keys() {
            self.revoke_face(uid);
        }
        self.face_policy = Some(face.policy());
        let face: SharedFace = Arc::new(Mutex::new(face));
        self.face = Some(Arc::clone(&face));
        self.store.users().any(|s| s.face.is_some()).then_some(face)
    }

    /// Opening the TPM can take seconds, so that is done once before anyone waits for it.
    pub fn use_tpm(&mut self, tpm: Box<dyn Sealer>) {
        self.tpm.get_or_insert(tpm);
    }

    fn tpm(&mut self) -> Result<&mut dyn Sealer, Response> {
        if self.tpm.is_none() {
            let tpm = self.system.open_tpm();
            self.tpm = Some(tpm.map_err(|e| error(format!("cannot open TPM: {e}")))?);
        }
        Ok(self.tpm.as_deref_mut().expect("just opened"))
    }

    /// Drop the connection after a non-policy TPM fault so the next request reconnects cleanly.
    fn tpm_call<T>(
        &mut self,
        f: impl FnOnce(&mut dyn Sealer) -> tess_tpm::Result<T>,
    ) -> Result<T, Response> {
        let result = f(self.tpm()?);
        if let Err(TpmError::Tpm { .. }) = &result {
            self.tpm = None;
        }
        result.map_err(map_tpm)
    }

    /// The measurements that `pcr_digest` stands for, if it is about Secure Boot alone and the log can be believed.
    fn measured(&self, pcrs: &[u8], pcr_digest: &[u8]) -> Option<Vec<Event>> {
        let events = (pcrs == DEFAULT_PCRS)
            .then(|| self.system.boot_log())
            .flatten()?;
        (boot::pcr_digest(&events) == pcr_digest).then_some(events)
    }

    /// The key, sealed for this PIN in this boot state.
    fn seal(
        &mut self,
        uid: u32,
        key: &[u8],
        pin: &str,
        pcrs: &[u8],
    ) -> Result<(tess_tpm::SealedBlob, Option<Vec<Event>>), Response> {
        let auth = auth_value("pin", uid, pin.as_bytes());
        let sealed = self.tpm_call(|t| t.seal(key, &auth, pcrs, &approver(uid, key)))?;
        // Not even the right PIN is worth the last try.
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        if pin_attempt_allowed(&lockout)
            && self.tpm_call(|t| t.unseal(&sealed, &auth))?.as_slice() != key
        {
            return Err(error("sealed key did not round-trip"));
        }
        let measured = self.measured(&sealed.pcrs, &sealed.pcr_digest);
        Ok((sealed, measured))
    }

    pub fn face_policy(&self) -> Option<FacePolicy> {
        self.available_face_policy().cloned()
    }

    fn available_face_policy(&self) -> Option<&FacePolicy> {
        self.face_policy
            .as_ref()
            .filter(|_| self.face.as_ref().is_some_and(|face| !face.is_poisoned()))
    }

    pub fn begin(&mut self, peer: u32, request: Request) -> Step {
        let job = match request {
            Request::Face { user, service } => self
                .authorize(peer, &user, Access::RootOnly)
                .and_then(|uid| self.face_verify_job(uid, &user, &service)),
            Request::FaceEnroll {
                user,
                proof,
                samples,
                pictures,
            } => self
                .authorize(peer, &user, Access::SelfOrRoot)
                .and_then(|uid| {
                    self.in_front(uid)?;
                    self.face_enroll_job(uid, &user, &proof, samples, pictures)
                }),
            other => {
                return Step::Done(match self.dispatch(peer, other) {
                    Ok(r) | Err(r) => r,
                });
            }
        };
        match job {
            Ok(j) => Step::Face(j),
            Err(r) => Step::Done(r),
        }
    }

    pub fn finish_face(
        &mut self,
        job_uid: u32,
        user: &str,
        cancelled: &Arc<AtomicBool>,
        outcome: FaceResult,
        wanted: impl FnOnce() -> bool,
    ) -> Response {
        let take = |jobs: &mut HashMap<u32, Vec<Arc<AtomicBool>>>| {
            jobs.get_mut(&job_uid).is_some_and(|jobs| {
                if let Some(i) = jobs.iter().position(|c| Arc::ptr_eq(c, cancelled)) {
                    jobs.swap_remove(i);
                    return true;
                }
                false
            })
        };
        let verifying = take(&mut self.face_running);
        if verifying || !take(&mut self.enrolling) {
            return self.finish_verification(job_uid, user, verifying, cancelled, outcome, wanted);
        }
        let enroll = || {
            self.same_identity(job_uid, user)?;
            let template = outcome
                .result?
                .ok_or_else(|| error("missing face enrollment"))?;
            if cancelled.load(Ordering::Relaxed) {
                return Err(deny(DenyReason::FaceNotSeen, "face check was stopped"));
            }
            self.usable(user)?;
            self.in_front(job_uid)?;
            let mut state = self.require_state(job_uid, user)?;
            let session = self
                .established
                .get(&job_uid)
                .ok_or_else(|| deny(DenyReason::FaceNotEstablished, "sign-in expired"))?;
            let key = template_key(&session.key, job_uid);
            state.face = Some(seal_template(&key, job_uid, &template).map_err(error)?);
            state.face_in_color = template.color.is_some();
            self.same_identity(job_uid, user)?;
            self.usable(user)?;
            self.in_front(job_uid)?;
            if cancelled.load(Ordering::Relaxed) || !wanted() {
                return Err(deny(DenyReason::FaceNotSeen, "face check was stopped"));
            }
            self.revoke_face(job_uid);
            self.save(&state)
        };
        enroll().map_or_else(|r| r, |()| Response::Ok)
    }

    fn finish_verification(
        &mut self,
        uid: u32,
        user: &str,
        current_job: bool,
        cancelled: &AtomicBool,
        outcome: FaceResult,
        wanted: impl FnOnce() -> bool,
    ) -> Response {
        use completion::{Decision, Guards, Scan};
        let (scan, camera_error) = match outcome.result {
            Ok(None) => (Scan::Match, None),
            Ok(Some(_)) => (Scan::Other, Some(error("unexpected face enrollment"))),
            Err(
                r @ Response::Denied {
                    reason: DenyReason::FaceNoMatch | DenyReason::FaceNotTurned,
                    ..
                },
            ) => (Scan::Mismatch, Some(r)),
            Err(r) => (Scan::Other, Some(r)),
        };
        // A retired job must not even invalidate the new owner's session.
        let identity = if current_job {
            self.same_identity(uid, user)
        } else {
            Ok(())
        };
        let (account, seat, factor) = if current_job
            && identity.is_ok()
            && matches!(scan, Scan::Match)
            && !cancelled.load(Ordering::Relaxed)
        {
            (
                self.usable(user),
                self.in_front(uid),
                self.recent_session(uid).map(|_| ()),
            )
        } else {
            (Ok(()), Ok(()), Ok(()))
        };
        let guards = Guards {
            current_job,
            same_identity: identity.is_ok(),
            cancelled: cancelled.load(Ordering::Relaxed) || !wanted(),
            usable: account.is_ok(),
            in_front: seat.is_ok(),
            recent: factor.is_ok(),
        };
        let (decision, charge) = completion::verify(guards, scan, outcome.compared);
        if charge {
            *self.face_failures.entry(uid).or_default() += 1;
        }
        match decision {
            Decision::Accept => {
                self.face_failures.remove(&uid);
                Response::Authenticated {
                    method: Method::Face,
                }
            }
            Decision::Retired => deny(DenyReason::FaceNotSeen, "face check is no longer current"),
            Decision::IdentityChanged => identity.unwrap_err(),
            Decision::CameraError => camera_error.expect("failed scan"),
            Decision::Cancelled => deny(DenyReason::FaceNotSeen, "face check was stopped"),
            Decision::Account => account.unwrap_err(),
            Decision::Seat => seat.unwrap_err(),
            Decision::Expired => factor.unwrap_err(),
        }
    }

    fn dispatch(&mut self, peer: u32, request: Request) -> Result<Response, Response> {
        match request {
            Request::Status { user, service } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.status(uid, &user, service.as_deref())
                    .map(Response::Status)
            }
            Request::Authenticate {
                user,
                token,
                service,
            } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                // The check may take long, and the typing was before it.
                let typed = self.system.since_boot();
                let pin = !self.signs_in(uid, service.as_deref());
                let answer = self.authenticate(uid, &user, &token, pin)?;
                // Only for the app, not for whatever else asked for this just now.
                if service.as_deref() == Some(POLKIT) && self.is_prepared(uid) {
                    self.typed_for_polkit.insert(uid, typed);
                }
                Ok(answer)
            }
            Request::PasswordChanged { user, old, new } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                self.password_changed(uid, &user, &old, &new)
            }
            Request::Face { .. } | Request::FaceEnroll { .. } | Request::FaceControl { .. } => {
                Err(error("face requests are scheduled by begin()"))
            }
            Request::Prepare { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.prepared.insert(uid, self.system.awake());
                Ok(Response::Ok)
            }
            Request::Authorize { user } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                self.usable(&user)?;
                self.prepared.remove(&uid);
                // polkit may also be content with a fingerprint, a face or nothing, and that must not be enough
                // to choose a PIN.
                let now = self.system.since_boot();
                let typed = self.typed_for_polkit.remove(&uid);
                if typed.is_none_or(|at| now.saturating_sub(at) >= TYPED) {
                    return Err(deny(
                        DenyReason::NotAuthorized,
                        "this needs your PIN or password, typed in the authentication window",
                    ));
                }
                let ticket = self.tickets.issue(uid, &user, now).map_err(error)?;
                Ok(Response::Ticket { ticket })
            }
            Request::SetPin {
                user,
                proof,
                pin,
                pcrs,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.set_pin(uid, &user, &proof, &pin, pcrs)
            }
            Request::TurnOff { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.revoke_face(uid);
                self.established.remove(&uid);
                self.passwords.remove(&uid);
                // Earned with the PIN that is gone. The next one is a first PIN, and needs the password.
                self.tickets.revoke(uid);
                self.typed_for_polkit.remove(&uid);
                self.store.remove(uid).map_err(error)?;
                Ok(Response::Ok)
            }
            Request::FaceRemove { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let mut state = self.require_state(uid, &user)?;
                state.face = None;
                state.face_in_color = false;
                self.revoke_face(uid);
                self.save(&state)?;
                Ok(Response::Ok)
            }
            Request::FaceCancel { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.typing.insert(uid, self.system.awake());
                for cancelled in self.face_running.get(&uid).into_iter().flatten() {
                    cancelled.store(true, Ordering::Relaxed);
                }
                Ok(Response::Ok)
            }
            Request::FaceResume { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.typing.remove(&uid);
                Ok(Response::Ok)
            }
            Request::FaceSettings {
                user,
                always_turn,
                color_only,
                skip_color,
                proof,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let mut state = self.require_state(uid, &user)?;
                // An unlocked session alone must not be enough to make face easier to fool.
                let weaker = state.face_always_turn && always_turn == Some(false)
                    || state.face_color_only && color_only == Some(false)
                    || !state.face_skip_color && skip_color == Some(true);
                if weaker {
                    let proof = proof
                        .ok_or_else(|| deny(DenyReason::NotAuthorized, "PIN or password needed"))?;
                    self.prove(uid, &user, &proof)?;
                    state = self.require_state(uid, &user)?; // Proving may have linked the password.
                }
                let settings =
                    |s: &UserState| (s.face_always_turn, s.face_color_only, s.face_skip_color);
                let before = settings(&state);
                state.face_always_turn = always_turn.unwrap_or(state.face_always_turn);
                state.face_color_only = color_only.unwrap_or(state.face_color_only);
                state.face_skip_color = skip_color.unwrap_or(state.face_skip_color);
                // They exclude each other, and the one just chosen counts.
                if color_only == Some(true) {
                    state.face_skip_color = false;
                } else if skip_color == Some(true) {
                    state.face_color_only = false;
                }
                if before != settings(&state) {
                    self.revoke_face(uid);
                }
                self.save(&state)?;
                Ok(Response::Ok)
            }
        }
    }

    fn revoke_face(&self, uid: u32) {
        for jobs in [&self.face_running, &self.enrolling] {
            for cancelled in jobs.get(&uid).into_iter().flatten() {
                cancelled.store(true, Ordering::Relaxed);
            }
        }
    }

    fn forget_owner(&mut self, uid: u32) {
        self.revoke_face(uid);
        self.face_running.remove(&uid);
        self.enrolling.remove(&uid);
        self.established.remove(&uid);
        self.typed.remove(&uid);
        self.passwords.remove(&uid);
        self.face_failures.remove(&uid);
        self.typing.remove(&uid);
        self.prepared.remove(&uid);
        self.typed_for_polkit.remove(&uid);
        self.tickets.revoke(uid);
        // The TPM still counts them, in the same order, but not against this new user.
        for by in &mut self.wrong_pins.by {
            if *by == Some(uid) {
                *by = None;
            }
        }
        self.owners.remove(&uid);
    }

    fn same_identity(&mut self, uid: u32, user: &str) -> Result<(), Response> {
        if self.owners.get(&uid).is_some_and(|name| name == user) {
            if self.system.uid(user) == Some(uid) {
                return Ok(());
            }
            self.forget_owner(uid);
        }
        Err(deny(DenyReason::NotPermitted, "this account changed"))
    }

    fn authorize(&mut self, peer: u32, user: &str, access: Access) -> Result<u32, Response> {
        let uid = self
            .system
            .uid(user)
            .ok_or_else(|| deny(DenyReason::BadRequest, "unknown user"))?;
        let allowed = match access {
            Access::RootOnly => peer == 0,
            Access::SelfOrRoot => peer == 0 || peer == uid,
        };
        if allowed {
            if !self.owners.get(&uid).is_some_and(|name| name == user) {
                self.forget_owner(uid);
                if let Some((&old, _)) = self.owners.iter().find(|(_, name)| name.as_str() == user)
                {
                    self.forget_owner(old);
                }
                self.owners.insert(uid, user.to_owned());
            }
            Ok(uid)
        } else {
            Err(deny(
                DenyReason::NotPermitted,
                "caller may not perform this operation for that user",
            ))
        }
    }

    fn load(&self, uid: u32, user: &str) -> Result<Option<UserState>, Response> {
        self.store.load(uid, user).map_err(|e| match e {
            LoadError::Unreadable(e) => deny(
                DenyReason::StateUnreadable,
                format!("what Tess stored for you cannot be read: {e}"),
            ),
            LoadError::Unavailable(e) => {
                error(format!("Tess cannot access your settings. Try again: {e}"))
            }
        })
    }

    fn require_state(&self, uid: u32, user: &str) -> Result<UserState, Response> {
        self.load(uid, user)?
            .ok_or_else(|| deny(DenyReason::NotEnrolled, "no PIN is set up"))
    }

    fn save(&self, state: &UserState) -> Result<(), Response> {
        self.store.save(state).map_err(error)
    }

    fn tpm_state(
        &mut self,
        state: Option<&UserState>,
    ) -> Result<(LockoutState, Option<Stopped>), Response> {
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        let Some(state) = state else {
            return Ok((lockout, None));
        };
        let stopped = if self.tpm_call(|t| t.primary_name())? != state.pin.primary_name {
            Some(Stopped::Tpm)
        } else if lockout.weaker_than(&state.limits) {
            Some(Stopped::Limits)
        } else {
            let now = self.tpm_call(|t| t.pcr_digest(&state.pin.pcrs))?;
            match now == state.pin.pcr_digest {
                true => None,
                false => self.approve_boot(state, &now).err(),
            }
        };
        Ok((lockout, stopped))
    }

    /// P31. An update of Secure Boot must not cost anyone their PIN. If it lets nothing new start, and the user typed
    /// their password since, their PIN is good for the new boot state too. The TPM keeps insisting on the PIN.
    fn approve_boot(&mut self, state: &UserState, now: &[u8]) -> Result<(), Stopped> {
        let unknown = Stopped::Boot(Reason::Unknown);
        let before = state.boot.as_ref().ok_or(unknown)?;
        let measured = self.measured(&state.pin.pcrs, now).ok_or(unknown)?;
        if state.pin.approval.is_none() || boot::pcr_digest(&before.events) != *state.pin.pcr_digest
        {
            return Err(unknown);
        }
        boot::compare(&before.events, &measured).map_err(Stopped::Boot)?;
        let (uid, user) = (state.uid, state.user.as_str());
        let Some(session) = self.established.get(&uid) else {
            return Err(Stopped::Unapproved);
        };
        let key = session.key.clone();
        // Before that, all of it might be made up.
        record_mac(state, &key, &before.events)
            .verify_slice(&before.mac)
            .map_err(|_| unknown)?;
        let approver = approver(uid, &key);
        let approved = (|| {
            self.usable(user)?;
            let pin = self.tpm_call(|t| t.approve(&state.pin, &approver, now))?;
            self.same_identity(uid, user)?;
            self.usable(user)?;
            let mut new = UserState {
                pin,
                ..state.clone()
            };
            new.boot = Some(record(&new, &key, measured));
            self.save(&new)
        })();
        match approved {
            Ok(()) => {
                eprintln!("tessd: uid={uid} Secure Boot was updated; the PIN stays good");
                Ok(())
            }
            Err(e) => {
                eprintln!("tessd: uid={uid} cannot approve the updated Secure Boot: {e:?}");
                Err(unknown)
            }
        }
    }

    /// A PIN from before 0.8 is bound to one boot state for good. Only the PIN itself can change that, so this is
    /// done when it is typed. The sign-in does not depend on it.
    fn renew_pin(&mut self, state: &mut UserState, key: &[u8], pin: &str) {
        let (uid, user) = (state.uid, state.user.clone());
        let pcrs = state.pin.pcrs.clone();
        let wanted = state.pin.approval.is_none()
            || state.boot.is_none() && self.measured(&pcrs, &state.pin.pcr_digest).is_some();
        if !wanted {
            return;
        }
        let renewed = self.seal(uid, key, pin, &pcrs).and_then(|(sealed, boot)| {
            self.same_identity(uid, &user)?;
            self.usable(&user)?;
            let mut new = UserState {
                pin: sealed,
                ..state.clone()
            };
            new.boot = boot.map(|events| record(&new, key, events));
            self.save(&new)?;
            Ok(new)
        });
        match renewed {
            Ok(new) => *state = new,
            Err(e) => eprintln!(
                "tessd: uid={uid} the PIN still ends with the next Secure Boot update: {e:?}"
            ),
        }
    }

    fn status(&mut self, uid: u32, user: &str, service: Option<&str>) -> Result<Status, Response> {
        let state = self.load(uid, user)?;
        if state.is_none() && service == Some(POLKIT) && self.is_prepared(uid) {
            // Lets pam_tess ask for the password, and tessd see it.
            return Ok(Status {
                enrolled: true,
                boot_state_ok: true,
                ..Status::default()
            });
        }
        let account = self.system.account(user);
        // Every sign-in of everyone asks this first. Whoever has no PIN must not wait for the TPM.
        if service.is_some() && (state.is_none() || !matches!(account, Account::Usable)) {
            return Ok(Status::default());
        }
        // Asks for the password only, and must not wait for the TPM either.
        if self.signs_in(uid, service) {
            return Ok(Status {
                enrolled: true,
                boot_state_ok: true,
                ..Status::default()
            });
        }
        let pcrs = state.as_ref().map_or_else(Vec::new, |s| s.pcrs.clone());
        // The first request after the computer slept can fail, because the TPM forgot what was loaded.
        let tpm = self
            .tpm_state(state.as_ref())
            .or_else(|_| self.tpm_state(state.as_ref()));
        let (lockout, stopped) = match tpm {
            // With a PIN set up, a broken TPM must not get in the way of the password.
            Err(_) if state.is_some() => (
                LockoutState {
                    counter: 1,
                    max_auth_fail: 1,
                    interval_secs: 0,
                    recovery_secs: 0,
                    resettable: false,
                },
                Some(Stopped::Silent),
            ),
            other => other?,
        };
        let face_enrolled = state.as_ref().is_some_and(|s| s.face.is_some());
        let available = self.available_face_policy().is_some();
        let face_note = if face_enrolled && !available {
            Some("face check unavailable".into())
        } else if face_enrolled {
            match self.face_allowed(uid, service) {
                Err(Response::Denied { message, .. }) => Some(message),
                _ => None,
            }
        } else {
            Some("face is not set up".into())
        };
        Ok(Status {
            enrolled: state.is_some(),
            pcrs,
            boot_state_ok: stopped.is_none(),
            pin_note: stopped.map(|s| s.note().into()),
            tpm_failures: lockout.counter,
            tpm_max_failures: lockout.max_auth_fail,
            pin_available: pin_attempt_allowed(&lockout) && !self.used_their_share(uid, &lockout),
            tpm_resettable: lockout.resettable,
            pin_length: match &state {
                Some(s) if self.system.is_active(uid) => s.pin_length,
                _ => 0,
            },
            face_enrolled,
            face_ready: face_note.is_none(),
            face_note,
            face_available: available,
            face_models_missing: false,
            face_always_turn: state.as_ref().is_some_and(|s| s.face_always_turn),
            face_color_only: state.as_ref().is_some_and(|s| s.face_color_only),
            face_skip_color: state.as_ref().is_some_and(|s| s.face_skip_color),
            face_in_color: state.as_ref().is_some_and(|s| s.face_in_color),
        })
    }

    /// While someone types, get the TPM ready for their PIN. If so, [`Engine::stop_expecting`] has to follow.
    pub fn expect_pin(&mut self, user: &str, service: &str) -> bool {
        let Some(uid) = self.system.uid(user) else {
            return false;
        };
        let Ok(Some(state)) = self.load(uid, user) else {
            return false;
        };
        if self.signs_in(uid, Some(service)) || self.usable(user).is_err() {
            return false;
        }
        // The TPM may have forgotten everything while the computer slept.
        let slept = self.system.since_boot().saturating_sub(self.system.awake());
        if slept.abs_diff(self.slept) > Duration::from_secs(1) {
            self.slept = slept;
            let _ = self.tpm_call(|t| {
                t.forget();
                Ok(())
            });
        }
        for _ in 0..2 {
            let ready = self.tpm_call(|t| t.prepare(&state.pin));
            if ready.is_ok() || self.tpm.is_some() {
                return ready.unwrap_or(false);
            }
        }
        false
    }

    pub fn stop_expecting(&mut self) {
        if let Some(tpm) = &mut self.tpm {
            tpm.relax();
        }
    }

    fn is_prepared(&self, uid: u32) -> bool {
        let now = self.system.awake();
        self.prepared
            .get(&uid)
            .is_some_and(|at| now.saturating_sub(*at) < PREPARED)
    }

    /// Why tess must not let the account in, if so: a lock has to stop the PIN and the face too.
    fn usable(&self, user: &str) -> Result<(), Response> {
        match self.system.account(user) {
            Account::Usable => Ok(()),
            Account::Locked => Err(deny(DenyReason::NotPermitted, "this account is locked")),
            Account::Elsewhere => Err(deny(
                DenyReason::NotPermitted,
                "this account has no password on this computer, for example because it comes from a server; \
                 Tess cannot be used with it",
            )),
        }
    }

    /// Someone signed in from elsewhere must not see whoever sits here.
    fn in_front(&self, uid: u32) -> Result<(), Response> {
        if self.system.is_active(uid) {
            return Ok(());
        }
        Err(deny(
            DenyReason::NotPermitted,
            "the camera is only for whoever sits at the computer",
        ))
    }

    fn prove(&mut self, uid: u32, user: &str, proof: &Proof) -> Result<(), Response> {
        self.usable(user)?;
        match proof {
            Proof::Typed(token) => self.authenticate(uid, user, token, true).map(drop),
            Proof::Ticket(ticket)
                if self
                    .tickets
                    .valid(uid, user, ticket, self.system.since_boot()) =>
            {
                Ok(())
            }
            Proof::Ticket(_) => Err(deny(
                DenyReason::NotAuthorized,
                "authentication is needed again",
            )),
        }
    }

    /// Whether `service` is about to start a session. That takes the password, which also opens the user's saved
    /// passwords. The PIN is for the session that is then in front, also while it is locked.
    fn signs_in(&self, uid: u32, service: Option<&str>) -> bool {
        service.is_some_and(|s| SIGN_IN.contains(&s)) && !self.system.is_active(uid)
    }

    /// `pin` is whether a PIN is good enough here.
    fn authenticate(
        &mut self,
        uid: u32,
        user: &str,
        token: &str,
        pin: bool,
    ) -> Result<Response, Response> {
        let mut state = self.load(uid, user)?;
        if state.is_none() && !self.is_prepared(uid) {
            return Err(deny(DenyReason::NotEnrolled, "no PIN is set up"));
        }
        self.usable(user)?;
        let signed_in = self.system.since_boot();
        let is_password = self.system.verify(user, token.as_bytes());
        let key = match &state {
            Some(s) if is_password => match &s.key {
                Some(locked) => vault::unlock_key(token, uid, locked).map_err(error)?,
                None => None,
            },
            Some(s) if pin => Some(self.key_from_pin(uid, s, token)?),
            None if is_password => None,
            _ => {
                return Err(deny(
                    DenyReason::WrongCredential,
                    "login password is incorrect",
                ));
            }
        };
        // All of that took a while, and nobody who locks an account waits for it.
        self.same_identity(uid, user)?;
        self.usable(user)?;
        if let (false, Some(state), Some(key)) = (is_password, &mut state, &key) {
            self.renew_pin(state, key, token);
            self.same_identity(uid, user)?;
            self.usable(user)?;
        }
        self.typed.insert(uid, signed_in);
        self.face_failures.remove(&uid);
        if let Some(key) = key {
            self.established.insert(uid, Session { key, signed_in });
        } else {
            // The first PIN is about to be set up, or the password was changed without tess.
            self.passwords
                .insert(uid, PasswordKey::new(token).map_err(error)?);
        }
        if let Some(state) = state
            && let Err(e) = self.link_password(uid, state)
        {
            eprintln!("tessd: uid={uid} the password cannot turn on face yet: {e:?}");
        }
        Ok(Response::Authenticated {
            method: if is_password {
                Method::Password
            } else {
                Method::Pin
            },
        })
    }

    /// Once both the password and the user's key are known, one can open the other after a restart.
    fn link_password(&mut self, uid: u32, mut state: UserState) -> Result<(), Response> {
        if let Some(session) = self.established.get(&uid)
            && let Some(password) = self.passwords.remove(&uid)
        {
            state.key = Some(password.lock(uid, &session.key).map_err(error)?);
            self.save(&state)?;
        }
        Ok(())
    }

    /// Releases the user's key from the TPM, if this is their PIN.
    fn key_from_pin(
        &mut self,
        uid: u32,
        state: &UserState,
        pin: &str,
    ) -> Result<Zeroizing<Vec<u8>>, Response> {
        if !valid_pin(pin) {
            return Err(deny(
                DenyReason::WrongCredential,
                "incorrect PIN or password",
            ));
        }
        let auth = auth_value("pin", uid, pin.as_bytes());
        // The first request after the computer slept can fail, because the TPM forgot what was loaded.
        let mut again = true;
        loop {
            let key = self.key_from_tpm(uid, state, &auth);
            if self.tpm.is_some() || !std::mem::take(&mut again) {
                return key;
            }
        }
    }

    fn key_from_tpm(
        &mut self,
        uid: u32,
        state: &UserState,
        auth: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Response> {
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        if !pin_attempt_allowed(&lockout) || self.used_their_share(uid, &lockout) {
            return Err(deny(
                DenyReason::PinThrottled,
                "too many failed PIN attempts; use your password, or try again later",
            ));
        }
        // Someone may have changed the TPM from another system, to guess faster.
        if lockout.weaker_than(&state.limits) {
            return Err(deny(
                DenyReason::BootStateChanged,
                "the PIN stopped working because the TPM allows more guesses now; set a new PIN",
            ));
        }
        let key = self.tpm_call(|t| t.unseal(&state.pin, auth));
        let wrong = DenyReason::WrongCredential;
        if matches!(&key, Err(Response::Denied { reason, .. }) if *reason == wrong) {
            self.wrong_pins.add(uid, &lockout, self.system.awake());
        }
        key
    }

    /// Everyone shares the TPM's tries. When several users have a PIN, wrong ones of one user must not pause
    /// the PINs of all. Signing in does not clear them, or it would be a way around this.
    fn used_their_share(&self, uid: u32, tpm: &LockoutState) -> bool {
        let share = (tpm.max_auth_fail / 2).max(2) as usize;
        let counted = self.wrong_pins.counted(tpm, self.system.awake());
        tpm.max_auth_fail != 0
            && counted.iter().filter(|by| **by == Some(uid)).count() >= share
            && self.pin_users() > 1
    }

    /// Files of deleted accounts do not count.
    fn pin_users(&self) -> usize {
        let exists = |s: &UserState| self.system.uid(&s.user) == Some(s.uid);
        self.store.users().filter(exists).count()
    }

    /// Runs after pam_unix updated shadow, so `new` must already verify. Without this the PIN would still
    /// work, but a password sign-in could no longer turn on face.
    fn password_changed(
        &mut self,
        uid: u32,
        user: &str,
        old: &str,
        new: &str,
    ) -> Result<Response, Response> {
        let mut state = self.require_state(uid, user)?;
        self.usable(user)?;
        if !self.system.verify(user, new.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "new password does not match shadow",
            ));
        }
        let known = match &state.key {
            Some(locked) => vault::unlock_key(old, uid, locked).map_err(error)?,
            None => None,
        };
        let password = PasswordKey::new(new).map_err(error)?;
        self.same_identity(uid, user)?;
        match known {
            Some(key) => {
                state.key = Some(password.lock(uid, &key).map_err(error)?);
                self.save(&state)?;
            }
            None => {
                self.passwords.insert(uid, password);
                self.link_password(uid, state)?;
            }
        }
        Ok(Response::Ok)
    }

    /// The first PIN needs the login password: a PIN is good for `sudo`, so a program running as the user
    /// must not be able to choose one. To replace it, the current PIN is enough.
    fn set_pin(
        &mut self,
        uid: u32,
        user: &str,
        proof: &Proof,
        pin: &str,
        pcrs: Option<Vec<u8>>,
    ) -> Result<Response, Response> {
        self.usable(user)?;
        let before = self.load(uid, user)?;
        if before.is_none() && matches!(proof, Proof::Typed(_)) {
            self.prepared.insert(uid, self.system.awake());
        }
        let proven = self.prove(uid, user, proof);
        // Also after a wrong password, or this would pass for the app asking for a ticket.
        self.prepared.remove(&uid);
        proven?;
        check_new_pin(pin)?;
        let pcrs = pcrs
            .or_else(|| before.as_ref().map(|s| s.pcrs.clone()))
            .unwrap_or_else(|| DEFAULT_PCRS.to_vec());
        if pcrs.iter().any(|&p| p > 23) {
            return Err(deny(DenyReason::BadRequest, "PCR index out of range"));
        }
        // Losing the key can cost the old face, but not the user's requirements for the next one.
        let always_turn = before.as_ref().is_some_and(|s| s.face_always_turn);
        let color_only = before.as_ref().is_some_and(|s| s.face_color_only);
        let skip_color = before.as_ref().is_some_and(|s| s.face_skip_color);
        // Keeping the key keeps the face. A password that root changed does not give it.
        let kept = before.and_then(|s| {
            let key = self.established.get(&uid)?.key.clone();
            // Proving may have linked the password meanwhile.
            Some((self.load(uid, user).ok().flatten().unwrap_or(s), key))
        });
        let (before, key) = match kept {
            Some((state, key)) => (Some(state), key),
            None => (None, self.tpm_call(|t| t.random_key())?),
        };
        let (sealed, boot) = self.seal(uid, &key, pin, &pcrs)?;
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        let by_password = match self.passwords.get(&uid) {
            Some(password) => Some(password.lock(uid, &key).map_err(error)?),
            None => before.as_ref().and_then(|s| s.key.clone()),
        };
        self.same_identity(uid, user)?;
        self.usable(user)?;
        let mut new = UserState {
            version: STATE_VERSION,
            uid,
            user: user.to_string(),
            pcrs: sealed.pcrs.clone(),
            pin: sealed,
            boot: None,
            limits: lockout,
            pin_length: pin.len(),
            key: by_password,
            face_in_color: before.as_ref().is_some_and(|s| s.face_in_color),
            face_always_turn: always_turn,
            face_color_only: color_only,
            face_skip_color: skip_color,
            face: before.and_then(|s| s.face),
        };
        new.boot = boot.map(|events| record(&new, &key, events));
        self.save(&new)?;
        self.passwords.remove(&uid);
        // A ticket is no typing, so the time of that counts.
        if let Some(&signed_in) = self.typed.get(&uid) {
            self.established.insert(uid, Session { key, signed_in });
        }
        Ok(Response::Ok)
    }

    fn face_engine(&self) -> Result<SharedFace, Response> {
        self.face
            .clone()
            .ok_or_else(|| deny(DenyReason::FaceUnavailable, "no face engine configured"))
    }

    fn face_enroll_job(
        &mut self,
        uid: u32,
        user: &str,
        proof: &Proof,
        samples: u32,
        pictures: bool,
    ) -> Result<FaceJob, Response> {
        let face = self.face_engine()?;
        self.require_state(uid, user)?;
        self.prove(uid, user, proof)?;
        if !self.established.contains_key(&uid) {
            return Err(deny(
                DenyReason::FaceNotEstablished,
                "use your PIN once, for example to unlock the screen, and try again",
            ));
        }
        let cancelled = Arc::<AtomicBool>::default();
        self.enrolling
            .entry(uid)
            .or_default()
            .push(Arc::clone(&cancelled));
        Ok(FaceJob {
            face,
            uid,
            user: user.to_string(),
            cancelled,
            system: Arc::clone(&self.system),
            kind: FaceJobKind::Enroll {
                samples: samples.clamp(3, 20),
                pictures,
            },
        })
    }

    fn policy(&self) -> Result<&FacePolicy, Response> {
        self.face_policy
            .as_ref()
            .ok_or_else(|| deny(DenyReason::FaceUnavailable, "no face engine configured"))
    }

    /// The sign-in that face builds on.
    fn recent_session(&self, uid: u32) -> Result<&Session, Response> {
        let session = self.established.get(&uid).ok_or_else(|| {
            deny(
                DenyReason::FaceNotEstablished,
                "PIN or password needed after a restart or update",
            )
        })?;
        let age = self.system.since_boot().saturating_sub(session.signed_in);
        if age >= self.policy()?.reauth_after.min(MAX_REAUTH) {
            return Err(deny(
                DenyReason::FaceNotEstablished,
                "it has been a while. Use your PIN or password.",
            ));
        }
        Ok(session)
    }

    /// Whether face may be used now. `service` is `None` when only reporting status.
    fn face_allowed(&self, uid: u32, service: Option<&str>) -> Result<&Session, Response> {
        let policy = self.policy()?;
        if service.is_some_and(|s| !policy.services.iter().any(|allowed| allowed == s)) {
            return Err(deny(
                DenyReason::NotPermitted,
                "face is not enabled for this service",
            ));
        }
        let session = self.recent_session(uid)?;
        let running = self.face_running.get(&uid).map_or(0, Vec::len) as u32;
        if self.face_failures.get(&uid).copied().unwrap_or(0) + running >= MAX_FACE_FAILURES {
            return Err(deny(
                DenyReason::FaceNotEstablished,
                "too many failed tries. Use your PIN.",
            ));
        }
        Ok(session)
    }

    fn face_verify_job(
        &mut self,
        uid: u32,
        user: &str,
        service: &str,
    ) -> Result<FaceJob, Response> {
        let state = self.require_state(uid, user)?;
        self.usable(user)?;
        self.in_front(uid)?;
        // Nobody knows what was typed just before tessd started.
        let now = self.system.awake();
        let quiet = |since: &Duration| now.saturating_sub(*since) >= TYPING;
        if !self.typing.get(&uid).is_none_or(quiet) || !quiet(&self.started) {
            return Err(deny(
                DenyReason::FaceNotSeen,
                "stopped, because you are typing",
            ));
        }
        let sealed = state
            .face
            .ok_or_else(|| deny(DenyReason::FaceUnavailable, "face not enrolled"))?;
        let session = self.face_allowed(uid, Some(service))?;
        let template =
            open_template(&template_key(&session.key, uid), uid, &sealed).map_err(|e| {
                deny(
                    DenyReason::FaceOutdated,
                    format!("set up your face again: {e}"),
                )
            })?;
        let face = self.face_engine()?;
        let cancelled = Arc::<AtomicBool>::default();
        self.face_running
            .entry(uid)
            .or_default()
            .push(Arc::clone(&cancelled));
        Ok(FaceJob {
            face,
            uid,
            user: user.to_string(),
            cancelled,
            system: Arc::clone(&self.system),
            kind: FaceJobKind::Verify {
                template,
                strict: Strict {
                    always_turn: state.face_always_turn,
                    color_only: state.face_color_only,
                    skip_color: state.face_skip_color,
                },
            },
        })
    }
}

fn face_response(e: FaceError) -> Response {
    match e {
        FaceError::NoMatch(m) => deny(DenyReason::FaceNoMatch, m),
        FaceError::NotTurned(m) => deny(DenyReason::FaceNotTurned, m),
        FaceError::NotSeen(m) => deny(DenyReason::FaceNotSeen, m),
        FaceError::TooDark(m) => deny(DenyReason::FaceTooDark, m),
        FaceError::Outdated(m) => deny(DenyReason::FaceOutdated, m),
        FaceError::Unavailable(m) => deny(DenyReason::FaceUnavailable, m),
    }
}

/// Never use the last attempt: the lockout is shared with everything else on this computer that uses the
/// TPM, such as Windows and disk encryption. A TPM that allows no failures is always locked.
fn pin_attempt_allowed(l: &tess_tpm::LockoutState) -> bool {
    l.counter.saturating_add(1) < l.max_auth_fail
}

#[derive(Clone, Copy)]
enum Access {
    RootOnly,
    SelfOrRoot,
}

#[cfg(kani)]
pub mod proofs;

#[cfg(test)]
mod conformance;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_policy() {
        assert!(valid_pin("1234"));
        assert!(valid_pin("0123456789012345"));
        assert!(!valid_pin("123"));
        assert!(!valid_pin("12345678901234567"));
        assert!(!valid_pin("hunter22"));
        assert!(!valid_pin("12 34"));
        for pin in ["0000", "1234", "8901", "4321", "2468", "123"] {
            assert!(check_new_pin(pin).is_err(), "{pin}");
        }
        assert!(check_new_pin("1235").is_ok());
        assert!(check_new_pin("4829").is_ok());
    }

    #[test]
    fn auth_values_are_domain_separated() {
        assert_ne!(
            *auth_value("pin", 1000, b"1234"),
            *auth_value("password", 1000, b"1234")
        );
        assert_ne!(
            *auth_value("pin", 1000, b"1234"),
            *auth_value("pin", 1001, b"1234")
        );
        assert_eq!(auth_value("pin", 1000, b"1234").len(), 32);
    }

    #[test]
    fn pin_reserve_keeps_one_attempt() {
        let l = |counter, max| tess_tpm::LockoutState {
            counter,
            max_auth_fail: max,
            interval_secs: 0,
            recovery_secs: 0,
            resettable: false,
        };
        assert!(pin_attempt_allowed(&l(0, 3)));
        assert!(pin_attempt_allowed(&l(1, 3)));
        assert!(!pin_attempt_allowed(&l(2, 3)));
        assert!(!pin_attempt_allowed(&l(0, 0)));
        assert!(!pin_attempt_allowed(&l(5, 0)));
        assert!(!pin_attempt_allowed(&l(u32::MAX, u32::MAX)));
    }

    /// With `verify/tpm.sh`, which starts a software TPM that allows three failures.
    #[test]
    #[ignore = "needs a fresh software TPM in TESS_TCTI"]
    fn the_last_try_stays_whatever_the_pin_is_for() {
        assert!(std::env::var("TESS_TCTI").is_ok_and(|t| t.starts_with("swtpm:")));
        let dir = std::env::temp_dir().join(format!("tess-last-try-{}", std::process::id()));
        let mut engine = Engine::new(Store::new(&dir).unwrap(), Arc::new(crate::system::Computer));
        let key = [7u8; 32];
        let auth = auth_value("pin", 1000, b"4829");
        let tpm = engine.tpm().unwrap();
        let (limits, pin) = (
            tpm.lockout_state().unwrap(),
            tpm.seal(&key, &auth, &[7], &approver(1000, &key)).unwrap(),
        );
        let state = UserState {
            version: STATE_VERSION,
            uid: 1000,
            user: "alice".into(),
            pcrs: vec![7],
            pin,
            boot: None,
            limits,
            pin_length: 4,
            key: None,
            face: None,
            face_in_color: false,
            face_always_turn: false,
            face_color_only: false,
            face_skip_color: true,
        };
        let refused = |engine: &mut Engine, pin| match engine.key_from_pin(1000, &state, pin) {
            Err(Response::Denied { reason, .. }) => {
                let tries = engine.tpm().unwrap().lockout_state().unwrap().counter;
                Some((reason, tries))
            }
            _ => None,
        };
        use DenyReason::{PinThrottled, WrongCredential};
        assert_eq!(
            engine
                .key_from_pin(1000, &state, "4829")
                .unwrap()
                .as_slice(),
            key
        );
        // Not a PIN, so it is not tried.
        assert_eq!(refused(&mut engine, "hunter22"), Some((WrongCredential, 0)));
        assert_eq!(refused(&mut engine, "1111"), Some((WrongCredential, 1)));
        assert_eq!(
            engine
                .key_from_pin(1000, &state, "4829")
                .unwrap()
                .as_slice(),
            key
        );
        assert_eq!(refused(&mut engine, "1111"), Some((WrongCredential, 2)));
        assert_eq!(refused(&mut engine, "1111"), Some((PinThrottled, 2)));
        assert_eq!(refused(&mut engine, "4829"), Some((PinThrottled, 2)));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
