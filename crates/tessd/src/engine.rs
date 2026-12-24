//! Request handling. Every decision about who may do what lives here and is keyed off the peer uid
//! the kernel reported for the socket, never off message contents.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tess_proto::{DenyReason, Method, Proof, Request, Response, Status};
use tess_tpm::{Error as TpmError, LockoutState, Tpm};
use zeroize::Zeroizing;

use crate::face::{
    Client, FaceEngine, FaceError, FacePolicy, FaceTemplate, open_template, seal_template,
    template_key,
};
use crate::shadow::{self, Account};
use crate::store::{STATE_VERSION, Store, UserState};
use crate::ticket::Tickets;
use crate::vault::{self, PasswordKey};

pub const DEFAULT_PCRS: &[u8] = &[7];
const MAX_FACE_FAILURES: u32 = 5;
const PIN_MIN: usize = 4;
const PIN_MAX: usize = 16;
/// After someone started typing, no new look at their face for this long. GDM may only now be starting the
/// one that the typing was meant to stop.
const TYPING: Duration = Duration::from_secs(4);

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

impl Session {
    fn new(key: Zeroizing<Vec<u8>>) -> Self {
        Self {
            key,
            signed_in: since_boot(),
        }
    }
}

/// Time since boot including suspend, which `Instant` leaves out.
fn since_boot() -> Duration {
    nix::time::clock_gettime(nix::time::ClockId::CLOCK_BOOTTIME)
        .map(Duration::from)
        .expect("CLOCK_BOOTTIME exists on every supported kernel")
}

pub type SharedFace = Arc<Mutex<Box<dyn FaceEngine>>>;

/// Camera work runs outside the engine lock so a slow or wedged camera can never hold up PIN or
/// password sign-in.
pub struct FaceJob {
    pub face: SharedFace,
    /// Set by [`Request::FaceCancel`].
    pub cancelled: Arc<AtomicBool>,
    pub uid: u32,
    pub user: String,
    pub started: Duration,
    pub kind: FaceJobKind,
}

pub enum FaceJobKind {
    Verify {
        template: FaceTemplate,
        always_turn: bool,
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
    pub fn run(self, client: Client) -> Result<Option<FaceTemplate>, Response> {
        // An attempt that was just cancelled may need a moment to let go of the camera, and right after
        // starting the models are still loading.
        let give_up = Instant::now() + Duration::from_secs(3);
        let mut face = loop {
            match self.face.try_lock() {
                Ok(face) => break face,
                Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
                Err(_) if Instant::now() >= give_up => {
                    return Err(deny(DenyReason::FaceUnavailable, "camera busy"));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        };
        match self.kind {
            FaceJobKind::Verify {
                template,
                always_turn,
            } => face
                .verify(&template, always_turn, client)
                .map(|()| None)
                .map_err(face_response),
            FaceJobKind::Enroll { samples, pictures } => face
                .enroll(samples, pictures, client)
                .map(Some)
                .map_err(face_response),
        }
    }
}

pub struct Engine {
    store: Store,
    tpm: Option<Tpm>,
    face: Option<SharedFace>,
    face_policy: Option<FacePolicy>,
    /// Users who proved PIN or password since tessd started (i.e. this boot). Face is only
    /// accepted for them, so a cold boot always needs a knowledge factor that the TPM checks.
    established: HashMap<u32, Session>,
    /// Consecutive failed face attempts since the last PIN/password sign-in.
    face_failures: HashMap<u32, u32>,
    /// Attempts that are still running. Each may yet fail, so they count towards the limit.
    face_running: HashMap<u32, Vec<Arc<AtomicBool>>>,
    /// When a user last started typing at the lock screen.
    typing: HashMap<u32, Instant>,
    /// When a user without a PIN said that they will authenticate to set one up.
    prepared: HashMap<u32, Instant>,
    typed_for_polkit: HashMap<u32, Instant>,
    tickets: Tickets,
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

/// Digits only: a mistyped password (almost never all digits) is then never sent to the TPM as a
/// PIN guess, which matters when the TPM allows as few as three failures.
pub fn valid_pin(pin: &str) -> bool {
    (PIN_MIN..=PIN_MAX).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit())
}

/// The first PINs anyone would try: 0000, 1234, 9876, 2468.
fn obvious_pin(pin: &str) -> bool {
    let step = |w: &[u8]| (10 + w[1] - w[0]) % 10;
    let digits: Vec<u8> = pin.bytes().map(|b| b.wrapping_sub(b'0')).collect();
    digits.windows(2).all(|w| step(w) == step(&digits[..2]))
}

fn check_new_pin(pin: &str) -> Result<(), Response> {
    if !valid_pin(pin) {
        return Err(deny(
            DenyReason::BadRequest,
            format!("PIN must be {PIN_MIN}-{PIN_MAX} digits"),
        ));
    }
    if obvious_pin(pin) {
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
    pub fn new(store: Store) -> Self {
        Self {
            store,
            tpm: None,
            face_policy: None,
            face: None,
            established: HashMap::new(),
            face_failures: HashMap::new(),
            face_running: HashMap::new(),
            typing: HashMap::new(),
            prepared: HashMap::new(),
            typed_for_polkit: HashMap::new(),
            tickets: Tickets::default(),
            passwords: HashMap::new(),
        }
    }

    /// Returns the engine to warm up, if someone here uses face.
    pub fn enable_face(&mut self, face: Box<dyn FaceEngine>) -> Option<SharedFace> {
        self.face_policy = Some(face.policy());
        let face: SharedFace = Arc::new(Mutex::new(face));
        self.face = Some(Arc::clone(&face));
        self.store.anyone_uses_face().then_some(face)
    }

    /// Opening the TPM can take seconds, so that is done once before anyone waits for it.
    pub fn use_tpm(&mut self, tpm: Tpm) {
        self.tpm.get_or_insert(tpm);
    }

    fn tpm(&mut self) -> Result<&mut Tpm, Response> {
        if self.tpm.is_none() {
            self.tpm = Some(Tpm::open().map_err(|e| error(format!("cannot open TPM: {e}")))?);
        }
        Ok(self.tpm.as_mut().expect("just opened"))
    }

    /// Drop the connection after a non-policy TPM fault so the next request reconnects cleanly.
    fn tpm_call<T>(
        &mut self,
        f: impl FnOnce(&mut Tpm) -> tess_tpm::Result<T>,
    ) -> Result<T, Response> {
        let result = f(self.tpm()?);
        if let Err(TpmError::Tpm { .. }) = &result {
            self.tpm = None;
        }
        result.map_err(map_tpm)
    }

    /// Whether the right PIN would still open `blob`. Costs no attempt.
    fn can_unseal(&mut self, blob: &tess_tpm::SealedBlob) -> Result<bool, Response> {
        Ok(self.tpm_call(|t| t.primary_name())? == blob.primary_name
            && self.tpm_call(|t| t.pcr_digest(&blob.pcrs))? == blob.pcr_digest)
    }

    pub fn face_policy(&self) -> Option<FacePolicy> {
        self.face_policy.clone()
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
                    // Someone signed in from elsewhere must not see whoever sits here.
                    if peer != 0 && !crate::seat::is_active(uid) {
                        return Err(deny(
                            DenyReason::NotPermitted,
                            "sit at the computer to set up your face",
                        ));
                    }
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
        started: Duration,
        cancelled: &Arc<AtomicBool>,
        result: Result<Option<FaceTemplate>, Response>,
    ) -> Response {
        if let Some(running) = self.face_running.get_mut(&job_uid) {
            running.retain(|c| !Arc::ptr_eq(c, cancelled));
        }
        let signed_in_since = self
            .established
            .get(&job_uid)
            .is_some_and(|s| s.signed_in > started);
        // Typing may have come while the last comparison was already under way.
        let result = match result {
            Ok(None) if cancelled.load(Ordering::Relaxed) => Err(deny(
                DenyReason::FaceNotSeen,
                "stopped, because you are typing",
            )),
            other => other,
        };
        match &result {
            Ok(None) => {
                self.face_failures.remove(&job_uid);
            }
            Err(Response::Denied {
                reason: DenyReason::FaceNoMatch | DenyReason::FaceNotTurned,
                ..
            }) if !signed_in_since => {
                *self.face_failures.entry(job_uid).or_default() += 1;
            }
            _ => {}
        }
        match result {
            Ok(None) => Response::Authenticated {
                method: Method::Face,
            },
            Ok(Some(template)) => {
                let saved = self.require_state(job_uid, user).and_then(|mut state| {
                    let session = self
                        .established
                        .get(&job_uid)
                        .ok_or_else(|| deny(DenyReason::FaceNotEstablished, "sign-in expired"))?;
                    let key = template_key(&session.key, job_uid);
                    state.face = Some(seal_template(&key, job_uid, &template).map_err(error)?);
                    state.face_in_color = template.color.is_some();
                    self.save(&state)
                });
                match saved {
                    Ok(()) => Response::Ok,
                    Err(r) => r,
                }
            }
            Err(r) => r,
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
                let answer = self.authenticate(uid, &user, &token)?;
                if service.as_deref() == Some(POLKIT) {
                    self.typed_for_polkit.insert(uid, Instant::now());
                }
                Ok(answer)
            }
            Request::PasswordChanged { user, old, new } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                self.password_changed(uid, &user, &old, &new)
            }
            Request::Face { .. } | Request::FaceEnroll { .. } => {
                Err(error("face requests are scheduled by begin()"))
            }
            Request::Prepare { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.prepared.insert(uid, Instant::now());
                Ok(Response::Ok)
            }
            Request::Authorize { user } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                usable(&user)?;
                self.prepared.remove(&uid);
                // polkit may also be content with a fingerprint, a face or nothing, and that must not be enough
                // to choose a PIN.
                let typed = self.typed_for_polkit.remove(&uid);
                if typed.is_none_or(|at| at.elapsed() >= TYPED) {
                    return Err(deny(
                        DenyReason::NotAuthorized,
                        "this needs your PIN or password, typed in the authentication window",
                    ));
                }
                let ticket = self.tickets.issue(uid, since_boot()).map_err(error)?;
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
                self.store.remove(uid).map_err(error)?;
                self.established.remove(&uid);
                self.passwords.remove(&uid);
                Ok(Response::Ok)
            }
            Request::FaceRemove { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let mut state = self.require_state(uid, &user)?;
                state.face = None;
                state.face_in_color = false;
                self.save(&state)?;
                Ok(Response::Ok)
            }
            Request::FaceCancel { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.typing.insert(uid, Instant::now());
                for cancelled in self.face_running.get(&uid).into_iter().flatten() {
                    cancelled.store(true, Ordering::Relaxed);
                }
                Ok(Response::Ok)
            }
            Request::FaceSettings {
                user,
                always_turn,
                proof,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let mut state = self.require_state(uid, &user)?;
                // An unlocked session alone must not be enough to make face easier to fool.
                if state.face_always_turn && !always_turn {
                    let proof = proof
                        .ok_or_else(|| deny(DenyReason::NotAuthorized, "PIN or password needed"))?;
                    self.prove(uid, &user, &proof)?;
                    state = self.require_state(uid, &user)?; // Proving may have linked the password.
                }
                state.face_always_turn = always_turn;
                self.save(&state)?;
                Ok(Response::Ok)
            }
        }
    }

    fn authorize(&self, peer: u32, user: &str, access: Access) -> Result<u32, Response> {
        let uid = nix::unistd::User::from_name(user)
            .ok()
            .flatten()
            .map(|u| u.uid.as_raw())
            .ok_or_else(|| deny(DenyReason::BadRequest, "unknown user"))?;
        let allowed = match access {
            Access::RootOnly => peer == 0,
            Access::SelfOrRoot => peer == 0 || peer == uid,
        };
        if allowed {
            Ok(uid)
        } else {
            Err(deny(
                DenyReason::NotPermitted,
                "caller may not perform this operation for that user",
            ))
        }
    }

    fn load(&self, uid: u32, user: &str) -> Result<Option<UserState>, Response> {
        self.store.load(uid, user).map_err(|e| {
            deny(
                DenyReason::StateUnreadable,
                format!("what Tess stored for you cannot be read: {e}"),
            )
        })
    }

    fn require_state(&self, uid: u32, user: &str) -> Result<UserState, Response> {
        self.load(uid, user)?
            .ok_or_else(|| deny(DenyReason::NotEnrolled, "no PIN is set up"))
    }

    fn save(&self, state: &UserState) -> Result<(), Response> {
        self.store.save(state).map_err(error)
    }

    fn tpm_state(&mut self, state: Option<&UserState>) -> Result<(LockoutState, bool), Response> {
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        let same = match state {
            Some(s) => self.can_unseal(&s.pin)?,
            None => true,
        };
        Ok((lockout, same))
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
        let account = shadow::account(user);
        // Every sign-in of everyone asks this first. Whoever has no PIN must not wait for the TPM.
        if service.is_some() && (state.is_none() || !matches!(account, Account::Usable)) {
            return Ok(Status::default());
        }
        let pcrs = state.as_ref().map_or_else(Vec::new, |s| s.pcrs.clone());
        // The first request after the computer slept can fail, because the TPM forgot what was loaded.
        let tpm = self
            .tpm_state(state.as_ref())
            .or_else(|_| self.tpm_state(state.as_ref()));
        let (lockout, boot_state_ok) = match tpm {
            // With a PIN set up, a broken TPM must not get in the way of the password.
            Err(_) if state.is_some() => (
                LockoutState {
                    counter: 1,
                    max_auth_fail: 1,
                    interval_secs: 0,
                    recovery_secs: 0,
                },
                false,
            ),
            other => other?,
        };
        let face_enrolled = state.as_ref().is_some_and(|s| s.face.is_some());
        let face_note = if face_enrolled {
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
            boot_state_ok,
            tpm_failures: lockout.counter,
            tpm_max_failures: lockout.max_auth_fail,
            pin_available: pin_attempt_allowed(&lockout),
            face_enrolled,
            face_ready: face_note.is_none(),
            face_note,
            face_available: self.face_policy.is_some(),
            face_models_missing: false,
            face_always_turn: state.as_ref().is_some_and(|s| s.face_always_turn),
            face_in_color: state.as_ref().is_some_and(|s| s.face_in_color),
        })
    }

    fn is_prepared(&self, uid: u32) -> bool {
        self.prepared
            .get(&uid)
            .is_some_and(|at| at.elapsed() < PREPARED)
    }

    fn prove(&mut self, uid: u32, user: &str, proof: &Proof) -> Result<(), Response> {
        usable(user)?;
        match proof {
            Proof::Typed(token) => self.authenticate(uid, user, token).map(drop),
            Proof::Ticket(ticket) if self.tickets.valid(uid, ticket, since_boot()) => Ok(()),
            Proof::Ticket(_) => Err(deny(
                DenyReason::NotAuthorized,
                "authentication is needed again",
            )),
        }
    }

    fn authenticate(&mut self, uid: u32, user: &str, token: &str) -> Result<Response, Response> {
        let state = self.load(uid, user)?;
        if state.is_none() && !self.is_prepared(uid) {
            return Err(deny(DenyReason::NotEnrolled, "no PIN is set up"));
        }
        usable(user)?;
        let is_password = shadow::verify(user, token.as_bytes());
        let key = match &state {
            Some(s) if is_password => match &s.key {
                Some(locked) => vault::unlock_key(token, uid, locked).map_err(error)?,
                None => None,
            },
            Some(s) => Some(self.key_from_pin(uid, s, token)?),
            None if is_password => None,
            None => {
                return Err(deny(
                    DenyReason::WrongCredential,
                    "login password is incorrect",
                ));
            }
        };
        if let Some(key) = key {
            self.established.insert(uid, Session::new(key));
            self.face_failures.remove(&uid);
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
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        if !pin_attempt_allowed(&lockout) {
            return Err(deny(
                DenyReason::PinThrottled,
                "too many failed PIN attempts; use your password",
            ));
        }
        let auth = auth_value("pin", uid, pin.as_bytes());
        self.tpm_call(|t| t.unseal(&state.pin, &auth))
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
        usable(user)?;
        if !shadow::verify(user, new.as_bytes()) {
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
        usable(user)?;
        let before = self.load(uid, user)?;
        if before.is_none() && matches!(proof, Proof::Typed(_)) {
            self.prepared.insert(uid, Instant::now());
        }
        self.prove(uid, user, proof)?;
        self.prepared.remove(&uid);
        check_new_pin(pin)?;
        let pcrs = pcrs
            .or_else(|| before.as_ref().map(|s| s.pcrs.clone()))
            .unwrap_or_else(|| DEFAULT_PCRS.to_vec());
        if pcrs.iter().any(|&p| p > 23) {
            return Err(deny(DenyReason::BadRequest, "PCR index out of range"));
        }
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
        let auth = auth_value("pin", uid, pin.as_bytes());
        let sealed = self.tpm_call(|t| t.seal(&key, &auth, &pcrs))?;
        if self.tpm_call(|t| t.unseal(&sealed, &auth))?.as_slice() != key.as_slice() {
            return Err(error("sealed key did not round-trip"));
        }
        let by_password = match self.passwords.get(&uid) {
            Some(password) => Some(password.lock(uid, &key).map_err(error)?),
            None => before.as_ref().and_then(|s| s.key.clone()),
        };
        self.save(&UserState {
            version: STATE_VERSION,
            uid,
            user: user.to_string(),
            pcrs: sealed.pcrs.clone(),
            pin: sealed,
            key: by_password,
            face_in_color: before.as_ref().is_some_and(|s| s.face_in_color),
            face_always_turn: before.as_ref().is_some_and(|s| s.face_always_turn),
            face: before.and_then(|s| s.face),
        })?;
        self.passwords.remove(&uid);
        self.established.insert(uid, Session::new(key));
        self.face_failures.remove(&uid);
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
        Ok(FaceJob {
            face,
            uid,
            user: user.to_string(),
            cancelled: Arc::default(),
            started: since_boot(),
            kind: FaceJobKind::Enroll {
                samples: samples.clamp(3, 20),
                pictures,
            },
        })
    }

    /// Whether face may be used now. `service` is `None` when only reporting status.
    fn face_allowed(&self, uid: u32, service: Option<&str>) -> Result<&Session, Response> {
        let policy = self
            .face_policy
            .as_ref()
            .ok_or_else(|| deny(DenyReason::FaceUnavailable, "no face engine configured"))?;
        if service.is_some_and(|s| !policy.services.iter().any(|allowed| allowed == s)) {
            return Err(deny(
                DenyReason::NotPermitted,
                "face is not enabled for this service",
            ));
        }
        let session = self.established.get(&uid).ok_or_else(|| {
            deny(
                DenyReason::FaceNotEstablished,
                "PIN or password required after restart",
            )
        })?;
        if since_boot().saturating_sub(session.signed_in) >= policy.reauth_after {
            return Err(deny(
                DenyReason::FaceNotEstablished,
                "it has been a while; use your PIN or password",
            ));
        }
        let running = self.face_running.get(&uid).map_or(0, Vec::len) as u32;
        if self.face_failures.get(&uid).copied().unwrap_or(0) + running >= MAX_FACE_FAILURES {
            return Err(deny(
                DenyReason::FaceNotEstablished,
                "too many face attempts; use your PIN",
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
        usable(user)?;
        if self.typing.get(&uid).is_some_and(|t| t.elapsed() < TYPING) {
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
            started: since_boot(),
            kind: FaceJobKind::Verify {
                template,
                always_turn: state.face_always_turn,
            },
        })
    }
}

/// Why tess must not let the account in, if so: a lock has to stop the PIN and the face too.
fn usable(user: &str) -> Result<(), Response> {
    match shadow::account(user) {
        Account::Usable => Ok(()),
        Account::Locked => Err(deny(DenyReason::NotPermitted, "this account is locked")),
        Account::Elsewhere => Err(deny(
            DenyReason::NotPermitted,
            "this account has no password on this computer, for example because it comes from a server; \
             Tess cannot be used with it",
        )),
    }
}

fn face_response(e: FaceError) -> Response {
    match e {
        FaceError::NoMatch(m) => deny(DenyReason::FaceNoMatch, m),
        FaceError::NotTurned(m) => deny(DenyReason::FaceNotTurned, m),
        FaceError::NotSeen(m) => deny(DenyReason::FaceNotSeen, m),
        FaceError::Outdated(m) => deny(DenyReason::FaceOutdated, m),
        FaceError::Unavailable(m) => deny(DenyReason::FaceUnavailable, m),
    }
}

/// Never use the last attempt: the lockout is shared with everything else on this computer that uses the
/// TPM, such as Windows and disk encryption.
fn pin_attempt_allowed(l: &tess_tpm::LockoutState) -> bool {
    l.max_auth_fail == 0 || l.counter + 1 < l.max_auth_fail
}

#[derive(Clone, Copy)]
enum Access {
    RootOnly,
    SelfOrRoot,
}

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
        };
        assert!(pin_attempt_allowed(&l(0, 3)));
        assert!(pin_attempt_allowed(&l(1, 3)));
        assert!(!pin_attempt_allowed(&l(2, 3)));
        assert!(pin_attempt_allowed(&l(5, 0)));
    }
}
