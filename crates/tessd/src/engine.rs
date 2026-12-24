//! Request handling. Every decision about who may do what lives here and is keyed off the peer uid
//! the kernel reported for the socket, never off message contents.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use tess_proto::{DenyReason, Method, Request, Response, Secret, Status};
use tess_tpm::{Error as TpmError, Tpm};
use zeroize::Zeroizing;

use crate::face::{
    Client, FaceEngine, FaceError, FacePolicy, FaceTemplate, open_template, seal_template,
    template_key,
};
use crate::keyring::{self, Outcome};
use crate::store::{STATE_VERSION, Store, UserState};
use crate::{recovery, shadow};

pub const DEFAULT_PCRS: &[u8] = &[7];
const MAX_FACE_FAILURES: u32 = 5;
const PIN_MIN: usize = 4;
const PIN_MAX: usize = 16;
/// How long to keep retrying the keyring unlock after a sign-in; at a cold login the user's
/// gnome-keyring-daemon starts a little after authentication succeeds.
const UNLOCK_WINDOW: Duration = Duration::from_secs(90);

/// A PIN or password sign-in this boot. The face-template key is derived from the keyring secret,
/// so templates can only be decrypted after such a sign-in.
struct Session {
    face_key: Zeroizing<[u8; 32]>,
    signed_in: Duration,
}

impl Session {
    fn new(key: &[u8], uid: u32) -> Self {
        Self {
            face_key: template_key(key, uid),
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
    /// Users with a keyring unlock in flight, so repeated sign-ins do not stack retries.
    unlocking: Arc<Mutex<HashSet<u32>>>,
    /// Consecutive failed face attempts since the last PIN/password sign-in.
    face_failures: HashMap<u32, u32>,
    /// Attempts that are still running. Each may yet fail, so they count towards the limit.
    face_running: HashMap<u32, Vec<Arc<AtomicBool>>>,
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

fn keyring_secret(key: &[u8]) -> Secret {
    let mut s = Zeroizing::new(String::with_capacity(key.len() * 2));
    for b in key {
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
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
            "boot state changed since enrollment; run `tessctl recover`",
        ),
        TpmError::PrimaryMismatch => deny(
            DenyReason::TpmMismatch,
            "TPM identity changed since enrollment",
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
            unlocking: Arc::new(Mutex::new(HashSet::new())),
            face_failures: HashMap::new(),
            face_running: HashMap::new(),
        }
    }

    /// Returns the engine to warm up, if someone here uses face.
    pub fn enable_face(&mut self, face: Box<dyn FaceEngine>) -> Option<SharedFace> {
        self.face_policy = Some(face.policy());
        let face: SharedFace = Arc::new(Mutex::new(face));
        self.face = Some(Arc::clone(&face));
        self.store.anyone_uses_face().then_some(face)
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

    /// Whether the right PIN or password would still open `blob`. Costs no attempt.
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
                .and_then(|uid| self.face_verify_job(uid, &service)),
            Request::FaceEnroll {
                user,
                token,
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
                    self.face_enroll_job(uid, &user, &token, samples, pictures)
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
                let saved = self.require_state(job_uid).and_then(|mut state| {
                    let key = &self
                        .established
                        .get(&job_uid)
                        .ok_or_else(|| deny(DenyReason::FaceNotEstablished, "sign-in expired"))?
                        .face_key;
                    state.face = Some(seal_template(key, job_uid, &template).map_err(error)?);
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
                self.status(uid, service.as_deref()).map(Response::Status)
            }
            Request::Authenticate { user, token } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                self.authenticate(uid, &user, &token)
            }
            Request::PasswordChanged { user, old, new } => {
                let uid = self.authorize(peer, &user, Access::RootOnly)?;
                self.password_changed(uid, &user, &old, &new)
            }
            Request::Face { .. } | Request::FaceEnroll { .. } => {
                Err(error("face requests are scheduled by begin()"))
            }
            Request::Enroll {
                user,
                password,
                pin,
                pcrs,
                keyring_password,
                no_keyring,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let keyring_password = keyring_password
                    .as_deref()
                    .map(String::as_str)
                    .unwrap_or(&password);
                self.enroll(
                    uid,
                    &user,
                    &password,
                    keyring_password,
                    &pin,
                    pcrs,
                    no_keyring,
                )
            }
            Request::ChangePin {
                user,
                old_pin,
                new_pin,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.change_pin(uid, &old_pin, &new_pin)
            }
            Request::Recover {
                user,
                recovery_code,
                password,
                new_pin,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.recover(uid, &user, &recovery_code, &password, &new_pin)
            }
            Request::Unenroll {
                user,
                password,
                no_keyring,
                pin,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.unenroll(
                    uid,
                    &user,
                    &password,
                    no_keyring,
                    pin.as_deref().map(String::as_str),
                )
            }
            Request::StartOver {
                user,
                password,
                give_up_passwords,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                self.start_over(uid, &user, &password, give_up_passwords)
            }
            Request::FaceRemove { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let mut state = self.require_state(uid)?;
                state.face = None;
                state.face_in_color = false;
                self.save(&state)?;
                Ok(Response::Ok)
            }
            Request::FaceCancel { user } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                for cancelled in self.face_running.get(&uid).into_iter().flatten() {
                    cancelled.store(true, Ordering::Relaxed);
                }
                Ok(Response::Ok)
            }
            Request::FaceSettings {
                user,
                always_turn,
                token,
            } => {
                let uid = self.authorize(peer, &user, Access::SelfOrRoot)?;
                let mut state = self.require_state(uid)?;
                // An unlocked session alone must not be enough to make face easier to fool.
                if state.face_always_turn && !always_turn {
                    let token = token.ok_or_else(|| {
                        deny(DenyReason::WrongCredential, "PIN or password needed")
                    })?;
                    self.authenticate(uid, &user, &token)?;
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

    fn require_state(&self, uid: u32) -> Result<UserState, Response> {
        self.store
            .load(uid)
            .map_err(error)?
            .ok_or_else(|| deny(DenyReason::NotEnrolled, "user is not enrolled"))
    }

    fn save(&self, state: &UserState) -> Result<(), Response> {
        self.store.save(state).map_err(error)
    }

    fn status(&mut self, uid: u32, service: Option<&str>) -> Result<Status, Response> {
        let state = self.store.load(uid).map_err(error)?;
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        let (boot_state_ok, pcrs) = match &state {
            Some(s) => (self.can_unseal(&s.pin)?, s.pcrs.clone()),
            None => (true, Vec::new()),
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
            committed: state.as_ref().is_some_and(|s| s.committed),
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

    fn authenticate(&mut self, uid: u32, user: &str, token: &str) -> Result<Response, Response> {
        let state = self.require_state(uid)?;
        if shadow::verify(user, token.as_bytes()) {
            let blob = self.password_binding(&state, user)?;
            let auth = auth_value("password", uid, token.as_bytes());
            let key = self.tpm_call(|t| t.unseal(blob, &auth))?;
            self.signed_in(uid, &key);
            return Ok(Response::Authenticated {
                method: Method::Password,
            });
        }
        if !valid_pin(token) {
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
        let auth = auth_value("pin", uid, token.as_bytes());
        let key = self.tpm_call(|t| t.unseal(&state.pin, &auth))?;
        self.signed_in(uid, &key);
        Ok(Response::Authenticated {
            method: Method::Pin,
        })
    }

    /// Record the sign-in and hand the keyring secret to the user's own gnome-keyring-daemon in the
    /// background. The secret leaves tessd only towards that verified daemon.
    fn signed_in(&mut self, uid: u32, key: &[u8]) {
        self.established.insert(uid, Session::new(key, uid));
        self.face_failures.remove(&uid);
        let Some(gid) = user_gid(uid) else { return };
        if !self
            .unlocking
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(uid)
        {
            return;
        }
        let secret = keyring_secret(key);
        let unlocking = Arc::clone(&self.unlocking);
        std::thread::spawn(move || {
            let deadline = Instant::now() + UNLOCK_WINDOW;
            loop {
                match keyring::unlock(uid, gid, &secret) {
                    Outcome::Ok => {
                        eprintln!("tessd: uid={uid} login keyring unlocked");
                        break;
                    }
                    Outcome::Denied => {
                        eprintln!(
                            "tessd: uid={uid} keyring refused the secret (rekeyed outside tess?)"
                        );
                        break;
                    }
                    Outcome::Impostor(m) => {
                        eprintln!("tessd: uid={uid} refusing keyring unlock: {m}");
                        break;
                    }
                    other if Instant::now() >= deadline => {
                        eprintln!("tessd: uid={uid} keyring unlock gave up: {other:?}");
                        break;
                    }
                    _ => std::thread::sleep(Duration::from_millis(500)),
                }
            }
            unlocking
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&uid);
        });
    }

    /// Runs after pam_unix updated shadow, so `new` must already verify and the binding's recorded
    /// hash is the *previous* one. `old` is then known-good for the binding without a TPM guess.
    fn password_changed(
        &mut self,
        uid: u32,
        user: &str,
        old: &str,
        new: &str,
    ) -> Result<Response, Response> {
        let mut state = self.require_state(uid)?;
        if !shadow::verify(user, new.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "new password does not match shadow",
            ));
        }
        let blob = state
            .password
            .clone()
            .ok_or_else(|| deny(DenyReason::NotEnrolled, "no password binding"))?;
        if !shadow::hash_matches(&state.password_hash, old.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "old password does not match the bound password; run `tessctl recover`",
            ));
        }
        let key =
            self.tpm_call(|t| t.unseal(&blob, &auth_value("password", uid, old.as_bytes())))?;
        let new_auth = auth_value("password", uid, new.as_bytes());
        let pcrs = state.pcrs.clone();
        state.password = Some(self.tpm_call(|t| t.seal(&key, &new_auth, &pcrs))?);
        state.password_hash = current_hash(user)?;
        self.save(&state)?;
        Ok(Response::Ok)
    }

    fn password_binding<'a>(
        &self,
        state: &'a UserState,
        user: &str,
    ) -> Result<&'a tess_tpm::SealedBlob, Response> {
        let blob = state.password.as_ref().ok_or_else(|| {
            deny(
                DenyReason::NotEnrolled,
                "no password binding; run `tessctl recover`",
            )
        })?;
        if current_hash(user)? != state.password_hash {
            return Err(deny(
                DenyReason::NotEnrolled,
                "password changed outside tess; run `tessctl recover` to rebind it, or \
                 `tessctl unenroll --with-pin`",
            ));
        }
        Ok(blob)
    }

    #[allow(clippy::too_many_arguments)]
    fn enroll(
        &mut self,
        uid: u32,
        user: &str,
        password: &str,
        keyring_password: &str,
        pin: &str,
        pcrs: Option<Vec<u8>>,
        no_keyring: bool,
    ) -> Result<Response, Response> {
        if let Some(existing) = self.store.load(uid).map_err(error)? {
            if existing.committed {
                return Err(deny(
                    DenyReason::NotPermitted,
                    "already enrolled; unenroll first",
                ));
            }
        }
        if !shadow::verify(user, password.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "login password is incorrect",
            ));
        }
        check_new_pin(pin)?;
        let pcrs = pcrs.unwrap_or_else(|| DEFAULT_PCRS.to_vec());
        if pcrs.iter().any(|&p| p > 23) {
            return Err(deny(DenyReason::BadRequest, "PCR index out of range"));
        }
        let key = self.tpm_call(|t| t.random_key())?;
        let pin_auth = auth_value("pin", uid, pin.as_bytes());
        let pw_auth = auth_value("password", uid, password.as_bytes());
        let pin_blob = self.tpm_call(|t| t.seal(&key, &pin_auth, &pcrs))?;
        let pw_blob = self.tpm_call(|t| t.seal(&key, &pw_auth, &pcrs))?;
        // Prove both bindings before anything depends on them. The password path cannot cost a DA
        // attempt here because shadow already confirmed the password.
        let check = self.tpm_call(|t| t.unseal(&pw_blob, &pw_auth))?;
        if check.as_slice() != key.as_slice() {
            return Err(error("sealed secret did not round-trip"));
        }
        let (code, raw_code) = recovery::new_code().map_err(error)?;
        let recovery = recovery::seal(&raw_code, &key, uid).map_err(error)?;
        let mut state = UserState {
            version: STATE_VERSION,
            uid,
            user: user.to_string(),
            committed: false,
            pcrs: pin_blob.pcrs.clone(),
            pin: pin_blob,
            password: Some(pw_blob),
            password_hash: current_hash(user)?,
            recovery,
            face: None,
            face_in_color: false,
            face_always_turn: false,
        };
        // Saved before the keyring is rekeyed: if tessd dies in between, the secret is still
        // recoverable with the PIN, password, or recovery code.
        self.save(&state)?;
        let gid = user_gid(uid).ok_or_else(|| error("cannot resolve the user's group"))?;
        match keyring::change(uid, gid, keyring_password, &keyring_secret(&key)) {
            Outcome::Ok => {}
            Outcome::NoDaemon if no_keyring => {}
            failure => {
                self.store.remove(uid).map_err(error)?;
                return Err(match failure {
                    Outcome::Denied => deny(
                        DenyReason::WrongCredential,
                        "the login keyring did not accept that password; nothing was changed",
                    ),
                    Outcome::NoDaemon | Outcome::NotReady => deny(
                        DenyReason::BadRequest,
                        "gnome-keyring is not running for this user; sign in to the desktop first \
                         (or use --no-keyring); nothing was changed",
                    ),
                    Outcome::Failed(m) | Outcome::Impostor(m) => {
                        error(format!("keyring rekey failed, nothing was changed: {m}"))
                    }
                    Outcome::Ok => unreachable!("handled above"),
                });
            }
        }
        state.committed = true;
        self.save(&state)?;
        self.established.insert(uid, Session::new(&key, uid));
        Ok(Response::Enrolled {
            recovery_code: code,
        })
    }

    fn unseal_with_pin(
        &mut self,
        uid: u32,
        state: &UserState,
        pin: &str,
    ) -> Result<Zeroizing<Vec<u8>>, Response> {
        if !valid_pin(pin) {
            return Err(deny(DenyReason::WrongCredential, "incorrect PIN"));
        }
        let lockout = self.tpm_call(|t| t.lockout_state())?;
        if !pin_attempt_allowed(&lockout) {
            return Err(deny(
                DenyReason::PinThrottled,
                "too many failed PIN attempts; try later or recover",
            ));
        }
        self.tpm_call(|t| t.unseal(&state.pin, &auth_value("pin", uid, pin.as_bytes())))
    }

    fn change_pin(&mut self, uid: u32, old_pin: &str, new_pin: &str) -> Result<Response, Response> {
        let mut state = self.require_state(uid)?;
        check_new_pin(new_pin)?;
        let key = self.unseal_with_pin(uid, &state, old_pin)?;
        let pcrs = state.pcrs.clone();
        let new_auth = auth_value("pin", uid, new_pin.as_bytes());
        state.pin = self.tpm_call(|t| t.seal(&key, &new_auth, &pcrs))?;
        self.save(&state)?;
        Ok(Response::Ok)
    }

    /// Re-seals both bindings to the *current* boot state, which is how a legitimate firmware or
    /// Secure Boot change is accepted.
    fn recover(
        &mut self,
        uid: u32,
        user: &str,
        code: &str,
        password: &str,
        new_pin: &str,
    ) -> Result<Response, Response> {
        let mut state = self.require_state(uid)?;
        if !shadow::verify(user, password.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "login password is incorrect",
            ));
        }
        check_new_pin(new_pin)?;
        let key = recovery::open(&state.recovery, code, uid)
            .map_err(error)?
            .ok_or_else(|| deny(DenyReason::WrongCredential, "recovery code is incorrect"))?;
        let pcrs = state.pcrs.clone();
        let pin_auth = auth_value("pin", uid, new_pin.as_bytes());
        let pw_auth = auth_value("password", uid, password.as_bytes());
        state.pin = self.tpm_call(|t| t.seal(&key, &pin_auth, &pcrs))?;
        state.password = Some(self.tpm_call(|t| t.seal(&key, &pw_auth, &pcrs))?);
        state.password_hash = current_hash(user)?;
        state.committed = true;
        self.save(&state)?;
        Ok(Response::Ok)
    }

    fn unenroll(
        &mut self,
        uid: u32,
        user: &str,
        password: &str,
        no_keyring: bool,
        pin: Option<&str>,
    ) -> Result<Response, Response> {
        let state = self.require_state(uid)?;
        if !shadow::verify(user, password.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "login password is incorrect",
            ));
        }
        let key = match pin {
            Some(pin) => self.unseal_with_pin(uid, &state, pin)?,
            None => {
                let blob = self.password_binding(&state, user)?.clone();
                let auth = auth_value("password", uid, password.as_bytes());
                self.tpm_call(|t| t.unseal(&blob, &auth))?
            }
        };
        let gid = user_gid(uid).ok_or_else(|| error("cannot resolve the user's group"))?;
        match keyring::change(uid, gid, &keyring_secret(&key), password) {
            Outcome::Ok => {}
            Outcome::NoDaemon if no_keyring => {}
            Outcome::Denied => {
                return Err(deny(
                    DenyReason::WrongCredential,
                    "the login keyring did not accept the tess secret; tess left enrolled",
                ));
            }
            Outcome::NoDaemon | Outcome::NotReady => {
                return Err(deny(
                    DenyReason::BadRequest,
                    "gnome-keyring is not running for this user; sign in to the desktop first \
                     (or use --no-keyring); tess left enrolled",
                ));
            }
            Outcome::Failed(m) | Outcome::Impostor(m) => {
                return Err(error(format!(
                    "keyring rekey failed; tess left enrolled: {m}"
                )));
            }
        }
        self.store.remove(uid).map_err(error)?;
        self.established.remove(&uid);
        Ok(Response::Ok)
    }

    fn start_over(
        &mut self,
        uid: u32,
        user: &str,
        password: &str,
        give_up_passwords: bool,
    ) -> Result<Response, Response> {
        let state = self.require_state(uid)?;
        if !shadow::verify(user, password.as_bytes()) {
            return Err(deny(
                DenyReason::WrongCredential,
                "login password is incorrect",
            ));
        }
        if !give_up_passwords && self.can_unseal(&state.pin)? {
            return Err(deny(
                DenyReason::BadRequest,
                "your PIN can still open your saved passwords; turn PIN sign-in off instead. If you \
                 have lost the PIN and the recovery code, `tessctl start-over --give-up-passwords`",
            ));
        }
        self.store.remove(uid).map_err(error)?;
        self.established.remove(&uid);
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
        token: &str,
        samples: u32,
        pictures: bool,
    ) -> Result<FaceJob, Response> {
        let face = self.face_engine()?;
        self.authenticate(uid, user, token)?;
        Ok(FaceJob {
            face,
            uid,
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

    fn face_verify_job(&mut self, uid: u32, service: &str) -> Result<FaceJob, Response> {
        let state = self.require_state(uid)?;
        let sealed = state
            .face
            .ok_or_else(|| deny(DenyReason::FaceUnavailable, "face not enrolled"))?;
        let session = self.face_allowed(uid, Some(service))?;
        let template = open_template(&session.face_key, uid, &sealed).map_err(|e| {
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
            cancelled,
            started: since_boot(),
            kind: FaceJobKind::Verify {
                template,
                always_turn: state.face_always_turn,
            },
        })
    }
}

fn user_gid(uid: u32) -> Option<u32> {
    nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))
        .ok()
        .flatten()
        .map(|u| u.gid.as_raw())
}

fn current_hash(user: &str) -> Result<String, Response> {
    shadow::shadow_hash(user)
        .map(|h| h.to_string())
        .ok_or_else(|| error("cannot read the user's shadow entry"))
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

/// Keep at least one TPM authorization in reserve so the (shadow-verified, never wrong) password
/// path can always still release the keyring secret.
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

    #[test]
    fn keyring_secret_is_lower_hex() {
        assert_eq!(keyring_secret(&[0x00, 0xab, 0xff]).as_str(), "00abff");
    }
}
