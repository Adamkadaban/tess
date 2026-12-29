//! Drives the real engine on a made-up computer with random steps, and checks P1 to P9, P16 and P17 of
//! verify/PROPERTIES.md after each one. What the properties need to know is kept here, without looking at what
//! the engine believes. With `TESS_TRACE=<directory>` it also writes every step, the answer and the engine's
//! state there, for TLC to compare with verify/tla/Tess.tla.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{Value, json};
use tess_face::{CameraId, Halt};
use tess_proto::Secret;
use tess_tpm::{Approval, SealedBlob};

use super::*;

const REAUTH: Duration = Duration::from_secs(72 * 3600);
/// How long the TPM takes to forget a wrong PIN.
const INTERVAL: Duration = Duration::from_secs(1000);
const SERVICE: &str = "gdm-tess-face";
const USERS: [&str; 2] = ["ann", "bob"];
const UIDS: [u32; 2] = [1000, 1001];
const PASSWORDS: [&str; 2] = ["Correct-Horse-9", "Battery-Staple-7"];
const ANN: usize = 0;
const BOB: usize = 1;

/// When root locks the account in the middle of a request.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Moment {
    Check,
    Seal,
}

struct World {
    since_boot: Duration,
    awake: Duration,
    password: [usize; 2],
    account: [Account; 2],
    uids: [Option<u32>; 2],
    front: Option<usize>,
    tpm_works: bool,
    max_tries: u32,
    /// Who the TPM's failures came from, oldest first. `None` is another program.
    failures: Vec<Option<usize>>,
    /// When the TPM last counted or forgot one, by `awake`.
    counted: Duration,
    /// The user whose request is handled.
    asks_for: usize,
    /// The first bit changes with a harmless update, the second with one that lets something new start.
    boot_state: u8,
    /// How many tries were left each time a PIN reached the TPM.
    tries_left: Vec<u32>,
    /// Every call, including read-only queries and opening the connection.
    tpm_calls: usize,
    /// Credential evidence from fake shadow/TPM, independent of what the engine records.
    checked: bool,
    sealed_this_step: bool,
    lock_at: Option<(usize, Moment)>,
    /// How long the next right PIN or password takes to check.
    slow: Option<u64>,
    /// The next PIN finds the TPM without what was loaded into it, as after sleep. Meanwhile someone else may
    /// have used up tries.
    forgot: Option<usize>,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<World>>);

impl Fake {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(World {
            since_boot: Duration::from_secs(1000),
            awake: Duration::from_secs(500),
            password: [0; 2],
            account: [Account::Usable, Account::Usable],
            uids: UIDS.map(Some),
            front: None,
            tpm_works: true,
            max_tries: 3,
            failures: Vec::new(),
            counted: Duration::ZERO,
            asks_for: ANN,
            boot_state: 0,
            tries_left: Vec::new(),
            tpm_calls: 0,
            checked: false,
            sealed_this_step: false,
            lock_at: None,
            slow: None,
            forgot: None,
        })))
    }

    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.0.lock().unwrap()
    }

    fn working(&self) -> tess_tpm::Result<std::sync::MutexGuard<'_, World>> {
        let mut world = self.world();
        world.tpm_calls += 1;
        if world.tpm_works {
            return Ok(world);
        }
        Err(TpmError::Tpm {
            op: "test",
            detail: "broken".into(),
        })
    }
}

impl World {
    fn boot_log(&self) -> Vec<boot::Event> {
        let mut computer = boot::tests::computer();
        computer.by = [self.boot_state & 1; 16];
        if self.boot_state & 2 != 0 {
            computer.owner = b"someone else";
        }
        computer.log()
    }

    fn pcr_digest(&self) -> Vec<u8> {
        boot::pcr_digest(&self.boot_log()).to_vec()
    }

    fn lockout(&self) -> LockoutState {
        LockoutState {
            counter: self.failures.len() as u32,
            max_auth_fail: self.max_tries,
            interval_secs: INTERVAL.as_secs() as u32,
            recovery_secs: 0,
            resettable: false,
        }
    }

    fn passes(&mut self, moment: Moment) {
        if let Some((user, _)) = self.lock_at.take_if(|(_, at)| *at == moment) {
            self.account[user] = Account::Locked;
        }
    }

    fn passes_time(&mut self, seconds: u64) {
        self.since_boot += Duration::from_secs(seconds);
        self.awake += Duration::from_secs(seconds);
        while self.awake - self.counted >= INTERVAL && !self.failures.is_empty() {
            self.failures.remove(0);
            self.counted += INTERVAL;
        }
    }

    fn fails(&mut self, who: Option<usize>) {
        self.failures.push(who);
        self.counted = self.awake;
    }
}

fn index(user: &str) -> Option<usize> {
    USERS.iter().position(|u| *u == user)
}

impl System for Fake {
    fn uid(&self, user: &str) -> Option<u32> {
        self.world().uids[index(user)?]
    }

    fn account(&self, user: &str) -> Account {
        match self.world().account[index(user).unwrap()] {
            Account::Usable => Account::Usable,
            Account::Locked => Account::Locked,
            Account::Elsewhere => Account::Elsewhere,
        }
    }

    fn verify(&self, user: &str, password: &[u8]) -> bool {
        let mut world = self.world();
        let user = index(user).unwrap();
        let right = matches!(world.account[user], Account::Usable)
            && PASSWORDS[world.password[user]].as_bytes() == password;
        world.passes(Moment::Check);
        world.checked |= right && matches!(world.account[user], Account::Usable);
        if right && let Some(seconds) = world.slow.take() {
            world.passes_time(seconds);
        }
        right
    }

    fn is_active(&self, uid: u32) -> bool {
        let world = self.world();
        world.front.is_some_and(|u| world.uids[u] == Some(uid))
    }

    fn since_boot(&self) -> Duration {
        self.world().since_boot
    }

    fn awake(&self) -> Duration {
        self.world().awake
    }

    fn open_tpm(&self) -> tess_tpm::Result<Box<dyn Sealer>> {
        self.working().map(drop)?;
        Ok(Box::new(self.clone()))
    }

    fn boot_log(&self) -> Option<Vec<boot::Event>> {
        Some(self.world().boot_log())
    }
}

/// A blob holds its PIN and its key as they are.
impl Sealer for Fake {
    fn lockout_state(&mut self) -> tess_tpm::Result<LockoutState> {
        Ok(self.working()?.lockout())
    }

    fn prepare(&mut self, _: &SealedBlob) -> tess_tpm::Result<bool> {
        self.working().map(|_| true)
    }

    fn relax(&mut self) {
        self.world().tpm_calls += 1;
    }

    fn forget(&mut self) {
        self.world().tpm_calls += 1;
    }

    fn primary_name(&mut self) -> tess_tpm::Result<Vec<u8>> {
        self.working().map(|_| b"primary".to_vec())
    }

    fn pcr_digest(&mut self, _: &[u8]) -> tess_tpm::Result<Vec<u8>> {
        Ok(self.working()?.pcr_digest())
    }

    fn random_key(&mut self) -> tess_tpm::Result<Zeroizing<Vec<u8>>> {
        self.working().map(drop)?;
        let mut key = Zeroizing::new(vec![0; 32]);
        getrandom::fill(&mut key).unwrap();
        Ok(key)
    }

    fn seal(
        &mut self,
        secret: &[u8],
        auth: &[u8],
        pcrs: &[u8],
        approver: &[u8],
    ) -> tess_tpm::Result<SealedBlob> {
        let mut world = self.working()?;
        world.sealed_this_step = true;
        world.passes(Moment::Seal);
        Ok(SealedBlob {
            public: auth.to_vec(),
            private: secret.to_vec(),
            primary_name: b"primary".to_vec(),
            pcrs: pcrs.to_vec(),
            pcr_digest: world.pcr_digest(),
            approval: Some(Approval {
                public: approver.to_vec(),
                private: vec![],
                name: vec![],
                policy: vec![],
                ticket: vec![],
            }),
        })
    }

    fn approve(
        &mut self,
        blob: &SealedBlob,
        approver: &[u8],
        pcr_digest: &[u8],
    ) -> tess_tpm::Result<SealedBlob> {
        let world = self.working()?;
        let key = blob.approval.as_ref().ok_or(TpmError::BootStateChanged)?;
        if key.public != approver {
            return Err(TpmError::WrongAuth);
        }
        assert_eq!(world.pcr_digest(), pcr_digest);
        Ok(SealedBlob {
            pcr_digest: pcr_digest.to_vec(),
            ..blob.clone()
        })
    }

    fn unseal(&mut self, blob: &SealedBlob, auth: &[u8]) -> tess_tpm::Result<Zeroizing<Vec<u8>>> {
        let mut world = self.working()?;
        if let Some(others) = world.forgot.take() {
            (0..others).for_each(|_| world.fails(None));
            return Err(TpmError::Tpm {
                op: "Unseal",
                detail: "nothing is loaded".into(),
            });
        }
        if blob.pcr_digest != world.pcr_digest() {
            return Err(TpmError::BootStateChanged);
        }
        let left = world.max_tries.saturating_sub(world.failures.len() as u32);
        world.tries_left.push(left);
        if left == 0 {
            return Err(TpmError::Lockout);
        }
        if blob.public != auth {
            let who = world.asks_for;
            world.fails(Some(who));
            return Err(TpmError::WrongAuth);
        }
        if let Some(seconds) = world.slow.take() {
            world.passes_time(seconds);
        }
        world.checked |=
            !world.sealed_this_step && matches!(world.account[world.asks_for], Account::Usable);
        Ok(Zeroizing::new(blob.private.clone()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Seen {
    Match,
    NoMatch,
    NotTurned,
    Nobody,
    TooDark { compared: bool },
    ComparedThenStopped,
    Panics,
}

/// A camera that sees what it is told to.
struct Scripted(Arc<Mutex<Option<Seen>>>);

impl Scripted {
    fn look(&self) -> Result<(), FaceError> {
        let seen = self.0.lock().unwrap().take().expect("camera script");
        match seen {
            Seen::Match => Ok(()),
            Seen::NoMatch => Err(FaceError::NoMatch("".into())),
            Seen::NotTurned => Err(FaceError::NotTurned("".into())),
            Seen::Nobody => Err(FaceError::NotSeen("".into())),
            Seen::TooDark { .. } => Err(FaceError::TooDark("too dark".into())),
            Seen::ComparedThenStopped => Err(FaceError::Unavailable("camera stopped".into())),
            Seen::Panics => panic!("camera failed"),
        }
    }
}

impl FaceEngine for Scripted {
    fn policy(&self) -> FacePolicy {
        FacePolicy {
            camera: "mock:".into(),
            models: Vec::new(),
            services: vec![SERVICE.into()],
            reauth_after: REAUTH,
        }
    }

    fn warm_up(&mut self) -> Result<(), FaceError> {
        Ok(())
    }

    fn enroll(&mut self, _: u32, _: bool, _: Client) -> Result<FaceTemplate, FaceError> {
        let template = FaceTemplate {
            camera: CameraId::Mock,
            galleries: Vec::new(),
            color: None,
        };
        // There is nobody to match yet.
        let seen = self.look().map(|()| template);
        seen.map_err(|_| FaceError::NotSeen("".into()))
    }

    fn verify(
        &mut self,
        _: &FaceTemplate,
        _: Strict,
        _: Client,
        compared: &mut bool,
    ) -> Result<(), FaceError> {
        *compared = match self.0.lock().unwrap().expect("camera script") {
            Seen::TooDark { compared } => compared,
            Seen::Nobody | Seen::Panics => false,
            _ => true,
        };
        self.look()
    }
}

/// What a request shows, by what it really is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Shown {
    Pin,
    /// Digits that are not the PIN.
    Digits,
    Text,
    Password(usize),
    /// The latest ticket this user got.
    Latest,
    /// Any other ticket: an earlier one, another user's, or made up.
    Older(usize),
    Nothing,
}
use Shown::{Digits, Latest, Nothing, Older, Password, Pin, Text};

/// Who asks: a user, or root.
type Peer = Option<usize>;
const ROOT: Peer = None;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Act {
    Status(Peer, usize),
    Authenticate(Peer, usize, Shown, bool),
    PasswordChanged(Peer, usize, usize, usize),
    Prepare(Peer, usize),
    Authorize(Peer, usize),
    SetPin(Peer, usize, Shown, bool),
    TurnOff(Peer, usize),
    FaceRemove(Peer, usize),
    FaceSettings(Peer, usize, bool, Shown),
    FaceCancel(Peer, usize),
    FaceResume(Peer, usize),
    FaceEnroll(Peer, usize, Shown),
    Face(Peer, usize, bool),
    /// Of the attempts that run.
    Finish(usize, Seen),
    Look(usize),
    RootChangesPassword(usize),
    RootLocks(usize, bool),
    SitsDown(Option<usize>),
    Restart,
    Tick(u64),
    Sleep(u64),
    /// How many failures the TPM counts now.
    OthersUseTpm(usize),
    TpmBreaks(bool),
    /// Whether that lets nothing new start.
    BootStateChanges(bool),
}

struct Attempt {
    id: u64,
    user: usize,
    enrolls: bool,
    /// The job's authority was revoked since it began.
    old: bool,
    stopped: Box<dyn Fn() -> bool>,
    job: FaceJob,
}

/// What the properties speak about, by the clock that never stops.
#[derive(Default)]
struct Facts {
    pin: Option<String>,
    typed: Option<Duration>,
    asked: bool,
    /// The last typing in the desktop's window after the app asked, and whether it was the password.
    window: Option<(Duration, bool)>,
    ticket: Option<(Duration, bool)>,
    tickets: Vec<String>,
    misses: u32,
    typing: Option<Duration>,
}

/// One step, for the checks after it.
struct Done {
    act: Act,
    peer: Peer,
    user: Option<usize>,
    shown: Shown,
    /// Someone typed the right PIN (false) or login password (true).
    typed: Option<bool>,
    job: Option<u64>,
    verifying: bool,
    compared_or_uncertain: bool,
    /// Of an attempt: see [`Attempt`].
    old: bool,
    lock: Option<Moment>,
    /// How long the check of what was typed took.
    took: u64,
    now: Duration,
    ans: String,
    ticket: Option<String>,
    pin: String,
    before: [Value; 2],
    after: [Value; 2],
}

struct Sim {
    fake: Fake,
    dir: PathBuf,
    engine: Engine,
    camera: Arc<Mutex<Option<Seen>>>,
    attempts: Vec<Attempt>,
    next_job: u64,
    facts: [Facts; 2],
    /// Locks the account of the next request's user in the middle of it.
    lock_at: Option<Moment>,
    /// Makes the check of the next request that holds something right take this long.
    slow: Option<u64>,
    /// Since the TPM counted nothing, only users of tess made wrong tries, always while several had a PIN, and
    /// tessd did not restart.
    fair: bool,
    pins: u32,
    /// The engine's state after the last step.
    state: [Value; 2],
    /// Which password opened what: finding out is slow.
    opened: HashMap<String, String>,
    /// Steps that lead somewhere, for the random ones to follow now and then.
    plan: Vec<Act>,
    seen: BTreeMap<String, u32>,
    trace: Vec<Value>,
}

impl Drop for Sim {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start(dir: &std::path::Path, fake: &Fake, camera: &Arc<Mutex<Option<Seen>>>) -> Engine {
    let mut engine = Engine::new(Store::new(dir).unwrap(), Arc::new(fake.clone()));
    engine.enable_face(Box::new(Scripted(Arc::clone(camera))));
    engine
}

fn answer(r: &Response) -> String {
    let name = |v: Value| v.as_str().unwrap().to_owned();
    match r {
        Response::Authenticated { method } => name(json!(method)),
        Response::Denied {
            reason: DenyReason::FaceNotTurned,
            ..
        } => name(json!(DenyReason::FaceNoMatch)),
        Response::Denied { reason, .. } => name(json!(reason)),
        Response::Ticket { .. } => "ticket".into(),
        Response::Status(_) => "status".into(),
        Response::Ok => "ok".into(),
        Response::Error { .. } => "error".into(),
        Response::Progress(_) => unreachable!(),
    }
}

const SIGN_INS: [&str; 3] = ["pin", "password", "face"];

impl Sim {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tess-sim-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let fake = Fake::new();
        let camera = Arc::new(Mutex::new(None));
        let mut sim = Self {
            engine: start(&dir, &fake, &camera),
            fake,
            dir,
            camera,
            attempts: Vec::new(),
            next_job: 0,
            facts: Default::default(),
            lock_at: None,
            slow: None,
            fair: true,
            pins: 0,
            state: Default::default(),
            opened: HashMap::new(),
            plan: Vec::new(),
            seen: BTreeMap::new(),
            trace: Vec::new(),
        };
        sim.state = [sim.state(ANN), sim.state(BOB)];
        sim
    }

    /// The engine's own state, as the model has it: ages in seconds, and -1 for never.
    fn state(&mut self, u: usize) -> Value {
        let (uid, e, opened) = (UIDS[u], &self.engine, &mut self.opened);
        let (boot, awake) = (self.fake.since_boot(), self.fake.awake());
        let age = |now: Duration, at: Option<Duration>| {
            at.map_or(-1, |at| (now - at).as_secs().cast_signed())
        };
        let kept = e.store.load(uid, USERS[u]).unwrap();
        let mut opens = |locked: Option<vault::Locked>| {
            let Some(locked) = locked else {
                return "none".to_owned();
            };
            let by = |p: &&str| vault::unlock_key(p, uid, &locked).unwrap().is_some();
            let id = json!(locked)["ciphertext"].to_string();
            let known = opened.entry(id);
            let find = || format!("pw{}", 1 + PASSWORDS.iter().position(by).unwrap());
            known.or_insert_with(find).clone()
        };
        let pending = e.passwords.get(&uid).map(|p| p.lock(uid, b"x").unwrap());
        let running = |of: &HashMap<u32, Vec<Arc<AtomicBool>>>, stopped| {
            let all = of.get(&uid).into_iter().flatten();
            all.filter(|c| c.load(Ordering::Relaxed) == stopped).count()
        };
        let (measured, now) = {
            let world = self.fake.world();
            (world.boot_log(), world.pcr_digest())
        };
        let used = self
            .fake
            .world()
            .failures
            .iter()
            .filter(|f| **f == Some(u))
            .count();
        let wrong = e.wrong_pins.counted(&self.fake.world().lockout(), awake);
        json!({
            "locked": !matches!(self.fake.account(USERS[u]), Account::Usable),
            "pin": kept.is_some(),
            "face": kept.as_ref().is_some_and(|s| s.face.is_some()),
            "turn": kept.as_ref().is_some_and(|s| s.face_always_turn),
            "fits": kept.as_ref().is_none_or(|s| s.pin.pcr_digest == now),
            "mends": kept.as_ref().is_some_and(|s| {
                s.pin.pcr_digest != now
                    && s.boot
                        .as_ref()
                        .is_some_and(|b| boot::compare(&b.events, &measured).is_ok())
            }),
            "linked": opens(kept.and_then(|s| s.key)),
            "pending": opens(pending),
            "session": age(boot, e.established.get(&uid).map(|s| s.signed_in)),
            "typedAt": age(boot, e.typed.get(&uid).copied()),
            "failures": e.face_failures.get(&uid).copied().unwrap_or(0),
            "typing": age(awake, e.typing.get(&uid).copied()),
            "prepared": age(awake, e.prepared.get(&uid).copied()),
            "typedFor": age(boot, e.typed_for_polkit.get(&uid).copied()),
            "ticket": age(boot, e.tickets.made(uid, USERS[u])),
            "wrong": wrong.iter().filter(|by| **by == Some(uid)).count(),
            "used": used,
            "looking": running(&e.face_running, false),
            "stopped": running(&e.face_running, true),
            "enrolling": running(&e.enrolling, false),
            "voided": running(&e.enrolling, true),
        })
    }

    fn text(&self, user: usize, shown: Shown) -> Secret {
        let facts = &self.facts[user];
        Zeroizing::new(match shown {
            Pin => facts.pin.clone().expect("only used with a PIN"),
            Digits => "90210".into(),
            Text => "not it".into(),
            Password(n) => PASSWORDS[n].into(),
            Latest => facts.tickets.last().cloned().unwrap_or_default(),
            Older(n) => {
                let others = self.facts[1 - user].tickets.last();
                let earlier = facts.tickets.iter().rev().skip(1);
                let all: Vec<_> = earlier.chain(others).collect();
                all.get(n).map_or("made up".into(), |t| t.to_string())
            }
            Nothing => unreachable!(),
        })
    }

    fn proof(&self, user: usize, shown: Shown) -> Proof {
        let text = self.text(user, shown);
        match shown {
            Latest | Older(_) => Proof::Ticket(text),
            _ => Proof::Typed(text),
        }
    }

    /// Whether the user's PIN or password was typed, and which.
    fn is_right(&self, user: usize, shown: Shown) -> Option<bool> {
        match shown {
            Pin => Some(false),
            Password(n) if n == self.fake.world().password[user] => Some(true),
            _ => None,
        }
    }

    fn new_pin(&mut self) -> String {
        self.pins += 1;
        format!("99{:04}", 1000 + self.pins % 8000)
    }

    fn step(&mut self, act: Act) -> String {
        use Act::*;
        let name = |u: usize| USERS[u].to_owned();
        {
            // So that no two steps have the same time.
            let mut world = self.fake.world();
            world.since_boot += Duration::from_nanos(1);
            world.awake += Duration::from_nanos(1);
        }
        let before = self.state.clone();
        let now = self.fake.since_boot();
        let mut pin = String::new();
        let mut old = false;
        let mut job_id = None;
        let mut verifying = false;
        // Who asks, about whom, and what they show.
        let (peer, user, shown) = match act {
            Status(p, u)
            | Prepare(p, u)
            | Authorize(p, u)
            | TurnOff(p, u)
            | FaceRemove(p, u)
            | FaceCancel(p, u)
            | FaceResume(p, u)
            | Face(p, u, _)
            | PasswordChanged(p, u, ..) => (p, Some(u), Nothing),
            Authenticate(p, u, s, _)
            | SetPin(p, u, s, _)
            | FaceSettings(p, u, _, s)
            | FaceEnroll(p, u, s) => (p, Some(u), s),
            Finish(n, _) | Look(n) => {
                let a = &self.attempts[n];
                job_id = Some(a.id);
                verifying = !a.enrolls;
                old = a.old;
                (a.enrolls.then_some(a.user), Some(a.user), Nothing)
            }
            RootChangesPassword(u) | RootLocks(u, _) => (ROOT, Some(u), Nothing),
            _ => (ROOT, None, Nothing),
        };
        let typed = user.and_then(|u| self.is_right(u, shown));
        let u = user.unwrap_or(ANN);
        let lock_at = self.lock_at.take();
        let slow = self
            .slow
            .take()
            .filter(|_| lock_at.is_none() && matches!(act, Authenticate(..)));
        let several = self.facts.iter().all(|f| f.pin.is_some());
        let failed = {
            let mut world = self.fake.world();
            world.lock_at = lock_at.map(|at| (u, at));
            world.slow = slow;
            world.asks_for = u;
            world.checked = false;
            world.sealed_this_step = false;
            world.failures.len()
        };

        let request = match act {
            Status(_, u) => Some(Request::Status {
                user: name(u),
                service: None,
            }),
            Authenticate(_, u, s, polkit) => Some(Request::Authenticate {
                user: name(u),
                token: self.text(u, s),
                service: Some(if polkit { POLKIT } else { "sudo" }.into()),
            }),
            PasswordChanged(_, u, old, new) => Some(Request::PasswordChanged {
                user: name(u),
                old: self.text(u, Password(old)),
                new: self.text(u, Password(new)),
            }),
            Prepare(_, u) => Some(Request::Prepare { user: name(u) }),
            Authorize(_, u) => Some(Request::Authorize { user: name(u) }),
            SetPin(_, u, s, good) => {
                pin = if good { self.new_pin() } else { "1234".into() };
                Some(Request::SetPin {
                    user: name(u),
                    proof: self.proof(u, s),
                    pin: Zeroizing::new(pin.clone()),
                    pcrs: None,
                })
            }
            TurnOff(_, u) => Some(Request::TurnOff { user: name(u) }),
            FaceRemove(_, u) => Some(Request::FaceRemove { user: name(u) }),
            FaceSettings(_, u, always_turn, s) => Some(Request::FaceSettings {
                user: name(u),
                always_turn: Some(always_turn),
                color_only: None,
                skip_color: None,
                proof: (s != Nothing).then(|| self.proof(u, s)),
            }),
            FaceCancel(_, u) => Some(Request::FaceCancel { user: name(u) }),
            FaceResume(_, u) => Some(Request::FaceResume { user: name(u) }),
            FaceEnroll(_, u, s) => Some(Request::FaceEnroll {
                user: name(u),
                proof: self.proof(u, s),
                samples: 5,
                pictures: false,
            }),
            Face(_, u, listed) => Some(Request::Face {
                user: name(u),
                service: if listed { SERVICE } else { "sudo" }.into(),
            }),
            _ => None,
        };
        let mut ticket = None;
        let ans = if let Some(request) = request {
            match self.engine.begin(peer.map_or(0, |p| UIDS[p]), request) {
                super::Step::Done(r) => {
                    let ans = answer(&r);
                    if let Response::Ticket { ticket: t } = r {
                        ticket = Some(t.to_string());
                    }
                    ans
                }
                super::Step::Face(job) => {
                    job_id = Some(self.next_job);
                    self.next_job += 1;
                    verifying = matches!(act, Face(..));
                    self.attempts.push(Attempt {
                        id: job_id.unwrap(),
                        user: u,
                        enrolls: matches!(act, FaceEnroll(..)),
                        old: false,
                        stopped: Box::new(job.stopped()),
                        job,
                    });
                    "started".into()
                }
            }
        } else {
            self.happen(act)
        };
        let lock = lock_at.filter(|_| self.fake.world().lock_at.take().is_none());
        let took = slow
            .filter(|_| self.fake.world().slow.take().is_none())
            .unwrap_or(0);
        let after = [self.state(ANN), self.state(BOB)];
        self.state = after.clone();
        let failures = self.fake.world().failures.len();
        if failures > failed {
            self.fair &= several && !matches!(act, OthersUseTpm(_));
        }
        self.fair = failures == 0 || (self.fair && act != Restart);
        self.saw(format!("{} {ans}", op(act)));
        if ans == "pin_throttled" && failures + 1 < self.fake.world().max_tries as usize {
            self.saw("only this user is paused".into());
        }
        let done = Done {
            act,
            peer,
            user,
            shown,
            typed,
            job: job_id,
            verifying,
            compared_or_uncertain: verifying
                && matches!(act, Finish(_, seen)
                if !matches!(seen, Seen::Nobody | Seen::TooDark { compared: false }))
                && self.camera.lock().unwrap().is_none(),
            old,
            lock,
            took,
            now,
            ans,
            ticket,
            pin,
            before,
            after,
        };
        self.check(&done);
        self.learn(&done);
        if std::env::var_os("TESS_TRACE").is_some() {
            self.trace.push(self.line(&done));
        }
        done.ans
    }

    fn saw(&mut self, what: String) {
        *self.seen.entry(what).or_default() += 1;
    }

    /// Everything that is not a request.
    fn happen(&mut self, act: Act) -> String {
        match act {
            Act::Finish(n, seen) => {
                let a = self.attempts.remove(n);
                *self.camera.lock().unwrap() = Some(seen);
                let (uid, user) = (a.job.uid, a.job.user.clone());
                let cancelled = Arc::clone(&a.job.cancelled);
                let result = a.job.run(Client {
                    halt: &|| Halt::Continue,
                    report: &mut |_, _| {},
                });
                return answer(
                    &self
                        .engine
                        .finish_face(uid, &user, &cancelled, result, || true),
                );
            }
            Act::Look(n) => {
                return if (self.attempts[n].stopped)() {
                    "halts"
                } else {
                    "looks"
                }
                .into();
            }
            Act::Restart => {
                self.attempts.clear();
                self.engine = start(&self.dir, &self.fake, &self.camera);
                return "none".into();
            }
            _ => {}
        }
        let mut world = self.fake.world();
        match act {
            Act::RootChangesPassword(u) => world.password[u] = 1 - world.password[u],
            Act::RootLocks(u, on) => {
                world.account[u] = match (on, world.awake.as_secs() % 2) {
                    (false, _) => Account::Usable,
                    (true, 0) => Account::Locked,
                    (true, _) => Account::Elsewhere,
                }
            }
            Act::SitsDown(who) => world.front = who,
            Act::Tick(d) => world.passes_time(d),
            Act::Sleep(d) => world.since_boot += Duration::from_secs(d),
            Act::OthersUseTpm(n) => {
                let counted = world.failures.len();
                world.failures.drain(..counted.saturating_sub(n));
                (counted..n).for_each(|_| world.fails(None));
            }
            Act::TpmBreaks(works) => world.tpm_works = works,
            Act::BootStateChanges(harmless) => world.boot_state ^= if harmless { 1 } else { 2 },
            _ => unreachable!(),
        }
        "none".into()
    }

    /// The properties, for the step that was just done.
    fn check(&self, done: &Done) {
        let Done {
            act,
            user,
            shown,
            typed,
            old,
            now,
            ..
        } = *done;
        let (ans, before, after) = (done.ans.as_str(), &done.before, &done.after);
        let holds = |property: &str, yes: bool| {
            assert!(
                yes,
                "{property} broken by {act:?} -> {ans}\n{before:?}\n{after:?}"
            );
        };
        let u = user.unwrap_or(ANN);
        let facts = &self.facts[u];
        let within = |at: Duration, limit: u64| now - at < Duration::from_secs(limit);
        let signs_in = SIGN_INS.contains(&ans);
        let sets_pin = matches!(act, Act::SetPin(..)) && ans == "ok";
        let adds_face = after[u]["face"] == true && before[u]["face"] == false;
        let had_pin = facts.pin.is_some();
        let easier =
            before[u]["turn"] == true && after[u]["turn"] == false && after[u]["pin"] == true;
        let fresh = facts
            .ticket
            .filter(|(at, _)| shown == Latest && within(*at, 300));
        let locked = !matches!(self.fake.account(USERS[u]), Account::Usable);

        if ans == "ticket" {
            let in_time = facts
                .window
                .is_some_and(|(at, _)| now - at <= Duration::from_secs(10));
            holds("P1", in_time);
        }
        if sets_pin && !had_pin {
            holds(
                "P2",
                typed == Some(true) || fresh.is_some_and(|(_, password)| password),
            );
        }
        let starts_enrolling = matches!(act, Act::FaceEnroll(..)) && ans == "started";
        if (sets_pin && had_pin) || starts_enrolling || easier {
            holds("P3", typed.is_some() || fresh.is_some());
        }
        if adds_face || (matches!(act, Act::Finish(..)) && ans == "ok") {
            holds("P3", matches!(act, Act::Finish(..)) && !old);
        }
        if let Some(p) = done.peer {
            holds("P4", before[1 - p] == after[1 - p] && !signs_in);
        }
        if user.is_some() && locked {
            let sets_face = matches!(act, Act::Finish(..)) && ans == "ok";
            holds(
                "P5",
                !signs_in && !sets_pin && !adds_face && !sets_face && !easier,
            );
        }
        if ans == "face" {
            holds("P6", facts.typed.is_some_and(|at| now - at <= REAUTH));
            holds("P7", !old);
        }
        if matches!(act, Act::Face(..)) && ans == "started" {
            holds("P7", facts.typing.is_none_or(|at| !within(at, 4)));
        }
        if done.compared_or_uncertain && ans != "face" {
            holds("P8", facts.misses < 5);
        }
        holds(
            "P9",
            self.fake.world().tries_left.drain(..).all(|left| left >= 2),
        );
        let failures = &self.fake.world().failures.clone();
        let max = self.fake.world().max_tries as usize;
        if max >= 5 && self.fair && self.facts.iter().all(|f| f.pin.is_some()) {
            let of = |u| failures.iter().filter(|f| **f == Some(u)).count();
            holds("P17", 2 * of(ANN) <= max && 2 * of(BOB) <= max);
        }
        if before[u]["fits"] == false && after[u]["fits"] == true && had_pin {
            let approved = matches!(act, Act::Status(..))
                && before[u]["mends"] == true
                && facts.typed.is_some()
                && !locked;
            let by_itself = matches!(act, Act::BootStateChanges(_));
            holds(
                "P31",
                approved || by_itself || sets_pin || after[u]["pin"] == false,
            );
        }
        if ans == "looks"
            || ans == "started"
            || ans == "face"
            || (matches!(act, Act::Finish(..)) && ans == "ok")
        {
            holds("P16", self.fake.world().front == Some(u));
        }
    }

    /// Keeps the facts up to date.
    fn learn(&mut self, done: &Done) {
        let Done {
            act,
            user,
            typed,
            now,
            ..
        } = *done;
        let ans = done.ans.as_str();
        if act == Act::Restart {
            for f in &mut self.facts {
                (f.typed, f.ticket, f.window, f.asked) = (None, None, None, false);
            }
        }
        let Some(u) = user else { return };
        let f = &mut self.facts[u];
        // The right thing may be typed in vain, for example while the TPM is broken.
        if typed.is_some() && self.fake.world().checked {
            f.typed = Some(now);
            f.misses = 0;
        }
        let revoked = match act {
            Act::TurnOff(..) | Act::FaceRemove(..) | Act::Finish(..) => ans == "ok",
            Act::FaceSettings(_, _, turn, _) => ans == "ok" && done.before[u]["turn"] != turn,
            _ => false,
        };
        if revoked {
            for a in &mut self.attempts {
                a.old |= a.user == u;
            }
        }
        match act {
            Act::Prepare(..) if ans == "ok" => f.asked = true,
            Act::Authenticate(.., true) if SIGN_INS.contains(&ans) && f.asked => {
                f.window = typed.map(|password| (now, password));
            }
            Act::Authorize(..) => {
                if let Some(ticket) = &done.ticket {
                    f.ticket = f.window.take().map(|(_, password)| (now, password));
                    f.asked = false;
                    f.tickets.push(ticket.clone());
                }
            }
            Act::SetPin(..) if ans == "ok" => f.pin = Some(done.pin.clone()),
            Act::TurnOff(..) if ans == "ok" => {
                (f.pin, f.ticket, f.window) = (None, None, None);
            }
            Act::FaceCancel(..) if ans == "ok" => {
                f.typing = Some(now);
                for a in &mut self.attempts {
                    a.old |= a.user == u && !a.enrolls;
                }
            }
            Act::FaceResume(..) if ans == "ok" => f.typing = None,
            Act::Finish(..) if done.compared_or_uncertain && ans != "face" => {
                f.misses += 1;
                let misses = f.misses;
                self.saw(format!("{misses} misses"));
            }
            Act::Finish(..) if ans == "face" => f.misses = 0,
            _ => {}
        }
    }

    /// The step in the words of Tess.tla.
    fn line(&self, done: &Done) -> Value {
        use Act::*;
        let Done {
            act, peer, user, ..
        } = *done;
        let person = |p: Option<usize>, nobody: &str| p.map_or(nobody, |p| USERS[p]).to_owned();
        let shows = |s: Shown| match s {
            Pin => "pin".to_owned(),
            Digits => "digits".into(),
            Text => "text".into(),
            Password(n) => format!("pw{}", n + 1),
            Latest => "latest".into(),
            Older(_) => "older".into(),
            Nothing => "none".into(),
        };
        let mut line = match act {
            Authenticate(_, _, s, polkit) => {
                json!({"proof": shows(s), "polkit": polkit, "service": if polkit { POLKIT } else { "sudo" }})
            }
            PasswordChanged(_, _, old, new) => {
                json!({"before": shows(Password(old)), "now": shows(Password(new))})
            }
            SetPin(_, _, s, good) => json!({"proof": shows(s), "good": good}),
            FaceSettings(_, _, turn, s) => json!({"turn": turn, "proof": shows(s)}),
            FaceEnroll(_, _, s) => json!({"proof": shows(s)}),
            Face(_, _, listed) => {
                json!({"listed": listed, "service": if listed { SERVICE } else { "sudo" }})
            }
            Finish(_, seen) => json!({"old": done.old, "result": match seen {
                Seen::Match => "match",
                Seen::Nobody => "not seen",
                Seen::NoMatch | Seen::NotTurned => "no match",
                // Only exercised by a focused test, not random or model steps.
                Seen::Panics | Seen::ComparedThenStopped | Seen::TooDark { compared: true } => "compared error",
                Seen::TooDark { compared: false } => "not seen",
            }}),
            Look(_) => json!({"old": done.old}),
            RootChangesPassword(u) => json!({"pw": shows(Password(self.fake.world().password[u]))}),
            RootLocks(_, on) => json!({"on": on}),
            Tick(d) | Sleep(d) => json!({"d": d}),
            OthersUseTpm(n) => json!({"n": n}),
            TpmBreaks(works) => json!({"up": works}),
            _ => json!({}),
        };
        let world = self.fake.world();
        let more = json!({
            "op": op(act),
            "enrolls": done.job.is_some() && !done.verifying,
            "peer": person(peer, "root"),
            "user": person(user, "nobody"),
            "lock": match done.lock {
                None => "no",
                Some(Moment::Check) => "check",
                Some(Moment::Seal) => "seal",
            },
            "took": done.took,
            "ans": done.ans,
            "s": {USERS[ANN]: done.after[ANN], USERS[BOB]: done.after[BOB]},
            "tpm": world.failures.len(),
            "maxTries": world.max_tries,
            "tpmUp": world.tpm_works,
            "upFor": (world.awake - self.engine.started).as_secs(),
            "front": person(world.front, "nobody"),
        });
        let fields = more.as_object().unwrap().clone();
        line.as_object_mut().unwrap().extend(fields);
        if let Some(job) = done.job {
            line["job"] = job.into();
        }
        line
    }

    fn random(&mut self, dice: &mut Dice) -> Act {
        use Act::*;
        if dice.one_in(2)
            && let Some(act) = self.plan.pop()
        {
            // The plan may not fit any more.
            return match act {
                Authenticate(_, u, Pin, _) | FaceEnroll(_, u, Pin)
                    if self.facts[u].pin.is_none() =>
                {
                    Tick(1)
                }
                Finish(..) if self.attempts.is_empty() => Tick(1),
                Finish(_, seen) => Finish(self.attempts.len() - 1, seen),
                _ => act,
            };
        }
        let u = if dice.one_in(4) { BOB } else { ANN };
        let has_pin = self.facts[u].pin.is_some();
        let (locked, works, front, current) = {
            let world = self.fake.world();
            let locked = !matches!(world.account[u], Account::Usable);
            (locked, world.tpm_works, world.front, world.password[u])
        };
        // Do not stay for long where every answer is no.
        if locked && dice.one_in(12) {
            return RootLocks(u, false);
        }
        if !works && dice.one_in(12) {
            return TpmBreaks(true);
        }
        if front.is_none() && dice.one_in(6) {
            return SitsDown(Some(u));
        }
        if self.state[u]["fits"] == false && dice.one_in(12) {
            return BootStateChanges(dice.one_in(2));
        }
        if self.plan.is_empty() && dice.one_in(12) {
            let (me, typed) = (Some(u), if has_pin { Pin } else { Password(current) });
            self.plan = match dice.below(11) {
                0 => vec![
                    Authorize(ROOT, u),
                    Authenticate(ROOT, u, typed, true),
                    Prepare(me, u),
                ],
                1 => vec![FaceEnroll(me, u, typed), SitsDown(me), OthersUseTpm(0)],
                2 => vec![Face(ROOT, u, true); 5],
                3 => vec![Authenticate(ROOT, u, Digits, false); 5],
                4 => vec![
                    Face(ROOT, u, true),
                    Tick(REAUTH.as_secs() - 200),
                    SetPin(me, u, Latest, true),
                    Tick(250),
                    Authorize(ROOT, u),
                    Authenticate(ROOT, u, typed, true),
                    Prepare(me, u),
                ],
                9 if dice.one_in(3) => vec![
                    Finish(0, Seen::Match),
                    SetPin(me, u, Password(current), true),
                    TurnOff(me, u),
                    FaceEnroll(me, u, typed),
                    SitsDown(me),
                ],
                // Six that do not match, with something in between that must not forgive any.
                7 => {
                    let miss = [Finish(0, Seen::NoMatch), Face(ROOT, u, true)];
                    let typing = [
                        Finish(0, Seen::NoMatch),
                        Authenticate(ROOT, u, typed, false),
                        Face(ROOT, u, true),
                    ];
                    [miss.repeat(5), typing.to_vec()].concat()
                }
                8 => {
                    let miss = [Finish(0, Seen::NoMatch), Face(ROOT, u, true)].repeat(3);
                    let ticket = [
                        Authorize(ROOT, u),
                        Authenticate(ROOT, u, typed, true),
                        Prepare(me, u),
                    ];
                    let change = [SetPin(me, u, Latest, true)];
                    [&miss[..], &change, &miss, &ticket].concat()
                }
                6 if dice.one_in(3) => vec![
                    Face(ROOT, u, true),
                    Authenticate(ROOT, u, typed, false),
                    Restart,
                    FaceCancel(me, u),
                ],
                // The app asked, got its ticket, and does not ask again.
                5 if dice.one_in(6) => vec![
                    Authorize(ROOT, u),
                    Authenticate(ROOT, u, Password(current), true),
                    SetPin(me, u, Text, true),
                    TurnOff(me, u),
                    Authorize(ROOT, u),
                    Authenticate(ROOT, u, typed, true),
                    Prepare(me, u),
                ],
                _ => vec![
                    Face(ROOT, u, true),
                    Authenticate(ROOT, u, typed, false),
                    Tick(4),
                ],
            };
        }
        let user = match dice.below(10) {
            0 => ROOT,
            1 => Some(1 - u),
            _ => Some(u),
        };
        let root = if dice.one_in(12) { Some(u) } else { ROOT };
        let typed = match dice.below(20) {
            0 => Digits,
            1 => Text,
            2 => Password(1 - current),
            3..8 => Password(current),
            _ if has_pin => Pin,
            _ => Password(current),
        };
        let shown = match dice.below(10) {
            0 => Older(dice.below(3) as usize),
            1..5 => Latest,
            _ => typed,
        };
        let yes = dice.one_in(2);
        if dice.one_in(30) {
            self.lock_at = Some(if yes { Moment::Check } else { Moment::Seal });
        }
        if dice.one_in(6) {
            self.slow = Some(1 + dice.below(12));
        }
        let running = self.attempts.len() as u64;
        match dice.below(100) {
            0 => Status(user, u),
            1..13 => Authenticate(root, u, typed, !dice.one_in(3)),
            13 => PasswordChanged(root, u, dice.below(2) as usize, dice.below(2) as usize),
            14..20 => Prepare(user, u),
            20..26 => Authorize(root, u),
            26..34 => SetPin(user, u, shown, !dice.one_in(10)),
            34 if dice.one_in(2) => TurnOff(user, u),
            35 if dice.one_in(2) => FaceRemove(user, u),
            36..39 => FaceSettings(user, u, yes, if dice.one_in(5) { Nothing } else { shown }),
            39..42 => FaceCancel(user, u),
            42..45 => FaceResume(user, u),
            45..50 if running < 8 => FaceEnroll(user, u, shown),
            50..66 if running < 8 => Face(root, u, !dice.one_in(12)),
            66..80 if running > 0 => {
                let n = dice.below(running) as usize;
                if self.attempts[n].enrolls && dice.one_in(2) {
                    return Finish(n, Seen::Match);
                }
                let seen = [
                    Seen::Match,
                    Seen::Match,
                    Seen::NoMatch,
                    Seen::NotTurned,
                    Seen::Nobody,
                ];
                Finish(n, seen[dice.below(5) as usize])
            }
            80..83 if running > 0 => Look(dice.below(running) as usize),
            83 => RootChangesPassword(u),
            84 if dice.one_in(3) => RootLocks(u, !locked),
            85 => SitsDown([None, Some(ANN), Some(BOB)][dice.below(3) as usize]),
            86 if dice.one_in(3) => Restart,
            87 => OthersUseTpm(dice.below(4).saturating_sub(1) as usize),
            88 if dice.one_in(3) => TpmBreaks(false),
            89 if dice.one_in(2) => BootStateChanges(!dice.one_in(3)),
            90 => Sleep(dice.time()),
            91..94 => Tick(dice.time()),
            _ => Tick(1),
        }
    }
}

/// SplitMix64, so that a seed gives the same steps everywhere.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }

    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }

    /// Mostly around the limits.
    fn time(&mut self) -> u64 {
        const TIMES: [u64; 26] = [
            1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 6, 9, 10, 11, 60, 119, 120, 290, 299, 300, 999, 1000,
            3600, 258_900, 259_199,
        ];
        TIMES[self.below(TIMES.len() as u64) as usize]
    }
}

fn op(act: Act) -> String {
    let debug = format!("{act:?}");
    debug.split('(').next().unwrap().to_owned()
}

const STEPS: usize = 40_000;

fn random_steps(seed: u64, max_tries: u32) {
    let mut sim = Sim::new(&format!("random-{seed}"));
    sim.fake.world().max_tries = max_tries;
    let mut dice = Dice(seed);
    for _ in 0..STEPS {
        let act = sim.random(&mut dice);
        sim.step(act);
    }
    println!("{:#?}", sim.seen);
    // Otherwise the steps would show little.
    for (what, least) in [
        ("Authorize ticket", 50),
        ("SetPin ok", 50),
        ("FaceSettings ok", 50),
        ("Finish ok", 50),
        ("Finish face", 50),
        ("Finish not_permitted", 1),
        ("Look looks", 20),
        ("Look halts", 20),
        ("5 misses", 1),
        ("Authenticate pin_throttled", 5),
        ("Authenticate not_permitted", 20),
        ("Face face_not_established", 20),
        ("Face face_not_seen", 20),
    ] {
        assert!(
            sim.seen.get(what).is_some_and(|n| *n >= least),
            "too few: {what}"
        );
    }
    assert_eq!(
        sim.seen.contains_key("only this user is paused"),
        max_tries > 3
    );
    if let Some(dir) = std::env::var_os("TESS_TRACE") {
        let lines: Vec<_> = sim.trace.iter().map(|l| format!("{l}\n")).collect();
        let path = PathBuf::from(dir).join(format!("trace-{seed}.ndjson"));
        std::fs::write(path, lines.concat()).unwrap();
    }
}

#[test]
fn random_steps_1() {
    random_steps(1, 3);
}

#[test]
fn random_steps_2() {
    random_steps(2, 3);
}

#[test]
fn random_steps_3() {
    random_steps(3, 8);
}

const ME: Peer = Some(ANN);

/// Ann has a PIN and a face, sits at the screen, and typed 4 seconds ago.
fn with_face(name: &str) -> Sim {
    let mut sim = Sim::new(name);
    assert_eq!(sim.step(Act::SetPin(ME, ANN, Password(0), true)), "ok");
    sim.step(Act::SitsDown(ME));
    assert_eq!(sim.step(Act::FaceEnroll(ME, ANN, Pin)), "started");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "ok");
    sim.step(Act::Tick(4));
    sim
}

fn get_ticket(sim: &mut Sim) {
    sim.step(Act::Prepare(ME, ANN));
    let typed = if sim.facts[ANN].pin.is_some() {
        Pin
    } else {
        Password(0)
    };
    sim.step(Act::Authenticate(ROOT, ANN, typed, true));
    assert_eq!(sim.step(Act::Authorize(ROOT, ANN)), "ticket");
}

fn miss(sim: &mut Sim) {
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    assert_eq!(sim.step(Act::Finish(0, Seen::NoMatch)), "face_no_match");
}

#[test]
fn p1_a_wrong_password_for_a_first_pin_does_not_ask_for_a_ticket() {
    let mut sim = Sim::new("asked");
    assert_eq!(
        sim.step(Act::SetPin(ME, ANN, Text, true)),
        "wrong_credential"
    );
    assert_eq!(
        sim.step(Act::Authenticate(ROOT, ANN, Password(0), true)),
        "not_enrolled"
    );
    assert_eq!(sim.step(Act::Authorize(ROOT, ANN)), "not_authorized");
}

#[test]
fn p1_the_ten_seconds_go_on_while_the_computer_sleeps() {
    let mut sim = Sim::new("sleep");
    sim.step(Act::Prepare(ME, ANN));
    assert_eq!(
        sim.step(Act::Authenticate(ROOT, ANN, Password(0), true)),
        "password"
    );
    sim.step(Act::Sleep(3600));
    assert_eq!(sim.step(Act::Authorize(ROOT, ANN)), "not_authorized");
}

#[test]
fn p1_the_ten_seconds_begin_before_the_check() {
    let mut sim = Sim::new("slow");
    sim.step(Act::Prepare(ME, ANN));
    sim.slow = Some(6);
    assert_eq!(
        sim.step(Act::Authenticate(ROOT, ANN, Password(0), true)),
        "password"
    );
    sim.step(Act::Tick(4));
    assert_eq!(sim.step(Act::Authorize(ROOT, ANN)), "not_authorized");
}

#[test]
fn p3_turning_off_ends_an_enrollment() {
    let mut sim = Sim::new("turn-off");
    sim.step(Act::SetPin(ME, ANN, Password(0), true));
    sim.step(Act::SitsDown(ME));
    assert_eq!(sim.step(Act::FaceEnroll(ME, ANN, Pin)), "started");
    sim.step(Act::TurnOff(ME, ANN));
    sim.step(Act::SetPin(ME, ANN, Password(0), true));
    assert_eq!(sim.step(Act::Look(0)), "halts");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face_not_seen");
}

#[test]
fn revoking_face_or_changing_its_policy_stops_old_checks_and_enrollments() {
    for (name, change) in [
        ("remove-jobs", Act::FaceRemove(ME, ANN)),
        ("turn-off-jobs", Act::TurnOff(ME, ANN)),
        ("change-jobs", Act::FaceSettings(ME, ANN, true, Nothing)),
    ] {
        let mut sim = with_face(name);
        assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
        assert_eq!(sim.step(Act::FaceEnroll(ME, ANN, Pin)), "started");
        assert_eq!(sim.step(Act::FaceSettings(ME, ANN, false, Nothing)), "ok");
        assert_eq!(sim.step(Act::Look(0)), "looks");
        assert_eq!(sim.step(Act::Look(1)), "looks");
        assert_eq!(sim.step(change), "ok");
        if matches!(change, Act::TurnOff(..)) {
            assert_eq!(sim.step(Act::SetPin(ME, ANN, Password(0), true)), "ok");
        }
        for _ in 0..2 {
            assert_eq!(sim.step(Act::Look(0)), "halts");
            assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face_not_seen");
        }
    }
}

#[test]
fn saving_a_replacement_face_retires_the_previous_checks_and_other_writers() {
    let mut sim = with_face("replace-jobs");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    for _ in 0..2 {
        assert_eq!(sim.step(Act::FaceEnroll(ME, ANN, Pin)), "started");
    }
    assert_eq!(sim.step(Act::Finish(2, Seen::Match)), "ok");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face_not_seen");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face_not_seen");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face");
}

/// The model has one setting that makes face harder to fool. This is about the others.
#[test]
fn p3_only_checking_less_in_color_needs_a_proof() {
    let mut sim = with_face("color");
    let uid = sim.fake.uid(USERS[ANN]).unwrap();
    let mut set = |always_turn, color_only, skip_color, pin: Option<&str>| {
        let request = Request::FaceSettings {
            user: USERS[ANN].into(),
            always_turn,
            color_only,
            skip_color,
            proof: pin.map(|p| Proof::Typed(Zeroizing::new(p.into()))),
        };
        match sim.engine.begin(uid, request) {
            Step::Done(Response::Ok) => {
                let s = sim.engine.require_state(uid, USERS[ANN]).unwrap();
                Some((s.face_always_turn, s.face_color_only, s.face_skip_color))
            }
            _ => None,
        }
    };
    let pin = sim.facts[ANN].pin.clone().unwrap();
    let (yes, no) = (Some(true), Some(false));
    assert_eq!(set(None, yes, None, None), Some((false, true, false)));
    assert_eq!(set(yes, None, None, None), Some((true, true, false)));
    assert_eq!(set(None, no, None, None), None);
    assert_eq!(set(yes, no, None, None), None);
    assert_eq!(set(None, None, yes, None), None);
    assert_eq!(set(None, yes, yes, None), None);
    assert_eq!(set(None, no, None, Some("5550")), None);
    assert_eq!(set(None, no, None, Some(&pin)), Some((true, false, false)));
    assert_eq!(set(None, None, yes, None), None);
    assert_eq!(set(None, None, yes, Some(&pin)), Some((true, false, true)));
    assert_eq!(set(None, None, yes, None), Some((true, false, true)));
    assert_eq!(set(None, None, no, None), Some((true, false, false)));
}

#[test]
fn replacing_an_unrecoverable_key_keeps_the_users_face_requirements() {
    let mut sim = with_face("keep-policy");
    assert_eq!(sim.step(Act::FaceSettings(ME, ANN, true, Nothing)), "ok");
    let set_color = Request::FaceSettings {
        user: USERS[ANN].into(),
        always_turn: None,
        color_only: Some(true),
        skip_color: None,
        proof: None,
    };
    assert!(matches!(
        sim.engine.begin(UIDS[ANN], set_color),
        Step::Done(Response::Ok)
    ));
    sim.step(Act::Restart);
    sim.step(Act::RootChangesPassword(ANN));
    assert_eq!(sim.step(Act::SetPin(ME, ANN, Password(1), true)), "ok");
    let state = sim.engine.require_state(UIDS[ANN], USERS[ANN]).unwrap();
    assert!(state.face.is_none());
    assert!(state.face_always_turn && state.face_color_only && !state.face_skip_color);
}

#[test]
fn a_tpm_that_allows_more_guesses_stops_the_pin() {
    let mut sim = with_face("limits");
    sim.fake.world().max_tries = 1000;
    assert_eq!(
        sim.step(Act::Authenticate(ROOT, ANN, Pin, false)),
        "boot_state_changed"
    );
    assert_eq!(sim.step(Act::SetPin(ME, ANN, Password(0), true)), "ok");
    assert_eq!(sim.step(Act::Authenticate(ROOT, ANN, Pin, false)), "pin");
}

/// What `status` says about the PIN: whether it works, and why not.
fn pin_works(sim: &mut Sim) -> Result<(), String> {
    sim.step(Act::Status(ME, ANN));
    let request = Request::Status {
        user: USERS[ANN].into(),
        service: None,
    };
    let Step::Done(Response::Status(s)) = sim.engine.begin(UIDS[ANN], request) else {
        panic!("no status")
    };
    assert_eq!(s.boot_state_ok, s.pin_note.is_none());
    s.pin_note.map_or(Ok(()), Err)
}

#[test]
fn p31_an_update_keeps_the_pin_once_the_password_was_typed() {
    let mut sim = Sim::new("update");
    sim.step(Act::SetPin(ME, ANN, Password(0), true));
    for _ in 0..2 {
        // The boot state only changes with a restart.
        sim.step(Act::Restart);
        sim.step(Act::BootStateChanges(true));
        assert!(pin_works(&mut sim).unwrap_err().contains("password once"));
        let pin = Act::Authenticate(ROOT, ANN, Pin, false);
        assert_eq!(sim.step(pin), "boot_state_changed");
        let password = Act::Authenticate(ROOT, ANN, Password(0), false);
        assert_eq!(sim.step(password), "password");
        assert_eq!(pin_works(&mut sim), Ok(()));
        assert_eq!(sim.step(pin), "pin");
        // A wrong one is as wrong as before.
        let wrong = Act::Authenticate(ROOT, ANN, Digits, false);
        assert_eq!(sim.step(wrong), "wrong_credential");
        sim.step(Act::OthersUseTpm(0));
    }
    // Not when someone else decides about the keys, whatever was typed.
    sim.step(Act::Restart);
    sim.step(Act::BootStateChanges(false));
    sim.step(Act::Authenticate(ROOT, ANN, Password(0), false));
    assert!(pin_works(&mut sim).unwrap_err().contains("new key"));
    sim.step(Act::BootStateChanges(false));
    assert_eq!(pin_works(&mut sim), Ok(()));
}

#[test]
fn p31_a_lock_a_broken_tpm_or_an_altered_record_approves_nothing() {
    let mut sim = Sim::new("no-approval");
    sim.step(Act::SetPin(ME, ANN, Password(0), true));
    sim.step(Act::Restart);
    sim.step(Act::BootStateChanges(true));
    sim.step(Act::Authenticate(ROOT, ANN, Password(0), false));
    let (uid, name) = (UIDS[ANN], USERS[ANN]);
    let good = sim.engine.require_state(uid, name).unwrap();

    sim.fake.world().account[ANN] = Account::Locked;
    assert!(pin_works(&mut sim).is_err());
    sim.fake.world().account[ANN] = Account::Usable;

    for spoil in [
        // The record of another boot state, none at all, or a PIN from before 0.8.
        (|s: &mut UserState| {
            let mut other = boot::tests::computer();
            other.vendor = b"other";
            s.boot.as_mut().unwrap().events = other.log();
        }) as fn(&mut UserState),
        // A made-up past that fits the new boot state, which only the MAC gives away.
        |s| {
            let mut weak = boot::tests::computer();
            weak.by = [77; 16];
            weak.allowed.push(b"thief");
            let events = weak.log();
            s.pin.pcr_digest = boot::pcr_digest(&events).to_vec();
            s.boot.as_mut().unwrap().events = events;
        },
        |s| s.boot.as_mut().unwrap().mac[0] ^= 1,
        |s| s.limits.max_auth_fail += 1000,
        |s| s.boot = None,
        |s| s.pin.approval = None,
        |s| s.pin.pcrs = vec![7, 16],
        |s| s.pin.approval.as_mut().unwrap().public = vec![1; 32],
    ] {
        let mut spoiled = good.clone();
        spoil(&mut spoiled);
        sim.engine.store.save(&spoiled).unwrap();
        assert!(pin_works(&mut sim).is_err());
        let kept = sim.engine.require_state(uid, name).unwrap();
        assert_eq!(kept.pin, spoiled.pin);
    }
    sim.engine.store.save(&good).unwrap();
    assert_eq!(pin_works(&mut sim), Ok(()));
}

#[test]
fn p31_a_pin_from_before_is_renewed_when_it_is_typed() {
    let mut sim = Sim::new("from-before");
    sim.step(Act::SetPin(ME, ANN, Password(0), true));
    let (uid, name) = (UIDS[ANN], USERS[ANN]);
    let mut old = sim.engine.require_state(uid, name).unwrap();
    (old.pin.approval, old.boot) = (None, None);
    sim.engine.store.save(&old).unwrap();

    // A password sign-in has no PIN to do it with.
    sim.step(Act::Authenticate(ROOT, ANN, Password(0), false));
    let kept = sim.engine.require_state(uid, name).unwrap();
    assert!(kept.pin.approval.is_none());
    sim.step(Act::Authenticate(ROOT, ANN, Pin, false));
    let kept = sim.engine.require_state(uid, name).unwrap();
    assert!(kept.pin.approval.is_some() && kept.boot.is_some());
    assert_eq!(sim.step(Act::Authenticate(ROOT, ANN, Pin, false)), "pin");

    sim.step(Act::Restart);
    sim.step(Act::BootStateChanges(true));
    sim.step(Act::Authenticate(ROOT, ANN, Password(0), false));
    assert_eq!(pin_works(&mut sim), Ok(()));
}

#[test]
fn p5_a_lock_counts_from_the_moment_it_is_set() {
    let mut sim = with_face("lock");
    for (at, act) in [
        (Moment::Check, Act::Authenticate(ROOT, ANN, Pin, false)),
        (
            Moment::Check,
            Act::Authenticate(ROOT, ANN, Password(0), false),
        ),
        (Moment::Check, Act::SetPin(ME, ANN, Pin, true)),
        (Moment::Seal, Act::SetPin(ME, ANN, Pin, true)),
    ] {
        sim.lock_at = Some(at);
        assert_eq!(sim.step(act), "not_permitted");
        sim.step(Act::RootLocks(ANN, false));
    }
}

#[test]
fn p6_an_attempt_does_not_outlast_the_72_hours() {
    let mut sim = with_face("late");
    sim.step(Act::Tick(REAUTH.as_secs() - 5));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    sim.step(Act::Sleep(3600));
    assert_eq!(
        sim.step(Act::Finish(0, Seen::Match)),
        "face_not_established"
    );
}

#[test]
fn a_longer_configured_window_does_not_extend_the_72_hours() {
    let mut sim = with_face("reauth-cap");
    sim.engine.face_policy.as_mut().unwrap().reauth_after = Duration::MAX;
    sim.step(Act::Sleep(REAUTH.as_secs()));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
}

#[test]
fn p6_a_ticket_does_not_renew_the_72_hours() {
    let mut sim = with_face("renew");
    get_ticket(&mut sim);
    sim.step(Act::Tick(299));
    assert_eq!(sim.step(Act::SetPin(ME, ANN, Latest, true)), "ok");
    sim.step(Act::Tick(REAUTH.as_secs() - 299));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
}

#[test]
fn p7_a_restart_does_not_forget_typing() {
    let mut sim = with_face("restart");
    sim.step(Act::FaceCancel(ME, ANN));
    sim.step(Act::Restart);
    sim.step(Act::Authenticate(ROOT, ANN, Pin, false));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_seen");
    sim.step(Act::Tick(4));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
}

#[test]
fn p8_an_attempt_from_before_typing_counts_when_it_ends() {
    let mut sim = with_face("running");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    sim.step(Act::Authenticate(ROOT, ANN, Pin, false));
    assert_eq!(sim.step(Act::Finish(0, Seen::NoMatch)), "face_no_match");
    (0..4).for_each(|_| miss(&mut sim));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
}

#[test]
fn p8_a_ticket_does_not_forgive_failures() {
    let mut sim = with_face("forgive");
    get_ticket(&mut sim);
    (0..5).for_each(|_| miss(&mut sim));
    assert_eq!(sim.step(Act::SetPin(ME, ANN, Latest, true)), "ok");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
}

#[test]
fn p8_all_compared_refusals_count_even_if_the_camera_panics() {
    let mut sim = with_face("compared-errors");
    for _ in 0..6 {
        assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
        assert_eq!(sim.step(Act::Finish(0, Seen::Nobody)), "face_not_seen");
    }
    for (seen, reason) in [
        (Seen::ComparedThenStopped, "face_unavailable"),
        (Seen::NotTurned, "face_no_match"),
        (Seen::NoMatch, "face_no_match"),
    ] {
        assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
        assert_eq!(sim.step(Act::Finish(0, seen)), reason);
    }
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    assert_eq!(sim.step(Act::FaceCancel(ME, ANN)), "ok");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face_not_seen");
    assert_eq!(sim.step(Act::FaceResume(ME, ANN)), "ok");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    assert_eq!(sim.step(Act::Finish(0, Seen::Panics)), "error");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
    assert_eq!(sim.step(Act::Authenticate(ROOT, ANN, Pin, false)), "pin");
    let status = Request::Status {
        user: USERS[ANN].into(),
        service: None,
    };
    let Step::Done(Response::Status(status)) = sim.engine.begin(UIDS[ANN], status) else {
        panic!("expected status after camera failure")
    };
    assert!(!status.face_available && !status.face_ready && status.face_enrolled);
    assert!(status.pin_available);
    assert!(
        sim.engine.face_policy().is_none(),
        "the socket must not advertise this camera"
    );
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "face_unavailable");
}

#[test]
fn a_dark_frame_costs_a_try_only_if_a_face_was_compared() {
    let mut sim = with_face("dark-before-after");
    for compared in [false; 6].into_iter().chain([true; 5]) {
        assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
        assert_eq!(
            sim.step(Act::Finish(0, Seen::TooDark { compared })),
            "face_too_dark"
        );
    }
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
}

#[test]
fn a_late_refusal_charges_the_live_match_but_never_a_replayed_completion() {
    let mut sim = with_face("commit-once");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    let flag = sim.attempts.remove(0).job.cancelled;
    let mut finish = |wanted| {
        let result = FaceResult {
            result: Ok(None),
            compared: true,
        };
        answer(
            &sim.engine
                .finish_face(UIDS[ANN], USERS[ANN], &flag, result, || wanted),
        )
    };
    assert_eq!(finish(false), "face_not_seen");
    assert_eq!(finish(true), "face_not_seen");
    (0..4).for_each(|_| miss(&mut sim));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
}

#[test]
fn a_failed_upgrade_offers_retry_and_leaves_damaged_state_distinct() {
    let mut sim = with_face("retry-upgrade");
    let path = sim.dir.join(format!("users/{}.json", UIDS[ANN]));
    let mut state: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    state["version"] = 4.into();
    std::fs::write(&path, state.to_string()).unwrap();
    let staged = path.with_extension("json.tmp");
    std::fs::create_dir(&staged).unwrap();
    let status = |sim: &mut Sim| {
        sim.engine.begin(
            UIDS[ANN],
            Request::Status {
                user: USERS[ANN].into(),
                service: None,
            },
        )
    };
    assert!(matches!(
        status(&mut sim),
        Step::Done(Response::Error { .. })
    ));
    std::fs::remove_dir(staged).unwrap();
    assert!(
        matches!(status(&mut sim), Step::Done(Response::Status(s)) if s.enrolled && s.face_enrolled)
    );
    std::fs::write(&path, "{").unwrap();
    assert!(matches!(
        status(&mut sim),
        Step::Done(Response::Denied {
            reason: DenyReason::StateUnreadable,
            ..
        })
    ));
}

#[test]
fn p9_a_new_pin_leaves_the_last_try_alone() {
    let mut sim = Sim::new("last-try");
    sim.step(Act::OthersUseTpm(2));
    assert_eq!(sim.step(Act::SetPin(ME, ANN, Password(0), true)), "ok");
    sim.step(Act::OthersUseTpm(0));
    assert_eq!(sim.step(Act::Authenticate(ROOT, ANN, Pin, false)), "pin");
}

#[test]
fn p16_the_camera_is_only_for_whoever_sits_there() {
    let mut sim = with_face("seat");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
    assert_eq!(sim.step(Act::FaceEnroll(ME, ANN, Pin)), "started");
    assert_eq!(sim.step(Act::Look(0)), "looks");
    sim.step(Act::SitsDown(Some(BOB)));
    assert_eq!(sim.step(Act::Look(0)), "halts");
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "not_permitted");
    assert_eq!(sim.step(Act::FaceEnroll(ROOT, ANN, Pin)), "not_permitted");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "not_permitted");
    assert_eq!(sim.step(Act::Finish(0, Seen::Match)), "not_permitted");
}

#[test]
fn uid_reuse_does_not_transfer_live_authority() {
    for finish_first in [true, false] {
        let mut sim = with_face(if finish_first {
            "identity-finish"
        } else {
            "identity-request"
        });
        get_ticket(&mut sim);
        let ticket = sim.proof(ANN, Latest);
        sim.step(Act::Prepare(ME, ANN));
        sim.step(Act::Authenticate(ROOT, ANN, Pin, true));
        assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
        assert_eq!(sim.step(Act::FaceEnroll(ME, ANN, Latest)), "started");
        let uid = UIDS[ANN];
        {
            let mut w = sim.fake.world();
            w.uids = [Some(2000), Some(uid)];
            w.front = Some(BOB);
        }
        assert!((sim.attempts[0].stopped)());
        assert!((sim.attempts[1].stopped)());
        if finish_first {
            assert_eq!(sim.happen(Act::Finish(0, Seen::Match)), "not_permitted");
        }
        let bob = USERS[BOB].to_owned();
        let request = Request::Authorize { user: bob.clone() };
        assert!(matches!(
            sim.engine.begin(0, request),
            Step::Done(Response::Denied {
                reason: DenyReason::NotAuthorized,
                ..
            })
        ));
        assert!(matches!(
            sim.engine.begin(
                uid,
                Request::SetPin {
                    user: bob.clone(),
                    proof: ticket,
                    pin: Zeroizing::new("8971".into()),
                    pcrs: None,
                }
            ),
            Step::Done(Response::Denied {
                reason: DenyReason::NotAuthorized,
                ..
            })
        ));
        // Bob never asked the desktop to authenticate for a first PIN.
        let request = Request::Authenticate {
            user: bob,
            token: Zeroizing::new(PASSWORDS[0].into()),
            service: Some(POLKIT.into()),
        };
        assert!(matches!(
            sim.engine.begin(0, request),
            Step::Done(Response::Denied {
                reason: DenyReason::NotEnrolled,
                ..
            })
        ));
        while !sim.attempts.is_empty() {
            assert_eq!(sim.happen(Act::Finish(0, Seen::Match)), "face_not_seen");
        }
        sim.fake.world().uids = UIDS.map(Some);
        sim.fake.world().front = Some(ANN);
        assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
    }
}

fn tries(sim: &mut Sim, user: usize, shown: Shown) -> String {
    sim.step(Act::Authenticate(ROOT, user, shown, false))
}

fn pin_available(sim: &mut Sim, user: usize) -> bool {
    let request = Request::Status {
        user: USERS[user].into(),
        service: None,
    };
    let super::Step::Done(Response::Status(s)) = sim.engine.begin(0, request) else {
        panic!("no status")
    };
    s.pin_available
}

/// Ann made as many wrong tries as she can.
fn after_wrong_pins(name: &str, max_tries: u32, bob_has_pin: bool) -> (Sim, usize) {
    let mut sim = Sim::new(name);
    sim.fake.world().max_tries = max_tries;
    sim.step(Act::SetPin(ME, ANN, Password(0), true));
    if bob_has_pin {
        sim.step(Act::SetPin(Some(BOB), BOB, Password(0), true));
    }
    let mut wrong = 0;
    while tries(&mut sim, ANN, Digits) == "wrong_credential" {
        wrong += 1;
        // Neither of these is a way to get more.
        assert_eq!(tries(&mut sim, ANN, Password(0)), "password");
        sim.step(Act::SetPin(ME, ANN, Password(0), true));
    }
    (sim, wrong)
}

#[test]
fn p17_one_user_leaves_half_of_the_tries_to_the_others() {
    let (mut sim, wrong) = after_wrong_pins("share", 32, true);
    assert_eq!(wrong, 16);
    assert_eq!(tries(&mut sim, ANN, Pin), "pin_throttled");
    assert!(!pin_available(&mut sim, ANN) && pin_available(&mut sim, BOB));
    assert_eq!(tries(&mut sim, BOB, Pin), "pin");
    sim.step(Act::Tick(INTERVAL.as_secs() - 1));
    assert_eq!(tries(&mut sim, ANN, Pin), "pin_throttled");
    sim.step(Act::Tick(1));
    assert_eq!(tries(&mut sim, ANN, Pin), "pin");
}

#[test]
fn p17_the_only_user_with_a_pin_has_all_tries_but_the_last() {
    assert_eq!(after_wrong_pins("alone", 32, false).1, 31);
}

#[test]
fn p17_three_tries_are_too_few_to_share() {
    let (mut sim, wrong) = after_wrong_pins("few", 3, true);
    assert_eq!(wrong, 2);
    assert!(!pin_available(&mut sim, BOB));
}

fn asks(sim: &mut Sim, service: &str, shown: Shown) -> (bool, String) {
    let (user, service) = (String::from(USERS[ANN]), Some(service.into()));
    let status = Request::Status {
        user: user.clone(),
        service: service.clone(),
    };
    let super::Step::Done(Response::Status(s)) = sim.engine.begin(0, status) else {
        panic!("no status")
    };
    let typed = Request::Authenticate {
        user,
        token: sim.text(ANN, shown),
        service,
    };
    let super::Step::Done(r) = sim.engine.begin(0, typed) else {
        panic!("no answer")
    };
    assert!(s.enrolled, "pam_tess would step aside");
    (s.pin_available, answer(&r))
}

#[test]
fn p19_a_pin_does_not_start_a_session() {
    let mut sim = with_face("sign-in");
    let no = |a: &str| (false, a.to_owned());
    let yes = |a: &str| (true, a.to_owned());
    // Locked, or switched to: it is in front.
    assert_eq!(asks(&mut sim, "gdm-password", Pin), yes("pin"));
    for front in [None, Some(BOB)] {
        sim.step(Act::SitsDown(front));
        // The contract's services, not the engine's allowlist.
        for service in ["gdm-password", "greetd", "lightdm", "login", "lxdm", "sddm"] {
            let before = sim.fake.world().tpm_calls;
            assert_eq!(asks(&mut sim, service, Pin), no("wrong_credential"));
            assert_eq!(asks(&mut sim, service, Digits), no("wrong_credential"));
            assert_eq!(asks(&mut sim, service, Password(0)), no("password"));
            assert!(!sim.engine.expect_pin(USERS[ANN], service));
            assert_eq!(
                sim.fake.world().tpm_calls,
                before,
                "{service} accessed the TPM"
            );
        }
        let before = sim.fake.world().tpm_calls;
        assert_eq!(asks(&mut sim, "sudo", Pin), yes("pin"));
        assert!(sim.fake.world().tpm_calls > before);
    }
}

#[test]
fn p19_the_password_at_the_login_screen_turns_on_face() {
    let mut sim = with_face("first-sign-in");
    sim.step(Act::Restart);
    sim.step(Act::Tick(4));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "face_not_established");
    sim.step(Act::SitsDown(None));
    assert_eq!(asks(&mut sim, "gdm-password", Password(0)).1, "password");
    sim.step(Act::SitsDown(ME));
    assert_eq!(sim.step(Act::Face(ROOT, ANN, true)), "started");
}

#[test]
fn p9_a_second_try_after_sleep_looks_at_the_limit_again() {
    let mut sim = with_face("slept");
    sim.fake.world().forgot = Some(1);
    assert_eq!(tries(&mut sim, ANN, Pin), "pin");
    sim.fake.world().forgot = Some(1);
    assert_eq!(tries(&mut sim, ANN, Pin), "pin_throttled");
    assert!(sim.fake.world().tries_left.iter().all(|left| *left >= 2));
}
