//! tessd: the only process that talks to the TPM. Listens on `/run/tess/tessd.sock` and serves one
//! request per connection, authorizing by `SO_PEERCRED`.

#![deny(unsafe_code)]

mod boot;
mod control;
mod engine;
mod face;
mod harden;
mod seat;
mod shadow;
mod store;
mod system;
mod ticket;
mod vault;

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use nix::sys::socket::{MsgFlags, getsockopt, recv, sockopt::PeerCredentials};
use tess_face::Halt;
use tess_proto::{Request, Response, read_request_until, write_message};

use crate::engine::{Engine, Step};
use crate::store::Store;
use crate::system::{Computer, System as _};

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_DIR: &str = "/var/lib/tess";

/// How long the TPM stays ready for a PIN. Whoever takes longer waits a little more.
const EXPECTED: Duration = Duration::from_secs(60);

fn main() -> anyhow::Result<()> {
    harden::apply().context("protect credential memory")?;
    let store = Store::new(Path::new(STATE_DIR)).context("open state directory")?;
    let engine = Arc::new(Mutex::new(Engine::new(store, Arc::new(Computer))));
    let listener = bind(Path::new(tess_proto::SOCKET_PATH))?;
    eprintln!("tessd: listening on {}", tess_proto::SOCKET_PATH);
    tell_systemd_ready();
    let opening = Arc::clone(&engine);
    std::thread::spawn(move || {
        if let Ok(tpm) = Computer.open_tpm() {
            lock_engine(&opening).use_tpm(tpm);
        }
    });
    // Loading the models takes a while, and neither that nor a broken face setup may hold up PIN and
    // password sign-in.
    match face::TessFace::from_config(Path::new(face::CONFIG_PATH)) {
        Ok(Some(f)) => {
            let used = lock_engine(&engine).enable_face(Box::new(f));
            match used {
                Some(face) => {
                    std::thread::spawn(move || {
                        let Ok(mut matcher) = face.lock() else { return };
                        let loaded = matcher.warm_up();
                        match loaded {
                            Ok(()) => eprintln!("tessd: face is ready"),
                            Err(e) => eprintln!("tessd: {e}"),
                        }
                    });
                }
                None => eprintln!("tessd: face is ready, and nobody uses it yet"),
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("tessd: face disabled: {e:#}"),
    }

    let callers = Callers::default();
    let waiting = Callers::default();
    let cameras = Arc::new(Mutex::new(0));
    let controls = Arc::new(control::Controls::default());
    for conn in listener.incoming() {
        let started = conn.and_then(|stream| {
            let uid = getsockopt(&stream, PeerCredentials)?.uid();
            let Some(place) = callers.admit(uid, OPEN) else {
                return Ok(()); // Closing the connection makes the caller go on without tess at once.
            };
            let engine = Arc::clone(&engine);
            let waiting = waiting.clone();
            let cameras = Arc::clone(&cameras);
            let controls = Arc::clone(&controls);
            std::thread::Builder::new().spawn(move || {
                let _place = place;
                if let Err(e) = serve(stream, &engine, &waiting, &cameras, &controls) {
                    eprintln!("tessd: connection error: {e:#}");
                }
            })?;
            Ok(())
        });
        if let Err(e) = started {
            eprintln!("tessd: cannot answer a request: {e}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(())
}

/// How many requests each user has open, so that nobody can use up the threads that sign-ins need.
#[derive(Clone, Default)]
struct Callers(Arc<Mutex<HashMap<u32, usize>>>);

struct Place(Callers, u32);

const OPEN: usize = 16;
/// Of those, how many may wait for the engine. It serves one at a time, so everyone else waits behind them.
const WAITING: usize = 4;
const TOTAL_ORDINARY: usize = 128;
const CAMERA_JOBS: usize = 8;

struct CameraPlace<'a>(&'a Mutex<usize>);

impl<'a> CameraPlace<'a> {
    fn try_get(used: &'a Mutex<usize>) -> Option<Self> {
        let mut n = used.lock().ok()?;
        if *n >= CAMERA_JOBS {
            return None;
        }
        *n += 1;
        Some(Self(used))
    }
}

impl Drop for CameraPlace<'_> {
    fn drop(&mut self) {
        if let Ok(mut n) = self.0.lock() {
            *n -= 1;
        }
    }
}

impl Callers {
    /// The limit is for ordinary users.
    fn admit(&self, uid: u32, limit: usize) -> Option<Place> {
        let limit = if uid == 0 { 128 } else { limit };
        let mut open = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if uid != 0
            && open
                .iter()
                .filter(|(id, _)| **id != 0)
                .map(|(_, n)| n)
                .sum::<usize>()
                >= TOTAL_ORDINARY
        {
            return None;
        }
        let n = open.entry(uid).or_default();
        (*n < limit).then(|| {
            *n += 1;
            Place(self.clone(), uid)
        })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut open = self.0.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = open.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.1);
            }
        }
    }
}

/// Without this, a sign-in right after a restart could find no socket yet.
fn tell_systemd_ready() {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let sent = UnixDatagram::unbound().and_then(|s| s.send_to(b"READY=1", &path));
    if let Err(e) = sent {
        eprintln!("tessd: cannot tell systemd that it is ready: {e}");
    }
}

fn bind(path: &Path) -> anyhow::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).context("remove stale socket"),
    }
    let listener = UnixListener::bind(path).context("bind socket")?;
    // World-connectable on purpose: every request is authorized by the peer's kernel credentials.
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    Ok(listener)
}

fn serve(
    mut stream: UnixStream,
    engine: &Mutex<Engine>,
    waiting: &Callers,
    cameras: &Mutex<usize>,
    controls: &control::Controls,
) -> anyhow::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let peer = getsockopt(&stream, PeerCredentials)?;
    let request = match read_request_until(&stream, Instant::now() + IO_TIMEOUT) {
        Ok(r) => r,
        Err(e) => {
            write_message(
                &mut stream,
                &Response::Error {
                    message: format!("bad request: {e}"),
                },
            )?;
            return Ok(());
        }
    };
    if let Request::FaceControl { user } = request {
        return controls.hold(stream, peer.uid(), user, |name| Computer.uid(name));
    }
    // Capture this generation before waiting for the engine. A replacement cannot revive it.
    let op = op_name(&request);
    let began = Instant::now();
    let gate = match controls.gate(peer.uid(), &request, |name| Computer.uid(name)) {
        Ok(gate) => gate,
        Err(r) => {
            eprintln!(
                "tessd: uid={} pid={} op={op} -> {}",
                peer.uid(),
                peer.pid(),
                outcome(&r)
            );
            write_message(&mut stream, &r)?;
            return Ok(());
        }
    };
    let _camera = if matches!(request, Request::Face { .. } | Request::FaceEnroll { .. }) {
        let Some(slot) = CameraPlace::try_get(cameras) else {
            write_message(
                &mut stream,
                &Response::Denied {
                    reason: tess_proto::DenyReason::FaceUnavailable,
                    message: "camera busy".into(),
                },
            )?;
            return Ok(());
        };
        Some(slot)
    } else {
        None
    };
    let types_next = match &request {
        Request::Status {
            user,
            service: Some(service),
        } if peer.uid() == 0 => Some((user.clone(), service.clone())),
        _ => None,
    };
    let asks_for_camera = matches!(&request, Request::Status { service: None, .. });
    let mut out = stream.try_clone()?;
    let (step, face_policy) = {
        let Some(_place) = waiting.admit(peer.uid(), WAITING) else {
            return Ok(());
        };
        let mut engine = lock_engine(engine);
        // Whoever gave up waiting was told that it failed, so it must not happen after all.
        if matches!(wishes(&stream), Halt::Stop) {
            return Ok(());
        }
        (engine.begin(peer.uid(), request), engine.face_policy())
    };
    let response = match step {
        // Outside the engine lock: a wedged camera must not hold up anyone's sign-in.
        Step::Done(Response::Status(mut status)) if asks_for_camera => {
            let camera = face_policy.as_ref().is_some_and(|p| p.camera_here());
            let models = face_policy.as_ref().is_some_and(|p| p.models_here());
            status.face_available = camera && models;
            status.face_models_missing = camera && !models;
            Response::Status(status)
        }
        Step::Done(r) => r,
        Step::Face(job) => {
            let (uid, cancelled) = (job.uid, Arc::clone(&job.cancelled));
            let user = job.user.clone();
            let stopped = job.stopped();
            let gone = std::cell::Cell::new(false);
            let client = face::Client {
                halt: &|| {
                    if gone.get() || !gate.permits(uid) || stopped() {
                        Halt::Stop
                    } else {
                        wishes(&stream)
                    }
                },
                report: &mut |progress, bytes| {
                    let sent = write_message(&mut out, &Response::Progress(progress))
                        .and_then(|()| Ok(out.write_all(bytes)?));
                    gone.set(gone.get() || sent.is_err());
                },
            };
            let result = job.run(client);
            let mut engine = lock_engine(engine);
            // The caller can go away while the final comparison waits for the engine.
            if gone.get() || matches!(wishes(&stream), Halt::Stop) {
                cancelled.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            engine.finish_face(uid, &user, &cancelled, result, || {
                gate.permits(uid) && !matches!(wishes(&stream), Halt::Stop)
            })
        }
    };
    eprintln!(
        "tessd: uid={} pid={} op={op} -> {} after {} ms",
        peer.uid(),
        peer.pid(),
        outcome(&response),
        began.elapsed().as_millis()
    );
    write_message(&mut stream, &response)?;
    if let (Some((user, service)), Response::Status(status)) = (types_next, &response)
        && status.pin_available
    {
        drop(stream);
        let engine = || lock_engine(engine);
        let ready = engine().expect_pin(&user, &service);
        if ready {
            std::thread::sleep(EXPECTED);
            engine().stop_expecting();
        }
    }
    Ok(())
}

fn lock_engine(engine: &Mutex<Engine>) -> std::sync::MutexGuard<'_, Engine> {
    engine.lock().unwrap_or_else(|_| {
        eprintln!("tessd: restarting after an interrupted state change");
        std::process::exit(1);
    })
}

/// Whether the client of a face request still wants it. Closing the connection, as happens when the
/// user signs in with the PIN meanwhile, switches the camera off.
fn wishes(stream: &UnixStream) -> Halt {
    let mut word = [0u8; 6];
    match recv(
        stream.as_raw_fd(),
        &mut word,
        MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
    ) {
        Err(nix::errno::Errno::EAGAIN) => Halt::Continue,
        Ok(n) if n > 0 && b"finish".starts_with(&word[..n]) => Halt::Finish,
        _ => Halt::Stop,
    }
}

fn op_name(r: &Request) -> &'static str {
    match r {
        Request::Status { .. } => "status",
        Request::Authenticate { .. } => "authenticate",
        Request::PasswordChanged { .. } => "password_changed",
        Request::Face { .. } => "face",
        Request::Prepare { .. } => "prepare",
        Request::Authorize { .. } => "authorize",
        Request::SetPin { .. } => "set_pin",
        Request::TurnOff { .. } => "turn_off",
        Request::FaceEnroll { .. } => "face_enroll",
        Request::FaceRemove { .. } => "face_remove",
        Request::FaceControl { .. } => "face_control",
        Request::FaceSettings { .. } => "face_settings",
        Request::FaceCancel { .. } => "face_cancel",
        Request::FaceResume { .. } => "face_resume",
    }
}

/// Audit line content: outcome only, never secrets.
fn outcome(r: &Response) -> String {
    match r {
        Response::Status(_) => "status".into(),
        Response::Progress(_) => "progress".into(),
        Response::Authenticated { method, .. } => format!("authenticated via {method:?}"),
        Response::Ticket { .. } => "ticket".into(),
        Response::Ok => "ok".into(),
        Response::Denied { reason, .. } => format!("denied ({reason:?})"),
        Response::Error { .. } => "error".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_user_cannot_take_every_place() {
        let callers = Callers::default();
        let mut mine: Vec<_> = std::iter::from_fn(|| callers.admit(1000, WAITING)).collect();
        assert_eq!(mine.len(), WAITING);
        assert!(callers.admit(1001, WAITING).is_some());
        assert!(callers.admit(0, WAITING).is_some());
        mine.pop();
        assert!(callers.admit(1000, WAITING).is_some());
    }

    #[test]
    fn camera_and_ordinary_capacity_leave_room_for_pam() {
        let callers = Callers::default();
        let used = Mutex::new(0);
        let cameras: Vec<_> = std::iter::from_fn(|| CameraPlace::try_get(&used)).collect();
        let ordinary: Vec<_> = (1..=TOTAL_ORDINARY as u32)
            .map(|uid| callers.admit(uid, OPEN).unwrap())
            .collect();
        assert_eq!(cameras.len(), CAMERA_JOBS);
        assert!(callers.admit(1000, OPEN).is_none());
        assert!(callers.admit(0, OPEN).is_some());
        drop((ordinary, cameras));
        assert!(callers.admit(1000, OPEN).is_some());
        assert!(CameraPlace::try_get(&used).is_some());
    }
}
