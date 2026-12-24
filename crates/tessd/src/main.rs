//! tessd: the only process that talks to the TPM. Listens on `/run/tess/tessd.sock` and serves one
//! request per connection, authorizing by `SO_PEERCRED`.

#![deny(unsafe_code)]

mod engine;
mod face;
mod harden;
mod keyring;
mod recovery;
mod seat;
mod shadow;
mod store;

use std::fs;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Context as _;
use nix::sys::socket::{MsgFlags, getsockopt, recv, sockopt::PeerCredentials};
use tess_face::Halt;
use tess_proto::{Request, Response, read_message, write_message};

use crate::engine::{Engine, Step};
use crate::store::Store;

const IO_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_DIR: &str = "/var/lib/tess";

fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some(keyring::HELPER_FLAG) {
        keyring::helper_main();
    }
    harden::apply();
    let socket = PathBuf::from(
        std::env::var("TESS_SOCKET").unwrap_or_else(|_| tess_proto::SOCKET_PATH.into()),
    );
    let state_dir =
        PathBuf::from(std::env::var("TESS_STATE_DIR").unwrap_or_else(|_| STATE_DIR.into()));
    let store = Store::new(&state_dir).context("open state directory")?;
    let engine = Arc::new(Mutex::new(Engine::new(store)));
    let listener = bind(&socket)?;
    eprintln!("tessd: listening on {}", socket.display());
    tell_systemd_ready();
    // Loading the models takes a while, and neither that nor a broken face setup may hold up PIN and
    // password sign-in.
    match face::TessFace::from_config(Path::new(face::CONFIG_PATH)) {
        Ok(Some(f)) => {
            let used = engine
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .enable_face(Box::new(f));
            match used {
                Some(face) => {
                    std::thread::spawn(move || {
                        let loaded = face.lock().unwrap_or_else(|p| p.into_inner()).warm_up();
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

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let engine = Arc::clone(&engine);
                std::thread::spawn(move || {
                    if let Err(e) = serve(stream, &engine) {
                        eprintln!("tessd: connection error: {e:#}");
                    }
                });
            }
            Err(e) => eprintln!("tessd: accept failed: {e}"),
        }
    }
    Ok(())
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

fn serve(mut stream: UnixStream, engine: &Mutex<Engine>) -> anyhow::Result<()> {
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    let peer = getsockopt(&stream, PeerCredentials)?;
    let request: Request = match read_message(&mut stream) {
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
    let op = op_name(&request);
    let asks_for_camera = matches!(&request, Request::Status { service: None, .. });
    let (step, face_policy) = {
        let mut engine = engine.lock().unwrap_or_else(|p| p.into_inner());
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
            let (uid, started, cancelled) = (job.uid, job.started, Arc::clone(&job.cancelled));
            let enrolling = peer.uid() != 0;
            let mut out = stream.try_clone()?;
            let gone = std::cell::Cell::new(false);
            let result = job.run(face::Client {
                halt: &|| {
                    if gone.get()
                        || cancelled.load(Ordering::Relaxed)
                        || (enrolling && !seat::is_active(uid))
                    {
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
            });
            engine
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .finish_face(uid, started, &cancelled, result)
        }
    };
    eprintln!(
        "tessd: uid={} pid={} op={op} -> {}",
        peer.uid(),
        peer.pid(),
        outcome(&response)
    );
    write_message(&mut stream, &response)?;
    Ok(())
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
        Request::Enroll { .. } => "enroll",
        Request::ChangePin { .. } => "change_pin",
        Request::Recover { .. } => "recover",
        Request::StartOver { .. } => "start_over",
        Request::Unenroll { .. } => "unenroll",
        Request::FaceEnroll { .. } => "face_enroll",
        Request::FaceRemove { .. } => "face_remove",
        Request::FaceSettings { .. } => "face_settings",
        Request::FaceCancel { .. } => "face_cancel",
    }
}

/// Audit line content: outcome only, never secrets.
fn outcome(r: &Response) -> String {
    match r {
        Response::Status(_) => "status".into(),
        Response::Progress(_) => "progress".into(),
        Response::Authenticated { method, .. } => format!("authenticated via {method:?}"),
        Response::Enrolled { .. } => "enrolled".into(),
        Response::Ok => "ok".into(),
        Response::Denied { reason, .. } => format!("denied ({reason:?})"),
        Response::Error { message } => format!("error ({message})"),
    }
}
