//! Wire protocol for `/run/tess/tessd.sock`: one newline-terminated JSON request per connection,
//! one newline-terminated JSON response. Face requests may send any number of [`Response::Progress`]
//! messages first; closing the connection stops them and switches the camera off. Secret-bearing fields are `Zeroizing<String>` so they are
//! wiped when dropped. The daemon authorizes every request by the peer's kernel-reported
//! credentials (`SO_PEERCRED`), never by anything inside the message.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, UnixAddr, socket};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SOCKET_PATH: &str = "/run/tess/tessd.sock";
pub const MAX_MESSAGE: usize = 64 * 1024;

pub type Secret = Zeroizing<String>;

/// Shows that it is really the user who wants to change how they sign in. An unlocked session alone must not
/// be enough to choose a PIN or add another person's face.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proof {
    /// Their PIN or login password.
    Typed(Secret),
    /// What [`Response::Ticket`] held.
    Ticket(Secret),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// `service` is the PAM service asking, which decides whether face is offered to it.
    Status {
        user: String,
        #[serde(default)]
        service: Option<String>,
    },
    /// Root only. `token` is whatever the user typed at the prompt: PIN or login password.
    Authenticate {
        user: String,
        token: Secret,
        /// The PAM service asking.
        #[serde(default)]
        service: Option<String>,
    },
    /// Root only. Called from the PAM password stack after the login password changed.
    PasswordChanged {
        user: String,
        old: Secret,
        new: Secret,
    },
    /// Root only. Biometric re-authentication; releases nothing.
    Face {
        user: String,
        service: String,
    },
    /// The user is about to authenticate with polkit to set up their first PIN.
    Prepare {
        user: String,
    },
    /// Root only. The user just typed their PIN or password for polkit, which `Response::Ticket` proves for a
    /// few minutes.
    Authorize {
        user: String,
    },
    /// Set up a PIN, or replace the one there is. For the first one, only the login password counts.
    SetPin {
        user: String,
        proof: Proof,
        pin: Secret,
        #[serde(default)]
        pcrs: Option<Vec<u8>>,
    },
    /// Forget the PIN and the face.
    TurnOff {
        user: String,
    },
    FaceEnroll {
        user: String,
        proof: Proof,
        samples: u32,
        /// Also send what the camera sees, for a window that guides the user. A line `finish` from the
        /// client ends the enrollment with the views it has.
        #[serde(default)]
        pictures: bool,
    },
    /// How hard face is to fool. Only making it easier needs a proof.
    FaceSettings {
        user: String,
        #[serde(default)]
        always_turn: Option<bool>,
        #[serde(default)]
        color_only: Option<bool>,
        #[serde(default)]
        skip_color: Option<bool>,
        #[serde(default)]
        proof: Option<Proof>,
    },
    FaceRemove {
        user: String,
    },
    /// Hold this connection open for a GDM face check. After `Ok`, closing it withdraws permission
    /// even if `FaceCancel` never arrives. A new connection replaces the old one for this UID.
    FaceControl {
        user: String,
    },
    /// Stop looking for this user's face, because they started typing: the rest of a PIN must not end
    /// up in whatever window is behind the lock screen.
    FaceCancel {
        user: String,
    },
    /// They chose face again after typing.
    FaceResume {
        user: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Pin,
    Password,
    Face,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Response {
    Status(Status),
    /// Not the answer yet.
    Progress(Progress),
    Authenticated {
        method: Method,
    },
    Ticket {
        ticket: Secret,
    },
    Ok,
    Denied {
        reason: DenyReason,
        message: String,
    },
    Error {
        message: String,
    },
}

/// How a face request is getting on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum Progress {
    Looking,
    LookingInColor,
    /// The person was recognized and must turn their head a little.
    TurnHead,
    /// Enrolling: how far the head points to its owner's left and down (1 is far enough).
    Facing {
        left: f32,
        down: f32,
    },
    /// Enrolling: a view in this pose was kept.
    Kept {
        pose: String,
    },
    /// Followed by `width * height * channels` bytes.
    Picture {
        width: usize,
        height: usize,
        channels: usize,
        /// Why this picture was not usable.
        problem: Option<String>,
        /// Eyes, nose and mouth corners.
        points: Option<[(f32, f32); 5]>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    NotEnrolled,
    WrongCredential,
    /// The last attempt is left alone, so that a forgotten PIN cannot lock the TPM for Windows or disk
    /// encryption as well.
    PinThrottled,
    TpmLockout,
    BootStateChanged,
    TpmMismatch,
    NotPermitted,
    /// The ticket is wrong or too old.
    NotAuthorized,
    FaceNotEstablished,
    FaceNoMatch,
    /// Recognized, but the head turn was missing or too small.
    FaceNotTurned,
    /// Nobody was in view.
    FaceNotSeen,
    /// Recognized, but it was too dark for the color check that the user wants.
    FaceTooDark,
    /// The stored face cannot be used any more, for example with another camera.
    FaceOutdated,
    /// The lock screen that is running is older than tessd. It is replaced at the next sign-in.
    LockScreenOutdated,
    FaceUnavailable,
    /// What is stored for the user cannot be read, so it can only be removed.
    StateUnreadable,
    BadRequest,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub enrolled: bool,
    pub pcrs: Vec<u8>,
    /// The TPM works, and it and the boot state are the same as when the PIN was set. Otherwise the PIN
    /// has to be set again.
    pub boot_state_ok: bool,
    /// Why not, and what helps, in words for the user.
    #[serde(default)]
    pub pin_note: Option<String>,
    pub tpm_failures: u32,
    pub tpm_max_failures: u32,
    pub pin_available: bool,
    /// The TPM has no lockout password, so whoever starts another system here can reset its count of wrong PINs.
    #[serde(default)]
    pub tpm_resettable: bool,
    /// Lets the lock screen check the PIN after its last digit. Only told to whoever sits at the computer, and
    /// otherwise 0.
    pub pin_length: usize,
    pub face_enrolled: bool,
    /// Face can be used now by the asking service: enrolled, and the user signed in with PIN or
    /// password recently enough this boot.
    pub face_ready: bool,
    /// Why not, in words for the user.
    #[serde(default)]
    pub face_note: Option<String>,
    /// This computer has what face needs. Looked up only without a `service`, because it opens cameras.
    #[serde(default)]
    pub face_available: bool,
    /// There is a camera for face, but the recognition models still have to be downloaded.
    #[serde(default)]
    pub face_models_missing: bool,
    #[serde(default)]
    pub face_always_turn: bool,
    /// Face never falls back to a head turn when it is too dark for color.
    #[serde(default)]
    pub face_color_only: bool,
    /// Face is not checked in color, which is faster but easier to fool.
    #[serde(default)]
    pub face_skip_color: bool,
    /// The enrolled face can be checked in color, so that the head turn can often be skipped.
    #[serde(default)]
    pub face_in_color: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("protocol: {0}")]
    Protocol(String),
}

/// Read one bounded, newline-terminated JSON message into a zeroizing buffer.
pub fn read_message<T: for<'de> Deserialize<'de>>(stream: &mut impl Read) -> Result<T, Error> {
    next_message(&mut BufReader::new(stream))
}

/// The same for several messages in a row.
pub fn next_message<T: for<'de> Deserialize<'de>>(reader: &mut impl BufRead) -> Result<T, Error> {
    let mut line = Zeroizing::new(Vec::with_capacity(1024));
    read_line(reader, MAX_MESSAGE, &mut line)?;
    serde_json::from_slice(&line).map_err(|e| Error::Protocol(e.to_string()))
}

/// One line of at most `limit` bytes, with its end. Takes nothing that comes after it.
fn read_line(reader: &mut impl BufRead, limit: usize, line: &mut Vec<u8>) -> Result<(), Error> {
    reader
        .by_ref()
        .take(limit as u64 + 1)
        .read_until(b'\n', line)?;
    if line.len() > limit {
        return Err(Error::Protocol("message too large".into()));
    }
    if line.last() != Some(&b'\n') {
        return Err(Error::Protocol("truncated message".into()));
    }
    Ok(())
}

pub fn write_message<T: Serialize>(stream: &mut impl Write, msg: &T) -> Result<(), Error> {
    let mut buf =
        Zeroizing::new(serde_json::to_vec(msg).map_err(|e| Error::Protocol(e.to_string()))?);
    buf.push(b'\n');
    stream.write_all(&buf)?;
    stream.flush()?;
    Ok(())
}

/// One request/response round trip with hard timeouts, so a hung daemon can never hang a caller.
pub fn call(request: &Request, timeout: Duration) -> Result<Response, Error> {
    call_at(SOCKET_PATH, request, timeout)
}

pub fn call_at(path: &str, request: &Request, timeout: Duration) -> Result<Response, Error> {
    call_with(path, request, timeout, &mut |_| {})
}

/// Connecting waits while the daemon has too many callers, for which `UnixStream::connect` has no limit.
fn connect(path: &str, deadline: Instant) -> Result<UnixStream, Error> {
    let address = UnixAddr::new(path).map_err(std::io::Error::from)?;
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::SOCK_CLOEXEC | SockFlag::SOCK_NONBLOCK,
        None,
    )
    .map_err(std::io::Error::from)?;
    loop {
        match nix::sys::socket::connect(fd.as_raw_fd(), &address) {
            Ok(()) => break,
            Err(Errno::EAGAIN | Errno::EINTR) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(Errno::EAGAIN) => return Err(std::io::Error::from(ErrorKind::TimedOut).into()),
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
    }
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// Reads and writes until a deadline, also with someone who sends or takes one byte at a time.
struct Until {
    stream: UnixStream,
    deadline: Instant,
}

/// A whole inbound request shares one wall-clock budget, including partial reads.
pub fn read_request_until(stream: &UnixStream, deadline: Instant) -> Result<Request, Error> {
    read_message(&mut Until {
        stream: stream.try_clone()?,
        deadline,
    })
}

impl Until {
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

/// The kernel splits a longer write, and waits for the whole timeout before each part.
const WRITE_AT_ONCE: usize = 4096;

impl Write for Until {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(&buf[..buf.len().min(WRITE_AT_ONCE)])
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// The same, reporting progress on the way. The timeout is for all of it.
pub fn call_with(
    path: &str,
    request: &Request,
    timeout: Duration,
    on_progress: &mut dyn FnMut(&Progress),
) -> Result<Response, Error> {
    let deadline = Instant::now() + timeout;
    let mut stream = Until {
        stream: connect(path, deadline)?,
        deadline,
    };
    write_message(&mut stream, request)?;
    let mut reader = BufReader::new(stream);
    loop {
        match next_message(&mut reader)? {
            Response::Progress(p) => on_progress(&p),
            answer => return Ok(answer),
        }
        // Many messages can come with one read, and showing them takes time.
        reader.get_ref().left()?;
    }
}

#[cfg(kani)]
mod proofs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips() {
        let req = Request::Authenticate {
            user: "alice".into(),
            token: Zeroizing::new("1234".into()),
            service: None,
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &req).unwrap();
        let back: Request = read_message(&mut buf.as_slice()).unwrap();
        assert!(
            matches!(back, Request::Authenticate { user, token, .. } if user == "alice" && *token == "1234")
        );
    }

    /// A daemon that serves its first caller with `behave`, while `ask` calls it. Returns how long that took.
    fn with_daemon(
        name: &str,
        behave: impl FnOnce(UnixStream) + Send + 'static,
        ask: impl FnOnce(&str) -> Result<Response, Error>,
    ) -> (Result<Response, Error>, Duration) {
        let path = std::env::temp_dir().join(format!("tess-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            if let Ok((caller, _)) = listener.accept() {
                behave(caller);
            }
        });
        let started = Instant::now();
        let answer = ask(path.to_str().unwrap());
        let took = started.elapsed();
        std::fs::remove_file(path).unwrap();
        (answer, took)
    }

    const TIMEOUT: Duration = Duration::from_millis(300);
    /// For the computer to be slow.
    const LATE: Duration = Duration::from_secs(2);

    fn small() -> Request {
        Request::FaceCancel { user: "a".into() }
    }

    #[test]
    fn a_daemon_that_accepts_nobody_cannot_hang_a_caller() {
        let path = std::env::temp_dir().join(format!("tess-full-{}", std::process::id()));
        // Not `UnixListener`, whose queue is longer than the number of files a test may have open.
        let kind = SockType::Stream;
        let listener = socket(AddressFamily::Unix, kind, SockFlag::empty(), None).unwrap();
        nix::sys::socket::bind(listener.as_raw_fd(), &UnixAddr::new(&path).unwrap()).unwrap();
        nix::sys::socket::listen(&listener, nix::sys::socket::Backlog::new(2).unwrap()).unwrap();
        let name = path.to_str().unwrap();
        // Until the queue is full; nobody ever accepts.
        let mut waiting = Vec::new();
        let full = loop {
            match connect(name, Instant::now()) {
                Ok(c) => waiting.push(c),
                Err(e) => break e,
            }
        };
        assert!(matches!(full, Error::Io(e) if e.kind() == ErrorKind::TimedOut));
        let started = Instant::now();
        assert!(call_at(name, &small(), TIMEOUT).is_err());
        assert!((TIMEOUT..LATE).contains(&started.elapsed()));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_silent_or_dripping_daemon_cannot_hang_a_caller() {
        let silent = |caller: UnixStream| {
            std::thread::sleep(4 * LATE);
            drop(caller);
        };
        let drips = |mut caller: UnixStream| {
            while caller.write_all(b" ").is_ok() {
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let ask = |name: &str| call_at(name, &small(), TIMEOUT);
        for (answer, took) in [
            with_daemon("silent", silent, ask),
            with_daemon("drip", drips, ask),
        ] {
            assert!(answer.is_err());
            assert!((TIMEOUT..LATE).contains(&took), "{took:?}");
        }
    }

    #[test]
    fn a_daemon_that_closes_early_is_an_error_at_once() {
        let whole = b"{\"result\":\"authenticated\",\"method\":\"pin\"}\n";
        for sent in [0, 1, whole.len() - 1] {
            let (answer, took) = with_daemon(
                "early",
                move |mut caller| caller.write_all(&whole[..sent]).unwrap(),
                |name| call_at(name, &small(), 10 * LATE),
            );
            assert!(answer.is_err(), "{sent} bytes");
            assert!(took < LATE, "{took:?}");
        }
    }

    /// The daemon takes the request so slowly that every single write still gets through in time.
    #[test]
    fn a_daemon_that_reads_slowly_cannot_hang_a_caller() {
        let long = Request::Authenticate {
            user: "a".into(),
            token: Zeroizing::new("1".repeat(4 << 20)),
            service: None,
        };
        let (answer, took) = with_daemon(
            "slow",
            |mut caller| {
                let mut some = vec![0; 64 * 1024];
                while caller.read(&mut some).is_ok_and(|n| n > 0) {
                    std::thread::sleep(Duration::from_millis(100));
                }
            },
            |name| call_at(name, &long, TIMEOUT),
        );
        assert!(answer.is_err());
        assert!(took < LATE, "{took:?}");
    }

    /// Showing progress takes time too, and many messages fit into one read.
    #[test]
    fn endless_progress_cannot_hang_a_caller() {
        let mut shown = 0;
        let (answer, took) = with_daemon(
            "progress",
            |mut caller| {
                while write_message(&mut caller, &Response::Progress(Progress::Looking)).is_ok() {}
            },
            |name| {
                call_with(name, &small(), TIMEOUT, &mut |_| {
                    shown += 1;
                    std::thread::sleep(Duration::from_millis(50));
                })
            },
        );
        assert!(answer.is_err());
        assert!(shown > 1);
        assert!((TIMEOUT..LATE).contains(&took), "{took:?}");
    }

    #[test]
    fn a_question_reaches_the_daemon_and_its_answer_comes_back() {
        let long = "x".repeat(3 * WRITE_AT_ONCE);
        let request = Request::FaceCancel { user: long.clone() };
        let mut shown = Vec::new();
        let (answer, _) = with_daemon(
            "answers",
            move |mut caller| {
                let asked: Request = read_message(&mut caller).unwrap();
                assert!(matches!(asked, Request::FaceCancel { user } if user == long));
                let first = Response::Progress(Progress::TurnHead);
                write_message(&mut caller, &first).unwrap();
                write_message(&mut caller, &Response::Ok).unwrap();
            },
            |name| call_with(name, &request, 10 * LATE, &mut |p| shown.push(p.clone())),
        );
        assert!(matches!(answer, Ok(Response::Ok)));
        assert_eq!(shown, [Progress::TurnHead]);
    }

    #[test]
    fn progress_messages_come_before_the_answer() {
        let mut buf = Vec::new();
        write_message(&mut buf, &Response::Progress(Progress::TurnHead)).unwrap();
        write_message(&mut buf, &Response::Ok).unwrap();
        let mut reader = buf.as_slice();
        let first: Response = next_message(&mut reader).unwrap();
        assert!(matches!(first, Response::Progress(Progress::TurnHead)));
        assert!(matches!(next_message(&mut reader).unwrap(), Response::Ok));
    }

    #[test]
    fn oversized_and_truncated_messages_are_rejected() {
        let big = vec![b'a'; MAX_MESSAGE + 10];
        assert!(read_message::<Request>(&mut big.as_slice()).is_err());
        assert!(read_message::<Request>(&mut &b"{\"op\":\"status\",\"user\":\"a\"}"[..]).is_err());

        let of_length = |n| {
            let mut m = b"{\"op\":\"face_cancel\",\"user\":\"a\"}".to_vec();
            m.resize(n - 1, b' ');
            m.push(b'\n');
            read_message::<Request>(&mut m.as_slice())
        };
        assert!(of_length(MAX_MESSAGE).is_ok());
        assert!(of_length(MAX_MESSAGE + 1).is_err());
    }
}
