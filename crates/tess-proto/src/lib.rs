//! Wire protocol for `/run/tess/tessd.sock`: one newline-terminated JSON request per connection,
//! one newline-terminated JSON response. Face requests may send any number of [`Response::Progress`]
//! messages first; closing the connection stops them and switches the camera off. Secret-bearing fields are `Zeroizing<String>` so they are
//! wiped when dropped. The daemon authorizes every request by the peer's kernel-reported
//! credentials (`SO_PEERCRED`), never by anything inside the message.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const SOCKET_PATH: &str = "/run/tess/tessd.sock";
pub const MAX_MESSAGE: usize = 64 * 1024;

pub type Secret = Zeroizing<String>;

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
    /// `keyring_password` defaults to `password`. With `no_keyring`, enrollment proceeds even if
    /// the user's keyring daemon is not running (the keyring is then created at first sign-in).
    Enroll {
        user: String,
        password: Secret,
        pin: Secret,
        pcrs: Option<Vec<u8>>,
        #[serde(default)]
        keyring_password: Option<Secret>,
        #[serde(default)]
        no_keyring: bool,
    },
    ChangePin {
        user: String,
        old_pin: Secret,
        new_pin: Secret,
    },
    Recover {
        user: String,
        recovery_code: Secret,
        password: Secret,
        new_pin: Secret,
    },
    Unenroll {
        user: String,
        password: Secret,
        #[serde(default)]
        no_keyring: bool,
        /// Release the keyring secret with the PIN, for when the password was changed outside tess.
        #[serde(default)]
        pin: Option<Secret>,
    },
    /// Forget everything when neither PIN nor password can release the keyring secret and the recovery
    /// code is lost. The login keyring stays encrypted for good.
    StartOver {
        user: String,
        password: Secret,
        /// Also do it if the right PIN would still open the keyring, or the TPM cannot be asked.
        #[serde(default)]
        give_up_passwords: bool,
    },
    /// `token` is the PIN or login password: an unlocked session alone must not be enough to add
    /// another person's face.
    FaceEnroll {
        user: String,
        token: Secret,
        samples: u32,
        /// Also send what the camera sees, for a window that guides the user. A line `finish` from the
        /// client ends the enrollment with the views it has.
        #[serde(default)]
        pictures: bool,
    },
    /// Whether face always asks for a head turn. Switching that off needs the PIN or password.
    FaceSettings {
        user: String,
        always_turn: bool,
        #[serde(default)]
        token: Option<Secret>,
    },
    FaceRemove {
        user: String,
    },
    /// Stop looking for this user's face, because they started typing: the rest of a PIN must not end
    /// up in whatever window is behind the lock screen.
    FaceCancel {
        user: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    /// The keyring secret never travels over this socket: tessd hands it to the user's
    /// gnome-keyring-daemon directly.
    Authenticated {
        method: Method,
    },
    Enrolled {
        recovery_code: Secret,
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
#[serde(rename_all = "snake_case")]
pub enum DenyReason {
    NotEnrolled,
    WrongCredential,
    /// The PIN path is held back to keep one TPM attempt in reserve for the password path.
    PinThrottled,
    TpmLockout,
    BootStateChanged,
    TpmMismatch,
    NotPermitted,
    FaceNotEstablished,
    FaceNoMatch,
    /// Recognized, but the head turn was missing or too small.
    FaceNotTurned,
    /// Nobody was in view.
    FaceNotSeen,
    /// The stored face cannot be used any more, for example with another camera.
    FaceOutdated,
    FaceUnavailable,
    BadRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub enrolled: bool,
    pub committed: bool,
    pub pcrs: Vec<u8>,
    /// Same boot state and same TPM as at enrollment.
    pub boot_state_ok: bool,
    pub tpm_failures: u32,
    pub tpm_max_failures: u32,
    pub pin_available: bool,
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
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    reader
        .by_ref()
        .take(MAX_MESSAGE as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if buf.len() > MAX_MESSAGE {
        return Err(Error::Protocol("message too large".into()));
    }
    if buf.last() != Some(&b'\n') {
        return Err(Error::Protocol("truncated message".into()));
    }
    serde_json::from_slice(&buf).map_err(|e| Error::Protocol(e.to_string()))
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

/// The same, reporting progress on the way. The timeout is for all of it.
pub fn call_with(
    path: &str,
    request: &Request,
    timeout: Duration,
    on_progress: &mut dyn FnMut(&Progress),
) -> Result<Response, Error> {
    let deadline = Instant::now() + timeout;
    let mut stream = UnixStream::connect(path)?;
    stream.set_write_timeout(Some(timeout))?;
    write_message(&mut stream, request)?;
    let mut reader = BufReader::new(stream);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        }
        reader.get_ref().set_read_timeout(Some(left))?;
        match next_message(&mut reader)? {
            Response::Progress(p) => on_progress(&p),
            answer => return Ok(answer),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trips() {
        let req = Request::Authenticate {
            user: "alice".into(),
            token: Zeroizing::new("1234".into()),
        };
        let mut buf = Vec::new();
        write_message(&mut buf, &req).unwrap();
        let back: Request = read_message(&mut buf.as_slice()).unwrap();
        assert!(
            matches!(back, Request::Authenticate { user, token } if user == "alice" && *token == "1234")
        );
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
    }
}
