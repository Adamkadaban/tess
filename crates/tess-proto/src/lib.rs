//! Wire protocol for `/run/tess/tessd.sock`: one newline-terminated JSON request per connection,
//! one newline-terminated JSON response. Secret-bearing fields are `Zeroizing<String>` so they are
//! wiped when dropped. The daemon authorizes every request by the peer's kernel-reported
//! credentials (`SO_PEERCRED`), never by anything inside the message.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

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
    },
    /// `token` is the PIN or login password: an unlocked session alone must not be enough to add
    /// another person's face.
    FaceEnroll {
        user: String,
        token: Secret,
        samples: u32,
    },
    FaceRemove {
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
    FaceUnavailable,
    BadRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Status {
    pub enrolled: bool,
    pub committed: bool,
    pub pcrs: Vec<u8>,
    pub boot_state_ok: bool,
    pub tpm_failures: u32,
    pub tpm_max_failures: u32,
    pub pin_available: bool,
    pub face_enrolled: bool,
    /// Face can be used now by the asking service: enrolled, and the user signed in with PIN or
    /// password recently enough this boot.
    pub face_ready: bool,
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
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    let mut reader = BufReader::new(stream.take(MAX_MESSAGE as u64 + 1));
    reader.read_until(b'\n', &mut buf)?;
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
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write_message(&mut stream, request)?;
    read_message(&mut stream)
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
    fn oversized_and_truncated_messages_are_rejected() {
        let big = vec![b'a'; MAX_MESSAGE + 10];
        assert!(read_message::<Request>(&mut big.as_slice()).is_err());
        assert!(read_message::<Request>(&mut &b"{\"op\":\"status\",\"user\":\"a\"}"[..]).is_err());
    }
}
