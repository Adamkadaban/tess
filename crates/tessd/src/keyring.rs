//! Hands the keyring secret to the user's genuine `gnome-keyring-daemon` over its control socket,
//! so it never passes through PAM, `tessctl`, or any other process.
//!
//! The daemon only accepts control connections from its own uid, so the operation runs in a
//! short-lived helper: this same `tessd` binary re-executed with the user's uid and an empty
//! environment. The helper makes itself non-dumpable before reading anything secret, checks that
//! the socket belongs to the user, and checks that the peer process really is the installed
//! `gnome-keyring-daemon` executable before sending the secret.
//!
//! Wire format (gnome-keyring `daemon/control`, used by `pam_gnome_keyring`): one credentials
//! byte, then a big-endian `u32` total length, a `u32` op, and each argument as `u32` length plus
//! bytes. The reply is `u32` length (8) and `u32` result.

use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const HELPER_FLAG: &str = "--keyring-helper";
pub const DAEMON_EXE: &str = "/usr/bin/gnome-keyring-daemon";
const HELPER_TIMEOUT: Duration = Duration::from_secs(10);

const OP_UNLOCK: u32 = 1;
const OP_CHANGE: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Denied,
    NoDaemon,
    Failed(String),
}

#[derive(Serialize, Deserialize)]
struct HelperRequest {
    op: u32,
    socket: String,
    daemon_dev: u64,
    daemon_ino: u64,
    args: Vec<Zeroizing<String>>,
}

pub fn control_socket(uid: u32) -> String {
    format!("/run/user/{uid}/keyring/control")
}

pub fn unlock(uid: u32, gid: u32, secret: &str) -> Outcome {
    run(
        uid,
        gid,
        OP_UNLOCK,
        vec![Zeroizing::new(secret.to_string())],
    )
}

pub fn change(uid: u32, gid: u32, old: &str, new: &str) -> Outcome {
    run(
        uid,
        gid,
        OP_CHANGE,
        vec![
            Zeroizing::new(old.to_string()),
            Zeroizing::new(new.to_string()),
        ],
    )
}

fn run(uid: u32, gid: u32, op: u32, args: Vec<Zeroizing<String>>) -> Outcome {
    let daemon = match std::fs::metadata(DAEMON_EXE) {
        Ok(m) => m,
        Err(e) => return Outcome::Failed(format!("{DAEMON_EXE}: {e}")),
    };
    let request = HelperRequest {
        op,
        socket: control_socket(uid),
        daemon_dev: daemon.dev(),
        daemon_ino: daemon.ino(),
        args,
    };
    let payload = match serde_json::to_vec(&request) {
        Ok(p) => Zeroizing::new(p),
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let child = Command::new(exe)
        .arg(HELPER_FLAG)
        .env_clear()
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return Outcome::Failed(format!("spawn keyring helper: {e}")),
    };
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(&payload) {
            let _ = child.kill();
            let _ = child.wait();
            return Outcome::Failed(format!("send to keyring helper: {e}"));
        }
    }
    let deadline = Instant::now() + HELPER_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Outcome::Failed("keyring helper timed out".into());
            }
            Err(e) => return Outcome::Failed(e.to_string()),
        }
    };
    let mut err = String::new();
    if let Some(mut s) = child.stderr.take() {
        let _ = s.read_to_string(&mut err);
    }
    match status.code() {
        Some(0) => Outcome::Ok,
        Some(1) => Outcome::Denied,
        Some(3) => Outcome::NoDaemon,
        other => Outcome::Failed(format!("helper exit {other:?}: {}", err.trim())),
    }
}

/// Entry point for the re-executed helper. Exit code: 0 ok, 1 denied, 2 failed, 3 no daemon,
/// 10 the daemon could not be verified.
pub fn helper_main() -> ! {
    // Before anything secret is read: same-uid processes cannot ptrace or read a non-dumpable
    // process, and no core dump can contain the secret.
    let _ = nix::sys::prctl::set_dumpable(false);
    let _ = nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_CORE, 0, 0);
    let code = match helper() {
        Ok(code) => code,
        Err((code, msg)) => {
            eprintln!("{msg}");
            code
        }
    };
    std::process::exit(code)
}

fn helper() -> Result<i32, (i32, String)> {
    let mut input = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(64 * 1024)
        .read_to_end(&mut input)
        .map_err(|e| (2, e.to_string()))?;
    let req: HelperRequest = serde_json::from_slice(&input).map_err(|e| (2, e.to_string()))?;
    let me = nix::unistd::getuid().as_raw();

    let meta = match std::fs::symlink_metadata(&req.socket) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(3),
        Err(e) => return Err((2, format!("{}: {e}", req.socket))),
    };
    if !meta.file_type().is_socket() || meta.uid() != me {
        return Err((
            10,
            "control socket is not a socket owned by the user".into(),
        ));
    }
    let mut sock = match UnixStream::connect(&req.socket) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => return Ok(3),
        Err(e) => return Err((2, format!("connect: {e}"))),
    };
    sock.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| (2, e.to_string()))?;
    sock.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| (2, e.to_string()))?;

    let peer = getsockopt(&sock, PeerCredentials).map_err(|e| (2, e.to_string()))?;
    if peer.uid() != me {
        return Err((10, "control socket peer runs as another user".into()));
    }
    let exe = std::fs::metadata(format!("/proc/{}/exe", peer.pid()))
        .map_err(|e| (10, format!("cannot identify the control socket peer: {e}")))?;
    if exe.dev() != req.daemon_dev || exe.ino() != req.daemon_ino {
        return Err((
            10,
            "control socket peer is not the installed gnome-keyring-daemon".into(),
        ));
    }

    let packet = encode(req.op, &req.args);
    sock.write_all(&[0u8]).map_err(|e| (2, e.to_string()))?;
    sock.write_all(&packet).map_err(|e| (2, e.to_string()))?;
    let mut reply = [0u8; 8];
    sock.read_exact(&mut reply)
        .map_err(|e| (2, format!("read reply: {e}")))?;
    if u32::from_be_bytes(reply[0..4].try_into().expect("4 bytes")) != 8 {
        return Err((2, "unexpected reply length".into()));
    }
    match u32::from_be_bytes(reply[4..8].try_into().expect("4 bytes")) {
        0 => Ok(0),
        1 => Ok(1),
        3 => Ok(3),
        _ => Ok(2),
    }
}

fn encode(op: u32, args: &[Zeroizing<String>]) -> Zeroizing<Vec<u8>> {
    let len = 8 + args.iter().map(|a| 4 + a.len()).sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.extend_from_slice(&(len as u32).to_be_bytes());
    out.extend_from_slice(&op.to_be_bytes());
    for a in args {
        out.extend_from_slice(&(a.len() as u32).to_be_bytes());
        out.extend_from_slice(a.as_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_matches_gnome_keyring_control_format() {
        let p = encode(
            OP_CHANGE,
            &[Zeroizing::new("old".into()), Zeroizing::new("new1".into())],
        );
        let expect: Vec<u8> = [
            &23u32.to_be_bytes()[..],
            &2u32.to_be_bytes(),
            &3u32.to_be_bytes(),
            b"old",
            &4u32.to_be_bytes(),
            b"new1",
        ]
        .concat();
        assert_eq!(p.as_slice(), expect.as_slice());
    }
}
