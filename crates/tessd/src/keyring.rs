//! Hands the keyring secret to the user's genuine `gnome-keyring-daemon` over its control socket,
//! so it never passes through PAM, `tessctl`, or any other process.
//!
//! The daemon only accepts control connections from its own uid, so the operation runs in a
//! short-lived helper: this same `tessd` binary re-executed with the user's uid and an empty
//! environment. The helper makes itself non-dumpable before reading anything secret, checks that
//! the socket belongs to the user, and checks that the process which accepted the connection really is
//! the installed `gnome-keyring-daemon` executable, and that no other process it can see holds that
//! connection, before sending the secret.
//!
//! This stops accidents and simple impostors. It cannot stop malware that already runs as the user and
//! waits for a sign-in: that can start the real daemon with a connection it shares, or load its own code
//! into it. See docs/threat-model.md.
//!
//! Wire format (gnome-keyring `daemon/control`, used by `pam_gnome_keyring`): one credentials
//! byte, then a big-endian `u32` total length, a `u32` op, and each argument as `u32` length plus
//! bytes. The reply is `u32` length (8) and `u32` result.

use std::io::{Read, Write};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nix::sys::socket::sockopt::{PeerCredentials, ReceiveTimeout};
use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, getsockopt, recv,
    sendto, setsockopt, socket,
};
use nix::sys::time::{TimeVal, TimeValLike as _};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const HELPER_FLAG: &str = "--keyring-helper";
pub const DAEMON_EXE: &str = "/usr/bin/gnome-keyring-daemon";
const HELPER_TIMEOUT: Duration = Duration::from_secs(10);
/// systemd may only just be starting the daemon for this connection.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(4);

const OP_UNLOCK: u32 = 1;
const OP_CHANGE: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Denied,
    NoDaemon,
    /// systemd listens for the daemon, but nothing has accepted the connection yet.
    NotReady,
    /// Something other than the installed daemon answers.
    Impostor(String),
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
        Some(4) => Outcome::NotReady,
        Some(10) => Outcome::Impostor(err.trim().into()),
        other => Outcome::Failed(format!("helper exit {other:?}: {}", err.trim())),
    }
}

/// Entry point for the re-executed helper. Exit code: 0 ok, 1 denied, 2 failed, 3 no daemon, 4 not
/// accepted yet, 10 the daemon could not be verified.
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
    // The daemon accepts the connection and waits for this byte; nothing secret is sent before it is
    // known who did.
    sock.write_all(&[0u8]).map_err(|e| (2, e.to_string()))?;
    let give_up = Instant::now() + ACCEPT_TIMEOUT;
    loop {
        let end = peer_inode(&sock)
            .map_err(|e| (10, format!("cannot identify the control socket peer: {e}")))?;
        // 0 until someone has accepted the connection.
        match (end != 0).then(|| holder(end, req.daemon_dev, req.daemon_ino)) {
            Some(Holder::Daemon) => break,
            Some(Holder::Shared) => {
                return Err((10, "another process shares the keyring connection".into()));
            }
            Some(Holder::Unknown) if Instant::now() >= give_up => {
                return Err((
                    10,
                    "control socket peer is not the installed gnome-keyring-daemon".into(),
                ));
            }
            None if Instant::now() >= give_up => return Ok(4),
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    let packet = encode(req.op, &req.args);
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

/// The inode of the other end of a connected Unix socket, from the kernel's socket diagnostics, or 0
/// while nobody has accepted the connection.
///
/// `SO_PEERCRED` is not enough: it names whoever started listening, which in a GNOME session is the
/// user's systemd, not the daemon that systemd handed the socket to.
fn peer_inode(sock: &UnixStream) -> std::io::Result<u32> {
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLM_F_REQUEST: u16 = 1;
    const UDIAG_SHOW_PEER: u32 = 4;
    const UNIX_DIAG_PEER: u16 = 2;
    let bad = |m: &str| std::io::Error::other(m.to_string());

    let own = std::fs::metadata(format!("/proc/self/fd/{}", sock.as_raw_fd()))?.ino();
    let mut ask = Vec::with_capacity(40);
    ask.extend(40u32.to_ne_bytes()); // nlmsghdr: length, type, flags, sequence, port
    ask.extend(SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    ask.extend(NLM_F_REQUEST.to_ne_bytes());
    ask.extend([0; 8]);
    ask.extend([AddressFamily::Unix as u8, 0, 0, 0]); // unix_diag_req: family, protocol, padding
    ask.extend(u32::MAX.to_ne_bytes()); // any state
    ask.extend((own as u32).to_ne_bytes());
    ask.extend(UDIAG_SHOW_PEER.to_ne_bytes());
    ask.extend([0xff; 8]); // no cookie

    let diag = socket(
        AddressFamily::Netlink,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkSockDiag,
    )?;
    setsockopt(&diag, ReceiveTimeout, &TimeVal::seconds(2))?;
    sendto(
        diag.as_raw_fd(),
        &ask,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    let mut reply = [0u8; 1024];
    let n = recv(diag.as_raw_fd(), &mut reply, MsgFlags::empty())?;
    let reply = &reply[..n];
    let u16_at = |i: usize| {
        reply
            .get(i..i + 2)
            .map(|b| u16::from_ne_bytes([b[0], b[1]]))
    };
    let u32_at = |i: usize| {
        reply
            .get(i..i + 4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    };
    // nlmsghdr (16), then unix_diag_msg (16) with the socket's inode at 4, then attributes.
    if u16_at(4) != Some(SOCK_DIAG_BY_FAMILY) || u32_at(20) != Some(own as u32) {
        return Err(bad("the kernel gave no answer about this connection"));
    }
    let mut at = 32;
    while let (Some(len), Some(kind)) = (u16_at(at), u16_at(at + 2)) {
        if kind == UNIX_DIAG_PEER {
            return u32_at(at + 4).ok_or_else(|| bad("short answer from the kernel"));
        }
        at += usize::from(len).max(4).next_multiple_of(4);
    }
    Err(bad("the connection has no other end"))
}

#[derive(Debug, PartialEq, Eq)]
enum Holder {
    /// Only running copies of the installed daemon, recognized by their executable.
    Daemon,
    /// The daemon, and something else.
    Shared,
    Unknown,
}

/// Which of the processes this one may look into hold a socket.
fn holder(inode: u32, dev: u64, ino: u64) -> Holder {
    let link = format!("socket:[{inode}]");
    let (mut daemon, mut other) = (false, false);
    for p in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        if p.file_name().to_string_lossy().parse::<u32>().is_err() {
            continue;
        }
        let holds = std::fs::read_dir(p.path().join("fd")).is_ok_and(|fds| {
            fds.flatten().any(|fd| {
                std::fs::read_link(fd.path()).is_ok_and(|l| l.as_os_str() == link.as_str())
            })
        });
        if holds {
            let real = std::fs::metadata(p.path().join("exe"))
                .is_ok_and(|e| e.dev() == dev && e.ino() == ino);
            daemon |= real;
            other |= !real;
        }
    }
    match (daemon, other) {
        (true, false) => Holder::Daemon,
        (true, true) => Holder::Shared,
        (false, _) => Holder::Unknown,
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
    fn the_other_end_is_found_even_if_someone_else_started_listening() {
        let (a, b) = UnixStream::pair().unwrap();
        let end = peer_inode(&a).unwrap();
        let b_inode = std::fs::metadata(format!("/proc/self/fd/{}", b.as_raw_fd()))
            .unwrap()
            .ino();
        assert_eq!(u64::from(end), b_inode);
        let me = std::fs::metadata("/proc/self/exe").unwrap();
        assert_eq!(holder(end, me.dev(), me.ino()), Holder::Daemon);
        let path = std::env::temp_dir().join(format!("tess-accept-{}", std::process::id()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let waiting = UnixStream::connect(&path).unwrap();
        assert_eq!(peer_inode(&waiting).unwrap(), 0);
        let _accepted = listener.accept().unwrap();
        assert_ne!(peer_inode(&waiting).unwrap(), 0);
        std::fs::remove_file(path).unwrap();
        let other = std::fs::metadata("/bin/sh").unwrap();
        assert_eq!(holder(end, other.dev(), other.ino()), Holder::Unknown);
        // The real daemon given a connection that its starter keeps a copy of.
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .stdin(std::os::fd::OwnedFd::from(b.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let sleep = std::fs::metadata(format!("/proc/{}/exe", child.id())).unwrap();
        assert_eq!(holder(end, sleep.dev(), sleep.ino()), Holder::Shared);
        child.kill().unwrap();
        child.wait().unwrap();
    }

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
