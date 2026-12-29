//! A GDM face conversation needs two clients: root PAM and the user's lock screen.

use std::collections::HashMap;
use std::net::Shutdown;
use std::os::fd::AsRawFd as _;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, Weak};

use nix::errno::Errno;
use nix::sys::socket::{MsgFlags, recv};
use tess_proto::{DenyReason, Request, Response, write_message};

const MAX_CONTROLS: usize = 32;

#[derive(Default)]
pub struct Controls(Mutex<HashMap<u32, Arc<Control>>>);

struct Control {
    uid: u32,
    user: String,
    stream: UnixStream,
}

impl Control {
    // EOF, unexpected data and errors all withdraw permission. No notification thread or engine
    // lock needs to have run since the other end closed.
    fn live(&self) -> bool {
        recv(
            self.stream.as_raw_fd(),
            &mut [0],
            MsgFlags::MSG_DONTWAIT | MsgFlags::MSG_PEEK,
        ) == Err(Errno::EAGAIN)
    }
}

pub struct Gate(Option<Weak<Control>>);

impl Gate {
    pub fn permits(&self, uid: u32) -> bool {
        self.0
            .as_ref()
            .is_none_or(|c| c.upgrade().is_some_and(|c| c.uid == uid && c.live()))
    }
}

fn denied() -> Response {
    Response::Denied {
        reason: DenyReason::FaceNotSeen,
        message: "the lock screen stopped looking".into(),
    }
}

impl Controls {
    pub fn gate(
        &self,
        peer: u32,
        request: &Request,
        uid_of: impl FnOnce(&str) -> Option<u32>,
    ) -> Result<Gate, Response> {
        if let Request::Face { user, service } = request
            && service == "gdm-tess-face"
        {
            if peer != 0 {
                return Err(Response::Denied {
                    reason: DenyReason::NotPermitted,
                    message: "only the sign-in service may ask".into(),
                });
            }
            let uid = uid_of(user).ok_or_else(denied)?;
            let all = self.0.lock().unwrap();
            let control = all
                .get(&uid)
                .filter(|c| c.user == *user && c.live())
                .ok_or_else(denied)?;
            return Ok(Gate(Some(Arc::downgrade(control))));
        }

        Ok(Gate(None))
    }

    pub fn hold(
        &self,
        stream: UnixStream,
        uid: u32,
        user: String,
        uid_of: impl FnOnce(&str) -> Option<u32>,
    ) -> anyhow::Result<()> {
        let control = Arc::new(Control { uid, user, stream });
        let mut out = &control.stream;
        if uid_of(&control.user) != Some(uid) {
            write_message(&mut out, &denied())?;
            return Ok(());
        }
        control.stream.set_read_timeout(None)?;
        {
            let mut all = self.0.lock().unwrap();
            if (!all.contains_key(&uid) && all.len() >= MAX_CONTROLS) || !control.live() {
                drop(all);
                write_message(&mut out, &denied())?;
                return Ok(());
            }
            if let Some(old) = all.insert(uid, Arc::clone(&control)) {
                // Retire running jobs and wake the old holder, even if its client never closes.
                let _ = old.stream.shutdown(Shutdown::Both);
            }
        }
        let sent = write_message(&mut out, &Response::Ok);
        if sent.is_ok() {
            // Holds one of the bounded caller slots, not a camera slot or the engine lock.
            let _ = recv(control.stream.as_raw_fd(), &mut [0], MsgFlags::MSG_PEEK);
        }
        let mut all = self.0.lock().unwrap();
        if all.get(&uid).is_some_and(|c| Arc::ptr_eq(c, &control)) {
            all.remove(&uid);
        }
        let _ = control.stream.shutdown(Shutdown::Both);
        sent?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::{self, JoinHandle};
    use std::time::Duration;
    use tess_proto::read_message;

    fn register(
        controls: &Arc<Controls>,
        peer: u32,
        owner: u32,
        user: &str,
    ) -> (Response, UnixStream, JoinHandle<()>) {
        let (mut shell, daemon) = UnixStream::pair().unwrap();
        shell
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let (controls, user) = (Arc::clone(controls), user.to_owned());
        let worker = thread::spawn(move || {
            controls.hold(daemon, peer, user, |_| Some(owner)).unwrap();
        });
        let response = read_message(&mut shell).unwrap();
        (response, shell, worker)
    }

    fn gdm(user: &str) -> Request {
        Request::Face {
            user: user.into(),
            service: "gdm-tess-face".into(),
        }
    }

    #[test]
    fn only_the_current_users_live_socket_permits_a_gdm_decision() {
        let controls = Arc::new(Controls::default());
        let face = gdm("ann");
        let gate = || controls.gate(0, &face, |_| Some(1000));
        assert!(gate().is_err());
        let (reply, _, worker) = register(&controls, 0, 1000, "ann");
        assert!(matches!(reply, Response::Denied { .. }));
        worker.join().unwrap();

        let (reply, shell, worker) = register(&controls, 1000, 1000, "ann");
        assert!(matches!(reply, Response::Ok));
        let old_job = gate().unwrap();
        assert!(old_job.permits(1000));
        assert!(!old_job.permits(1001));
        assert!(controls.gate(0, &gdm("other"), |_| Some(1000)).is_err());
        assert!(controls.gate(0, &face, |_| Some(1001)).is_err());
        assert!(controls.gate(1000, &face, |_| Some(1000)).is_err());

        let (reply, next, replacement) = register(&controls, 1000, 1000, "ann");
        assert!(matches!(reply, Response::Ok));
        assert!(!old_job.permits(1000));
        worker.join().unwrap(); // The first shell is still holding its end.
        drop(shell);
        let job = gate().unwrap();
        assert!(job.permits(1000));
        let (abandoned, pending) = UnixStream::pair().unwrap();
        drop(abandoned);
        let _ = controls.hold(pending, 1000, "ann".into(), |_| Some(1000));
        assert!(job.permits(1000));
        drop(next); // No FaceCancel, and no need to wait for the watcher to run.
        assert!(!job.permits(1000));
        assert!(gate().is_err());
        replacement.join().unwrap();
        assert!(controls.0.lock().unwrap().is_empty());
    }

    #[test]
    fn full_control_table_still_allows_replacement_but_no_extra_holder() {
        let controls = Arc::new(Controls::default());
        let holders: Vec<_> = (1..=MAX_CONTROLS as u32)
            .map(|uid| {
                let (reply, shell, worker) = register(&controls, uid, uid, &uid.to_string());
                assert!(matches!(reply, Response::Ok));
                (shell, worker)
            })
            .collect();
        let (reply, _, worker) = register(&controls, 1000, 1000, "ann");
        assert!(matches!(reply, Response::Denied { .. }));
        worker.join().unwrap();
        let (reply, shell, worker) = register(&controls, 1, 1, "1");
        assert!(matches!(reply, Response::Ok));
        drop(shell);
        worker.join().unwrap();
        for (shell, worker) in holders {
            drop(shell);
            worker.join().unwrap();
        }
        assert!(controls.0.lock().unwrap().is_empty());
    }

    #[test]
    fn mock_services_and_enrollment_do_not_need_a_desktop() {
        let controls = Controls::default();
        for request in [
            Request::Face {
                user: "ann".into(),
                service: "tess-e2e".into(),
            },
            Request::FaceEnroll {
                user: "ann".into(),
                proof: tess_proto::Proof::Typed("credential".to_owned().into()),
                samples: 5,
                pictures: false,
            },
        ] {
            assert!(controls.gate(0, &request, |_| None).unwrap().permits(1000));
        }
    }
}
