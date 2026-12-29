//! `pam_tess.so`. In the `auth` stack it asks tessd to check what the user typed, a PIN or the login
//! password. In the `password` stack it tells tessd that the login password changed.
//!
//! It never blocks login: every daemon call has a hard timeout, and any failure returns
//! `PAM_IGNORE` (or `PAM_AUTH_ERR` for a definitively wrong credential) so `pam_unix` still runs.

#![deny(unsafe_code)]
#![cfg_attr(kani, recursion_limit = "256")]

mod decide;
mod ffi;
#[cfg(kani)]
mod proofs;

use std::ffi::{c_char, c_int};
use std::panic::catch_unwind;
use std::time::Duration;

use ffi::{PAM_AUTHINFO_UNAVAIL, PAM_IGNORE, PAM_SILENT, PAM_UPDATE_AUTHTOK, Pam, PamHandle};
use tess_proto::{Progress, Request, Status, call_at, call_with};

#[derive(Debug, Clone)]
pub struct Options {
    pub face: bool,
    /// Only face, for a service that runs next to the one asking for the PIN.
    pub face_only: bool,
    pub socket: String,
    pub status_timeout: Duration,
    pub auth_timeout: Duration,
    pub face_timeout: Duration,
}

impl Options {
    pub fn parse(args: &[String]) -> Self {
        let mut o = Self {
            face: false,
            face_only: false,
            socket: tess_proto::SOCKET_PATH.to_string(),
            status_timeout: Duration::from_secs(3),
            auth_timeout: Duration::from_secs(10),
            face_timeout: Duration::from_secs(20),
        };
        for a in args {
            match a.split_once('=') {
                None if a == "face" => o.face = true,
                None if a == "face_only" => o.face_only = true,
                Some(("socket", v)) => o.socket = v.to_string(),
                Some(("timeout", v)) => {
                    if let Ok(s) = v.parse::<u64>() {
                        o.auth_timeout = Duration::from_secs(s.clamp(1, 30));
                    }
                }
                Some(("face_timeout", v)) => {
                    if let Ok(s) = v.parse::<u64>() {
                        o.face_timeout = Duration::from_secs(s.clamp(1, 30));
                    }
                }
                _ => {}
            }
        }
        o
    }
}

/// Try face. Returns the PAM result for a service that offers nothing else.
fn face(
    pam: &Pam,
    opts: &Options,
    user: &str,
    service: &str,
    status: &Status,
    silent: bool,
) -> c_int {
    let tell = |text: &str| {
        if !silent {
            pam.info(text);
        }
    };
    if !status.face_ready {
        if opts.face_only && status.face_enrolled {
            tell(
                status
                    .face_note
                    .as_deref()
                    .unwrap_or("face is not available"),
            );
        }
        return PAM_AUTHINFO_UNAVAIL;
    }
    let request = Request::Face {
        user: user.into(),
        service: service.into(),
    };
    let answer = call_with(
        &opts.socket,
        &request,
        opts.face_timeout,
        &mut |p| match p {
            Progress::Looking => tell("Looking for you"),
            Progress::TurnHead => tell("Recognized. Turn your head to one side and hold"),
            _ => {}
        },
    );
    let (text, result) = decide::face(&answer);
    if let Some(text) = text {
        tell(text);
    }
    result
}

fn authenticate(pam: &Pam, opts: &Options, silent: bool) -> c_int {
    let skip = decide::no_help(opts.face_only);
    let Some(user) = pam.user() else {
        return skip;
    };
    // A TPM PIN proves presence at this machine; it is not offered to remote logins. Those through a
    // tunnel come from this computer.
    let (Some(service), Ok(host)) = (pam.service(), pam.rhost()) else {
        return skip;
    };
    if service == "sshd" || host.is_some_and(|h| h != "localhost" && h != "::1" && h != "127.0.0.1")
    {
        return skip;
    }
    let answer = call_at(
        &opts.socket,
        &Request::Status {
            user: user.clone(),
            service: Some(service.clone()),
        },
        opts.status_timeout,
    );
    let Some(status) = decide::enrolled(answer) else {
        return skip;
    };

    if opts.face || opts.face_only {
        let result = face(pam, opts, &user, &service, &status, silent);
        if let Some(result) = decide::after_face(opts.face_only, result) {
            return result;
        }
    }

    if !status.boot_state_ok && !silent {
        pam.info(
            status.pin_note.as_deref().unwrap_or(
                "Your PIN stopped working. Use your password, then set a new PIN in Tess.",
            ),
        );
    }
    let prompt = if status.pin_available && status.boot_state_ok {
        "PIN or password: "
    } else {
        "Password: "
    };
    let token = match pam.cached_candidate() {
        Ok(Some(token)) if !token.is_empty() => {
            // It was supplied by a previous module. Don't use it as a Tess credential unless we can detach it.
            if !pam.clear_authtok() {
                return PAM_IGNORE;
            }
            token
        }
        Ok(_) => match pam.prompt_secret(prompt) {
            Some(token) => token,
            None => return PAM_IGNORE,
        },
        Err(()) => return PAM_IGNORE,
    };
    let request = Request::Authenticate {
        user,
        token,
        service: Some(service),
    };
    let answer = call_at(&opts.socket, &request, opts.auth_timeout);
    let typed = decide::typed(&answer);
    if typed.forget {
        return typed.result;
    }
    let Request::Authenticate { token, .. } = &request else {
        unreachable!()
    };
    // pam_unix judges what tessd refused. Without it, pam_unix would ask again, and the next PIN would go there.
    // If tessd gave no verdict, digits may be the PIN and stay here. Anything else is still good for pam_unix.
    if matches!(typed.result, ffi::PAM_SUCCESS | ffi::PAM_AUTH_ERR)
        || !(4..=16).contains(&token.len())
        || !token.bytes().all(|b| b.is_ascii_digit())
    {
        let stored = pam.remember_password(token);
        if !stored && typed.result == ffi::PAM_SUCCESS {
            return PAM_IGNORE;
        }
    }
    if let Some(message) = typed.unavailable.filter(|_| !silent) {
        pam.error(&format!("TPM unlock unavailable: {message}"));
    }
    typed.result
}

fn chauthtok(pam: &Pam, opts: &Options, flags: c_int) -> c_int {
    if flags & PAM_UPDATE_AUTHTOK == 0 {
        return PAM_IGNORE;
    }
    let (Some(user), Some(old), Some(new)) =
        (pam.user(), pam.old_authtok_item(), pam.authtok_item())
    else {
        return PAM_IGNORE;
    };
    // If this fails, the PIN still works, and face asks for it after a restart. Not worth alarming anyone.
    let _ = call_at(
        &opts.socket,
        &Request::PasswordChanged { user, old, new },
        opts.auth_timeout,
    );
    // A password change must never be blocked by tess.
    PAM_IGNORE
}

/// Shared entry wrapper: never let a panic unwind into the host process (gdm, sudo, sshd). It then counts as
/// if tess was not there, except where nothing else follows that could refuse.
fn entry(
    pamh: *mut PamHandle,
    argc: c_int,
    argv: *const *const c_char,
    f: impl FnOnce(&Pam, &Options) -> c_int,
) -> c_int {
    let start = catch_unwind(|| {
        #[allow(unsafe_code)]
        // SAFETY: libpam passes a valid handle and argv for the duration of this call.
        let (pam, args) = unsafe { (Pam::from_raw(pamh), ffi::args(argc, argv)) };
        (pam, Options::parse(&args))
    });
    let Ok((pam, opts)) = start else {
        return PAM_AUTHINFO_UNAVAIL;
    };
    let without = decide::no_help(opts.face_only);
    let Some(pam) = pam else {
        return without;
    };
    catch_unwind(std::panic::AssertUnwindSafe(|| f(&pam, &opts))).unwrap_or(without)
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_authenticate(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(pamh, argc, argv, |pam, opts| {
        authenticate(pam, opts, flags & PAM_SILENT != 0)
    })
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_setcred(
    _: *mut PamHandle,
    _: c_int,
    _: c_int,
    _: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_chauthtok(
    pamh: *mut PamHandle,
    flags: c_int,
    argc: c_int,
    argv: *const *const c_char,
) -> c_int {
    entry(pamh, argc, argv, |pam, opts| chauthtok(pam, opts, flags))
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_acct_mgmt(
    _: *mut PamHandle,
    _: c_int,
    _: c_int,
    _: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_open_session(
    _: *mut PamHandle,
    _: c_int,
    _: c_int,
    _: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn pam_sm_close_session(
    _: *mut PamHandle,
    _: c_int,
    _: c_int,
    _: *const *const c_char,
) -> c_int {
    PAM_IGNORE
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Instant;

    use tess_proto::{DenyReason, Method, Response, read_message, write_message};

    use super::ffi::fake::{Item, Libpam};
    use super::ffi::{PAM_AUTH_ERR, PAM_SUCCESS};
    use super::*;

    #[test]
    fn options_parse_and_clamp() {
        let o = Options::parse(&["face".into(), "timeout=99".into(), "socket=/tmp/x".into()]);
        assert!(o.face);
        assert_eq!(o.auth_timeout, Duration::from_secs(30));
        assert_eq!(o.socket, "/tmp/x");
        let other = Options::parse(&["debug".into()]);
        assert!(!other.face && !other.face_only && !o.face_only);
        let o = Options::parse(&[
            "face_only".into(),
            "face_timeout=0".into(),
            "timeout=x".into(),
        ]);
        assert!(o.face_only && !o.face);
        assert_eq!(o.face_timeout, Duration::from_secs(1));
        assert_eq!(o.auth_timeout, Duration::from_secs(10));
    }

    type Entry = extern "C" fn(*mut PamHandle, c_int, c_int, *const *const c_char) -> c_int;

    /// Calls the module like libpam does, with a tessd that treats every caller with `behave`.
    fn module(
        name: &str,
        f: Entry,
        flags: c_int,
        libpam: &Libpam,
        options: &str,
        behave: impl Fn(UnixStream) + Send + Clone + 'static,
    ) -> (c_int, Duration) {
        let path = std::env::temp_dir().join(format!("tess-pam-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            for caller in listener.incoming().flatten() {
                let behave = behave.clone();
                std::thread::spawn(move || behave(caller));
            }
        });
        let args = format!(
            "socket={} timeout=1 face_timeout=1 {options}",
            path.display()
        );
        let args: Vec<_> = args
            .split_whitespace()
            .map(|a| CString::new(a).unwrap())
            .collect();
        let argv: Vec<_> = args.iter().map(|a| a.as_ptr()).collect();
        let started = Instant::now();
        let result = f(libpam.handle(), flags, argv.len() as c_int, argv.as_ptr());
        let took = started.elapsed();
        std::fs::remove_file(path).unwrap();
        (result, took)
    }

    /// Answers a request with what `answer` makes of it.
    fn answers(
        answer: impl Fn(&Request) -> Response + Send + Clone,
    ) -> impl Fn(UnixStream) + Send + Clone {
        move |mut caller| {
            let request = read_message(&mut caller).unwrap();
            write_message(&mut caller, &answer(&request)).unwrap();
        }
    }

    fn ready() -> Response {
        Response::Status(Status {
            enrolled: true,
            boot_state_ok: true,
            pin_available: true,
            face_enrolled: true,
            face_ready: true,
            ..Status::default()
        })
    }

    fn at_the_screen(typed: &str) -> Libpam {
        Libpam {
            typed: typed.into(),
            ..Libpam::with("alice", "gdm-password")
        }
    }

    #[test]
    fn a_pin_signs_in_and_is_forgotten_but_a_password_is_kept() {
        for (name, method) in [("pin", Method::Pin), ("password", Method::Password)] {
            let pam = at_the_screen("4829");
            let (result, _) = module(
                name,
                pam_sm_authenticate,
                0,
                &pam,
                "face",
                answers(move |r| match r {
                    Request::Status { .. } => ready(),
                    Request::Face { user, service }
                        if user == "alice" && service == "gdm-password" =>
                    {
                        Response::Denied {
                            reason: DenyReason::FaceNoMatch,
                            message: "".into(),
                        }
                    }
                    Request::Authenticate { user, token, .. }
                        if user == "alice" && **token == "4829" =>
                    {
                        Response::Authenticated { method }
                    }
                    _ => Response::Ok,
                }),
            );
            assert_eq!(result, PAM_SUCCESS);
            assert_eq!(pam.has(ffi::PAM_AUTHTOK), method == Method::Password);
            assert_eq!(*pam.prompts.borrow(), ["PIN or password: "]);
            assert_eq!(pam.messages.borrow().len(), 1);
        }
    }

    #[test]
    fn only_someone_at_this_computer_is_asked() {
        let yes = answers(|r| match r {
            Request::Status { .. } => ready(),
            _ => Response::Authenticated {
                method: Method::Password,
            },
        });
        let ssh = |host| (Libpam::with("alice", "sshd"), host, false);
        let gdm = |host, asked| (at_the_screen("4829"), host, asked);
        for (pam, host, asked) in [
            gdm("10.0.0.1", false),
            gdm("localhost.example.com", false),
            gdm("localhost", true),
            gdm("::1", true),
            gdm("127.0.0.1", true),
            gdm("", true),
            ssh("localhost"),
        ] {
            pam.items.borrow_mut().push((ffi::PAM_RHOST, host.into()));
            let pam = Libpam {
                typed: "4829".into(),
                ..pam
            };
            let (result, _) = module("far", pam_sm_authenticate, 0, &pam, "", yes.clone());
            assert_eq!(result == PAM_SUCCESS, asked, "{host}");
            assert_eq!(pam.prompts.borrow().len(), usize::from(asked), "{host}");
        }
    }

    #[test]
    fn unreadable_locality_is_not_an_invitation_to_prompt() {
        for (service, host) in [
            (Item::from("gdm-password"), Item::Fails),
            (Item::from("gdm-password"), Item::Is(vec![0xff, 0])),
            (Item::Fails, Item::Unset),
            (Item::Unset, Item::Unset),
        ] {
            let pam = Libpam::with("alice", service);
            pam.items.borrow_mut().push((ffi::PAM_RHOST, host));
            for (options, expected) in [("", PAM_IGNORE), ("face_only", PAM_AUTHINFO_UNAVAIL)] {
                let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let received = calls.clone();
                let (result, _) = module(
                    "unreadable",
                    pam_sm_authenticate,
                    0,
                    &pam,
                    options,
                    move |_| {
                        received.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    },
                );
                assert_eq!(result, expected);
                assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
                assert!(pam.prompts.borrow().is_empty());
            }
        }
    }

    #[test]
    fn an_existing_token_that_cannot_be_detached_is_left_to_the_password_stack() {
        let pam = Libpam {
            clear_fails: true,
            ..at_the_screen("4829")
        };
        pam.items
            .borrow_mut()
            .push((ffi::PAM_AUTHTOK, Item::from("4829")));
        let (result, _) = module(
            "retained",
            pam_sm_authenticate,
            0,
            &pam,
            "",
            answers(|request| match request {
                Request::Status { .. } => ready(),
                _ => Response::Authenticated {
                    method: Method::Pin,
                },
            }),
        );
        assert!(pam.has(ffi::PAM_AUTHTOK));
        assert_eq!(result, PAM_IGNORE);
        assert!(pam.prompts.borrow().is_empty());
    }

    /// Otherwise pam_unix asks by itself, and the right PIN that follows a wrong one goes to it instead of tessd.
    #[test]
    fn digits_reach_the_password_module_only_after_a_refusal() {
        for (reason, result, share) in [
            (DenyReason::WrongCredential, PAM_AUTH_ERR, true),
            (DenyReason::PinThrottled, PAM_IGNORE, false),
            (DenyReason::BootStateChanged, PAM_IGNORE, false),
        ] {
            let pam = at_the_screen("1111");
            let (rc, _) = module(
                "refused",
                pam_sm_authenticate,
                0,
                &pam,
                "",
                answers(move |r| match r {
                    Request::Status { .. } => ready(),
                    _ => Response::Denied {
                        reason,
                        message: "no".into(),
                    },
                }),
            );
            assert_eq!(rc, result, "{reason:?}");
            assert_eq!(pam.has(ffi::PAM_AUTHTOK), share, "{reason:?}");
            assert_eq!(pam.prompts.borrow().len(), 1);
        }
    }

    #[test]
    fn disconnect_after_prompt_preserves_a_password_but_not_a_possible_pin() {
        for (text, share) in [
            ("a password", true),
            ("123", true),
            ("12345678901234567", true),
            ("4829", false),
        ] {
            let pam = at_the_screen(text);
            let (rc, _) = module(
                "after-prompt",
                pam_sm_authenticate,
                0,
                &pam,
                "",
                |mut caller| {
                    if matches!(
                        read_message::<Request>(&mut caller),
                        Ok(Request::Status { .. })
                    ) {
                        write_message(&mut caller, &ready()).unwrap();
                    }
                },
            );
            assert_eq!(rc, PAM_IGNORE);
            assert_eq!(pam.prompts.borrow().len(), 1);
            assert_eq!(pam.has(ffi::PAM_AUTHTOK), share);
        }
    }

    #[test]
    fn the_user_is_told_what_happens() {
        let status = |boot_state_ok, face_ready, face_enrolled, note: Option<&str>| Status {
            boot_state_ok,
            face_ready,
            face_enrolled,
            face_note: note.map(String::from),
            enrolled: true,
            pin_available: true,
            ..Status::default()
        };
        const STOPPED: &str =
            "Your PIN stopped working. Use your password, then set a new PIN in Tess.";
        const EITHER: Option<&str> = Some("PIN or password: ");
        for (option, status, said, prompt) in [
            (
                "face_only",
                status(true, true, true, None),
                &[
                    "Looking for you",
                    "Recognized. Turn your head to one side and hold",
                ][..],
                None,
            ),
            (
                "face_only",
                status(true, false, true, Some("a while")),
                &["a while"],
                None,
            ),
            (
                "face_only",
                status(true, false, true, None),
                &["face is not available"],
                None,
            ),
            (
                "face_only",
                status(true, false, false, Some("a while")),
                &[],
                None,
            ),
            (
                "face",
                status(true, false, true, Some("a while")),
                &[],
                EITHER,
            ),
            (
                "",
                status(false, false, false, None),
                &[STOPPED],
                Some("Password: "),
            ),
        ] {
            let pam = at_the_screen("4829");
            module(
                "told",
                pam_sm_authenticate,
                0,
                &pam,
                option,
                move |mut caller| {
                    let answers = match read_message(&mut caller).unwrap() {
                        Request::Status { .. } => vec![Response::Status(status.clone())],
                        Request::Face { .. } => vec![
                            Response::Progress(Progress::Looking),
                            Response::Progress(Progress::LookingInColor),
                            Response::Progress(Progress::TurnHead),
                            Response::Ok,
                        ],
                        _ => vec![Response::Ok],
                    };
                    for answer in answers {
                        write_message(&mut caller, &answer).unwrap();
                    }
                },
            );
            let messages = pam.messages.borrow();
            assert!(
                messages.iter().map(|(_, text)| text).eq(said),
                "{option}: {messages:?}"
            );
            assert!(pam.prompts.borrow().iter().eq(prompt), "{option}");
        }
    }

    #[test]
    fn a_silent_module_says_nothing() {
        let pam = at_the_screen("4829");
        let (result, _) = module(
            "quiet",
            pam_sm_authenticate,
            PAM_SILENT,
            &pam,
            "face",
            answers(|r| match r {
                Request::Status { .. } => ready(),
                _ => Response::Denied {
                    reason: DenyReason::NotPermitted,
                    message: "x".into(),
                },
            }),
        );
        assert_eq!(result, PAM_IGNORE);
        assert!(pam.messages.borrow().is_empty());
    }

    /// P10 and P11 with everything in between, for daemons that answer the first question and then misbehave.
    #[test]
    fn a_hostile_tessd_neither_signs_anyone_in_nor_holds_them_up() {
        type Behave = fn(UnixStream);
        let behaviors: [(&str, Behave); 6] = [
            ("silent", |caller| {
                std::thread::sleep(Duration::from_secs(8));
                drop(caller);
            }),
            ("drip", |mut caller| {
                while caller.write_all(b" ").is_ok() {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }),
            ("progress", |mut caller| {
                let looking = Response::Progress(Progress::Looking);
                while write_message(&mut caller, &looking).is_ok() {}
            }),
            ("closes", drop),
            ("half", |mut caller| {
                let _ = caller.write_all(b"{\"result\":\"authenticated\",\"method\":\"pin\"}");
            }),
            (
                "junk",
                |mut caller| {
                    while caller.write_all(&[0xff; 4096]).is_ok() {}
                },
            ),
        ];
        for (name, behave) in behaviors {
            for (options, expected) in [("face", PAM_IGNORE), ("face_only", PAM_AUTHINFO_UNAVAIL)] {
                let pam = at_the_screen("4829");
                let (result, took) = module(
                    name,
                    pam_sm_authenticate,
                    0,
                    &pam,
                    options,
                    move |mut caller| match read_message(&mut caller) {
                        Ok(Request::Status { .. }) => write_message(&mut caller, &ready()).unwrap(),
                        _ => behave(caller),
                    },
                );
                assert_eq!(result, expected, "{name} {options}");
                // One second for face, and one for what was typed.
                assert!(took < Duration::from_secs(5), "{name} {options}: {took:?}");
            }
        }
    }

    #[test]
    fn without_a_first_answer_nobody_is_asked() {
        for (options, expected) in [("", PAM_IGNORE), ("face_only", PAM_AUTHINFO_UNAVAIL)] {
            let pam = at_the_screen("4829");
            let silent = |mut caller: UnixStream| {
                let _ = caller.read_to_end(&mut Vec::new());
            };
            let (result, took) = module("status", pam_sm_authenticate, 0, &pam, options, silent);
            assert_eq!(result, expected);
            assert!((3..6).contains(&took.as_secs()), "{took:?}");
            assert!(pam.prompts.borrow().is_empty());
        }
    }

    #[test]
    fn a_password_change_is_reported_once_and_never_blocked() {
        let pam = Libpam::with("alice", "passwd");
        let tokens = [(ffi::PAM_OLDAUTHTOK, "old"), (ffi::PAM_AUTHTOK, "new")];
        pam.items
            .borrow_mut()
            .extend(tokens.map(|(i, t)| (i, Item::from(t))));
        let (told, hears) = std::sync::mpsc::channel();
        let refuses = answers(move |r| {
            told.send(matches!(r, Request::PasswordChanged { user, old, new }
                if user == "alice" && **old == "old" && **new == "new"))
                .unwrap();
            Response::Error {
                message: "no".into(),
            }
        });
        for (flags, reports) in [(0x4000, 0), (PAM_UPDATE_AUTHTOK, 1)] {
            let (result, _) = module("change", pam_sm_chauthtok, flags, &pam, "", refuses.clone());
            assert_eq!(result, PAM_IGNORE);
            assert_eq!(hears.try_iter().filter(|&right| right).count(), reports);
        }
    }

    #[test]
    fn a_crash_or_no_handle_counts_as_no_help() {
        let pam = Libpam::default();
        for (option, expected) in [(c"face", PAM_IGNORE), (c"face_only", PAM_AUTHINFO_UNAVAIL)] {
            let argv = [option.as_ptr()];
            let crash = entry(pam.handle(), 1, argv.as_ptr(), |_, _| panic!("on purpose"));
            assert_eq!(crash, expected);
            let without = entry(std::ptr::null_mut(), 1, argv.as_ptr(), |_, _| PAM_SUCCESS);
            assert_eq!(without, expected);
            assert_eq!(
                entry(pam.handle(), 1, argv.as_ptr(), |_, _| PAM_AUTH_ERR),
                PAM_AUTH_ERR
            );
        }
    }

    /// `pam_deny` or the password module decide about these, never tess.
    #[test]
    fn the_other_calls_do_nothing() {
        let others: [Entry; 4] = [
            pam_sm_setcred,
            pam_sm_acct_mgmt,
            pam_sm_open_session,
            pam_sm_close_session,
        ];
        for f in others {
            assert_eq!(f(std::ptr::null_mut(), 0, 0, std::ptr::null()), PAM_IGNORE);
        }
    }
}
