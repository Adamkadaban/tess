//! P10, checked by Kani: see `verify/kani.sh`. libpam and tessd are replaced by ones that may give any answer.

use std::ffi::c_int;
use std::io::ErrorKind;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering::Relaxed};
use std::time::Duration;

use tess_proto::{DenyReason, Error, Method, Progress, Request, Response, Status};
use zeroize::Zeroizing;

use crate::decide::{self, Answer};
use crate::ffi::{PAM_AUTH_ERR, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE, PAM_SUCCESS, Pam};
use crate::{Options, authenticate};

const USER: &str = "u";

/// tessd said that the user is authenticated, when asked for just that.
static YES: AtomicBool = AtomicBool::new(false);
/// It said so for a PIN that was typed.
static PIN: AtomicBool = AtomicBool::new(false);
static FORGOTTEN: AtomicBool = AtomicBool::new(false);
static CLEAR_FAILED: AtomicBool = AtomicBool::new(false);
static CACHED: AtomicBool = AtomicBool::new(false);
static PUBLISHED: AtomicBool = AtomicBool::new(false);
static WRITE_FAILED: AtomicBool = AtomicBool::new(false);
/// libpam kept what was typed, unchanged, for the next module.
static HANDED_OVER: AtomicBool = AtomicBool::new(false);
static NON_PIN: AtomicBool = AtomicBool::new(false);
/// tessd said that what was typed is neither the PIN nor the password.
static REFUSED: AtomicBool = AtomicBool::new(false);
static PROMPTED: AtomicBool = AtomicBool::new(false);
static REMOTE: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicU8 = AtomicU8::new(0);

fn any_text() -> String {
    if kani::any() {
        "x".into()
    } else {
        String::new()
    }
}

fn any_status() -> Status {
    Status {
        enrolled: kani::any(),
        boot_state_ok: kani::any(),
        pin_available: kani::any(),
        face_enrolled: kani::any(),
        face_ready: kani::any(),
        face_note: if kani::any() { Some(any_text()) } else { None },
        ..Status::default()
    }
}

fn any_answer() -> Answer {
    Ok(match kani::any() {
        0u8 => Response::Status(any_status()),
        1 => Response::Progress(Progress::Looking),
        2 => Response::Authenticated {
            method: kani::any(),
        },
        3 => Response::Ticket {
            ticket: Zeroizing::new(any_text()),
        },
        4 => Response::Ok,
        5 => Response::Denied {
            reason: kani::any(),
            message: any_text(),
        },
        6 => Response::Error {
            message: any_text(),
        },
        7 => return Err(Error::Protocol(any_text())),
        _ => return Err(Error::Io(ErrorKind::TimedOut.into())),
    })
}

fn cannot_be_a_pin(text: &str) -> bool {
    !(4..=16).contains(&text.len()) || text.as_bytes().iter().any(|b| !b.is_ascii_digit())
}

fn tessd(_: &str, request: &Request, _: Duration) -> Answer {
    assert!(
        !REMOTE.load(Relaxed),
        "nothing is asked for remote sign-ins"
    );
    CALLS.fetch_add(1, Relaxed);
    let answer = any_answer();
    let (user, typed, asks) = match request {
        Request::Status { user, .. } => (user, false, false),
        Request::Face { user, .. } => (user, false, true),
        Request::Authenticate { user, token, .. } => {
            NON_PIN.store(cannot_be_a_pin(token), Relaxed);
            (user, true, true)
        }
        _ => unreachable!("never sent when signing in"),
    };
    assert!(user == USER);
    if let Ok(Response::Authenticated { method }) = &answer {
        YES.store(asks && (typed != (*method == Method::Face)), Relaxed);
        PIN.store(typed && *method == Method::Pin, Relaxed);
    }
    let wrong = matches!(
        answer,
        Ok(Response::Denied {
            reason: DenyReason::WrongCredential,
            ..
        })
    );
    REFUSED.store(typed && wrong, Relaxed);
    answer
}

fn tessd_with_progress(
    path: &str,
    request: &Request,
    timeout: Duration,
    on_progress: &mut dyn FnMut(&Progress),
) -> Answer {
    on_progress(&match kani::any() {
        0u8 => Progress::Looking,
        1 => Progress::TurnHead,
        _ => Progress::LookingInColor,
    });
    tessd(path, request, timeout)
}

fn user(_: &Pam) -> Option<String> {
    if kani::any() { Some(USER.into()) } else { None }
}

fn service(_: &Pam) -> Option<String> {
    match kani::any() {
        0u8 => Some("sshd".into()),
        1 => Some("sudo".into()),
        _ => None,
    }
}

fn rhost(_: &Pam) -> Result<Option<String>, ()> {
    let host = match kani::any() {
        0u8 => None,
        1 => Some("::1"),
        2 => return Err(()),
        _ => Some("far"),
    };
    REMOTE.store(host == Some("far"), Relaxed);
    Ok(host.map(String::from))
}

fn cached_candidate(_: &Pam) -> Result<Option<Zeroizing<String>>, ()> {
    match kani::any::<u8>() {
        0 => Err(()),
        1 => {
            CACHED.store(true, Relaxed);
            Ok(Some(Zeroizing::new(
                if kani::any() { "x" } else { "4829" }.into(),
            )))
        }
        _ => Ok(None),
    }
}

fn prompt_secret(_: &Pam, _: &str) -> Option<Zeroizing<String>> {
    PROMPTED.store(true, Relaxed);
    if kani::any() {
        Some(Zeroizing::new(
            if kani::any() { "x" } else { "4829" }.into(),
        ))
    } else {
        None
    }
}

fn remember_password(_: &Pam, text: &str) -> bool {
    PUBLISHED.store(true, Relaxed);
    let fail = kani::any();
    WRITE_FAILED.store(fail, Relaxed);
    // The two texts that can be typed here differ in this.
    let same = cannot_be_a_pin(text) == NON_PIN.load(Relaxed);
    HANDED_OVER.store(!fail && same, Relaxed);
    !fail
}

fn clear_authtok(_: &Pam) -> bool {
    FORGOTTEN.store(true, Relaxed);
    let failed = kani::any();
    CLEAR_FAILED.store(failed, Relaxed);
    !failed
}

fn say(_: &Pam, _: &str) {}

fn format(_: std::fmt::Arguments<'_>) -> String {
    String::new()
}

/// The real one is inline assembly that does nothing.
fn no_barrier<T: ?Sized>(_: &T) {}

/// The whole of `authenticate`, with every answer that tessd and libpam can give.
#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(tess_proto::call_at, tessd)]
#[kani::stub(tess_proto::call_with, tessd_with_progress)]
#[kani::stub(Pam::user, user)]
#[kani::stub(Pam::service, service)]
#[kani::stub(Pam::rhost, rhost)]
#[kani::stub(Pam::cached_candidate, cached_candidate)]
#[kani::stub(Pam::prompt_secret, prompt_secret)]
#[kani::stub(Pam::clear_authtok, clear_authtok)]
#[kani::stub(Pam::remember_password, remember_password)]
#[kani::stub(Pam::info, say)]
#[kani::stub(Pam::error, say)]
#[kani::stub(std::fmt::format, format)]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn success_only_if_tessd_said_so() {
    let opts = Options {
        face: kani::any(),
        face_only: kani::any(),
        socket: String::new(),
        status_timeout: Duration::ZERO,
        auth_timeout: Duration::ZERO,
        face_timeout: Duration::ZERO,
    };
    let result = authenticate(&Pam::stubbed(), &opts, kani::any());

    kani::cover!(result == PAM_SUCCESS && opts.face_only, "face, on its own");
    kani::cover!(result == PAM_SUCCESS && PIN.load(Relaxed), "PIN");
    kani::cover!(
        result == PAM_SUCCESS && CALLS.load(Relaxed) == 3,
        "typed after face"
    );
    kani::cover!(result == PAM_AUTH_ERR && opts.face_only, "face refused");
    kani::cover!(
        result == PAM_IGNORE && PROMPTED.load(Relaxed),
        "no help after typing"
    );
    kani::cover!(REMOTE.load(Relaxed), "from another computer");

    kani::cover!(
        result == PAM_IGNORE && CLEAR_FAILED.load(Relaxed),
        "unreadable cached credential"
    );
    kani::cover!(
        result == PAM_IGNORE && WRITE_FAILED.load(Relaxed),
        "password could not be shared"
    );
    assert_eq!(
        result == PAM_SUCCESS,
        YES.load(Relaxed) && !WRITE_FAILED.load(Relaxed)
    );
    if opts.face_only {
        assert!(matches!(
            result,
            PAM_SUCCESS | PAM_AUTH_ERR | PAM_AUTHINFO_UNAVAIL
        ));
        assert!(!PROMPTED.load(Relaxed));
    } else {
        assert!(matches!(result, PAM_SUCCESS | PAM_AUTH_ERR | PAM_IGNORE));
    }
    assert_eq!(FORGOTTEN.load(Relaxed), CACHED.load(Relaxed));
    assert!(!CLEAR_FAILED.load(Relaxed) || !YES.load(Relaxed));
    assert_eq!(
        PUBLISHED.load(Relaxed),
        (YES.load(Relaxed) || REFUSED.load(Relaxed) || NON_PIN.load(Relaxed))
            && !PIN.load(Relaxed)
            && !opts.face_only
            && (CACHED.load(Relaxed) || PROMPTED.load(Relaxed))
    );
    // P30. The password module has something to judge, so it does not ask a second question.
    assert_eq!(
        !opts.face_only && result == PAM_AUTH_ERR,
        REFUSED.load(Relaxed)
    );
    if REFUSED.load(Relaxed) {
        assert!(PUBLISHED.load(Relaxed));
        assert_eq!(HANDED_OVER.load(Relaxed), !WRITE_FAILED.load(Relaxed));
    }
    kani::cover!(
        REFUSED.load(Relaxed) && !NON_PIN.load(Relaxed) && HANDED_OVER.load(Relaxed),
        "wrong PIN"
    );
    kani::cover!(
        REFUSED.load(Relaxed) && WRITE_FAILED.load(Relaxed),
        "wrong, and libpam could not keep it"
    );
    kani::cover!(
        PROMPTED.load(Relaxed)
            && result == PAM_IGNORE
            && CALLS.load(Relaxed) > 1
            && !PUBLISHED.load(Relaxed),
        "digits that may be the PIN stay here"
    );
}

/// Each decision by itself, for every kind of answer.
#[kani::proof]
#[kani::unwind(3)]
#[kani::stub(zeroize::optimization_barrier, no_barrier)]
fn each_answer_has_its_result() {
    let answer = any_answer();
    let yes = matches!(answer, Ok(Response::Authenticated { .. }));
    let wrong = matches!(
        answer,
        Ok(Response::Denied {
            reason: DenyReason::WrongCredential,
            ..
        })
    );

    let (_, face) = decide::face(&answer);
    assert_eq!(
        face == PAM_SUCCESS,
        matches!(
            answer,
            Ok(Response::Authenticated {
                method: Method::Face
            })
        )
    );
    assert!(face != PAM_IGNORE);

    let typed = decide::typed(&answer);
    kani::cover!(typed.unavailable.is_some(), "tessd gave a reason");
    kani::cover!(typed.result == PAM_SUCCESS && !typed.forget, "password");
    kani::cover!(face == PAM_AUTH_ERR, "someone else");
    assert_eq!(
        typed.result == PAM_SUCCESS,
        matches!(
            answer,
            Ok(Response::Authenticated {
                method: Method::Password | Method::Pin
            })
        )
    );
    assert_eq!(typed.result == PAM_AUTH_ERR, wrong);
    assert!(typed.forget <= yes);

    let other: c_int = kani::any();
    let next = decide::after_face(kani::any(), other);
    assert!(next.is_none_or(|r| r == other));
    assert!(decide::after_face(true, other) == Some(other));

    let enrolled = matches!(&answer, Ok(Response::Status(s)) if s.enrolled);
    assert_eq!(decide::enrolled(answer).is_some(), enrolled);
}
