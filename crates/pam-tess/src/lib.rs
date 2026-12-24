//! `pam_tess.so`. In the `auth` stack it asks tessd to check what the user typed, a PIN or the login
//! password. tessd then opens the login keyring itself, so nothing secret comes back into the PAM stack. In
//! the `password` stack it tells tessd that the login password changed, so that the PIN follows.
//!
//! It never blocks login: every daemon call has a hard timeout, and any failure returns
//! `PAM_IGNORE` (or `PAM_AUTH_ERR` for a definitively wrong credential) so `pam_unix` still runs.

#![deny(unsafe_code)]

mod ffi;

use std::ffi::{c_char, c_int};
use std::panic::catch_unwind;
use std::time::Duration;

use ffi::{
    PAM_AUTH_ERR, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE, PAM_SILENT, PAM_SUCCESS, PAM_UPDATE_AUTHTOK,
    Pam, PamHandle,
};
use tess_proto::{DenyReason, Method, Progress, Request, Response, Status, call_at, call_with};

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

/// Try face. `Err` holds the PAM result for a service that offers nothing else.
fn face(pam: &Pam, opts: &Options, user: &str, status: &Status, silent: bool) -> Result<(), c_int> {
    let tell = |text: &str| {
        if !silent {
            pam.info(text);
        }
    };
    let Some(service) = pam.service().filter(|_| status.face_ready) else {
        if opts.face_only && status.face_enrolled {
            tell(
                status
                    .face_note
                    .as_deref()
                    .unwrap_or("face is not available"),
            );
        }
        return Err(PAM_AUTHINFO_UNAVAIL);
    };
    let request = Request::Face {
        user: user.into(),
        service,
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
    match answer {
        Ok(Response::Authenticated { .. }) => Ok(()),
        Ok(Response::Denied { reason, .. }) => {
            tell(match reason {
                DenyReason::FaceNoMatch => "Face not recognized",
                DenyReason::FaceNotTurned => "Head turn not seen",
                DenyReason::FaceNotSeen => "No face found",
                DenyReason::FaceOutdated => "Your face needs to be set up again",
                _ => "The camera is not available",
            });
            Err(match reason {
                DenyReason::FaceNoMatch | DenyReason::FaceNotTurned | DenyReason::FaceNotSeen => {
                    PAM_AUTH_ERR
                }
                _ => PAM_AUTHINFO_UNAVAIL,
            })
        }
        _ => Err(PAM_AUTHINFO_UNAVAIL),
    }
}

fn authenticate(pam: &Pam, opts: &Options, silent: bool) -> c_int {
    // No other module follows in the face-only service, so there "ignore" could end up as success.
    let skip = if opts.face_only {
        PAM_AUTHINFO_UNAVAIL
    } else {
        PAM_IGNORE
    };
    let Some(user) = pam.user() else {
        return skip;
    };
    // A TPM PIN proves presence at this machine; it is not offered to remote logins. Those through a
    // tunnel come from this computer.
    if pam.service().as_deref() == Some("sshd")
        || pam
            .rhost()
            .is_some_and(|h| h != "localhost" && h != "::1" && h != "127.0.0.1")
    {
        return skip;
    }
    let status = match call_at(
        &opts.socket,
        &Request::Status {
            user: user.clone(),
            service: pam.service(),
        },
        opts.status_timeout,
    ) {
        Ok(Response::Status(s)) if s.enrolled => s,
        _ => return skip,
    };

    if opts.face || opts.face_only {
        match face(pam, opts, &user, &status, silent) {
            Ok(()) => return PAM_SUCCESS,
            Err(result) if opts.face_only => return result,
            Err(_) => {}
        }
    }

    if !status.boot_state_ok && !silent {
        pam.info("Your PIN stopped working. Use your password, then set a new PIN in Tess.");
    }
    let prompt = if status.pin_available && status.boot_state_ok {
        "PIN or password: "
    } else {
        "Password: "
    };
    let Some(token) = pam.get_authtok(prompt) else {
        return PAM_IGNORE;
    };
    let request = Request::Authenticate { user, token };
    match call_at(&opts.socket, &request, opts.auth_timeout) {
        // tessd unlocks the keyring itself; the password never comes back through PAM. A PIN is
        // not a password, so it must not be handed to later modules (pam_gnome_keyring would
        // otherwise try it as the keyring password).
        Ok(Response::Authenticated { method }) => {
            if method == Method::Pin {
                pam.clear_authtok();
            }
            PAM_SUCCESS
        }
        Ok(Response::Denied {
            reason: DenyReason::WrongCredential,
            ..
        }) => PAM_AUTH_ERR,
        Ok(Response::Denied { message, .. }) => {
            if !silent {
                pam.error(&format!("TPM unlock unavailable: {message}"));
            }
            PAM_IGNORE
        }
        _ => PAM_IGNORE,
    }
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
    let request = Request::PasswordChanged { user, old, new };
    match call_at(&opts.socket, &request, opts.auth_timeout) {
        Ok(Response::Ok)
        | Ok(Response::Denied {
            reason: DenyReason::NotEnrolled,
            ..
        }) => {}
        Ok(Response::Denied { message, .. }) | Ok(Response::Error { message }) => {
            pam.error(&format!("tess: {message}"));
        }
        _ => pam.error("tess: not running, so set a new PIN in Tess after this"),
    }
    // A password change must never be blocked by tess.
    PAM_IGNORE
}

/// Shared entry wrapper: never let a panic unwind into the host process (gdm, sudo, sshd).
fn entry(
    pamh: *mut PamHandle,
    argc: c_int,
    argv: *const *const c_char,
    f: impl FnOnce(&Pam, &Options) -> c_int,
) -> c_int {
    catch_unwind(std::panic::AssertUnwindSafe(|| {
        #[allow(unsafe_code)]
        // SAFETY: libpam passes a valid handle and argv for the duration of this call.
        let (pam, args) = unsafe { (Pam::from_raw(pamh), ffi::args(argc, argv)) };
        match pam {
            Some(pam) => f(&pam, &Options::parse(&args)),
            None => PAM_IGNORE,
        }
    }))
    .unwrap_or(PAM_IGNORE)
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
    use super::*;

    #[test]
    fn options_parse_and_clamp() {
        let o = Options::parse(&["face".into(), "timeout=99".into(), "socket=/tmp/x".into()]);
        assert!(o.face);
        assert_eq!(o.auth_timeout, Duration::from_secs(30));
        assert_eq!(o.socket, "/tmp/x");
        assert!(!Options::parse(&[]).face && !o.face_only);
    }
}
