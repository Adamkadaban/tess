//! `pam_tess.so`. In the `auth` stack it asks tessd to check what the user typed (PIN or login
//! password) against the TPM; tessd then unlocks the login keyring itself, so the keyring secret
//! never enters the PAM stack. In the `password` stack it tells tessd the login password changed
//! so the TPM password binding follows it.
//!
//! It never blocks login: every daemon call has a hard timeout, and any failure returns
//! `PAM_IGNORE` (or `PAM_AUTH_ERR` for a definitively wrong credential) so `pam_unix` still runs.

#![deny(unsafe_code)]

mod ffi;

use std::ffi::{c_char, c_int};
use std::panic::catch_unwind;
use std::time::Duration;

use ffi::{PAM_AUTH_ERR, PAM_IGNORE, PAM_SILENT, PAM_SUCCESS, PAM_UPDATE_AUTHTOK, Pam, PamHandle};
use tess_proto::{DenyReason, Method, Request, Response, call_at};

#[derive(Debug, Clone)]
pub struct Options {
    pub face: bool,
    pub socket: String,
    pub status_timeout: Duration,
    pub auth_timeout: Duration,
    pub face_timeout: Duration,
}

impl Options {
    pub fn parse(args: &[String]) -> Self {
        let mut o = Self {
            face: false,
            socket: tess_proto::SOCKET_PATH.to_string(),
            status_timeout: Duration::from_secs(3),
            auth_timeout: Duration::from_secs(10),
            face_timeout: Duration::from_secs(9),
        };
        for a in args {
            match a.split_once('=') {
                None if a == "face" => o.face = true,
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

fn authenticate(pam: &Pam, opts: &Options, silent: bool) -> c_int {
    let Some(user) = pam.user() else {
        return PAM_IGNORE;
    };
    // A TPM PIN proves presence at this machine; it is not offered to remote logins.
    if pam
        .rhost()
        .is_some_and(|h| h != "localhost" && h != "::1" && h != "127.0.0.1")
    {
        return PAM_IGNORE;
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
        _ => return PAM_IGNORE,
    };

    if let Some(service) = pam.service().filter(|_| opts.face && status.face_ready) {
        if !silent {
            pam.info("Look at the camera, then turn your head a little");
        }
        let request = Request::Face {
            user: user.clone(),
            service,
        };
        match call_at(&opts.socket, &request, opts.face_timeout) {
            Ok(Response::Authenticated { .. }) => return PAM_SUCCESS,
            Ok(Response::Denied { message, .. }) if !silent => {
                pam.info(&format!("Face: {message}"))
            }
            _ => {}
        }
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
        // tessd unlocks the keyring itself; the keyring secret never comes through PAM. A PIN is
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
            pam.error(&format!(
                "tess: TPM password binding not updated: {message}"
            ));
        }
        _ => pam.error("tess: TPM password binding not updated (tessd unavailable)"),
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
        assert!(!Options::parse(&[]).face);
    }
}
