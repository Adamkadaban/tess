//! What the module does with each answer of tessd. No input or output happens here, so that Kani can check
//! it for all answers.

use std::ffi::c_int;

use tess_proto::{DenyReason, Error, Method, Response, Status};

use crate::ffi::{PAM_AUTH_ERR, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE, PAM_SUCCESS};

pub type Answer = Result<Response, Error>;

/// The result when tess cannot help. No other module follows in the face-only service, so there "ignore"
/// could end up as success.
pub fn no_help(face_only: bool) -> c_int {
    if face_only {
        PAM_AUTHINFO_UNAVAIL
    } else {
        PAM_IGNORE
    }
}

/// The status of a user who has a PIN.
pub fn enrolled(answer: Answer) -> Option<Status> {
    match answer {
        Ok(Response::Status(s)) if s.enrolled => Some(s),
        _ => None,
    }
}

/// What to tell the user after a look at their face, and the result for a service that offers nothing else.
pub fn face(answer: &Answer) -> (Option<&'static str>, c_int) {
    match answer {
        Ok(Response::Authenticated {
            method: Method::Face,
        }) => (None, PAM_SUCCESS),
        Ok(Response::Denied { reason, .. }) => match reason {
            DenyReason::FaceNoMatch => (Some("Face not recognized"), PAM_AUTH_ERR),
            DenyReason::FaceNotTurned => (Some("Head turn not seen"), PAM_AUTH_ERR),
            DenyReason::FaceNotSeen => (Some("No face found"), PAM_AUTH_ERR),
            DenyReason::FaceTooDark => (Some("Too dark to recognize you"), PAM_AUTH_ERR),
            DenyReason::FaceOutdated => (
                Some("Your face needs to be set up again"),
                PAM_AUTHINFO_UNAVAIL,
            ),
            DenyReason::LockScreenOutdated => (
                Some("Tess was updated. Sign out and back in to use face"),
                PAM_AUTHINFO_UNAVAIL,
            ),
            _ => (Some("The camera is not available"), PAM_AUTHINFO_UNAVAIL),
        },
        _ => (None, PAM_AUTHINFO_UNAVAIL),
    }
}

/// The result right after face, or `None` to ask for the PIN or password.
pub fn after_face(face_only: bool, result: c_int) -> Option<c_int> {
    (face_only || result == PAM_SUCCESS).then_some(result)
}

/// What follows from the answer about something typed.
#[derive(Debug, PartialEq, Eq)]
pub struct Typed<'a> {
    pub result: c_int,
    /// A PIN must not be handed to later modules: pam_gnome_keyring would try it as the password of the
    /// keyring, or create a new one with it. A password is left for it, and opens the keyring as usual.
    pub forget: bool,
    pub unavailable: Option<&'a str>,
}

pub fn typed(answer: &Answer) -> Typed<'_> {
    let (result, forget, unavailable) = match answer {
        Ok(Response::Authenticated {
            method: Method::Pin,
        }) => (PAM_SUCCESS, true, None),
        Ok(Response::Authenticated {
            method: Method::Password,
        }) => (PAM_SUCCESS, false, None),
        Ok(Response::Denied {
            reason: DenyReason::WrongCredential,
            ..
        }) => (PAM_AUTH_ERR, false, None),
        Ok(Response::Denied { message, .. }) => (PAM_IGNORE, false, Some(message.as_str())),
        _ => (PAM_IGNORE, false, None),
    };
    Typed {
        result,
        forget,
        unavailable,
    }
}

#[cfg(test)]
mod tests {
    use tess_proto::DenyReason::*;

    use super::*;

    fn denied(reason: DenyReason) -> Answer {
        let message = "why".into();
        Ok(Response::Denied { reason, message })
    }

    #[test]
    fn a_refusal_is_told_apart_from_no_help() {
        for (reason, by_face, by_typing) in [
            (FaceNoMatch, PAM_AUTH_ERR, PAM_IGNORE),
            (FaceNotTurned, PAM_AUTH_ERR, PAM_IGNORE),
            (FaceNotSeen, PAM_AUTH_ERR, PAM_IGNORE),
            (FaceTooDark, PAM_AUTH_ERR, PAM_IGNORE),
            (FaceOutdated, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE),
            (LockScreenOutdated, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE),
            (NotPermitted, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE),
            (PinThrottled, PAM_AUTHINFO_UNAVAIL, PAM_IGNORE),
            (WrongCredential, PAM_AUTHINFO_UNAVAIL, PAM_AUTH_ERR),
        ] {
            let answer = denied(reason);
            assert_eq!(face(&answer).1, by_face, "{reason:?}");
            let typed = typed(&answer);
            assert_eq!(typed.result, by_typing, "{reason:?}");
            assert_eq!(
                typed.unavailable,
                (reason != WrongCredential).then_some("why")
            );
        }
        let outdated = face(&denied(FaceOutdated)).0.unwrap();
        assert!(outdated.contains("set up again"));
        let updated = face(&denied(LockScreenOutdated)).0.unwrap();
        assert!(updated.contains("Sign out"));
    }

    #[test]
    fn a_face_that_was_recognized_signs_in() {
        let method = Method::Face;
        assert_eq!(
            face(&Ok(Response::Authenticated { method })),
            (None, PAM_SUCCESS)
        );
    }

    #[test]
    fn only_someone_with_a_pin_goes_on() {
        for has_pin in [true, false] {
            let status = Status {
                enrolled: has_pin,
                ..Status::default()
            };
            assert_eq!(enrolled(Ok(Response::Status(status))).is_some(), has_pin);
        }
    }

    /// Kani starts with the parsed answer. This is about the step before.
    #[test]
    fn damaged_answers_do_not_crash_or_sign_in() {
        let whole = [
            r#"{"result":"status","enrolled":true,"pcrs":[7],"boot_state_ok":true,"tpm_failures":0,"tpm_max_failures":3,"pin_available":true,"pin_length":4,"face_enrolled":true,"face_ready":true}"#,
            r#"{"result":"authenticated","method":"pin"}"#,
            r#"{"result":"denied","reason":"face_no_match","message":"\u0000\ud83d\ude00"}"#,
            r#"{"result":"progress","stage":"facing","left":1e999,"down":-0.5}"#,
        ];
        let mut random = 1u64;
        let mut next = |below: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random as usize % below
        };
        for round in 0..100_000 {
            let mut bytes = whole[round % whole.len()].as_bytes().to_vec();
            for _ in 0..=next(3) {
                let at = next(bytes.len());
                match next(3) {
                    0 => bytes[at] = next(256) as u8,
                    1 => bytes.truncate(at + 1),
                    _ => bytes.insert(at, b"[]{}\",:\\0"[next(9)]),
                }
            }
            bytes.push(b'\n');
            let answer: Answer = tess_proto::read_message(&mut bytes.as_slice());
            let yes = matches!(answer, Ok(Response::Authenticated { .. }));
            assert_eq!(
                face(&answer).1 == PAM_SUCCESS,
                matches!(
                    answer,
                    Ok(Response::Authenticated {
                        method: Method::Face
                    })
                )
            );
            assert_eq!(
                typed(&answer).result == PAM_SUCCESS,
                matches!(
                    answer,
                    Ok(Response::Authenticated {
                        method: Method::Password | Method::Pin
                    })
                )
            );
            assert!(!yes || String::from_utf8_lossy(&bytes).contains("authenticated"));
            enrolled(answer);
        }
    }
}
