//! Verify a login password against `/etc/shadow` with libxcrypt's `crypt_ra`, the same primitive
//! `pam_unix` uses, so every hash scheme the system supports (yescrypt, sha512crypt, ...) works.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[link(name = "crypt")]
unsafe extern "C" {
    fn crypt_ra(
        phrase: *const c_char,
        setting: *const c_char,
        data: *mut *mut c_void,
        size: *mut c_int,
    ) -> *mut c_char;
}

const SHADOW: &str = "/etc/shadow";

/// What `/etc/shadow` says about an account.
#[derive(Debug, PartialEq, Eq)]
pub enum Account {
    /// Has a password that can be checked.
    Usable,
    /// An administrator locked it.
    Locked,
    /// Has no password here, for example because it comes from a server.
    Elsewhere,
}

pub fn account(user: &str) -> Account {
    account_with(shadow_hash(user))
}

fn account_with(hash: Option<Zeroizing<String>>) -> Account {
    match hash {
        Some(h) if h.starts_with(['!', '*']) => Account::Locked,
        Some(h) if !h.is_empty() => Account::Usable,
        _ => Account::Elsewhere,
    }
}

pub fn verify(user: &str, password: &[u8]) -> bool {
    match shadow_hash(user) {
        Some(hash) => hash_matches(&hash, password),
        None => false,
    }
}

fn hash_matches(hash: &str, password: &[u8]) -> bool {
    // Locked ("!", "!!...") or disabled ("*") accounts never verify.
    if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
        return false;
    }
    match crypt(password, hash) {
        Some(computed) => computed.as_bytes().ct_eq(hash.as_bytes()).into(),
        None => false,
    }
}

fn shadow_hash(user: &str) -> Option<Zeroizing<String>> {
    let contents = Zeroizing::new(std::fs::read_to_string(SHADOW).ok()?);
    hash_in(&contents, user)
}

fn hash_in(shadow: &str, user: &str) -> Option<Zeroizing<String>> {
    shadow.lines().find_map(|line| {
        let mut fields = line.splitn(3, ':');
        (fields.next()? == user).then(|| Zeroizing::new(fields.next().unwrap_or("").to_string()))
    })
}

fn crypt(password: &[u8], setting: &str) -> Option<Zeroizing<String>> {
    if password.contains(&0) {
        return None;
    }
    let phrase = Zeroizing::new(CString::new(password.to_vec()).ok()?.into_bytes_with_nul());
    let setting = CString::new(setting).ok()?;
    let mut data: *mut c_void = std::ptr::null_mut();
    let mut size: c_int = 0;
    // SAFETY: both strings are NUL-terminated and outlive the call; `data`/`size` start null/0 so
    // crypt_ra allocates its own scratch area, which we free below after copying the result out.
    let out = unsafe {
        crypt_ra(
            phrase.as_ptr().cast(),
            setting.as_ptr(),
            &mut data,
            &mut size,
        )
    };
    let result = if out.is_null() {
        None
    } else {
        // SAFETY: crypt_ra returned a NUL-terminated string inside `data`, still allocated here.
        let s = unsafe { CStr::from_ptr(out) }
            .to_string_lossy()
            .into_owned();
        // A leading '*' is libxcrypt's failure token.
        (!s.starts_with('*')).then(|| Zeroizing::new(s))
    };
    if !data.is_null() {
        // SAFETY: the scratch area holds hash state; wipe it before returning it to the allocator.
        unsafe {
            std::ptr::write_bytes(data.cast::<u8>(), 0, size.max(0) as usize);
            libc::free(data);
        }
    }
    result
}

#[cfg(miri)]
mod fake;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_is_usable_only_with_a_password_that_is_not_locked() {
        let shadow = "root:*:1:0\nalice:$y$x:1:0\nal:!$y$x:1:0\nbob::1:0\neve\n:$y$z:1\n";
        let account = |user| account_with(hash_in(shadow, user));
        assert_eq!(account("alice"), Account::Usable);
        assert_eq!(account("al"), Account::Locked);
        assert_eq!(account("root"), Account::Locked);
        for elsewhere in ["bob", "eve", "carol", "alic", "alice:$y$x"] {
            assert_eq!(account(elsewhere), Account::Elsewhere, "{elsewhere}");
        }
        assert_eq!(hash_in(shadow, "alice").unwrap().as_str(), "$y$x");
    }

    #[test]
    fn only_the_right_password_opens_a_usable_account() {
        let setting = "$6$saltsalt$";
        let hash = crypt(b"right", setting).unwrap();
        assert!(hash_matches(&hash, b"right"));
        assert!(!hash_matches(&hash, b"wrong"));
        assert!(!hash_matches(&hash, b""));
        // `crypt` itself would answer with something for these.
        for locked in [format!("!{}", *hash), format!("*{}", *hash)] {
            assert!(!hash_matches(&locked, b"right"));
        }
        for unusable in ["", "!", "*", "*0", "x", "$6$", "$nonsense$"] {
            assert!(!hash_matches(unusable, b""), "{unusable}");
            assert!(!hash_matches(unusable, b"x"), "{unusable}");
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "needs the real libcrypt")]
    fn crypt_matches_openssl_sha512_vector() {
        // `openssl passwd -6 -salt saltsalt "Hello world!"`
        let setting = "$6$saltsalt$";
        let hash = crypt(b"Hello world!", setting).unwrap();
        assert_eq!(
            hash.as_str(),
            "$6$saltsalt$pn.eNCAqRIao3pxsOGdjVa9wVR7Rb/3WnbxOluoQKVZPzLuyetx3yF6VIZDfQnn/arrFVfrq3BqRb9gLqhI5z0"
        );
    }

    #[test]
    fn nul_in_password_is_rejected() {
        assert!(crypt(b"a\0b", "$6$saltsalt$").is_none());
    }
}
