//! The minimal slice of the Linux-PAM module ABI this module uses. All `unsafe` in the crate lives
//! here, behind safe wrappers.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
pub struct PamHandle {
    _private: [u8; 0],
}

pub const PAM_SUCCESS: c_int = 0;
pub const PAM_AUTH_ERR: c_int = 7;
/// "Cannot decide right now": GNOME then leaves the service alone instead of retrying it.
pub const PAM_AUTHINFO_UNAVAIL: c_int = 9;
pub const PAM_IGNORE: c_int = 25;

const PAM_SERVICE: c_int = 1;
pub const PAM_RHOST: c_int = 4;
pub const PAM_AUTHTOK: c_int = 6;
pub const PAM_OLDAUTHTOK: c_int = 7;

const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;
const PAM_PROMPT_ECHO_OFF: c_int = 1;

pub const PAM_UPDATE_AUTHTOK: c_int = 0x2000;
pub const PAM_SILENT: c_int = 0x8000;

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_user(pamh: *mut PamHandle, user: *mut *const c_char, prompt: *const c_char)
    -> c_int;
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
    fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
    // pam_info/pam_error are macros in <security/pam_ext.h>; pam_prompt is the exported symbol.
    fn pam_prompt(
        pamh: *mut PamHandle,
        style: c_int,
        response: *mut *mut c_char,
        fmt: *const c_char,
        ...
    ) -> c_int;
}

pub struct Pam {
    h: *mut PamHandle,
}

#[cfg(kani)]
impl Pam {
    /// For proofs that replace everything it does.
    pub fn stubbed() -> Self {
        Self {
            h: std::ptr::null_mut(),
        }
    }
}

impl Pam {
    /// # Safety
    /// `h` must be the handle libpam passed to the current `pam_sm_*` call.
    pub unsafe fn from_raw(h: *mut PamHandle) -> Option<Self> {
        (!h.is_null()).then_some(Self { h })
    }

    pub fn user(&self) -> Option<String> {
        let mut p: *const c_char = std::ptr::null();
        // SAFETY: valid handle; libpam owns the returned string, which we copy immediately.
        let rc = unsafe { pam_get_user(self.h, &mut p, std::ptr::null()) };
        if rc != PAM_SUCCESS || p.is_null() {
            return None;
        }
        // SAFETY: non-null NUL-terminated string owned by libpam.
        let s = unsafe { CStr::from_ptr(p) }.to_str().ok()?.to_string();
        (!s.is_empty()).then_some(s)
    }

    fn string_item(&self, item: c_int) -> Result<Option<Zeroizing<String>>, ()> {
        let mut p: *const c_void = std::ptr::null();
        // SAFETY: valid handle; string items are NUL-terminated and owned by libpam.
        let rc = unsafe { pam_get_item(self.h, item, &mut p) };
        if rc != PAM_SUCCESS {
            return Err(());
        }
        if p.is_null() {
            return Ok(None);
        }
        // SAFETY: as above.
        let s = unsafe { CStr::from_ptr(p.cast()) }
            .to_str()
            .map_err(|_| ())?;
        Ok(Some(Zeroizing::new(s.to_string())))
    }

    pub fn service(&self) -> Option<String> {
        self.string_item(PAM_SERVICE)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    }

    pub fn rhost(&self) -> Result<Option<String>, ()> {
        self.string_item(PAM_RHOST)
            .map(|host| host.filter(|s| !s.is_empty()).map(|s| s.to_string()))
    }

    pub fn authtok_item(&self) -> Option<Zeroizing<String>> {
        self.string_item(PAM_AUTHTOK)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
    }

    pub fn old_authtok_item(&self) -> Option<Zeroizing<String>> {
        self.string_item(PAM_OLDAUTHTOK)
            .ok()
            .flatten()
            .filter(|s| !s.is_empty())
    }

    /// Do not put an unclassified reply in PAM_AUTHTOK. A later module could take a PIN for a keyring password.
    pub fn prompt_secret(&self, prompt: &str) -> Option<Zeroizing<String>> {
        let prompt = CString::new(prompt).ok()?;
        let mut p: *mut c_char = std::ptr::null_mut();
        // SAFETY: fixed format and one NUL-terminated argument; on success the caller owns the response.
        let rc = unsafe {
            pam_prompt(
                self.h,
                PAM_PROMPT_ECHO_OFF,
                &mut p,
                c"%s".as_ptr(),
                prompt.as_ptr(),
            )
        };
        if rc != PAM_SUCCESS || p.is_null() {
            return None;
        }
        // SAFETY: libpam returns a writable malloc-allocated NUL-terminated response. Wipe it even on invalid UTF-8.
        unsafe {
            let c = CStr::from_ptr(p);
            let len = c.to_bytes_with_nul().len();
            let owned = c
                .to_str()
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_owned()));
            std::slice::from_raw_parts_mut(p.cast::<u8>(), len).zeroize();
            libc::free(p.cast());
            owned
        }
    }

    pub fn cached_candidate(&self) -> Result<Option<Zeroizing<String>>, ()> {
        self.string_item(PAM_AUTHTOK)
    }

    pub fn remember_password(&self, password: &str) -> bool {
        let mut bytes = Zeroizing::new(password.as_bytes().to_vec());
        if bytes.contains(&0) {
            return false;
        }
        bytes.push(0);
        // SAFETY: pam_set_item copies the NUL-terminated value before it returns.
        unsafe { pam_set_item(self.h, PAM_AUTHTOK, bytes.as_ptr().cast()) == PAM_SUCCESS }
    }
    /// Drop the cached `PAM_AUTHTOK` (libpam wipes and frees its copy).
    pub fn clear_authtok(&self) -> bool {
        // SAFETY: a null item is the documented way to unset an item.
        unsafe { pam_set_item(self.h, PAM_AUTHTOK, std::ptr::null()) == PAM_SUCCESS }
    }

    pub fn info(&self, msg: &str) {
        self.message(PAM_TEXT_INFO, msg);
    }

    pub fn error(&self, msg: &str) {
        self.message(PAM_ERROR_MSG, msg);
    }

    fn message(&self, style: c_int, msg: &str) {
        if let Ok(c) = CString::new(msg) {
            // SAFETY: fixed "%s" format with one NUL-terminated argument; message styles take no
            // response, so a null response pointer is permitted.
            unsafe {
                pam_prompt(
                    self.h,
                    style,
                    std::ptr::null_mut(),
                    c"%s".as_ptr(),
                    c.as_ptr(),
                )
            };
        }
    }
}

/// # Safety
/// `argv` must hold `argc` valid NUL-terminated strings, as libpam guarantees.
pub unsafe fn args(argc: c_int, argv: *const *const c_char) -> Vec<String> {
    if argv.is_null() || argc <= 0 {
        return Vec::new();
    }
    (0..argc as usize)
        .filter_map(|i| {
            // SAFETY: caller contract.
            let p = unsafe { *argv.add(i) };
            (!p.is_null()).then(|| unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
        })
        .collect()
}

#[cfg(test)]
pub mod fake;
