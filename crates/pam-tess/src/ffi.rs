//! The minimal slice of the Linux-PAM module ABI this module uses. All `unsafe` in the crate lives
//! here, behind safe wrappers.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use zeroize::Zeroizing;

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

pub const PAM_UPDATE_AUTHTOK: c_int = 0x2000;
pub const PAM_SILENT: c_int = 0x8000;

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_get_user(pamh: *mut PamHandle, user: *mut *const c_char, prompt: *const c_char)
    -> c_int;
    fn pam_get_item(pamh: *const PamHandle, item_type: c_int, item: *mut *const c_void) -> c_int;
    fn pam_set_item(pamh: *mut PamHandle, item_type: c_int, item: *const c_void) -> c_int;
    fn pam_get_authtok(
        pamh: *mut PamHandle,
        item: c_int,
        authtok: *mut *const c_char,
        prompt: *const c_char,
    ) -> c_int;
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

    fn string_item(&self, item: c_int) -> Option<Zeroizing<String>> {
        let mut p: *const c_void = std::ptr::null();
        // SAFETY: valid handle; string items are NUL-terminated and owned by libpam.
        let rc = unsafe { pam_get_item(self.h, item, &mut p) };
        if rc != PAM_SUCCESS || p.is_null() {
            return None;
        }
        // SAFETY: as above.
        let s = unsafe { CStr::from_ptr(p.cast()) }.to_str().ok()?;
        Some(Zeroizing::new(s.to_string()))
    }

    pub fn service(&self) -> Option<String> {
        self.string_item(PAM_SERVICE).map(|s| s.to_string())
    }

    pub fn rhost(&self) -> Option<String> {
        self.string_item(PAM_RHOST)
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn authtok_item(&self) -> Option<Zeroizing<String>> {
        self.string_item(PAM_AUTHTOK).filter(|s| !s.is_empty())
    }

    pub fn old_authtok_item(&self) -> Option<Zeroizing<String>> {
        self.string_item(PAM_OLDAUTHTOK).filter(|s| !s.is_empty())
    }

    /// Returns a cached `PAM_AUTHTOK` if an earlier module set one, otherwise prompts.
    pub fn get_authtok(&self, prompt: &str) -> Option<Zeroizing<String>> {
        let prompt = CString::new(prompt).ok()?;
        let mut p: *const c_char = std::ptr::null();
        // SAFETY: valid handle and NUL-terminated prompt; libpam owns the token.
        let rc = unsafe { pam_get_authtok(self.h, PAM_AUTHTOK, &mut p, prompt.as_ptr()) };
        if rc != PAM_SUCCESS || p.is_null() {
            return None;
        }
        // SAFETY: non-null NUL-terminated string owned by libpam.
        let s = unsafe { CStr::from_ptr(p) }.to_str().ok()?;
        (!s.is_empty()).then(|| Zeroizing::new(s.to_string()))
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
