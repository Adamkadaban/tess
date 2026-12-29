//! A libpam for tests. These symbols win over the ones of the real library, natively and in Miri.

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::null;

use super::*;

const PAM_USER: c_int = 2;
const PAM_BAD_ITEM: c_int = 29;

/// What libpam has for an item.
#[derive(Clone, Default)]
pub enum Item {
    #[default]
    Unset,
    Fails,
    /// Bytes as C has them, with the NUL.
    Is(Vec<u8>),
}

impl From<&str> for Item {
    fn from(text: &str) -> Self {
        Self::Is([text.as_bytes(), b"\0"].concat())
    }
}

#[derive(Default)]
pub struct Libpam {
    pub items: RefCell<Vec<(c_int, Item)>>,
    /// What someone types at the prompt.
    pub typed: Item,
    pub prompts: RefCell<Vec<String>>,
    pub messages: RefCell<Vec<(c_int, String)>>,
    pub clear_fails: bool,
}

impl Libpam {
    pub fn with(user: impl Into<Item>, service: impl Into<Item>) -> Self {
        let items = vec![(PAM_USER, user.into()), (PAM_SERVICE, service.into())];
        Self {
            items: items.into(),
            ..Self::default()
        }
    }

    pub fn handle(&self) -> *mut PamHandle {
        std::ptr::from_ref(self).cast_mut().cast()
    }

    pub fn has(&self, item: c_int) -> bool {
        self.items.borrow().iter().any(|(i, _)| *i == item)
    }

    fn get(&self, item: c_int, out: *mut *const c_char) -> c_int {
        let items = self.items.borrow();
        let found = items.iter().find(|(i, _)| *i == item).map(|(_, v)| v);
        let (rc, p) = match found {
            None | Some(Item::Unset) => (PAM_SUCCESS, null()),
            // libpam may leave something behind when it fails. It must not be read.
            Some(Item::Fails) => (PAM_BAD_ITEM, std::ptr::dangling()),
            Some(Item::Is(bytes)) => (PAM_SUCCESS, bytes.as_ptr().cast()),
        };
        unsafe { *out = p };
        rc
    }
}

unsafe fn libpam<'a>(h: *const PamHandle) -> &'a Libpam {
    unsafe { &*h.cast::<Libpam>() }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn pam_get_user(
    h: *mut PamHandle,
    user: *mut *const c_char,
    _: *const c_char,
) -> c_int {
    unsafe { libpam(h) }.get(PAM_USER, user)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn pam_get_item(
    h: *const PamHandle,
    item: c_int,
    out: *mut *const c_void,
) -> c_int {
    unsafe { libpam(h) }.get(item, out.cast())
}

#[unsafe(no_mangle)]
unsafe extern "C" fn pam_set_item(h: *mut PamHandle, item: c_int, value: *const c_void) -> c_int {
    let libpam = unsafe { libpam(h) };
    if value.is_null() && libpam.clear_fails {
        return PAM_BAD_ITEM;
    }
    // Frees the copy, so that Miri notices if someone still uses it.
    let mut items = libpam.items.borrow_mut();
    items.retain(|(i, _)| *i != item);
    if !value.is_null() {
        let bytes = unsafe { CStr::from_ptr(value.cast()) }
            .to_bytes_with_nul()
            .to_vec();
        items.push((item, Item::Is(bytes)));
    }
    PAM_SUCCESS
}

#[unsafe(no_mangle)]
unsafe extern "C" fn pam_prompt(
    h: *mut PamHandle,
    style: c_int,
    response: *mut *mut c_char,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    assert_eq!(unsafe { CStr::from_ptr(fmt) }, c"%s");
    let text = unsafe { CStr::from_ptr(args.next_arg::<*const c_char>()) };
    let text = text.to_str().unwrap().into();
    let libpam = unsafe { libpam(h) };
    if style == PAM_PROMPT_ECHO_OFF {
        assert!(!response.is_null());
        libpam.prompts.borrow_mut().push(text);
        match &libpam.typed {
            Item::Fails => return PAM_BAD_ITEM,
            Item::Unset => unsafe { *response = std::ptr::null_mut() },
            Item::Is(bytes) => unsafe {
                let p = libc::malloc(bytes.len()).cast::<u8>();
                assert!(!p.is_null());
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
                *response = p.cast();
            },
        }
    } else {
        assert!(response.is_null());
        libpam.messages.borrow_mut().push((style, text));
    }
    PAM_SUCCESS
}

fn pam(libpam: &Libpam) -> Pam {
    unsafe { Pam::from_raw(libpam.handle()) }.unwrap()
}

#[test]
fn items_may_be_unset_empty_huge_or_not_text() {
    let huge = "x".repeat(10_000);
    let cases = [
        (Item::Unset, None, None),
        (Item::Fails, None, None),
        (Item::from(""), None, Some("")),
        (Item::from("alice"), Some("alice"), Some("alice")),
        (
            Item::from(huge.as_str()),
            Some(huge.as_str()),
            Some(huge.as_str()),
        ),
        (Item::Is(b"\xff\xfe\0".to_vec()), None, None),
        (Item::Is(b"a\0rest\0".to_vec()), Some("a"), Some("a")),
    ];
    for (item, not_empty, any) in cases {
        let c = Libpam::with(item.clone(), item.clone());
        c.items
            .borrow_mut()
            .extend([PAM_RHOST, PAM_OLDAUTHTOK].map(|i| (i, item.clone())));
        let unreadable = matches!(&item, Item::Fails)
            || matches!(&item, Item::Is(b) if std::str::from_utf8(b).is_err());
        let c = Libpam { typed: item, ..c };
        let pam = pam(&c);
        assert_eq!(pam.service().as_deref(), any.filter(|s| !s.is_empty()));
        assert_eq!(pam.user().as_deref(), not_empty);
        assert_eq!(
            pam.rhost().as_ref().map(|s| s.as_deref()),
            if unreadable { Err(&()) } else { Ok(not_empty) }
        );
        assert_eq!(
            pam.old_authtok_item().as_deref().map(String::as_str),
            not_empty
        );
        assert!(pam.authtok_item().is_none());
        assert_eq!(
            pam.prompt_secret("PIN: ").as_deref().map(String::as_str),
            not_empty
        );
        assert!(pam.authtok_item().is_none());
        if let Some(password) = not_empty {
            assert!(pam.remember_password(password));
            assert_eq!(
                pam.authtok_item().as_deref().map(String::as_str),
                Some(password)
            );
        }
        assert!(pam.clear_authtok());
        assert!(pam.authtok_item().is_none());
    }
}

#[test]
fn what_was_read_outlives_the_copy_of_libpam() {
    let c = Libpam {
        typed: "4829".into(),
        ..Libpam::default()
    };
    let pam = pam(&c);
    let token = pam.prompt_secret("PIN: ").unwrap();
    pam.clear_authtok();
    assert_eq!(*token, "4829");
}

#[test]
fn messages_reach_the_user_as_they_are() {
    let c = Libpam::default();
    let pam = pam(&c);
    pam.info("100%s %n");
    pam.error("");
    pam.info("cut\0off");
    let said = [(PAM_TEXT_INFO, "100%s %n"), (PAM_ERROR_MSG, "")];
    assert_eq!(*c.messages.borrow(), said.map(|(k, t)| (k, t.to_string())));
    assert!(pam.prompt_secret("a\0b").is_none());
}

#[test]
fn no_handle_and_odd_arguments() {
    assert!(unsafe { Pam::from_raw(std::ptr::null_mut()) }.is_none());
    let long = CString::new("y".repeat(10_000)).unwrap();
    let argv = [
        c"face".as_ptr(),
        null(),
        c"".as_ptr(),
        c"\xff".as_ptr(),
        long.as_ptr(),
    ];
    let read = |argc, argv| unsafe { args(argc, argv) };
    assert!(read(3, null()).is_empty());
    assert!(read(0, argv.as_ptr()).is_empty());
    assert!(read(-1, argv.as_ptr()).is_empty());
    assert_eq!(read(1, argv.as_ptr()), ["face"]);
    assert_eq!(
        read(5, argv.as_ptr()),
        ["face", "", "\u{fffd}", long.to_str().unwrap()]
    );
}

/// libpam promises a NUL. This shows that Miri would notice if one was missing: `verify/miri.sh` expects it to fail.
#[test]
#[ignore = "undefined behavior on purpose"]
fn broken_promise_no_nul() {
    pam(&Libpam::with(Item::Is(b"alice".to_vec()), Item::Unset)).user();
}
