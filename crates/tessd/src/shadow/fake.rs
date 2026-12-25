//! A libcrypt for Miri. What it does depends on the setting it is given.

use std::ptr::null_mut;

use super::*;

/// The real one takes 32 KiB.
const SCRATCH: usize = 512;

/// `out` at the start of a new scratch area, of which only that is initialized.
unsafe fn scratch(out: &[u8], len: usize, data: *mut *mut c_void, size: *mut c_int) -> *mut c_char {
    unsafe {
        assert!((*data).is_null() && *size == 0);
        let area = libc::malloc(len);
        area.cast::<u8>()
            .copy_from_nonoverlapping(out.as_ptr(), out.len());
        *data = area;
        *size = len as c_int;
        area.cast()
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn crypt_ra(
    phrase: *const c_char,
    setting: *const c_char,
    data: *mut *mut c_void,
    size: *mut c_int,
) -> *mut c_char {
    let phrase = unsafe { CStr::from_ptr(phrase) }.to_bytes();
    let setting = unsafe { CStr::from_ptr(setting) }.to_bytes();
    let area = |out: &[u8], len| unsafe { scratch(out, len, data, size) };
    match setting {
        b"no memory" => null_mut(),
        b"null but allocated" => {
            area(b"", SCRATCH);
            null_mut()
        }
        b"later in the area" => {
            let start = area(b"...hash\0", SCRATCH);
            unsafe { start.add(3) }
        }
        b"empty" => area(b"\0", 1),
        b"huge" => area(&[&[b'h'; 20_000][..], b"\0"].concat(), 20_001),
        b"not text" => area(b"\xff\xfe\0", SCRATCH),
        b"size not told" => {
            let start = area(b"hash\0", SCRATCH);
            unsafe { *size = -1 };
            start
        }
        b"no nul" => area(b"hash", 4),
        b"" | b"x" | b"$6$" | b"$nonsense$" => area(b"*0\0", SCRATCH),
        _ => {
            // Like the real one: the setting comes back at the start.
            let salt = setting.iter().rposition(|&b| b == b'$').unwrap() + 1;
            area(&[&setting[..salt], phrase, b"\0"].concat(), SCRATCH)
        }
    }
}

#[test]
fn every_answer_of_libcrypt_is_read_and_freed() {
    let crypt = |setting| crypt(b"secret", setting).map(|h| h.to_string());
    assert_eq!(crypt("no memory"), None);
    assert_eq!(crypt("null but allocated"), None);
    assert_eq!(crypt("later in the area").unwrap(), "hash");
    assert_eq!(crypt("empty").unwrap(), "");
    assert_eq!(crypt("huge").unwrap().len(), 20_000);
    assert_eq!(crypt("not text").unwrap(), "\u{fffd}\u{fffd}");
    assert_eq!(crypt("size not told").unwrap(), "hash");
    assert_eq!(crypt("$nonsense$"), None);
    assert_eq!(crypt("a\0b"), None);
}

#[test]
fn passwords_may_be_empty_huge_or_not_text() {
    for password in [&b""[..], &[b'p'; 200], b"\xff\xfe"] {
        assert!(crypt(password, "$6$salt$").unwrap().starts_with("$6$salt$"));
    }
}

/// libcrypt promises a NUL. This shows that Miri would notice if it was missing: `verify/miri.sh` expects it to
/// fail.
#[test]
#[ignore = "undefined behavior on purpose"]
fn broken_promise_no_nul() {
    crypt(b"secret", "no nul");
}
