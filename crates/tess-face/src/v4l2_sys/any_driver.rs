//! P14 for the camera, checked by Kani with a driver that answers anything: see `verify/kani.sh`.

use std::alloc::{Layout, alloc, dealloc};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

use libc::{c_int, c_void, off_t, pollfd, size_t};
use nix::errno::Errno;

use super::*;

/// Real mappings are longer. What matters is how a length compares to the others.
const LONGEST: u32 = 3;
const MOST: u32 = 2;

static MAPPED: AtomicUsize = AtomicUsize::new(0);
static GRANTED: AtomicU32 = AtomicU32::new(0);
static BYTESUSED: AtomicU32 = AtomicU32::new(0);

type Done = nix::Result<c_int>;

fn done() -> Done {
    if kani::any() {
        Ok(kani::any())
    } else {
        Err(Errno::EIO)
    }
}

pub unsafe fn vidioc_enum_fmt(_: c_int, _: *mut v4l2_fmtdesc) -> Done {
    Err(Errno::EINVAL)
}

/// The driver may fill in all of the union.
pub unsafe fn vidioc_s_fmt(_: c_int, fmt: *mut v4l2_format) -> Done {
    let granted: [u8; 200] = kani::any();
    let kind = [granted[8], granted[9], granted[10], granted[11]];
    GRANTED.store(u32::from_ne_bytes(kind), Relaxed);
    unsafe { (*fmt).fmt = granted };
    done()
}

pub unsafe fn vidioc_reqbufs(_: c_int, req: *mut v4l2_requestbuffers) -> Done {
    let count = kani::any();
    kani::assume(count <= MOST);
    unsafe { (*req).count = count };
    done()
}

pub unsafe fn vidioc_querybuf(_: c_int, buf: *mut v4l2_buffer) -> Done {
    unsafe { (*buf).length = kani::any() };
    unsafe { (*buf).m = kani::any() };
    done()
}

pub unsafe fn vidioc_qbuf(_: c_int, _: *mut v4l2_buffer) -> Done {
    done()
}

pub unsafe fn vidioc_dqbuf(_: c_int, buf: *mut v4l2_buffer) -> Done {
    let bytesused = kani::any();
    BYTESUSED.store(bytesused, Relaxed);
    unsafe { (*buf).index = kani::any() };
    unsafe { (*buf).bytesused = bytesused };
    done()
}

pub unsafe fn vidioc_streamon(_: c_int, _: *const i32) -> Done {
    done()
}

pub unsafe fn vidioc_streamoff(_: c_int, _: *const i32) -> Done {
    done()
}

pub unsafe fn mmap(
    _: *mut c_void,
    len: size_t,
    _: c_int,
    _: c_int,
    _: c_int,
    _: off_t,
) -> *mut c_void {
    if len == 0 || len > LONGEST as usize || kani::any() {
        return libc::MAP_FAILED;
    }
    MAPPED.fetch_add(1, Relaxed);
    unsafe { alloc(Layout::array::<u8>(len).unwrap()) }.cast()
}

/// Kani checks that this is the start and the length of something that is still mapped.
pub unsafe fn munmap(at: *mut c_void, len: size_t) -> c_int {
    unsafe { dealloc(at.cast(), Layout::array::<u8>(len).unwrap()) };
    MAPPED.fetch_sub(1, Relaxed);
    0
}

pub unsafe fn poll(_: *mut pollfd, _: libc::nfds_t, _: c_int) -> c_int {
    unreachable!("replaced as a whole, because Kani has no clock")
}

fn ready(_: RawFd, _: i32) -> io::Result<bool> {
    if kani::any() {
        Ok(kani::any())
    } else {
        Err(io::ErrorKind::Other.into())
    }
}

fn format(_: std::fmt::Arguments<'_>) -> String {
    String::new()
}

fn os_error() -> io::Error {
    io::ErrorKind::Other.into()
}

/// Whatever the driver answers, only mapped memory is read, a frame has the length that was expected, and
/// everything is unmapped once.
#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(poll_readable, ready)]
#[kani::stub(std::fmt::format, format)]
#[kani::stub(last_error, os_error)]
fn only_mapped_memory_is_read() {
    let expected: usize = kani::any();
    kani::assume(expected <= LONGEST as usize + 1);
    if let Ok(mut stream) = MmapStream::start(3, kani::any()) {
        let lengths = stream.buffers.len();
        kani::cover!(lengths == MOST as usize, "all buffers");
        match stream.dequeue(kani::any(), expected) {
            Ok(Some(frame)) => {
                kani::cover!(expected == LONGEST as usize, "a frame");
                assert!(frame.len() == expected);
                assert!(BYTESUSED.load(Relaxed) as usize == expected);
            }
            Ok(None) => kani::cover!(true, "nothing in time"),
            Err(_) => kani::cover!(BYTESUSED.load(Relaxed) > LONGEST, "too long"),
        }
    } else {
        kani::cover!(true, "no stream");
    }
    assert!(MAPPED.load(Relaxed) == 0);
}

/// No size that a driver can grant gives a wrong length, in particular not one that is too short.
#[kani::proof]
fn a_frame_length_is_right_or_impossible() {
    let (w, h): (u32, u32) = (kani::any(), kani::any());
    for bytes_per_pixel in [1, 2] {
        let len = frame_len(w as usize, h as usize, bytes_per_pixel);
        let exact = u128::from(w) * u128::from(h) * bytes_per_pixel as u128;
        kani::cover!(exact > usize::MAX as u128, "does not fit");
        kani::cover!(exact == 614_400, "VGA in color");
        assert!(len as u128 == exact || (len == usize::MAX && exact > usize::MAX as u128));
        // `bytesused` has 32 bits.
        assert!(exact <= u128::from(u32::MAX) || len > u32::MAX as usize);
    }
}

#[kani::proof]
#[kani::unwind(2)]
#[kani::stub(std::fmt::format, format)]
fn a_format_is_as_asked_for_or_refused() {
    let wanted = kani::any();
    let set = set_format(3, wanted, kani::any(), kani::any());
    kani::cover!(set.is_ok(), "granted");
    kani::cover!(set.is_err() && GRANTED.load(Relaxed) != wanted, "refused");
    assert!(set.is_err() || GRANTED.load(Relaxed) == wanted);
}
