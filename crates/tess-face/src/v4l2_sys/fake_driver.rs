//! A camera driver for tests, which can also misbehave. Miri checks what [`super`] does with it.

use std::cell::RefCell;

use libc::{c_int, c_void, off_t, pollfd, size_t};
use nix::errno::Errno;

use super::*;

#[derive(Default)]
pub struct Driver {
    pub formats: Vec<u32>,
    /// What `S_FMT` makes of any wish.
    pub grants: v4l2_pix_format,
    /// The length of each buffer it says it has. One more than that is asked for fails.
    pub buffers: Vec<u32>,
    /// Says that it has this many instead.
    pub count: Option<u32>,
    pub streamon_fails: bool,
    /// How long each `poll` may take.
    pub waited: Vec<c_int>,
    /// `revents`, or an error.
    pub polls: Vec<Result<i16, i32>>,
    /// Index and length of the frames to come.
    pub frames: Vec<(u32, u32)>,
    pub mapped: Vec<(usize, usize)>,
    pub calls: Vec<String>,
}

thread_local!(static DRIVER: RefCell<Driver> = RefCell::default());

fn driver<T>(f: impl FnOnce(&mut Driver) -> T) -> T {
    DRIVER.with_borrow_mut(f)
}

type Done = nix::Result<c_int>;

pub unsafe fn vidioc_enum_fmt(_: c_int, desc: *mut v4l2_fmtdesc) -> Done {
    let desc = unsafe { &mut *desc };
    assert_eq!(desc.type_, V4L2_BUF_TYPE_VIDEO_CAPTURE);
    desc.pixelformat =
        driver(|d| d.formats.get(desc.index as usize).copied()).ok_or(Errno::EINVAL)?;
    Ok(0)
}

pub unsafe fn vidioc_s_fmt(_: c_int, fmt: *mut v4l2_format) -> Done {
    let fmt = unsafe { &mut *fmt };
    assert_eq!(fmt.type_, V4L2_BUF_TYPE_VIDEO_CAPTURE);
    let pix = fmt.fmt.as_mut_ptr().cast::<v4l2_pix_format>();
    let wish = unsafe { pix.read_unaligned() };
    let wish = (wish.pixelformat, wish.width, wish.height, wish.field);
    assert_eq!(wish, (V4L2_PIX_FMT_GREY, 340, 300, 1));
    unsafe { pix.write_unaligned(driver(|d| d.grants)) };
    Ok(0)
}

pub unsafe fn vidioc_reqbufs(_: c_int, req: *mut v4l2_requestbuffers) -> Done {
    let req = unsafe { &mut *req };
    assert_eq!(
        (req.type_, req.memory),
        (V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_MEMORY_MMAP)
    );
    assert_eq!(req.count, 4);
    req.count = driver(|d| d.count.unwrap_or(d.buffers.len() as u32));
    Ok(0)
}

/// All of the calls say which kind of buffer they are about.
fn is_capture(buf: &v4l2_buffer) {
    assert_eq!(
        (buf.type_, buf.memory),
        (V4L2_BUF_TYPE_VIDEO_CAPTURE, V4L2_MEMORY_MMAP)
    );
}

pub unsafe fn vidioc_querybuf(_: c_int, buf: *mut v4l2_buffer) -> Done {
    let buf = unsafe { &mut *buf };
    is_capture(buf);
    buf.length = driver(|d| d.buffers.get(buf.index as usize).copied()).ok_or(Errno::EINVAL)?;
    // Only the first four bytes of the union are the offset.
    let offset = (4096 * (buf.index + 1)).to_ne_bytes();
    buf.m = u64::from_ne_bytes([offset, [0xff; 4]].concat().try_into().unwrap());
    Ok(0)
}

pub unsafe fn vidioc_qbuf(_: c_int, buf: *mut v4l2_buffer) -> Done {
    let buf = unsafe { &*buf };
    is_capture(buf);
    let index = buf.index;
    driver(|d| d.calls.push(format!("queue {index}")));
    Ok(0)
}

pub unsafe fn vidioc_dqbuf(_: c_int, buf: *mut v4l2_buffer) -> Done {
    let buf = unsafe { &mut *buf };
    is_capture(buf);
    (buf.index, buf.bytesused) = driver(|d| d.frames.remove(0));
    Ok(0)
}

pub unsafe fn vidioc_streamon(_: c_int, kind: *const i32) -> Done {
    assert_eq!(unsafe { *kind }, V4L2_BUF_TYPE_VIDEO_CAPTURE as i32);
    driver(|d| {
        d.calls.push("on".into());
        if d.streamon_fails {
            Err(Errno::EIO)
        } else {
            Ok(0)
        }
    })
}

pub unsafe fn vidioc_streamoff(_: c_int, kind: *const i32) -> Done {
    assert_eq!(unsafe { *kind }, V4L2_BUF_TYPE_VIDEO_CAPTURE as i32);
    driver(|d| d.calls.push("off".into()));
    Ok(0)
}

/// Fails as the kernel does for a length of zero, and for one that the memory has no room for.
pub unsafe fn mmap(
    at: *mut c_void,
    len: size_t,
    protection: c_int,
    flags: c_int,
    _: c_int,
    offset: off_t,
) -> *mut c_void {
    assert!(at.is_null());
    assert_eq!(
        (protection, flags),
        (libc::PROT_READ | libc::PROT_WRITE, libc::MAP_SHARED)
    );
    let error = match len {
        0 => libc::EINVAL,
        n if n > 1 << 20 => libc::ENOMEM,
        _ => {
            // Exactly as long, so that Miri notices one byte too many.
            let memory =
                Box::into_raw(vec![offset as u8 + (offset >> 12) as u8; len].into_boxed_slice());
            driver(|d| d.mapped.push((memory.cast::<u8>().addr(), len)));
            return memory.cast();
        }
    };
    unsafe { *libc::__errno_location() = error };
    libc::MAP_FAILED
}

pub unsafe fn munmap(at: *mut c_void, len: size_t) -> c_int {
    driver(|d| {
        let mapped = d.mapped.iter().position(|m| *m == (at.addr(), len));
        d.mapped
            .remove(mapped.expect("unmapped once, as it was mapped"));
        d.calls.push("unmap".into());
    });
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(at.cast::<u8>(), len)) });
    0
}

pub unsafe fn poll(fds: *mut pollfd, count: libc::nfds_t, timeout: c_int) -> c_int {
    assert_eq!(count, 1);
    driver(|d| d.waited.push(timeout));
    match driver(|d| {
        if d.polls.is_empty() {
            Ok(libc::POLLIN)
        } else {
            d.polls.remove(0)
        }
    }) {
        Ok(revents) => {
            unsafe { (*fds).revents = revents };
            i32::from(revents != 0)
        }
        Err(e) => {
            unsafe { *libc::__errno_location() = e };
            -1
        }
    }
}

pub fn start(with: Driver) -> std::io::Result<MmapStream> {
    assert!(all_unmapped(), "one stream at a time");
    DRIVER.set(with);
    MmapStream::start(3, 4)
}

fn calls() -> String {
    driver(|d| std::mem::take(&mut d.calls)).join(", ")
}

pub fn waited() -> Vec<c_int> {
    driver(|d| d.waited.clone())
}

fn all_unmapped() -> bool {
    driver(|d| d.mapped.is_empty())
}

#[test]
fn frames_come_from_the_buffer_that_the_driver_names() {
    let mut stream = start(Driver {
        buffers: vec![16, 20],
        frames: vec![(1, 16), (0, 16), (0, 16)],
        ..Driver::default()
    })
    .unwrap();
    assert_eq!(calls(), "queue 0, queue 1, on");
    for buffer in [2, 1, 1] {
        assert_eq!(stream.dequeue(1000, 16).unwrap().unwrap(), [buffer; 16]);
    }
    assert_eq!(calls(), "queue 1, queue 0, queue 0");
    drop(stream);
    assert_eq!(calls(), "off, unmap, unmap");
    assert!(all_unmapped());
}

#[test]
fn a_frame_or_buffer_that_cannot_be_is_an_error() {
    let mut stream = start(Driver {
        buffers: vec![16, 16],
        frames: vec![
            (0, 15),
            (0, 17),
            (0, 0),
            (0, u32::MAX),
            (1, 32),
            (2, 16),
            (u32::MAX, 16),
        ],
        ..Driver::default()
    })
    .unwrap();
    for expected in [16, 16, 16, 16, 32, 16, 16] {
        assert!(stream.dequeue(1000, expected).is_err());
    }
    assert_eq!(
        calls(),
        "queue 0, queue 1, on, queue 0, queue 0, queue 0, queue 0, queue 1"
    );
    drop(stream);
    assert!(all_unmapped());
}

#[test]
fn a_failed_start_unmaps_what_it_mapped() {
    let start = |with| start(with).map(drop).unwrap_err();
    let cases = [
        // More buffers than it has, also far more.
        (vec![16, 16], Some(3), false, 2),
        (vec![16, 16], Some(u32::MAX), false, 2),
        (vec![16, 0], None, false, 1),
        (vec![16, 16, u32::MAX], None, false, 2),
        (vec![16], None, true, 1),
        (vec![], None, false, 0),
    ];
    for (buffers, count, streamon_fails, unmapped) in cases {
        start(Driver {
            buffers,
            count,
            streamon_fails,
            ..Driver::default()
        });
        let calls = calls();
        assert_eq!(calls.matches("unmap").count(), unmapped, "{calls}");
        assert!(!calls.contains("off") && all_unmapped());
    }
}

#[test]
fn waiting_ends_with_a_frame_the_time_or_an_error() {
    let ready = |polls| {
        DRIVER.set(Driver {
            polls,
            ..Driver::default()
        });
        poll_readable(3, 1000).map_err(|_| ())
    };
    assert_eq!(ready(vec![Ok(libc::POLLIN)]), Ok(true));
    assert_eq!(ready(vec![Ok(libc::POLLIN | libc::POLLERR)]), Ok(true));
    assert_eq!(ready(vec![Ok(0)]), Ok(false));
    assert_eq!(ready(vec![Ok(libc::POLLPRI)]), Ok(false));
    assert_eq!(ready(vec![Err(libc::EINTR), Ok(libc::POLLIN)]), Ok(true));
    assert_eq!(ready(vec![Err(libc::EBADF)]), Err(()));
    for broken in [libc::POLLERR, libc::POLLHUP, libc::POLLNVAL] {
        assert_eq!(ready(vec![Ok(broken)]), Err(()));
    }

    let waits = |timeout| {
        DRIVER.set(Driver::default());
        poll_readable(3, timeout).unwrap();
        driver(|d| d.waited[0])
    };
    assert_eq!((waits(-1), waits(0)), (-1, 0));
    assert!((1..=60_000).contains(&waits(60_000)));

    let mut stream = start(Driver {
        buffers: vec![16],
        polls: vec![Ok(0)],
        ..Driver::default()
    })
    .unwrap();
    assert!(stream.dequeue(0, 16).unwrap().is_none());
}

#[test]
fn only_the_format_that_was_asked_for_is_used() {
    let grant = |pixelformat, width| {
        let grants = v4l2_pix_format {
            pixelformat,
            width,
            height: 340,
            ..Default::default()
        };
        DRIVER.set(Driver {
            grants,
            formats: vec![1, pixelformat],
            ..Driver::default()
        });
        set_format(3, V4L2_PIX_FMT_GREY, 340, 300).map_err(|_| ())
    };
    assert_eq!(grant(V4L2_PIX_FMT_GREY, u32::MAX), Ok((u32::MAX, 340)));
    assert_eq!(
        enum_capture_pixelformats(3).unwrap(),
        [1, V4L2_PIX_FMT_GREY]
    );
    assert_eq!(grant(V4L2_PIX_FMT_YUYV, 340), Err(()));
    assert_eq!(V4L2_PIX_FMT_GREY.to_le_bytes(), *b"GREY");
}

#[test]
fn a_frame_too_large_to_exist_has_no_length() {
    assert_eq!(frame_len(1 << 31, 1 << 31, 4), usize::MAX);
    assert_eq!(frame_len(640, 480, 2), 614_400);
}

#[test]
fn a_driver_cannot_keep_format_discovery_running() {
    DRIVER.set(Driver {
        formats: vec![V4L2_PIX_FMT_GREY; 256],
        ..Driver::default()
    });
    assert_eq!(enum_capture_pixelformats(3).unwrap().len(), 256);
    DRIVER.set(Driver {
        formats: vec![V4L2_PIX_FMT_GREY; 257],
        ..Driver::default()
    });
    assert_eq!(
        enum_capture_pixelformats(3).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
}

/// The kernel promises that a mapping is as long as asked for. This shows that Miri would notice if one was
/// shorter: `verify/miri.sh` expects it to fail.
#[test]
#[ignore = "undefined behavior on purpose"]
fn broken_promise_short_mapping() {
    let mut stream = start(Driver {
        buffers: vec![16],
        frames: vec![(0, 17)],
        ..Driver::default()
    })
    .unwrap();
    stream.buffers[0].1 = 17;
    let _ = stream.dequeue(1000, 17);
}
