//! Real IR camera capture over V4L2 (safe wrapper around [`crate::v4l2_sys`]).

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::camera::{Camera, ColorStream, FrameStream, READ_SLICE};
use crate::camera_id::{CameraId, identify};
use crate::image::{Gray, Rgb};
use crate::v4l2_sys::{
    MmapStream, V4L2_PIX_FMT_GREY, V4L2_PIX_FMT_YUYV, enum_capture_pixelformats, frame_len,
    set_format,
};
use crate::{Error, Result};

const BUFFERS: u32 = 4;
/// Enough for a face at arm's length, and offered uncompressed even over USB 2.
const COLOR_SIZE: (u32, u32) = (640, 480);

pub struct V4l2Camera {
    device: Option<PathBuf>,
    preferred: Option<CameraId>,
    width: u32,
    height: u32,
}

impl V4l2Camera {
    /// `device` of `None` picks the first node that offers 8-bit `GREY` capture (the IR sensor).
    pub fn new(device: Option<PathBuf>, width: u32, height: u32) -> Self {
        Self {
            device,
            preferred: None,
            width,
            height,
        }
    }

    fn resolve(&self) -> Result<PathBuf> {
        if let Some(d) = &self.device {
            return Ok(d.clone());
        }
        let nodes = nodes_offering(V4L2_PIX_FMT_GREY);
        let same = |p: &&PathBuf| {
            self.preferred.is_some()
                && open(p).ok().and_then(|f| identify_open(&f).ok()) == self.preferred
        };
        nodes
            .iter()
            .find(same)
            .or(nodes.first())
            .cloned()
            .ok_or_else(|| Error::Camera("no IR (GREY) video node found".into()))
    }
}

pub fn find_grey_node() -> Option<PathBuf> {
    nodes_offering(V4L2_PIX_FMT_GREY).into_iter().next()
}

fn nodes_offering(format: u32) -> Vec<PathBuf> {
    let Ok(dir) = std::fs::read_dir("/dev") else {
        return Vec::new();
    };
    let mut nodes: Vec<PathBuf> = dir
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("video"))
        })
        .filter(|p| {
            open(p)
                .ok()
                .and_then(|f| enum_capture_pixelformats(f.as_raw_fd()).ok())
                .is_some_and(|fmts| fmts.contains(&format))
        })
        .collect();
    // video10 comes after video2.
    nodes.sort_by_key(|p| (p.as_os_str().len(), p.clone()));
    nodes
}

fn open(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}

/// Identified through the open file, so the node cannot be swapped afterwards.
fn identify_open(file: &File) -> Result<CameraId> {
    let node = file
        .metadata()
        .map_err(|e| Error::Camera(e.to_string()))?
        .rdev();
    identify(
        Path::new("/sys"),
        nix::sys::stat::major(node),
        nix::sys::stat::minor(node),
    )
}

fn wait_ms(deadline: Instant) -> i32 {
    deadline
        .saturating_duration_since(Instant::now())
        .as_millis()
        .min(i32::MAX as u128) as i32
}

fn read_frame(
    stream: &mut MmapStream,
    bytes: usize,
    deadline: Instant,
    keep: &dyn Fn() -> bool,
) -> Result<Option<Vec<u8>>> {
    while keep() {
        let wait = wait_ms(deadline).min(READ_SLICE.as_millis() as i32);
        if wait == 0 {
            break;
        }
        match stream.dequeue(wait, bytes) {
            Ok(Some(frame)) => return Ok(keep().then_some(frame)),
            Ok(None) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(Error::Camera(e.to_string())),
        }
    }
    Ok(None)
}

impl Camera for V4l2Camera {
    fn prefer(&mut self, id: Option<&CameraId>) {
        self.preferred = id.cloned();
    }

    fn stream(&mut self) -> Result<Box<dyn FrameStream>> {
        let path = self.resolve()?;
        let cam = |e: std::io::Error| Error::Camera(format!("{}: {e}", path.display()));
        let file = open(&path).map_err(cam)?;
        let camera = identify_open(&file)?;
        if self.preferred.as_ref().is_some_and(|id| *id != camera) {
            return Err(Error::Template(
                "this is not the camera you enrolled with".into(),
            ));
        }
        let (w, h) = set_format(file.as_raw_fd(), V4L2_PIX_FMT_GREY, self.width, self.height)
            .map_err(cam)?;
        let stream = MmapStream::start(file.as_raw_fd(), BUFFERS).map_err(cam)?;
        Ok(Box::new(V4l2Stream {
            stream,
            _file: file,
            camera,
            started: Instant::now(),
            taken: Duration::ZERO,
            width: w as usize,
            height: h as usize,
        }))
    }

    fn color(&mut self, like: &CameraId) -> Result<Option<Box<dyn ColorStream>>> {
        for path in nodes_offering(V4L2_PIX_FMT_YUYV) {
            let Ok(file) = open(&path) else { continue };
            // Another camera's color sensor could be shown a different picture.
            let Ok(camera) = identify_open(&file) else {
                continue;
            };
            if &camera != like {
                continue;
            }
            let cam = |e: std::io::Error| Error::Camera(format!("{}: {e}", path.display()));
            let (w, h) = set_format(
                file.as_raw_fd(),
                V4L2_PIX_FMT_YUYV,
                COLOR_SIZE.0,
                COLOR_SIZE.1,
            )
            .map_err(cam)?;
            let stream = MmapStream::start(file.as_raw_fd(), BUFFERS).map_err(cam)?;
            return Ok(Some(Box::new(V4l2Color {
                stream,
                _file: file,
                camera,
                width: w as usize,
                height: h as usize,
            })));
        }
        Ok(None)
    }
}

struct V4l2Color {
    stream: MmapStream,
    _file: File,
    camera: CameraId,
    width: usize,
    height: usize,
}

impl ColorStream for V4l2Color {
    fn camera(&self) -> &CameraId {
        &self.camera
    }
    fn read_while(&mut self, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<Option<Rgb>> {
        read_frame(
            &mut self.stream,
            frame_len(self.width, self.height, 2),
            deadline,
            keep,
        )?
        .map(|bytes| Rgb::from_yuyv(self.width, self.height, &bytes))
        .transpose()
    }
}

/// `stream` is declared before `_file` so it is dropped (STREAMOFF, munmap) while the fd is open.
struct V4l2Stream {
    stream: MmapStream,
    _file: File,
    camera: CameraId,
    started: Instant,
    taken: Duration,
    width: usize,
    height: usize,
}

impl FrameStream for V4l2Stream {
    fn time(&self) -> Duration {
        self.taken
    }

    fn camera(&self) -> &CameraId {
        &self.camera
    }

    fn read_while(&mut self, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<Option<Gray>> {
        read_frame(
            &mut self.stream,
            frame_len(self.width, self.height, 1),
            deadline,
            keep,
        )?
        .map(|bytes| {
            self.taken = self.started.elapsed();
            Gray::new(self.width, self.height, bytes)
        })
        .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v4l2_sys::driver::{Driver, start, waited};

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn infrared(width: usize, height: usize, driver: Driver) -> V4l2Stream {
        V4l2Stream {
            stream: start(driver).unwrap(),
            _file: File::open(".").unwrap(),
            camera: CameraId::Mock,
            started: Instant::now(),
            taken: Duration::ZERO,
            width,
            height,
        }
    }

    fn color(width: usize, height: usize, driver: Driver) -> V4l2Color {
        V4l2Color {
            stream: start(driver).unwrap(),
            _file: File::open(".").unwrap(),
            camera: CameraId::Mock,
            width,
            height,
        }
    }

    fn sends(bytes: u32) -> Driver {
        Driver {
            buffers: vec![64],
            frames: vec![(0, bytes)],
            ..Driver::default()
        }
    }

    #[test]
    fn a_whole_frame_becomes_a_picture() {
        let mut camera = infrared(4, 2, sends(8));
        assert_eq!(camera.next_frame(soon()).unwrap().unwrap().data.len(), 8);
        assert!(camera.time() > Duration::ZERO);
        drop(camera);
        let picture = color(4, 2, sends(16))
            .read_while(soon(), &|| true)
            .unwrap()
            .unwrap();
        assert_eq!(
            (picture.width, picture.height, picture.data.len()),
            (4, 2, 24)
        );
    }

    /// The last one has a length that was 4 bytes when it wrapped around, which crashed.
    #[test]
    fn a_size_that_does_not_match_the_frame_is_an_error() {
        for (width, height, bytes) in [(4, 2, 7), (0, 2, 0), (1 << 31, 1 << 31, 0)] {
            assert!(
                infrared(width, height, sends(bytes))
                    .next_frame(soon())
                    .is_err()
            );
        }
        for (width, height, bytes) in [
            (4, 2, 8),
            (3, 2, 12),
            (0, 0, 0),
            (4_294_836_226, 2_147_549_185, 4),
        ] {
            assert!(
                color(width, height, sends(bytes))
                    .read_while(soon(), &|| true)
                    .is_err()
            );
        }
    }

    #[test]
    fn nothing_is_waited_for_after_the_deadline() {
        let now = Instant::now();
        assert!(infrared(4, 2, sends(8)).next_frame(now).unwrap().is_none());
        assert!(
            color(4, 2, sends(16))
                .read_while(now, &|| true)
                .unwrap()
                .is_none()
        );
        assert_eq!(wait_ms(now), 0);
        assert!((4000..=5000).contains(&wait_ms(soon())));
        assert_eq!(wait_ms(now + Duration::from_secs(1 << 32)), i32::MAX);
    }

    #[test]
    fn a_stalled_sensor_checks_for_stop_between_short_polls() {
        use std::cell::Cell;
        for rgb in [false, true] {
            let stalled = Driver {
                buffers: vec![64],
                polls: vec![Ok(0), Ok(0)],
                ..Driver::default()
            };
            let calls = Cell::new(0);
            let keep = || {
                calls.set(calls.get() + 1);
                calls.get() <= 2
            };
            if rgb {
                assert!(
                    color(4, 2, stalled)
                        .read_while(soon(), &keep)
                        .unwrap()
                        .is_none()
                );
            } else {
                assert!(
                    infrared(4, 2, stalled)
                        .read_while(soon(), &keep)
                        .unwrap()
                        .is_none()
                );
            }
            assert_eq!(calls.get(), 3);
            let waits = waited();
            assert_eq!(waits.len(), 2);
            assert!(waits.iter().all(|ms| (0..=50).contains(ms)));
        }
    }
}
