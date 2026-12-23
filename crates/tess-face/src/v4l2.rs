//! Real IR camera capture over V4L2 (safe wrapper around [`crate::v4l2_sys`]).

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::camera::{Camera, FrameStream};
use crate::camera_id::{CameraId, identify};
use crate::image::Gray;
use crate::v4l2_sys::{MmapStream, V4L2_PIX_FMT_GREY, enum_capture_pixelformats, set_grey_format};
use crate::{Error, Result};

const BUFFERS: u32 = 4;

pub struct V4l2Camera {
    device: Option<PathBuf>,
    width: u32,
    height: u32,
}

impl V4l2Camera {
    /// `device` of `None` picks the first node that offers 8-bit `GREY` capture (the IR sensor).
    pub fn new(device: Option<PathBuf>, width: u32, height: u32) -> Self {
        Self {
            device,
            width,
            height,
        }
    }

    fn resolve(&self) -> Result<PathBuf> {
        if let Some(d) = &self.device {
            return Ok(d.clone());
        }
        find_grey_node().ok_or_else(|| Error::Camera("no IR (GREY) video node found".into()))
    }
}

pub fn find_grey_node() -> Option<PathBuf> {
    let mut nodes: Vec<PathBuf> = std::fs::read_dir("/dev")
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("video"))
        })
        .collect();
    nodes.sort();
    nodes.into_iter().find(|p| offers_grey(p))
}

fn offers_grey(path: &Path) -> bool {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .ok()
        .and_then(|f| enum_capture_pixelformats(f.as_raw_fd()).ok())
        .is_some_and(|fmts| fmts.contains(&V4L2_PIX_FMT_GREY))
}

impl Camera for V4l2Camera {
    fn stream(&mut self) -> Result<Box<dyn FrameStream>> {
        let path = self.resolve()?;
        let cam = |e: std::io::Error| Error::Camera(format!("{}: {e}", path.display()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(cam)?;
        // Identified through the open file, so the node cannot be swapped afterwards.
        let node = file.metadata().map_err(cam)?.rdev();
        let camera = identify(
            Path::new("/sys"),
            nix::sys::stat::major(node),
            nix::sys::stat::minor(node),
        )?;
        let (w, h) = set_grey_format(file.as_raw_fd(), self.width, self.height).map_err(cam)?;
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

    fn next_frame(&mut self, deadline: Instant) -> Result<Option<Gray>> {
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(i32::MAX as u128) as i32;
        if left == 0 {
            return Ok(None);
        }
        match self.stream.dequeue(left, self.width * self.height) {
            Ok(Some(bytes)) => {
                self.taken = self.started.elapsed();
                Gray::new(self.width, self.height, bytes).map(Some)
            }
            Ok(None) => Ok(None),
            Err(e) => Err(Error::Camera(e.to_string())),
        }
    }
}
