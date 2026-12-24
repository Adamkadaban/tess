//! Frame sources. The pipeline only sees 8-bit IR frames in capture order, starting from a cold
//! stream (emitter off), exactly as a Windows-Hello-class camera delivers them.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::camera_id::CameraId;
use crate::image::{Gray, Rgb};
use crate::{Error, Result};

pub trait FrameStream {
    /// The camera these frames really come from, established from the open device.
    fn camera(&self) -> &CameraId;

    /// When the latest frame was taken, since the stream started.
    fn time(&self) -> Duration;

    /// The next frame, or `None` when the source has nothing more before `deadline`.
    fn next_frame(&mut self, deadline: Instant) -> Result<Option<Gray>>;
}

/// Pictures from the camera's ordinary color sensor.
pub trait ColorStream {
    fn next_frame(&mut self, deadline: Instant) -> Result<Option<Rgb>>;
}

pub trait Camera: Send {
    /// With several infrared cameras, use this one if it is there.
    fn prefer(&mut self, _id: Option<&CameraId>) {}

    fn stream(&mut self) -> Result<Box<dyn FrameStream>>;

    /// The color sensor of the very camera `like`, or `None` if it has none. Cameras such as the
    /// Logitech Brio cannot deliver infrared and color at once, so drop one stream before the other.
    fn color(&mut self, like: &CameraId) -> Result<Option<Box<dyn ColorStream>>>;
}

/// Replays a recorded or synthesized session: a directory of `NNNN.pgm` frames, and `color/NNNN.ppm`
/// if the camera is to have a color sensor. If `path` is a
/// symlink it is resolved at the start of every stream, so tests can switch what the "camera sees".
pub struct MockCamera {
    path: PathBuf,
    frame_interval: Option<Duration>,
}

impl MockCamera {
    pub fn new(path: impl Into<PathBuf>, realtime_fps: Option<u32>) -> Self {
        Self {
            path: path.into(),
            frame_interval: realtime_fps
                .filter(|&f| f > 0)
                .map(|f| Duration::from_secs_f64(1.0 / f64::from(f))),
        }
    }
}

pub fn session_frames(dir: &Path) -> Result<Vec<PathBuf>> {
    files(dir, "pgm")
}

fn files(dir: &Path, kind: &str) -> Result<Vec<PathBuf>> {
    let mut frames: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| Error::Camera(format!("{}: {e}", dir.display())))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == kind))
        .collect();
    frames.sort();
    Ok(frames)
}

impl Camera for MockCamera {
    fn stream(&mut self) -> Result<Box<dyn FrameStream>> {
        let dir = std::fs::canonicalize(&self.path)
            .map_err(|e| Error::Camera(format!("mock camera {}: {e}", self.path.display())))?;
        Ok(Box::new(MockStream {
            frames: session_frames(&dir)?.into_iter(),
            interval: self.frame_interval,
            next_due: Instant::now(),
            played: 0,
        }))
    }

    fn color(&mut self, _like: &CameraId) -> Result<Option<Box<dyn ColorStream>>> {
        let dir = self.path.join("color");
        if !dir.is_dir() {
            return Ok(None);
        }
        Ok(Some(Box::new(MockColor {
            frames: files(&dir, "ppm")?.into_iter(),
            interval: self.frame_interval,
        })))
    }
}

struct MockColor {
    frames: std::vec::IntoIter<PathBuf>,
    interval: Option<Duration>,
}

impl ColorStream for MockColor {
    fn next_frame(&mut self, deadline: Instant) -> Result<Option<Rgb>> {
        if let Some(wait) = self.interval {
            if Instant::now() + wait > deadline {
                return Ok(None);
            }
            std::thread::sleep(wait);
        }
        self.frames.next().map(|p| Rgb::read_ppm(&p)).transpose()
    }
}

struct MockStream {
    frames: std::vec::IntoIter<PathBuf>,
    interval: Option<Duration>,
    next_due: Instant,
    played: u32,
}

/// Recordings are made at this rate, whatever speed they are played back at.
pub const MOCK_FPS: u32 = 30;

impl FrameStream for MockStream {
    fn time(&self) -> Duration {
        Duration::from_secs(1) * self.played / MOCK_FPS
    }

    fn camera(&self) -> &CameraId {
        &CameraId::Mock
    }

    fn next_frame(&mut self, deadline: Instant) -> Result<Option<Gray>> {
        if let Some(iv) = self.interval {
            if self.next_due > deadline {
                return Ok(None);
            }
            let now = Instant::now();
            if self.next_due > now {
                std::thread::sleep(self.next_due - now);
            }
            self.next_due += iv;
        }
        match self.frames.next() {
            Some(p) => {
                self.played += 1;
                Gray::read_pgm(&p).map(Some)
            }
            None => Ok(None),
        }
    }
}
