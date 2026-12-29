//! IR face re-authentication for tess. Face never releases a secret; it only answers whether the
//! enrolled person is present and live, so it is offered only after a PIN or password sign-in.

#![deny(unsafe_code)]

pub mod align;
pub mod camera;
pub mod camera_id;
pub mod color;
pub mod image;
pub mod liveness;
pub mod models;
pub mod pipeline;
pub mod v4l2;
#[allow(unsafe_code, non_camel_case_types, dead_code)]
mod v4l2_sys;

pub use camera::{Camera, MockCamera};
pub use camera_id::CameraId;
pub use pipeline::{Ask, FaceConfig, Gallery, Halt, Pipeline, Template, Verdict};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("frame: {0}")]
    Frame(String),
    #[error("model: {0}")]
    Model(String),
    #[error("camera: {0}")]
    Camera(String),
    #[error("template: {0}")]
    Template(String),
    #[error("config: {0}")]
    Config(String),
    #[error("stopped")]
    Stopped,
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn load_config(path: &std::path::Path) -> Result<FaceConfig> {
    load_config_with_digest(path).map(|(config, _)| config)
}

pub fn load_config_with_digest(path: &std::path::Path) -> Result<(FaceConfig, String)> {
    use sha2::{Digest, Sha256};
    let text = std::fs::read_to_string(path)
        .map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    let config: FaceConfig = toml::from_str(&text).map_err(|e| Error::Config(e.to_string()))?;
    config.validate()?;
    Ok((config, format!("{:x}", Sha256::digest(text.as_bytes()))))
}

pub fn open_camera(cfg: &FaceConfig) -> Result<Box<dyn Camera>> {
    match cfg.camera.split_once(':') {
        Some(("mock", dir)) => Ok(Box::new(MockCamera::new(dir, Some(cfg.mock_fps)))),
        Some(("v4l2", dev)) => {
            let device = (dev != "auto").then(|| std::path::PathBuf::from(dev));
            Ok(Box::new(v4l2::V4l2Camera::new(device, 340, 340)))
        }
        _ => Err(Error::Config(format!(
            "unsupported camera {:?}",
            cfg.camera
        ))),
    }
}
