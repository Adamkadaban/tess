//! Biometric re-authentication. Face never releases the keyring secret: it only answers "is the
//! enrolled user present and live right now", and tessd consults it only after a PIN or password
//! sign-in this boot.

use std::path::Path;

pub use tess_face::Template as FaceTemplate;
use tess_face::{Camera, Pipeline, Verdict};

pub const CONFIG_PATH: &str = "/etc/tess/face.toml";

#[derive(Debug, thiserror::Error)]
pub enum FaceError {
    #[error("face engine unavailable: {0}")]
    Unavailable(String),
    #[error("not recognized: {0}")]
    NoMatch(String),
}

pub trait FaceEngine: Send {
    fn enroll(&mut self, samples: u32) -> Result<FaceTemplate, FaceError>;
    fn verify(&mut self, template: &FaceTemplate) -> Result<(), FaceError>;
}

pub struct TessFace {
    pipeline: Pipeline,
    camera: Box<dyn Camera>,
}

impl TessFace {
    /// `Ok(None)` when face is not configured on this machine.
    pub fn from_config(path: &Path) -> anyhow::Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let config = tess_face::load_config(path)?;
        let camera = tess_face::open_camera(&config)?;
        Ok(Some(Self {
            pipeline: Pipeline::load(config)?,
            camera,
        }))
    }
}

impl FaceEngine for TessFace {
    fn enroll(&mut self, samples: u32) -> Result<FaceTemplate, FaceError> {
        self.pipeline
            .enroll(self.camera.as_mut(), samples as usize)
            .map_err(|e| FaceError::NoMatch(e.to_string()))
    }

    fn verify(&mut self, template: &FaceTemplate) -> Result<(), FaceError> {
        match self.pipeline.verify(self.camera.as_mut(), template) {
            Ok(Verdict::Match { .. }) => Ok(()),
            Ok(Verdict::NoMatch { .. }) => Err(FaceError::NoMatch("face did not match".into())),
            Ok(Verdict::Inconclusive { reason }) => Err(FaceError::NoMatch(reason)),
            Err(e) => Err(FaceError::Unavailable(e.to_string())),
        }
    }
}
