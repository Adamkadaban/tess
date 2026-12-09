//! Biometric re-authentication interface. Face never releases the keyring secret: it only answers
//! "is this the enrolled user, live, right now". The concrete engine is supplied at startup.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaceTemplate {
    pub model: String,
    pub embeddings: Vec<Vec<f32>>,
    pub threshold: f32,
}

#[derive(Debug, thiserror::Error)]
pub enum FaceError {
    #[error("face engine unavailable: {0}")]
    Unavailable(String),
    #[error("no live face matched")]
    NoMatch,
    #[error("{0}")]
    Other(String),
}

pub trait FaceEngine: Send {
    fn enroll(&mut self, samples: u32) -> Result<FaceTemplate, FaceError>;
    fn verify(&mut self, template: &FaceTemplate) -> Result<(), FaceError>;
}
