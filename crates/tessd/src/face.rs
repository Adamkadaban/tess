//! Biometric re-authentication. Face never releases the keyring secret: it only answers "is the
//! enrolled user present and live right now", and tessd consults it only after a PIN or password
//! sign-in this boot.

use std::path::Path;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub use tess_face::Template as FaceTemplate;
use tess_face::{Camera, Pipeline, Verdict};

pub const CONFIG_PATH: &str = "/etc/tess/face.toml";

#[derive(Debug, thiserror::Error)]
pub enum FaceError {
    #[error("face engine unavailable: {0}")]
    Unavailable(String),
    /// A failed attempt: someone else, or something that looked like a picture.
    #[error("not recognized: {0}")]
    NoMatch(String),
    /// Nobody could be compared, for example an empty chair. Not an attempt.
    #[error("{0}")]
    NotSeen(String),
}

/// When face may be used, from the configuration file.
#[derive(Clone, Debug)]
pub struct FacePolicy {
    pub services: Vec<String>,
    pub reauth_after: Duration,
}

pub trait FaceEngine: Send {
    fn policy(&self) -> FacePolicy;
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
    fn policy(&self) -> FacePolicy {
        FacePolicy {
            services: self.pipeline.config.services.clone(),
            reauth_after: Duration::from_secs(self.pipeline.config.reauth_after_secs),
        }
    }

    fn enroll(&mut self, samples: u32) -> Result<FaceTemplate, FaceError> {
        self.pipeline
            .enroll(self.camera.as_mut(), samples as usize)
            .map_err(|e| FaceError::NotSeen(e.to_string()))
    }

    fn verify(&mut self, template: &FaceTemplate) -> Result<(), FaceError> {
        match self.pipeline.verify(self.camera.as_mut(), template) {
            Ok(Verdict::Match) => Ok(()),
            Ok(Verdict::NoMatch) => Err(FaceError::NoMatch("face did not match".into())),
            Ok(Verdict::Suspicious { reason }) => Err(FaceError::NoMatch(reason)),
            Ok(Verdict::Inconclusive { reason }) => Err(FaceError::NotSeen(reason)),
            Err(e) => Err(FaceError::Unavailable(e.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedTemplate {
    nonce: String,
    ciphertext: String,
}

pub fn template_key(keyring_secret: &[u8], uid: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"tess-v2 face template"), keyring_secret)
        .expand(&uid.to_le_bytes(), key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

pub fn seal_template(key: &[u8; 32], uid: u32, t: &FaceTemplate) -> anyhow::Result<SealedTemplate> {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce)?;
    let plain = Zeroizing::new(serde_json::to_vec(t)?);
    let ct = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &uid.to_le_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("template encryption failed"))?;
    Ok(SealedTemplate {
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ct),
    })
}

pub fn open_template(key: &[u8; 32], uid: u32, s: &SealedTemplate) -> anyhow::Result<FaceTemplate> {
    let nonce = STANDARD.decode(&s.nonce)?;
    anyhow::ensure!(nonce.len() == 12, "corrupt template nonce");
    let ct = STANDARD.decode(&s.ciphertext)?;
    let plain = Zeroizing::new(
        ChaCha20Poly1305::new(Key::from_slice(key))
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ct,
                    aad: &uid.to_le_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("face template does not decrypt with this sign-in"))?,
    );
    Ok(serde_json::from_slice(&plain)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_round_trips_only_with_the_right_secret_and_uid() {
        let t = FaceTemplate {
            camera: tess_face::CameraId::Mock,
            galleries: vec![tess_face::Gallery {
                model_id: "m".into(),
                embeddings: vec![vec![0.5, -0.5]],
            }],
        };
        let k = template_key(b"secret", 1000);
        let sealed = seal_template(&k, 1000, &t).unwrap();
        assert_eq!(open_template(&k, 1000, &sealed).unwrap(), t);
        assert!(open_template(&k, 1001, &sealed).is_err());
        assert!(open_template(&template_key(b"other", 1000), 1000, &sealed).is_err());
    }
}
