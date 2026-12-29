//! Biometric re-authentication. Face never releases the login password: it only answers "is the
//! enrolled user present and live right now", and tessd consults it only after a PIN or password
//! sign-in this boot.

use std::path::{Path, PathBuf};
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
use tess_face::pipeline::{Event, Trace};
use tess_face::{Ask, Camera, FaceConfig, Halt, Pipeline, Verdict};
use tess_proto::Progress;

pub const CONFIG_PATH: &str = "/etc/tess/face.toml";

#[derive(Debug, thiserror::Error)]
pub enum FaceError {
    #[error("face engine unavailable: {0}")]
    Unavailable(String),
    /// A failed attempt: someone else, or something that looked like a picture.
    #[error("not recognized: {0}")]
    NoMatch(String),
    /// Recognized, but without the head turn that was asked for. Also a failed attempt.
    #[error("{0}")]
    NotTurned(String),
    /// Enrolled with another camera or other models.
    #[error("{0}")]
    Outdated(String),
    /// It was too dark for the required color check. Any infrared comparison still counts.
    #[error("{0}")]
    TooDark(String),
    /// Nobody could be compared, for example an empty chair.
    #[error("{0}")]
    NotSeen(String),
}

/// How a running face request talks to whoever asked for it.
pub struct Client<'a> {
    pub halt: &'a dyn Fn() -> Halt,
    /// The bytes belong to a [`Progress::Picture`].
    pub report: &'a mut dyn FnMut(Progress, &[u8]),
}

/// When face may be used, from the configuration file.
#[derive(Clone, Debug)]
pub struct FacePolicy {
    pub camera: String,
    pub models: Vec<PathBuf>,
    pub services: Vec<String>,
    pub reauth_after: Duration,
}

/// What the user chose: harder to fool, or faster.
#[derive(Clone, Copy, Debug, Default)]
pub struct Strict {
    pub always_turn: bool,
    pub color_only: bool,
    pub skip_color: bool,
}

pub trait FaceEngine: Send {
    fn policy(&self) -> FacePolicy;
    /// Load what the first use would otherwise wait for.
    fn warm_up(&mut self) -> Result<(), FaceError>;
    fn enroll(
        &mut self,
        samples: u32,
        pictures: bool,
        client: Client,
    ) -> Result<FaceTemplate, FaceError>;
    fn verify(
        &mut self,
        template: &FaceTemplate,
        strict: Strict,
        client: Client,
        compared: &mut bool,
    ) -> Result<(), FaceError>;
}

/// Pass on what an outside program may know. Pictures only while enrolling, which needed the PIN.
fn report(event: Event, pictures: bool, send: &mut dyn FnMut(Progress, &[u8])) {
    match event {
        Event::Frame { image, note } if pictures => send(
            Progress::Picture {
                width: image.width,
                height: image.height,
                channels: 1,
                problem: note.skipped.clone(),
                points: note.face.as_ref().map(|f| f.landmarks),
            },
            &image.data,
        ),
        Event::Color { image, face } if pictures => send(
            Progress::Picture {
                width: image.width,
                height: image.height,
                channels: 3,
                problem: None,
                points: face.map(|f| f.landmarks),
            },
            &image.data,
        ),
        Event::Frame { .. } | Event::Color { .. } => {}
        Event::Facing(left, down) if pictures => send(Progress::Facing { left, down }, &[]),
        Event::Facing(..) => {}
        Event::Kept(pose) => send(
            Progress::Kept {
                pose: format!("{pose:?}").to_lowercase(),
            },
            &[],
        ),
        Event::TurnHead => send(Progress::TurnHead, &[]),
        Event::LookingInColor => send(Progress::LookingInColor, &[]),
    }
}

pub struct TessFace {
    config: FaceConfig,
    camera: Box<dyn Camera>,
    /// Loaded on first use: most computers have no infrared camera, and the models take 150 MB.
    pipeline: Option<Pipeline>,
}

impl FacePolicy {
    pub fn models_here(&self) -> bool {
        self.models.iter().all(|m| m.exists())
    }

    /// An infrared camera, or a recording to stand in for one.
    pub fn camera_here(&self) -> bool {
        !self.camera.starts_with("v4l2:") || tess_face::v4l2::find_grey_node().is_some()
    }
}

impl TessFace {
    /// `Ok(None)` when face is not configured on this machine.
    pub fn from_config(path: &Path) -> anyhow::Result<Option<Self>> {
        if !path.exists() {
            return Ok(None);
        }
        let (config, digest) = tess_face::load_config_with_digest(path)?;
        let camera = tess_face::open_camera(&config)?;
        eprintln!("tessd: face configuration sha256={digest}");
        Ok(Some(Self {
            config,
            camera,
            pipeline: None,
        }))
    }

    fn parts(&mut self) -> Result<(&Pipeline, &mut dyn Camera), FaceError> {
        if self.pipeline.is_none() {
            let loaded = Pipeline::load(self.config.clone())
                .map_err(|e| FaceError::Unavailable(e.to_string()))?;
            self.pipeline = Some(loaded);
        }
        Ok((
            self.pipeline.as_ref().expect("just loaded"),
            self.camera.as_mut(),
        ))
    }
}

impl FaceEngine for TessFace {
    fn policy(&self) -> FacePolicy {
        FacePolicy {
            camera: self.config.camera.clone(),
            models: self.config.model_files(),
            services: self.config.services.clone(),
            reauth_after: Duration::from_secs(self.config.reauth_after_secs),
        }
    }

    fn warm_up(&mut self) -> Result<(), FaceError> {
        self.parts().map(|_| ())
    }

    fn enroll(
        &mut self,
        samples: u32,
        pictures: bool,
        client: Client,
    ) -> Result<FaceTemplate, FaceError> {
        let (pipeline, camera) = self.parts()?;
        pipeline
            .enroll(camera, samples as usize, client.halt, &mut |e| {
                report(e, pictures, client.report)
            })
            .map_err(|e| FaceError::NotSeen(e.to_string()))
    }

    fn verify(
        &mut self,
        template: &FaceTemplate,
        strict: Strict,
        client: Client,
        compared: &mut bool,
    ) -> Result<(), FaceError> {
        let ask = Ask {
            always_turn: strict.always_turn,
            color_only: strict.color_only,
            skip_color: strict.skip_color,
            halt: client.halt,
        };
        (client.report)(Progress::Looking, &[]);
        let (pipeline, camera) = self.parts()?;
        let mut trace = Trace::default();
        let verdict = pipeline.check(camera, template, &ask, &mut trace, &mut |e| {
            report(e, false, client.report)
        });
        *compared |= trace.compared_at.is_some();
        // Where the time goes on a real camera, to make it faster.
        eprintln!(
            "tessd: face took {:.1?}: compared after {:.1?} of infrared, color {:.1?}",
            trace.took,
            trace.compared_at.unwrap_or_default(),
            Duration::from_secs_f32(trace.color.as_ref().map_or(0.0, |c| c.seconds)),
        );
        match verdict {
            Ok(Verdict::Match) => Ok(()),
            Ok(Verdict::NoMatch) => Err(FaceError::NoMatch("face did not match".into())),
            Ok(Verdict::Suspicious { reason }) if reason == tess_face::pipeline::NOT_TURNED => {
                Err(FaceError::NotTurned(reason))
            }
            Ok(Verdict::Suspicious { reason }) => Err(FaceError::NoMatch(reason)),
            Ok(Verdict::Inconclusive { reason }) if reason == tess_face::pipeline::NOT_IN_COLOR => {
                Err(FaceError::TooDark(reason))
            }
            Ok(Verdict::Inconclusive { reason }) => Err(FaceError::NotSeen(reason)),
            Err(tess_face::Error::Stopped) => Err(FaceError::NotSeen("stopped".into())),
            Err(tess_face::Error::Template(m)) => Err(FaceError::Outdated(m)),
            Err(e) => Err(FaceError::Unavailable(e.to_string())),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedTemplate {
    nonce: String,
    ciphertext: String,
}

pub fn template_key(user_key: &[u8], uid: u32) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(b"tess-v2 face template"), user_key)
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
            color: None,
        };
        let k = template_key(b"secret", 1000);
        let sealed = seal_template(&k, 1000, &t).unwrap();
        assert_eq!(open_template(&k, 1000, &sealed).unwrap(), t);
        assert!(open_template(&k, 1001, &sealed).is_err());
        assert!(open_template(&template_key(b"other", 1000), 1000, &sealed).is_err());
    }
}
