//! Enrollment and verification decisions on top of the models.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::align::{align, pose};
use crate::camera::{Camera, FrameStream};
use crate::image::Gray;
use crate::models::{Detection, Detector, PadModel, PixelNorm, Recognizer, cosine};
use crate::{Error, Result};

const ENROLL_CONSISTENCY: f32 = 0.45;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaceConfig {
    /// `mock:<dir>` (frames as PGM files) or `v4l2:<device>`.
    pub camera: String,
    pub detector: PathBuf,
    #[serde(default = "d_detector_size")]
    pub detector_size: usize,
    pub recognizer: PathBuf,
    pub recognizer_norm: PixelNorm,
    /// Identifies the embedding space; templates from another model are refused.
    pub model_id: String,
    /// Cosine similarity a frame must reach against the enrolled gallery.
    pub threshold: f32,
    #[serde(default)]
    pub pad_model: Option<PathBuf>,
    #[serde(default = "d_pad_threshold")]
    pub pad_threshold: f32,
    #[serde(default = "d_deadline")]
    pub verify_deadline_ms: u64,
    #[serde(default = "d_enroll_deadline")]
    pub enroll_deadline_ms: u64,
    #[serde(default)]
    pub quality: Quality,
    /// Frame rate for paced mock playback (0 = as fast as possible).
    #[serde(default = "d_fps")]
    pub mock_fps: u32,
}

fn d_detector_size() -> usize {
    640
}
fn d_pad_threshold() -> f32 {
    0.5
}
fn d_deadline() -> u64 {
    4000
}
fn d_enroll_deadline() -> u64 {
    30000
}
fn d_fps() -> u32 {
    30
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Quality {
    /// A frame darker than this is treated as emitter-off (cold or warming).
    pub warm_min_mean: f32,
    pub min_face_px: f32,
    pub min_score: f32,
    pub max_roll_deg: f32,
    pub max_yaw: f32,
    pub min_sharpness: f32,
    pub max_saturated: f32,
    /// The face must brighten by at least this much between the emitter-off and -on frames.
    pub min_emitter_delta: f32,
    pub max_surround_ratio: f32,
    pub min_frames: usize,
    pub max_frames: usize,
}

impl Default for Quality {
    fn default() -> Self {
        Self {
            warm_min_mean: 20.0,
            min_face_px: 50.0,
            min_score: 0.7,
            max_roll_deg: 20.0,
            max_yaw: 0.35,
            min_sharpness: 15.0,
            max_saturated: 0.15,
            min_emitter_delta: 25.0,
            max_surround_ratio: 0.85,
            min_frames: 3,
            max_frames: 5,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Template {
    pub model_id: String,
    pub embeddings: Vec<Vec<f32>>,
    pub threshold: f32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Reject {
    NoFace,
    Quality(&'static str),
    NoEmitterResponse,
    BrightSurround,
    Spoof(f32),
}

/// Per-frame analysis, exposed for the evaluation harness.
#[derive(Clone, Debug)]
pub struct FrameResult {
    pub detection: Option<Detection>,
    pub emitter_delta: Option<f32>,
    /// Brightness of a ring just outside the face relative to the face itself. A held-up print has
    /// bright paper there (paper reflects near-IR strongly); a real head has a dimmer background.
    pub surround_ratio: Option<f32>,
    pub pad_live: Option<f32>,
    pub embedding: Option<Vec<f32>>,
    pub reject: Option<Reject>,
}

#[derive(Clone, Debug, Default)]
pub struct ScanOutcome {
    pub saw_warm: bool,
    pub saw_cold: bool,
    pub last_reject: Option<Reject>,
}

/// Multi-frame decision: the median similarity over at least `min_frames` accepted frames must
/// clear the threshold, so one lucky frame cannot carry an impostor and one bad frame cannot sink
/// the genuine user. Stops early once decided.
pub struct Decider {
    min_frames: usize,
    max_frames: usize,
    threshold: f32,
    sims: Vec<f32>,
}

impl Decider {
    pub fn new(q: &Quality, threshold: f32) -> Self {
        Self {
            min_frames: q.min_frames,
            max_frames: q.max_frames,
            threshold,
            sims: Vec::new(),
        }
    }

    pub fn push(&mut self, similarity: f32) -> Option<Verdict> {
        self.sims.push(similarity);
        if self.sims.len() < self.min_frames {
            return None;
        }
        let m = median(&self.sims);
        if m >= self.threshold {
            Some(Verdict::Match {
                similarity: m,
                frames: self.sims.len(),
            })
        } else if self.sims.len() >= self.max_frames {
            Some(Verdict::NoMatch {
                similarity: m,
                frames: self.sims.len(),
            })
        } else {
            None
        }
    }

    pub fn finish(&self, scan: &ScanOutcome) -> Verdict {
        if self.sims.len() >= self.min_frames {
            let m = median(&self.sims);
            return if m >= self.threshold {
                Verdict::Match {
                    similarity: m,
                    frames: self.sims.len(),
                }
            } else {
                Verdict::NoMatch {
                    similarity: m,
                    frames: self.sims.len(),
                }
            };
        }
        Verdict::Inconclusive {
            reason: match (scan.saw_warm, scan.saw_cold, &scan.last_reject) {
                (false, _, _) => "nothing lit in front of the camera".into(),
                (_, false, _) => "camera produced no emitter-off frame".into(),
                (_, _, Some(r)) => format!("{r:?}"),
                (_, _, None) => "no usable face frames".into(),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    Match { similarity: f32, frames: usize },
    NoMatch { similarity: f32, frames: usize },
    Inconclusive { reason: String },
}

pub struct Pipeline {
    pub config: FaceConfig,
    detector: Detector,
    recognizer: Recognizer,
    pad: Option<PadModel>,
}

impl Pipeline {
    pub fn load(config: FaceConfig) -> Result<Self> {
        let mut detector = Detector::load(&config.detector, config.detector_size)?;
        detector.score_threshold = config.quality.min_score.min(0.6);
        let recognizer = Recognizer::load(&config.recognizer, config.recognizer_norm)?;
        let pad = config
            .pad_model
            .as_deref()
            .map(PadModel::load)
            .transpose()?;
        Ok(Self {
            config,
            detector,
            recognizer,
            pad,
        })
    }

    pub fn recognizer(&self) -> &Recognizer {
        &self.recognizer
    }

    pub fn detector(&self) -> &Detector {
        &self.detector
    }

    /// Largest detected face, if any.
    pub fn primary_face(&self, img: &Gray) -> Result<Option<Detection>> {
        Ok(self
            .detector
            .detect(img)?
            .into_iter()
            .max_by(|a, b| a.width().total_cmp(&b.width())))
    }

    /// Full per-frame analysis of a warm frame against the cold reference frame.
    pub fn analyze(&self, frame: &Gray, cold: Option<&Gray>) -> Result<FrameResult> {
        let q = &self.config.quality;
        let mut r = FrameResult {
            detection: None,
            emitter_delta: None,
            surround_ratio: None,
            pad_live: None,
            embedding: None,
            reject: None,
        };
        let Some(det) = self.primary_face(frame)? else {
            r.reject = Some(Reject::NoFace);
            return Ok(r);
        };
        r.detection = Some(det.clone());
        let (x0, y0, x1, y1) = det.bbox;
        // Inner face region (forehead to chin, cheek to cheek) avoids background in the box corners.
        let (ix, iy) = ((x1 - x0) * 0.2, (y1 - y0) * 0.15);
        let inner = (x0 + ix, y0 + iy, x1 - ix, y1 - iy);
        if let (Some(cold), Some(on)) = (cold, frame.box_mean(inner.0, inner.1, inner.2, inner.3)) {
            if let Some(off) = cold.box_mean(inner.0, inner.1, inner.2, inner.3) {
                r.emitter_delta = Some(on - off);
            }
        }
        r.surround_ratio = surround_ratio(frame, det.bbox);
        if let Some(pad) = &self.pad {
            r.pad_live = Some(pad.live_probability(frame, &det)?);
        }

        let (roll, yaw) = pose(&det.landmarks);
        let aligned = align(frame, &det.landmarks);
        let reject = if det.width() < q.min_face_px {
            Some(Reject::Quality("face too small"))
        } else if det.score < q.min_score {
            Some(Reject::Quality("low detector confidence"))
        } else if roll.abs() > q.max_roll_deg || yaw.abs() > q.max_yaw {
            Some(Reject::Quality("look at the camera"))
        } else if aligned.laplacian_var() < q.min_sharpness {
            Some(Reject::Quality("too blurry"))
        } else if aligned.saturated_fraction() > q.max_saturated {
            Some(Reject::Quality("overexposed"))
        } else if r.emitter_delta.is_some_and(|d| d < q.min_emitter_delta)
            || r.emitter_delta.is_none()
        {
            Some(Reject::NoEmitterResponse)
        } else if r.surround_ratio.is_some_and(|v| v > q.max_surround_ratio) {
            Some(Reject::BrightSurround)
        } else {
            r.pad_live
                .filter(|&p| p < self.config.pad_threshold)
                .map(Reject::Spoof)
        };
        if reject.is_none() {
            r.embedding = Some(self.recognizer.embed_aligned(&aligned)?);
        }
        r.reject = reject;
        Ok(r)
    }

    /// Verify against `template` from a live stream within the configured deadline.
    pub fn verify(&self, camera: &mut dyn Camera, template: &Template) -> Result<Verdict> {
        if template.model_id != self.config.model_id {
            return Err(Error::Template(
                "template was enrolled with a different model; re-enroll".into(),
            ));
        }
        let deadline = Instant::now() + Duration::from_millis(self.config.verify_deadline_ms);
        let mut stream = camera.stream()?;
        self.verify_stream(stream.as_mut(), template, deadline)
    }

    pub fn verify_stream(
        &self,
        stream: &mut dyn FrameStream,
        template: &Template,
        deadline: Instant,
    ) -> Result<Verdict> {
        let mut decider = Decider::new(&self.config.quality, template.threshold);
        let mut verdict = None;
        let outcome = self.scan(stream, deadline, |_, e| {
            verdict = decider.push(best_similarity(&e, template));
            verdict.is_some()
        })?;
        Ok(verdict.unwrap_or_else(|| decider.finish(&outcome)))
    }

    /// Walk a stream the way verification does: track the coldest emitter-off frame, analyze warm
    /// frames, and hand each accepted frame's embedding (with its frame index) to `on_frame` until it
    /// returns `true`.
    pub fn scan(
        &self,
        stream: &mut dyn FrameStream,
        deadline: Instant,
        mut on_frame: impl FnMut(usize, Vec<f32>) -> bool,
    ) -> Result<ScanOutcome> {
        let q = &self.config.quality;
        let mut cold: Option<Gray> = None;
        let mut out = ScanOutcome::default();
        let mut index = 0;
        while let Some(frame) = stream.next_frame(deadline)? {
            index += 1;
            if Instant::now() > deadline {
                break;
            }
            if frame.mean() < q.warm_min_mean {
                if cold.as_ref().is_none_or(|c| frame.mean() < c.mean()) {
                    cold = Some(frame);
                }
                continue;
            }
            out.saw_warm = true;
            out.saw_cold |= cold.is_some();
            let r = self.analyze(&frame, cold.as_ref())?;
            match r.embedding {
                Some(e) => {
                    if on_frame(index, e) {
                        break;
                    }
                }
                None => out.last_reject = r.reject,
            }
        }
        Ok(out)
    }

    /// Collect `samples` diverse, quality-gated embeddings of one consistent identity.
    pub fn enroll(&self, camera: &mut dyn Camera, samples: usize) -> Result<Template> {
        let deadline = Instant::now() + Duration::from_millis(self.config.enroll_deadline_ms);
        let mut stream = camera.stream()?;
        self.enroll_stream(stream.as_mut(), samples, deadline)
    }

    pub fn enroll_stream(
        &self,
        stream: &mut dyn FrameStream,
        samples: usize,
        deadline: Instant,
    ) -> Result<Template> {
        let q = &self.config.quality;
        let mut cold: Option<Gray> = None;
        let mut gallery: Vec<Vec<f32>> = Vec::new();
        while gallery.len() < samples {
            let Some(frame) = stream.next_frame(deadline)? else {
                break;
            };
            if frame.mean() < q.warm_min_mean {
                if cold.as_ref().is_none_or(|c| frame.mean() < c.mean()) {
                    cold = Some(frame);
                }
                continue;
            }
            let Some(e) = self.analyze(&frame, cold.as_ref())?.embedding else {
                continue;
            };
            if let Some(first) = gallery.first() {
                // Another person stepping in mid-enrollment must not be absorbed into the template.
                // Looser than the match threshold: glasses on/off legitimately lowers similarity
                // between one person's samples, while different people score far lower.
                if cosine(first, &e) < ENROLL_CONSISTENCY.min(self.config.threshold) {
                    return Err(Error::Template(
                        "a different face appeared during enrollment".into(),
                    ));
                }
                // Near-duplicates add nothing; wait for a slightly different pose or distance.
                if gallery.iter().any(|g| cosine(g, &e) > 0.97) {
                    continue;
                }
            }
            gallery.push(e);
        }
        if gallery.len() < samples.min(3) {
            return Err(Error::Template(format!(
                "only {} usable samples captured",
                gallery.len()
            )));
        }
        Ok(Template {
            model_id: self.config.model_id.clone(),
            embeddings: gallery,
            threshold: self.config.threshold,
        })
    }
}

/// Mean of the side and top bands just outside the face box over the inner-face mean. The band
/// below the face is skipped because neck and clothes are legitimately close and bright.
pub fn surround_ratio(frame: &Gray, bbox: (f32, f32, f32, f32)) -> Option<f32> {
    let (x0, y0, x1, y1) = bbox;
    let (w, h) = (x1 - x0, y1 - y0);
    let face = frame.box_mean(x0 + 0.2 * w, y0 + 0.15 * h, x1 - 0.2 * w, y1 - 0.15 * h)?;
    let bands = [
        frame.box_mean(x0 - 0.45 * w, y0, x0 - 0.1 * w, y1),
        frame.box_mean(x1 + 0.1 * w, y0, x1 + 0.45 * w, y1),
        frame.box_mean(x0, y0 - 0.4 * h, x1, y0 - 0.1 * h),
    ];
    let vals: Vec<f32> = bands.into_iter().flatten().collect();
    if vals.is_empty() || face < 1.0 {
        return None;
    }
    Some(vals.iter().sum::<f32>() / vals.len() as f32 / face)
}

/// Mean of the two best gallery matches: robust to one unlucky enrollment sample without letting a
/// single outlier sample carry an impostor.
pub fn best_similarity(e: &[f32], t: &Template) -> f32 {
    let mut s: Vec<f32> = t.embeddings.iter().map(|g| cosine(e, g)).collect();
    s.sort_by(|a, b| b.total_cmp(a));
    match s.len() {
        0 => -1.0,
        1 => s[0],
        _ => (s[0] + s[1]) / 2.0,
    }
}

pub fn median(v: &[f32]) -> f32 {
    let mut s = v.to_vec();
    s.sort_by(f32::total_cmp);
    let n = s.len();
    if n == 0 {
        f32::NAN
    } else if n % 2 == 1 {
        s[n / 2]
    } else {
        s[n / 2 - 1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn median_uses_lower_middle_for_even_counts() {
        assert_eq!(median(&[0.9, 0.1, 0.5]), 0.5);
        assert_eq!(median(&[0.9, 0.1, 0.5, 0.7]), 0.5);
    }

    #[test]
    fn best_similarity_averages_top_two() {
        let t = Template {
            model_id: "m".into(),
            embeddings: vec![vec![1.0, 0.0], vec![0.0, 1.0], vec![0.6, 0.8]],
            threshold: 0.5,
        };
        let s = best_similarity(&[1.0, 0.0], &t);
        assert!((s - 0.8).abs() < 1e-6);
    }

    #[test]
    fn config_rejects_unknown_fields() {
        let bad = r#"camera = "mock:/x"
detector = "/d"
recognizer = "/r"
recognizer_norm = "raw"
model_id = "m"
threshold = 0.5
typo_field = 1"#;
        assert!(toml::from_str::<FaceConfig>(bad).is_err());
    }
}
