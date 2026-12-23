//! Enrollment and verification decisions on top of the models.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::align::{ALIGNED, align, pose};
use crate::camera::{Camera, FrameStream};
use crate::camera_id::CameraId;
use crate::image::Gray;
use crate::liveness::{self, Turn};
use crate::models::{Detection, Detector, PadModel, PixelNorm, Recognizer, cosine};
use crate::{Error, Result};

/// Similarity below which two frames are taken to show different people. Looser than the match
/// threshold because glasses, or a turned head, lower similarity between frames of one person.
const SAME_PERSON: f32 = 0.45;
/// While waiting for a head turn, how many frames in a row may lack a usable face before the attempt
/// fails. Swapping a print for a real face takes longer than this. See [`Tracking::missed`].
const MAX_TRACK_GAP: usize = 2;
/// Similarity above which an enrollment view adds nothing new.
const SAME_VIEW: f32 = 0.98;
/// How far, as measured by [`liveness::facing`], a head must turn sideways or nod to count as another
/// enrollment pose. Nodding moves the nose against the eyes and mouth much less than turning does.
const POSE_SHIFT: (f32, f32) = (0.09, 0.035);
/// Furthest nose offset, as measured by [`pose`], at which someone counts as looking straight ahead.
const STRAIGHT: f32 = 0.15;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FaceConfig {
    /// `mock:<dir>` (frames as PGM files) or `v4l2:<device>`.
    pub camera: String,
    pub detector: PathBuf,
    #[serde(default = "d_detector_size")]
    pub detector_size: usize,
    /// Average, over the recognizers, of how many `stranger_spread`s the similarity is above what
    /// strangers score. Different models are fooled by different people, so together they separate
    /// people far better than any one of them.
    pub threshold: f32,
    /// The same, for the face with its forehead, eyes, or mouth hidden (see [`View`]). All three must
    /// pass.
    pub part_threshold: f32,
    #[serde(rename = "recognizer")]
    pub recognizers: Vec<RecognizerConfig>,
    #[serde(default)]
    pub liveness: Liveness,
    /// PAM services that may use face. Only the lock screen by default: anything running as the user
    /// can call `sudo`, and the user's face would approve it without them noticing.
    #[serde(default = "d_services")]
    pub services: Vec<String>,
    /// Face stops working this long after the last PIN or password sign-in.
    #[serde(default = "d_reauth")]
    pub reauth_after_secs: u64,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecognizerConfig {
    pub path: PathBuf,
    pub norm: PixelNorm,
    /// Identifies the embedding space; templates from another model are refused.
    pub model_id: String,
    /// Mean and standard deviation of the cosine similarity between different people, for each
    /// [`View`] in order.
    pub stranger_mean: [f32; VIEWS.len()],
    pub stranger_spread: [f32; VIEWS.len()],
}

/// What the recognizers get to see of an aligned face.
///
/// The recognizers are public, so patterned glasses or a sticker can be computed that make a stranger
/// score as the enrolled person. Whatever such a pattern does within one band of the face, it cannot
/// change the view that hides that band, where the wearer is just a stranger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Whole,
    NoForehead,
    NoEyes,
    NoMouth,
}

pub const VIEWS: [View; 4] = [View::Whole, View::NoForehead, View::NoEyes, View::NoMouth];

impl View {
    /// Rows of the aligned face that are blanked. Together the bands cover all of it.
    fn hidden(self) -> std::ops::Range<usize> {
        match self {
            Self::Whole => 0..0,
            Self::NoForehead => 0..38,
            Self::NoEyes => 38..68,
            Self::NoMouth => 68..ALIGNED,
        }
    }

    fn of(self, aligned: &Gray) -> Gray {
        let rows = self.hidden();
        let mut seen = aligned.clone();
        seen.data[rows.start * ALIGNED..rows.end * ALIGNED].fill(127);
        seen
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Liveness {
    /// Also ask for a slight head turn, which a print cannot imitate.
    #[default]
    Turn,
    /// Single-view checks only. A good infrared print can pass these.
    Passive,
}

fn d_services() -> Vec<String> {
    vec!["gdm-password".into()]
}
fn d_reauth() -> u64 {
    72 * 3600
}
fn d_detector_size() -> usize {
    640
}
fn d_pad_threshold() -> f32 {
    0.5
}
fn d_deadline() -> u64 {
    7000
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
    /// Usable frames averaged into the one picture that is compared. There is exactly one
    /// comparison per attempt, so an impostor does not get several chances.
    pub frames: usize,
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
            frames: 5,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Template {
    /// The camera used to enroll. No other camera is accepted.
    pub camera: CameraId,
    pub galleries: Vec<Gallery>,
}

/// The enrolled person as one recognizer sees them in one [`View`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Gallery {
    pub model_id: String,
    pub embeddings: Vec<Vec<f32>>,
}

/// One embedding per view and recognizer: every recognizer for the first view, then the next view.
pub type Embeddings = Vec<Vec<f32>>;

#[derive(Clone, Debug, PartialEq)]
pub enum Reject {
    NoFace,
    Quality(&'static str),
    NoEmitterResponse,
    BrightSurround,
    Spoof(f32),
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NoFace => "no face",
            Self::Quality(m) => m,
            Self::NoEmitterResponse => "not lit by the infrared emitter",
            Self::BrightSurround => "bright surround, like paper",
            Self::Spoof(_) => "looks like a picture",
        })
    }
}

/// Per-frame analysis, exposed for the evaluation harness.
#[derive(Clone, Debug)]
pub struct FrameResult {
    pub detection: Option<Detection>,
    pub emitter_delta: Option<f32>,
    /// Brightness of a ring just outside the face relative to the face itself. A held-up print has
    /// bright paper there (paper reflects near-IR strongly); a real head has a dimmer background.
    pub surround_ratio: Option<f32>,
    /// Share of the aligned face that is blown out to white.
    pub saturated: Option<f32>,
    pub pad_live: Option<f32>,
    /// The aligned face, if every check passed.
    pub aligned: Option<Gray>,
    pub reject: Option<Reject>,
}

/// One frame of a verification, in numbers.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Note {
    pub seconds: f32,
    pub brightness: f32,
    pub face_width: Option<f32>,
    pub saturated: Option<f32>,
    pub skipped: Option<String>,
    /// Where the face is. For showing, not for keeping.
    #[serde(skip)]
    pub face: Option<Detection>,
    /// While waiting for the head turn: likeness to the enrolled person, and how far it has turned.
    pub similarity: Option<f32>,
    pub nose_shift: Option<f32>,
    pub roundness: Option<f32>,
}

/// Where the head points, as seen by its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Pose {
    Straight,
    Left,
    Right,
    Up,
    Down,
}

impl Pose {
    pub const TURNS: [Self; 4] = [Self::Left, Self::Right, Self::Up, Self::Down];

    fn of((x, y): (f32, f32)) -> Self {
        if x.abs().max(y.abs()) < 1.0 {
            Self::Straight
        } else if x.abs() >= y.abs() {
            if x > 0.0 { Self::Left } else { Self::Right }
        } else if y > 0.0 {
            Self::Down
        } else {
            Self::Up
        }
    }
}

/// Progress, for programs that show it. Nothing depends on it.
pub enum Event<'a> {
    /// A lit frame was looked at.
    Frame { image: &'a Gray, note: &'a Note },
    /// How far the head points to its owner's left, and down. 1 is far enough for an enrollment pose,
    /// or to unlock.
    Facing(f32, f32),
    /// While enrolling: a view in this pose was kept.
    Kept(Pose),
    /// The person has been recognized and should turn their head now.
    Recognized,
}

pub type Watch<'a> = dyn FnMut(Event) + 'a;

/// What happened during one verification, in numbers. For tuning on real cameras.
#[derive(Clone, Debug, Default)]
pub struct Trace {
    pub turn_notes: Vec<Note>,
    pub scan: ScanOutcome,
    /// Scores per [`View`], once a picture was compared, and when.
    pub scores: Option<[f32; VIEWS.len()]>,
    pub compared_at: Option<Duration>,
    /// Frames looked at while waiting for the head turn, and the furthest turn among them.
    pub turn_frames: usize,
    pub best_turn: Option<Turn>,
    pub ended_at: Duration,
}

#[derive(Clone, Debug, Default)]
pub struct ScanOutcome {
    pub frames: usize,
    pub first_lit_at: Option<Duration>,
    pub rejects: BTreeMap<String, usize>,
    pub notes: Vec<Note>,
    pub saw_warm: bool,
    pub saw_cold: bool,
    pub last_reject: Option<Reject>,
}

/// Gathers aligned faces of one person into an average, which is much cleaner than any single frame.
struct Average {
    sum: Vec<f32>,
    fronts: Vec<[(f32, f32); 5]>,
    last: Option<Detection>,
}

impl Average {
    fn new() -> Self {
        Self {
            sum: vec![0.0; ALIGNED * ALIGNED],
            fronts: Vec::new(),
            last: None,
        }
    }

    /// Add a frame and return how many are in. A face that is not where the last one was starts
    /// over, so two people are never blended.
    fn push(&mut self, face: &Detection, aligned: &Gray) -> usize {
        if self.last.as_ref().is_some_and(|last| !follows(last, face)) {
            *self = Self::new();
        }
        for (s, p) in self.sum.iter_mut().zip(&aligned.data) {
            *s += f32::from(*p);
        }
        self.fronts.push(face.landmarks);
        self.last = Some(face.clone());
        self.fronts.len()
    }

    fn picture(&self) -> Gray {
        let n = self.fronts.len().max(1) as f32;
        Gray {
            width: ALIGNED,
            height: ALIGNED,
            data: self.sum.iter().map(|s| (s / n).round() as u8).collect(),
        }
    }
}

/// Whether `next` can be the same object as `last` a moment later.
fn follows(last: &Detection, next: &Detection) -> bool {
    let centre = |d: &Detection| ((d.bbox.0 + d.bbox.2) / 2.0, (d.bbox.1 + d.bbox.3) / 2.0);
    let (a, b) = (centre(last), centre(next));
    let (w, n) = (last.width(), next.width());
    (a.0 - b.0).hypot(a.1 - b.1) < 0.4 * w && (0.75..=1.33).contains(&(n / w))
}

/// The views collected so far while enrolling.
struct Enrollment<'a> {
    pipeline: &'a Pipeline,
    samples: usize,
    /// One view per pose, starting with the one straight ahead, and a second of those at the end.
    kept: Vec<(Pose, Embeddings)>,
    /// Further views that differ from all others.
    extra: Vec<Embeddings>,
    /// The landmarks of the first view, which directions are measured from.
    front: [(f32, f32); 5],
    average: Average,
    facing: Pose,
}

impl<'a> Enrollment<'a> {
    fn new(pipeline: &'a Pipeline, samples: usize) -> Self {
        Self {
            pipeline,
            samples,
            kept: Vec::new(),
            extra: Vec::new(),
            front: [(0.0, 0.0); 5],
            average: Average::new(),
            facing: Pose::Straight,
        }
    }

    fn needs(&self, pose: Pose) -> bool {
        let have = self.kept.iter().filter(|(p, _)| *p == pose).count();
        let back = self.kept.last().is_some_and(|(p, _)| *p != Pose::Straight);
        have == 0 || (pose == Pose::Straight && have == 1 && back)
    }

    fn complete(&self) -> bool {
        self.kept.len() == Pose::TURNS.len() + 2
    }

    /// Take in one usable frame.
    fn add(&mut self, face: &Detection, aligned: &Gray, watch: &mut Watch) -> Result<()> {
        let mut now = Pose::Straight;
        if self.kept.is_empty() {
            if pose(&face.landmarks).1.abs() > STRAIGHT {
                return Ok(());
            }
        } else {
            let Some((x, y)) = liveness::facing(&self.front, &face.landmarks) else {
                return Ok(());
            };
            let shift = (x / POSE_SHIFT.0, y / POSE_SHIFT.1);
            watch(Event::Facing(shift.0, shift.1));
            now = Pose::of(shift);
        }
        if now != self.facing {
            self.facing = now;
            self.average = Average::new();
        }
        let needed = self.needs(now);
        if (!needed && self.extra.len() >= self.samples)
            || self.average.push(face, aligned) < self.pipeline.config.quality.frames
        {
            return Ok(());
        }
        let average = std::mem::replace(&mut self.average, Average::new());
        let picture = average.picture();
        let quick = self.pipeline.recognizers[0].embed_aligned(&picture)?;
        let mut others = self.kept.iter().map(|(_, v)| v).chain(&self.extra);
        // Another person stepping in mid-enrollment must not be absorbed into the template.
        if self
            .kept
            .first()
            .is_some_and(|(_, v)| cosine(&v[0], &quick) < SAME_PERSON)
        {
            return Err(Error::Template(
                "a different face appeared during enrollment".into(),
            ));
        }
        if needed {
            if self.kept.is_empty() {
                self.front = liveness::average(&average.fronts);
            }
            self.kept.push((now, self.pipeline.embed(&picture)?));
            watch(Event::Kept(now));
        } else if others.all(|v| cosine(&v[0], &quick) <= SAME_VIEW) {
            self.extra.push(self.pipeline.embed(&picture)?);
        }
        Ok(())
    }

    /// Every direction matters more than another view.
    fn views(self) -> Vec<Embeddings> {
        let kept = self.kept.into_iter().map(|(_, v)| v);
        kept.chain(self.extra).take(self.samples).collect()
    }
}

impl ScanOutcome {
    fn verdict(&self) -> Verdict {
        match &self.last_reject {
            Some(r @ (Reject::NoEmitterResponse | Reject::BrightSurround | Reject::Spoof(_))) => {
                Verdict::Suspicious {
                    reason: r.to_string(),
                }
            }
            _ if !self.saw_warm => inconclusive("nothing lit in front of the camera"),
            _ if !self.saw_cold => inconclusive("camera produced no emitter-off frame"),
            Some(Reject::Quality(m)) => inconclusive(m),
            _ => inconclusive("no usable face frames"),
        }
    }
}

fn inconclusive(reason: &str) -> Verdict {
    Verdict::Inconclusive {
        reason: reason.into(),
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Verdict {
    Match,
    NoMatch,
    /// Looked like a picture or a fake, or was recognized but never showed depth. Counts as a failed
    /// attempt.
    Suspicious {
        reason: String,
    },
    /// Nobody was compared, so this is not a failed attempt.
    Inconclusive {
        reason: String,
    },
}

/// The person has been recognized and must now turn their head without leaving the camera's sight.
struct Tracking {
    front: [(f32, f32); 5],
    last: Detection,
    gap: usize,
    /// The latest frame was taken without the infrared light.
    dark: bool,
}

impl Tracking {
    /// Note a frame without a usable face and return whether the face is lost. Some cameras, such as
    /// the Logitech Brio, light only every other frame, so one dark frame after a lit one is normal.
    fn missed(&mut self, lit: bool) -> bool {
        let flash = !lit && !self.dark;
        self.dark = !lit;
        if !flash {
            self.gap += 1;
        }
        self.gap > MAX_TRACK_GAP
    }

    fn seen(&mut self, face: Detection) {
        self.last = face;
        self.gap = 0;
        self.dark = false;
    }
}

pub struct Pipeline {
    pub config: FaceConfig,
    detector: Detector,
    recognizers: Vec<Recognizer>,
    pad: Option<PadModel>,
}

impl Pipeline {
    pub fn load(config: FaceConfig) -> Result<Self> {
        if config.recognizers.is_empty() {
            return Err(Error::Config(
                "at least one [[recognizer]] is needed".into(),
            ));
        }
        if config
            .recognizers
            .iter()
            .any(|m| m.stranger_spread.iter().any(|s| *s <= 0.0))
        {
            return Err(Error::Config("stranger_spread must be positive".into()));
        }
        let mut detector = Detector::load(&config.detector, config.detector_size)?;
        detector.score_threshold = config.quality.min_score.min(0.6);
        let recognizers = config
            .recognizers
            .iter()
            .map(|r| Recognizer::load(&r.path, r.norm))
            .collect::<Result<_>>()?;
        let pad = config
            .pad_model
            .as_deref()
            .map(PadModel::load)
            .transpose()?;
        Ok(Self {
            config,
            detector,
            recognizers,
            pad,
        })
    }

    fn embed(&self, aligned: &Gray) -> Result<Embeddings> {
        let views = VIEWS.map(|v| v.of(aligned));
        views
            .iter()
            .flat_map(|seen| self.recognizers.iter().map(|r| r.embed_aligned(seen)))
            .collect()
    }

    /// Identifies what each embedding is, so templates made any other way are refused.
    fn gallery_ids(&self) -> impl Iterator<Item = String> {
        VIEWS.iter().flat_map(|v| {
            self.config
                .recognizers
                .iter()
                .map(move |r| format!("{}/{v:?}", r.model_id))
        })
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
            saturated: None,
            pad_live: None,
            aligned: None,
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
        let saturated = aligned.saturated_fraction();
        r.saturated = Some(saturated);
        let reject = if det.width() < q.min_face_px {
            Some(Reject::Quality("face too small"))
        } else if det.score < q.min_score {
            Some(Reject::Quality("low detector confidence"))
        } else if roll.abs() > q.max_roll_deg || yaw.abs() > q.max_yaw {
            Some(Reject::Quality("look at the camera"))
        } else if aligned.laplacian_var() < q.min_sharpness {
            Some(Reject::Quality("too blurry"))
        } else if saturated > q.max_saturated {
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
            r.aligned = Some(aligned);
        }
        r.reject = reject;
        Ok(r)
    }

    /// Verify against `template` from a live stream within the configured deadline.
    pub fn verify(&self, camera: &mut dyn Camera, template: &Template) -> Result<Verdict> {
        let deadline = Instant::now() + Duration::from_millis(self.config.verify_deadline_ms);
        let mut stream = camera.stream()?;
        if *stream.camera() != template.camera {
            return Err(Error::Template(
                "this is not the camera you enrolled with; sign in and enroll again".into(),
            ));
        }
        self.verify_stream(stream.as_mut(), template, deadline)
    }

    pub fn verify_stream(
        &self,
        stream: &mut dyn FrameStream,
        template: &Template,
        deadline: Instant,
    ) -> Result<Verdict> {
        self.verify_traced(
            stream,
            template,
            deadline,
            &mut Trace::default(),
            &mut |_| {},
        )
    }

    pub fn verify_traced(
        &self,
        stream: &mut dyn FrameStream,
        template: &Template,
        deadline: Instant,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<Verdict> {
        let verdict = self.decide(stream, template, deadline, trace, watch);
        trace.ended_at = stream.time();
        verdict
    }

    fn decide(
        &self,
        stream: &mut dyn FrameStream,
        template: &Template,
        deadline: Instant,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<Verdict> {
        if !self
            .gallery_ids()
            .eq(template.galleries.iter().map(|g| g.model_id.clone()))
        {
            return Err(Error::Template(
                "enrolled with different recognition models; enroll again".into(),
            ));
        }
        let mut average = Average::new();
        let outcome = self.scan(stream, deadline, watch, |_, face, aligned, _| {
            average.push(face, aligned) >= self.config.quality.frames
        })?;
        trace.scan = outcome.clone();
        let (Some(last), true) = (
            average.last.clone(),
            average.fronts.len() >= self.config.quality.frames,
        ) else {
            return Ok(outcome.verdict());
        };
        let similarities = similarities(&self.embed(&average.picture())?, template);
        trace.scores = Some(self.scores(&similarities));
        trace.compared_at = Some(stream.time());
        if !self.accepts(&similarities) {
            return Ok(Verdict::NoMatch);
        }
        if self.config.liveness == Liveness::Passive {
            return Ok(Verdict::Match);
        }
        let tracking = Tracking {
            front: liveness::average(&average.fronts),
            last,
            gap: 0,
            dark: false,
        };
        watch(Event::Recognized);
        // From here on every outcome but a match is a failed attempt, including a camera that is
        // unplugged halfway.
        self.await_turn(stream, template, tracking, deadline, trace, watch)
            .or_else(|e| {
                Ok(Verdict::Suspicious {
                    reason: e.to_string(),
                })
            })
    }

    /// For each [`View`], how far the similarities are above a stranger's, averaged over the
    /// recognizers.
    pub fn scores(&self, similarities: &[f32]) -> [f32; VIEWS.len()] {
        let models = &self.config.recognizers;
        std::array::from_fn(|v| {
            similarities[v * models.len()..][..models.len()]
                .iter()
                .zip(models)
                .map(|(s, m)| (s - m.stranger_mean[v]) / m.stranger_spread[v])
                .sum::<f32>()
                / models.len() as f32
        })
    }

    pub fn accepts(&self, similarities: &[f32]) -> bool {
        let [whole, parts @ ..] = self.scores(similarities);
        whole >= self.config.threshold && parts.iter().all(|p| *p >= self.config.part_threshold)
    }

    /// The first complete average picture in a stream and the frame that completed it, exactly as
    /// verification would compare it.
    pub fn first_picture(
        &self,
        stream: &mut dyn FrameStream,
        deadline: Instant,
    ) -> Result<Option<(Embeddings, usize)>> {
        let mut average = Average::new();
        let mut at = 0;
        self.scan(stream, deadline, &mut |_| {}, |i, face, aligned, _| {
            at = i;
            average.push(face, aligned) >= self.config.quality.frames
        })?;
        if average.fronts.len() < self.config.quality.frames {
            return Ok(None);
        }
        Ok(Some((self.embed(&average.picture())?, at)))
    }

    /// Follow the recognized face until it turns enough to show it has depth. The face must stay in
    /// sight and stay the same person throughout, so a print cannot be swapped for a real head.
    fn await_turn(
        &self,
        stream: &mut dyn FrameStream,
        template: &Template,
        mut tracking: Tracking,
        deadline: Instant,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<Verdict> {
        let suspicious = |reason: &str| {
            Ok(Verdict::Suspicious {
                reason: reason.into(),
            })
        };
        // When the current run of turned views began, and how many it has.
        let mut turned: Option<(Duration, usize)> = None;
        while let Some(frame) = stream.next_frame(deadline)? {
            if Instant::now() > deadline {
                break;
            }
            let mut note = Note {
                seconds: stream.time().as_secs_f32(),
                brightness: frame.mean(),
                ..Note::default()
            };
            let lit = note.brightness >= self.config.quality.warm_min_mean;
            let face = if lit {
                self.primary_face(&frame)?
            } else {
                None
            };
            let Some(face) = face else {
                note.skipped = Some(if lit { "no face" } else { "dark" }.into());
                if lit {
                    watch(Event::Frame {
                        image: &frame,
                        note: &note,
                    });
                }
                trace.turn_notes.push(note);
                if tracking.missed(lit) {
                    return suspicious("lost sight of your face");
                }
                if tracking.gap > 0 {
                    turned = None;
                }
                continue;
            };
            if !follows(&tracking.last, &face) {
                return suspicious("the face jumped");
            }
            // One recognizer is enough to notice another person, and keeps the view rate up.
            let aligned = align(&frame, &face.landmarks);
            let seen = self.recognizers[0].embed_aligned(&aligned)?;
            let similarity = best_similarity(&seen, &template.galleries[0].embeddings);
            let turn = liveness::turn(&tracking.front, &face.landmarks);
            note.face_width = Some(face.width());
            note.saturated = Some(aligned.saturated_fraction());
            note.similarity = Some(similarity);
            note.nose_shift = turn.map(|t| t.nose_shift);
            note.roundness = turn.map(|t| t.roundness);
            note.face = Some(face.clone());
            watch(Event::Frame {
                image: &frame,
                note: &note,
            });
            if let Some((x, _)) = liveness::facing(&tracking.front, &face.landmarks) {
                watch(Event::Facing(x / liveness::MIN_NOSE_SHIFT, 0.0));
            }
            trace.turn_notes.push(note);
            if similarity < SAME_PERSON {
                return suspicious("the face changed");
            }
            trace.turn_frames += 1;
            if let Some(t) = turn {
                if trace.best_turn.is_none_or(|b| t.nose_shift > b.nose_shift) {
                    trace.best_turn = Some(t);
                }
            }
            turned = turn.filter(Turn::shows_depth).map(|_| {
                let (since, views) = turned.unwrap_or((stream.time(), 0));
                (since, views + 1)
            });
            if turned.is_some_and(|(since, views)| {
                views >= liveness::VIEWS && stream.time() - since >= liveness::HOLD
            }) {
                return Ok(Verdict::Match);
            }
            tracking.seen(face);
        }
        // Counted as a failed attempt, or a print could be tried at any number of angles.
        suspicious("turn your head a little")
    }

    /// Walk a stream the way verification does: track the coldest emitter-off frame, analyze warm
    /// frames, and hand each usable face and its aligned picture (with the frame index) to `on_frame`
    /// until it returns `true`.
    pub fn scan(
        &self,
        stream: &mut dyn FrameStream,
        deadline: Instant,
        watch: &mut Watch,
        mut on_frame: impl FnMut(usize, &Detection, &Gray, &mut Watch) -> bool,
    ) -> Result<ScanOutcome> {
        let q = &self.config.quality;
        let mut cold: Option<Gray> = None;
        let mut out = ScanOutcome::default();
        let mut index = 0;
        while let Some(frame) = stream.next_frame(deadline)? {
            index += 1;
            out.frames = index;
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
            out.first_lit_at.get_or_insert_with(|| stream.time());
            out.saw_cold |= cold.is_some();
            let r = self.analyze(&frame, cold.as_ref())?;
            let note = Note {
                seconds: stream.time().as_secs_f32(),
                brightness: frame.mean(),
                face_width: r.detection.as_ref().map(Detection::width),
                saturated: r.saturated,
                skipped: r.reject.as_ref().map(ToString::to_string),
                face: r.detection.clone(),
                ..Note::default()
            };
            watch(Event::Frame {
                image: &frame,
                note: &note,
            });
            out.notes.push(note);
            match (r.detection, r.aligned) {
                (Some(face), Some(aligned)) => {
                    if on_frame(index, &face, &aligned, watch) {
                        break;
                    }
                }
                _ => {
                    if let Some(why) = &r.reject {
                        *out.rejects.entry(why.to_string()).or_default() += 1;
                    }
                    out.last_reject = r.reject;
                }
            }
        }
        Ok(out)
    }

    /// Collect up to `samples` views of one consistent identity: looking straight ahead, then turned a
    /// little to each side in any order. Ends early once it has every pose, and otherwise keeps what
    /// it got, because not everyone can move their head in every direction.
    pub fn enroll(&self, camera: &mut dyn Camera, samples: usize) -> Result<Template> {
        let deadline = Instant::now() + Duration::from_millis(self.config.enroll_deadline_ms);
        let mut stream = camera.stream()?;
        self.enroll_stream(stream.as_mut(), samples, deadline, &mut |_| {})
    }

    pub fn enroll_stream(
        &self,
        stream: &mut dyn FrameStream,
        samples: usize,
        deadline: Instant,
        watch: &mut Watch,
    ) -> Result<Template> {
        let camera = stream.camera().clone();
        let mut enrollment = Enrollment::new(self, samples);
        let mut failure = None;
        self.scan(stream, deadline, watch, |_, face, aligned, watch| {
            failure = enrollment.add(face, aligned, watch).err();
            failure.is_some() || enrollment.complete()
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
        let views = enrollment.views();
        if views.len() < samples.min(3) {
            return Err(Error::Template(format!(
                "only {} usable samples captured",
                views.len()
            )));
        }
        let galleries = self
            .gallery_ids()
            .enumerate()
            .map(|(i, model_id)| Gallery {
                model_id,
                embeddings: views.iter().map(|v| v[i].clone()).collect(),
            })
            .collect();
        Ok(Template { camera, galleries })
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

/// Similarity to the enrolled person, per recognizer.
pub fn similarities(e: &Embeddings, t: &Template) -> Vec<f32> {
    t.galleries
        .iter()
        .zip(e)
        .map(|(g, e)| best_similarity(e, &g.embeddings))
        .collect()
}

/// Mean of the two best gallery matches: robust to one unlucky enrollment sample without letting a
/// single outlier sample carry an impostor.
pub fn best_similarity(e: &[f32], gallery: &[Vec<f32>]) -> f32 {
    let mut s: Vec<f32> = gallery.iter().map(|g| cosine(e, g)).collect();
    s.sort_by(|a, b| b.total_cmp(a));
    match s.len() {
        0 => -1.0,
        1 => s[0],
        _ => (s[0] + s[1]) / 2.0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn best_similarity_averages_top_two() {
        let gallery = [vec![1.0, 0.0], vec![0.0, 1.0], vec![0.6, 0.8]];
        let s = best_similarity(&[1.0, 0.0], &gallery);
        assert!((s - 0.8).abs() < 1e-6);
    }

    fn face(x: f32, w: f32) -> Detection {
        Detection {
            bbox: (x, 100.0, x + w, 100.0 + w),
            landmarks: [(x, 0.0); 5],
            score: 1.0,
        }
    }

    #[test]
    fn every_part_of_the_face_is_hidden_in_exactly_one_view() {
        let face = Gray::filled(ALIGNED, ALIGNED, 200);
        assert_eq!(View::Whole.of(&face), face);
        let views = VIEWS.map(|v| v.of(&face));
        for row in 0..ALIGNED {
            let hidden = views.iter().filter(|v| v.at(5, row) == 127).count();
            assert_eq!(hidden, 1, "row {row}");
        }
    }

    #[test]
    fn averaging_starts_over_when_the_face_jumps() {
        let shade = |v| Gray::filled(ALIGNED, ALIGNED, v);
        let mut a = Average::new();
        assert_eq!(a.push(&face(100.0, 100.0), &shade(10)), 1);
        assert_eq!(a.push(&face(105.0, 98.0), &shade(20)), 2);
        assert_eq!(a.picture().data[0], 15);
        assert_eq!(a.push(&face(220.0, 100.0), &shade(200)), 1);
        assert_eq!(a.picture().data[0], 200);
    }

    #[test]
    fn only_suspicious_rejections_count_as_attempts() {
        let outcome = |r| {
            ScanOutcome {
                saw_warm: true,
                saw_cold: true,
                last_reject: Some(r),
                ..ScanOutcome::default()
            }
            .verdict()
        };
        assert!(matches!(
            outcome(Reject::Spoof(0.1)),
            Verdict::Suspicious { .. }
        ));
        assert!(matches!(
            outcome(Reject::NoFace),
            Verdict::Inconclusive { .. }
        ));
    }

    #[test]
    fn a_face_that_jumps_is_not_the_same_object() {
        let last = face(100.0, 100.0);
        assert!(follows(&last, &face(115.0, 95.0)));
        assert!(!follows(&last, &face(180.0, 100.0)));
        assert!(!follows(&last, &face(100.0, 150.0)));
    }

    const CONFIG: &str = r#"camera = "mock:/x"
detector = "/d"
threshold = 3.5
part_threshold = 2.0
[[recognizer]]
path = "/r"
norm = "raw"
model_id = "m"
stranger_mean = [0.1, 0.1, 0.1, 0.1]
stranger_spread = [0.2, 0.2, 0.2, 0.2]
"#;

    #[test]
    fn poses_are_named_from_the_owners_side() {
        assert_eq!(Pose::of((0.9, -0.9)), Pose::Straight);
        assert_eq!(Pose::of((3.0, -1.2)), Pose::Left);
        assert_eq!(Pose::of((-1.1, 0.2)), Pose::Right);
        assert_eq!(Pose::of((0.6, -1.3)), Pose::Up);
        assert_eq!(Pose::of((0.6, 1.3)), Pose::Down);
    }

    #[test]
    fn a_light_that_flashes_every_other_frame_does_not_lose_the_face() {
        let tracking = || Tracking {
            front: [(0.0, 0.0); 5],
            last: face(100.0, 80.0),
            gap: 0,
            dark: false,
        };
        let mut t = tracking();
        for _ in 0..20 {
            assert!(!t.missed(false));
            assert_eq!(t.gap, 0);
            t.seen(face(100.0, 80.0));
        }
        // Covering the lens, or a face that is gone from the lit frames, still ends the attempt.
        let mut covered = tracking();
        assert_eq!((0..9).position(|_| covered.missed(false)), Some(3));
        let mut gone = tracking();
        assert_eq!((0..9).position(|i| gone.missed(i % 2 == 0)), Some(4));
    }

    #[test]
    fn face_is_lock_screen_only_and_asks_for_a_turn_by_default() {
        let c: FaceConfig = toml::from_str(CONFIG).unwrap();
        assert_eq!(c.services, ["gdm-password"]);
        assert_eq!(c.liveness, Liveness::Turn);
    }

    #[test]
    fn config_rejects_unknown_fields() {
        assert!(toml::from_str::<FaceConfig>(&format!("typo_field = 1\n{CONFIG}")).is_err());
    }
}
