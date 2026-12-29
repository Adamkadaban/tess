//! Enrollment and verification decisions on top of the models.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::align::{ALIGNED, align, align_rgb, pose};
use crate::camera::{Camera, FrameStream};
use crate::camera_id::CameraId;
use crate::color::{self, ColorAverage, ColorTemplate, Place};
use crate::image::{Gray, Rgb};
use crate::liveness::{self, Turn};
use crate::models::{Detection, Detector, PadModel, PixelNorm, Recognizer, cosine};
use crate::{Error, Result};

/// Similarity below which two frames are taken to show different people. Looser than the match
/// threshold because glasses, or a turned head, lower similarity between frames of one person.
pub(crate) const SAME_PERSON: f32 = 0.45;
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
/// How long the color sensor may take to start, the longest look through it after that, and how soon
/// to give up if it is too dark to see a face.
const COLOR_START: Duration = Duration::from_millis(2500);
const COLOR_LOOK: Duration = Duration::from_millis(1500);
const COLOR_DARK: Duration = Duration::from_millis(700);
/// Color pictures averaged into the one that is judged, once the exposure has settled.
const COLOR_FRAMES: usize = 3;
/// Bright enough color pictures that may lack the face. More would leave time to swap what is shown.
const COLOR_MISSING: usize = 4;
/// After finding the room too dark, go straight to the head turn for this long. Enough for another try,
/// and short enough that switching on a light helps.
const STAYS_DARK: Duration = Duration::from_secs(20);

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
    /// Likeness in color that is needed to skip the head turn, in the same unit as `threshold`.
    #[serde(default = "d_color_threshold")]
    pub color_threshold: f32,
    #[serde(rename = "recognizer")]
    pub recognizers: Vec<RecognizerConfig>,
    #[serde(default)]
    pub liveness: Liveness,
    /// Only the lock screen may use face. The acceptance fixture also has its own service.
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
    /// The same two numbers for color pictures of the whole face. Absent for recognizers that only
    /// know infrared.
    #[serde(default)]
    pub stranger_color: Option<(f32, f32)>,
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
    /// Look at the face in color as well. If that is not possible, or not convincing, ask for a slight
    /// head turn, which a print cannot imitate.
    #[default]
    Color,
    /// Always ask for the head turn, on top of the look in color.
    Turn,
    /// Single-view checks only. A good infrared print can pass these.
    Passive,
}

fn d_services() -> Vec<String> {
    vec!["gdm-tess-face".into()]
}
fn d_color_threshold() -> f32 {
    4.0
}
fn d_reauth() -> u64 {
    MAX_REAUTH_SECS
}
pub const MAX_REAUTH_SECS: u64 = 72 * 3600;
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
    /// Missing if the camera has no color sensor or it was too dark; the head turn is then always
    /// needed.
    #[serde(default)]
    pub color: Option<ColorTemplate>,
}

/// The reason given when only color would do, and it was too dark for that.
pub const NOT_IN_COLOR: &str = "too dark to check you in color";
/// The reason given when someone was recognized but did not turn their head.
pub const NOT_TURNED: &str = "turn your head a little";

/// What a running face check should do next, asked before every picture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    Continue,
    /// End an enrollment with the views it has.
    Finish,
    Stop,
}

/// What the caller wants from one check.
pub struct Ask<'a> {
    /// Ask for the head turn even if the look in color is convincing.
    pub always_turn: bool,
    /// Never accept a head turn instead of a look in color, for which it may be too dark.
    pub color_only: bool,
    /// Be content with infrared. Faster, but a good infrared print can pass.
    pub skip_color: bool,
    pub halt: &'a dyn Fn() -> Halt,
}

/// Resolve the machine policy and the user's choices once. A required check wins over skipping it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Checks {
    Infrared,
    Turn,
    Color { required: bool, turn: bool },
}

impl Checks {
    fn for_attempt(mode: Liveness, ask: &Ask) -> Self {
        let turn = ask.always_turn || mode == Liveness::Turn;
        if ask.color_only || (!ask.skip_color && mode != Liveness::Passive) {
            Self::Color {
                required: ask.color_only,
                turn,
            }
        } else if turn {
            Self::Turn
        } else {
            Self::Infrared
        }
    }
}

impl Ask<'_> {
    /// The effective policy, for displaying what a test run actually measured.
    pub fn checks(&self, mode: Liveness) -> &'static str {
        match Checks::for_attempt(mode, self) {
            Checks::Infrared => "Infrared only",
            Checks::Turn => "Infrared and head turn",
            Checks::Color {
                required: true,
                turn: true,
            } => "Color and head turn required",
            Checks::Color {
                required: true,
                turn: false,
            } => "Color required",
            Checks::Color {
                required: false,
                turn: true,
            } => "Check in color when available, then require a head turn",
            Checks::Color {
                required: false,
                turn: false,
            } => "Check in color or require a head turn",
        }
    }
}

/// A stream that ends early once `halt` says so.
struct Halting<'a> {
    inner: Box<dyn FrameStream>,
    halt: &'a dyn Fn() -> Halt,
}

impl FrameStream for Halting<'_> {
    fn camera(&self) -> &CameraId {
        self.inner.camera()
    }

    fn time(&self) -> Duration {
        self.inner.time()
    }

    fn read_while(&mut self, deadline: Instant, keep: &dyn Fn() -> bool) -> Result<Option<Gray>> {
        self.inner
            .read_while(deadline, &|| keep() && (self.halt)() == Halt::Continue)
    }
}

/// How a look at the face in color went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Convincing,
    /// Nothing can be said, because there is no color sensor or too little light.
    Blind(&'static str),
    Doubtful(&'static str),
    /// Clearly somebody else.
    Stranger,
}

/// None means recognize the face again in infrared and require a turn.
fn after_color(look: Look, required: bool, turn: bool) -> Option<Verdict> {
    match look {
        Look::Convincing if !turn => Some(Verdict::Match),
        Look::Stranger => Some(Verdict::NoMatch),
        Look::Blind(_) if required => Some(inconclusive(NOT_IN_COLOR)),
        Look::Doubtful(reason) if turn || required => Some(Verdict::Suspicious {
            reason: reason.into(),
        }),
        _ => None,
    }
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
    TurnHead,
    /// The color sensor is being used now, and a picture from it.
    LookingInColor,
    Color {
        image: &'a Rgb,
        face: Option<&'a Detection>,
    },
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
    pub color: Option<ColorTrace>,
    /// All of it, including starting the camera.
    pub took: Duration,
}

/// The look in color, in numbers.
#[derive(Clone, Debug, Default, Serialize)]
pub struct ColorTrace {
    pub frames: usize,
    pub brightness: Option<f32>,
    /// See [`color::color_variation`].
    pub variation: Option<f32>,
    pub score: Option<f32>,
    /// Distance from the expected place, in face widths.
    pub away: Option<f32>,
    pub seconds: f32,
    pub problem: Option<&'static str>,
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
    /// The landmarks of the first view, which directions are measured from, and where the face was.
    front: [(f32, f32); 5],
    front_face: Option<Detection>,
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
            front_face: None,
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
            .is_some_and(|(_, v)| !(SAME_PERSON..=1.0).contains(&cosine(&v[0], &quick)))
        {
            return Err(Error::Template(
                "a different face appeared during enrollment".into(),
            ));
        }
        if needed {
            if self.kept.is_empty() {
                self.front = liveness::average(&average.fronts);
                self.front_face = Some(face.clone());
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
    /// No decision, for example an empty chair or a required color check in the dark.
    /// `Trace::compared_at` records whether this consumed a comparison.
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
    config: FaceConfig,
    detector: Detector,
    recognizers: Vec<Recognizer>,
    pad: Option<PadModel>,
    too_dark_since: Mutex<Option<Instant>>,
}

/// Someone the infrared pictures recognized.
struct Recognized {
    front: [(f32, f32); 5],
    face: Detection,
}

impl FaceConfig {
    fn scores(&self, similarities: &[f32]) -> Option<[f32; VIEWS.len()]> {
        let models = &self.recognizers;
        if models.is_empty() || similarities.len() != models.len() * VIEWS.len() {
            return None;
        }
        let scores: [f32; VIEWS.len()] = std::array::from_fn(|v| {
            similarities[v * models.len()..][..models.len()]
                .iter()
                .zip(models)
                .map(|(s, m)| (s - m.stranger_mean[v]) / m.stranger_spread[v])
                .sum::<f32>()
                / models.len() as f32
        });
        scores.iter().all(|s| s.is_finite()).then_some(scores)
    }

    fn accepts(&self, [whole, parts @ ..]: [f32; VIEWS.len()]) -> bool {
        whole >= self.threshold && parts.iter().all(|p| *p >= self.part_threshold)
    }

    /// Check before publishing a policy or loading any models.
    pub(crate) fn validate(&self) -> Result<()> {
        let invalid = |message: &str| Err(Error::Config(message.into()));
        let mock = match self.camera.split_once(':') {
            Some(("mock", path)) if !path.is_empty() => true,
            Some(("v4l2", path)) if !path.is_empty() => false,
            _ => return invalid("expected a mock: or v4l2: camera"),
        };
        if self
            .services
            .iter()
            .any(|s| s != "gdm-tess-face" && !(mock && s == "tess-e2e"))
        {
            return invalid("unsupported face authentication service");
        }
        if self.reauth_after_secs > MAX_REAUTH_SECS {
            return invalid("face may not be used more than 72 hours after a typed sign-in");
        }
        if !(32..=4096).contains(&self.detector_size) || !self.detector_size.is_multiple_of(32) {
            return invalid("detector_size must be a multiple of 32 between 32 and 4096");
        }
        if !(1..=30_000).contains(&self.verify_deadline_ms)
            || !(1..=300_000).contains(&self.enroll_deadline_ms)
        {
            return invalid(
                "verify_deadline_ms must be 1 to 30000; enroll_deadline_ms must be 1 to 300000",
            );
        }
        let positive = |v: f32| v.is_finite() && v > 0.0;
        if ![self.threshold, self.part_threshold, self.color_threshold]
            .into_iter()
            .all(positive)
            || !(0.0..=1.0).contains(&self.pad_threshold)
        {
            return invalid("invalid recognition threshold");
        }
        let q = &self.quality;
        if q.frames == 0
            || !positive(q.min_face_px)
            || !(0.0..=255.0).contains(&q.warm_min_mean)
            || !(0.0..=1.0).contains(&q.min_score)
            || !(0.0..=180.0).contains(&q.max_roll_deg)
            || !q.max_yaw.is_finite()
            || q.max_yaw < 0.0
            || !q.min_sharpness.is_finite()
            || q.min_sharpness < 0.0
            || !(0.0..=1.0).contains(&q.max_saturated)
            || !(0.0..=255.0).contains(&q.min_emitter_delta)
            || !q.max_surround_ratio.is_finite()
            || q.max_surround_ratio < 0.0
        {
            return invalid("invalid face quality setting");
        }
        if self.recognizers.is_empty() {
            return invalid("at least one [[recognizer]] is needed");
        }
        let mut ids = HashSet::new();
        for r in &self.recognizers {
            if r.model_id.trim().is_empty() || !ids.insert(&r.model_id) {
                return invalid("each recognizer needs its own model_id");
            }
            if !r
                .stranger_mean
                .into_iter()
                .zip(r.stranger_spread)
                .chain(r.stranger_color)
                .all(|(mean, spread)| (-1.0..=1.0).contains(&mean) && positive(spread))
            {
                return invalid("expected a cosine mean and a finite, positive spread");
            }
        }
        Ok(())
    }

    pub fn model_files(&self) -> Vec<PathBuf> {
        let recognizers = self.recognizers.iter().map(|r| &r.path);
        let others = [Some(&self.detector), self.pad_model.as_ref()];
        recognizers
            .chain(others.into_iter().flatten())
            .cloned()
            .collect()
    }
}

/// Color variation and one embedding per recognizer that knows color.
pub type ColorPhoto = (Option<f32>, Vec<(String, Vec<f32>)>);

impl Pipeline {
    pub fn config(&self) -> &FaceConfig {
        &self.config
    }

    pub fn load(config: FaceConfig) -> Result<Self> {
        config.validate()?;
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
            too_dark_since: Mutex::new(None),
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
        if let (Some(cold), Some(on)) = (cold, frame.box_mean(inner.0, inner.1, inner.2, inner.3))
            && let Some(off) = cold.box_mean(inner.0, inner.1, inner.2, inner.3)
        {
            r.emitter_delta = Some(on - off);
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

    /// Decide whether the enrolled person is in front of the camera.
    pub fn check(
        &self,
        camera: &mut dyn Camera,
        template: &Template,
        ask: &Ask,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<Verdict> {
        let started = Instant::now();
        *trace = Trace::default();
        camera.prefer(Some(&template.camera));
        let verdict = self.run_check(camera, template, ask, trace, watch);
        trace.took = started.elapsed();
        let stopped = (ask.halt)() != Halt::Continue;
        if trace.compared_at.is_none() {
            return if stopped {
                Err(Error::Stopped)
            } else {
                verdict
            };
        }
        Ok(settled(verdict, stopped))
    }

    fn run_check(
        &self,
        camera: &mut dyn Camera,
        template: &Template,
        ask: &Ask,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<Verdict> {
        let deadline = || Instant::now() + Duration::from_millis(self.config.verify_deadline_ms);
        let checks = Checks::for_attempt(self.config.liveness, ask);
        if let Checks::Color { required: true, .. } = checks
            && template.color.is_none()
        {
            return Ok(inconclusive(NOT_IN_COLOR));
        }
        if let Checks::Color { required, turn } = checks
            && let Some(color) = template
                .color
                .as_ref()
                .filter(|_| required || !self.recently_dark())
        {
            let mut stream = self.open(camera, template, ask)?;
            let recognized = self.recognize(&mut stream, template, deadline(), trace, watch)?;
            trace.ended_at = stream.time();
            drop(stream);
            let recognized = match recognized {
                Ok(r) => r,
                Err(verdict) => return Ok(verdict),
            };
            let look = self.look(camera, template, color, &recognized.face, ask, trace, watch)?;
            if let Some(verdict) = after_color(look, required, turn) {
                return Ok(verdict);
            }
        }
        // Recognized once more, so that a print cannot be swapped for a head in between.
        let mut stream = self.open(camera, template, ask)?;
        let verdict = self.decide(
            &mut stream,
            template,
            deadline(),
            trace,
            watch,
            checks != Checks::Infrared,
        );
        trace.ended_at = stream.time();
        verdict
    }

    fn open<'a>(
        &self,
        camera: &mut dyn Camera,
        template: &Template,
        ask: &Ask<'a>,
    ) -> Result<Halting<'a>> {
        if (ask.halt)() != Halt::Continue {
            return Err(Error::Stopped);
        }
        let inner = camera.stream()?;
        if *inner.camera() != template.camera {
            return Err(Error::Template(
                "this is not the camera you enrolled with; sign in and enroll again".into(),
            ));
        }
        Ok(Halting {
            inner,
            halt: ask.halt,
        })
    }

    fn recently_dark(&self) -> bool {
        self.too_dark_since
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_some_and(|t| t.elapsed() < STAYS_DARK)
    }

    /// Check in color the face that infrared just recognized.
    #[allow(clippy::too_many_arguments)]
    fn look(
        &self,
        camera: &mut dyn Camera,
        template: &Template,
        enrolled: &ColorTemplate,
        infrared: &Detection,
        ask: &Ask,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<Look> {
        let started = Instant::now();
        let mut out = ColorTrace::default();
        watch(Event::LookingInColor);
        let find = |faces| enrolled.place.find(infrared, faces);
        let look = match self.color_picture(camera, &template.camera, &find, ask, &mut out, watch) {
            Err(Error::Camera(_)) => Look::Blind("the color sensor did not work"),
            Err(e) => return Err(e),
            Ok(Err(look)) => look,
            Ok(Ok((picture, face))) => {
                out.away = enrolled.place.distance(infrared, &face);
                out.variation = color::color_variation(&picture);
                let seen = self.embed_color(&picture)?;
                let score = color::score(enrolled, &seen, &self.color_strangers())
                    .ok_or_else(|| Error::Template("invalid color comparison".into()))?;
                out.score = Some(score);
                match (out.variation, out.score) {
                    (None, _) => Look::Blind("too dark to see your face in color"),
                    (Some(v), _) if v < color::MIN_VARIATION => {
                        Look::Doubtful("the face has no natural color")
                    }
                    // Only a picture good enough to judge may refuse someone.
                    (_, Some(s)) if s < color::STRANGER => Look::Stranger,
                    (_, Some(s)) if s >= self.config.color_threshold => Look::Convincing,
                    _ => Look::Doubtful("not recognized in color"),
                }
            }
        };
        // A look that was cut short says nothing about the light.
        if (ask.halt)() == Halt::Continue {
            *self
                .too_dark_since
                .lock()
                .unwrap_or_else(|p| p.into_inner()) =
                matches!(look, Look::Blind(_)).then(Instant::now);
        }
        out.problem = match look {
            Look::Convincing => None,
            Look::Blind(why) | Look::Doubtful(why) => Some(why),
            Look::Stranger => Some("someone else in color"),
        };
        out.seconds = started.elapsed().as_secs_f32();
        trace.color = Some(out);
        Ok(look)
    }

    /// One averaged, aligned color picture of the face that `find` picks out.
    fn color_picture(
        &self,
        camera: &mut dyn Camera,
        like: &CameraId,
        find: &dyn Fn(Vec<Detection>) -> Option<Detection>,
        ask: &Ask,
        out: &mut ColorTrace,
        watch: &mut Watch,
    ) -> Result<std::result::Result<(Rgb, Detection), Look>> {
        let keep = || (ask.halt)() == Halt::Continue;
        if !keep() {
            return Err(Error::Stopped);
        }
        let Some(mut stream) = crate::camera::paired_color(camera, like)? else {
            return Ok(Err(Look::Blind("the camera has no color sensor")));
        };
        let asked = Instant::now();
        let mut first: Option<Instant> = None;
        let mut average = ColorAverage::default();
        let mut last_brightness = 0.0f32;
        let (mut dark, mut missing) = (0, 0);
        while let Some(frame) = stream.read_while(
            first.map_or(asked + COLOR_START, |first| first + COLOR_LOOK),
            &keep,
        )? {
            let started = *first.get_or_insert_with(Instant::now);
            if (ask.halt)() != Halt::Continue || started.elapsed() > COLOR_LOOK {
                break;
            }
            out.frames += 1;
            let gray = frame.gray();
            let face = find(self.detector.detect(&gray)?);
            watch(Event::Color {
                image: &frame,
                face: face.as_ref(),
            });
            let aligned = face.as_ref().map(|f| align_rgb(&frame, &f.landmarks));
            let brightness = aligned.as_ref().map_or(gray.mean(), color::brightness);
            // The first pictures are often too dark or too bright until the exposure settles.
            let steady = (0.88..1.14).contains(&(last_brightness / brightness.max(1.0)));
            last_brightness = brightness;
            out.brightness = Some(brightness);
            if brightness < color::MIN_BRIGHTNESS {
                dark += 1;
                if average.count == 0 && started.elapsed() > COLOR_DARK {
                    break;
                }
                continue;
            }
            let (Some(face), Some(aligned)) = (face, aligned) else {
                missing += 1;
                if missing > COLOR_MISSING {
                    break;
                }
                continue;
            };
            if !steady {
                average = ColorAverage::default();
            }
            if average.push(&face, &aligned) >= COLOR_FRAMES {
                break;
            }
        }
        if let (true, Some(face)) = (average.count >= COLOR_FRAMES - 1, average.last.clone()) {
            return Ok(Ok((average.picture(), face)));
        }
        Ok(Err(if missing > dark {
            Look::Doubtful("no face there in color")
        } else {
            Look::Blind("too dark to see your face in color")
        }))
    }

    /// What the look in color measures on one photo: the color variation and the embeddings.
    pub fn color_photo(&self, photo: &Rgb) -> Result<Option<ColorPhoto>> {
        let Some(face) = self.primary_face(&photo.gray())? else {
            return Ok(None);
        };
        let aligned = align_rgb(photo, &face.landmarks);
        Ok(Some((
            color::color_variation(&aligned),
            self.embed_color(&aligned)?,
        )))
    }

    fn embed_color(&self, picture: &Rgb) -> Result<Vec<(String, Vec<f32>)>> {
        self.config
            .recognizers
            .iter()
            .zip(&self.recognizers)
            .filter(|(c, _)| c.stranger_color.is_some())
            .map(|(c, r)| Ok((format!("{}/Color", c.model_id), r.embed_rgb(picture)?)))
            .collect()
    }

    pub fn color_strangers(&self) -> Vec<(f32, f32)> {
        self.config
            .recognizers
            .iter()
            .filter_map(|c| c.stranger_color)
            .collect()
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
        let verdict = self.decide(
            stream,
            template,
            deadline,
            trace,
            watch,
            self.config.liveness != Liveness::Passive,
        );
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
        turn: bool,
    ) -> Result<Verdict> {
        let recognized = match self.recognize(stream, template, deadline, trace, watch)? {
            Ok(r) => r,
            Err(verdict) => return Ok(verdict),
        };
        if !turn {
            return Ok(Verdict::Match);
        }
        let tracking = Tracking {
            front: recognized.front,
            last: recognized.face,
            gap: 0,
            dark: false,
        };
        watch(Event::TurnHead);
        // From here on every outcome but a match is a failed attempt, including a camera that is
        // unplugged halfway.
        self.await_turn(stream, template, tracking, deadline, trace, watch)
            .or_else(|e| {
                Ok(Verdict::Suspicious {
                    reason: e.to_string(),
                })
            })
    }

    /// Average the first usable infrared pictures and compare them once.
    fn recognize(
        &self,
        stream: &mut dyn FrameStream,
        template: &Template,
        deadline: Instant,
        trace: &mut Trace,
        watch: &mut Watch,
    ) -> Result<std::result::Result<Recognized, Verdict>> {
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
            return Ok(Err(outcome.verdict()));
        };
        let similarities = similarities(&self.embed(&average.picture())?, template);
        trace.compared_at = Some(stream.time());
        trace.scores = self.config.scores(&similarities);
        if !trace.scores.is_some_and(|s| self.config.accepts(s)) {
            return Ok(Err(Verdict::NoMatch));
        }
        Ok(Ok(Recognized {
            front: liveness::average(&average.fronts),
            face: last,
        }))
    }

    pub fn accepts(&self, similarities: &[f32]) -> bool {
        self.config
            .scores(similarities)
            .is_some_and(|s| self.config.accepts(s))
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
            if !similarity.is_finite() || similarity < SAME_PERSON {
                return suspicious("the face changed");
            }
            trace.turn_frames += 1;
            if let Some(t) = turn
                && trace.best_turn.is_none_or(|b| t.nose_shift > b.nose_shift)
            {
                trace.best_turn = Some(t);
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
        suspicious(NOT_TURNED)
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
    pub fn enroll(
        &self,
        camera: &mut dyn Camera,
        samples: usize,
        halt: &dyn Fn() -> Halt,
        watch: &mut Watch,
    ) -> Result<Template> {
        let result = self.run_enroll(camera, samples, halt, watch);
        if halt() == Halt::Stop {
            return Err(Error::Stopped);
        }
        result
    }

    fn run_enroll(
        &self,
        camera: &mut dyn Camera,
        samples: usize,
        halt: &dyn Fn() -> Halt,
        watch: &mut Watch,
    ) -> Result<Template> {
        if halt() != Halt::Continue {
            return Err(Error::Stopped);
        }
        camera.prefer(None);
        let id = camera.stream()?.camera().clone();
        camera.prefer(Some(&id));
        watch(Event::LookingInColor);
        let color = self.color_views(camera, &id, halt, watch);
        if halt() != Halt::Continue {
            return Err(Error::Stopped);
        }
        let deadline = Instant::now() + Duration::from_millis(self.config.enroll_deadline_ms);
        let mut stream = Halting {
            inner: camera.stream()?,
            halt,
        };
        if stream.inner.camera() != &id {
            return Err(Error::Template("the camera changed".into()));
        }
        let (mut template, front) = self.enroll_from(&mut stream, samples, deadline, watch)?;
        template.color = color
            .zip(front)
            .map(|((galleries, seen), front)| ColorTemplate {
                galleries,
                place: Place::learn(&front, &seen),
            });
        Ok(template)
    }

    /// Views of the enrolling person in color, and where their face was. `None` if it is too dark.
    #[allow(clippy::type_complexity)]
    fn color_views(
        &self,
        camera: &mut dyn Camera,
        id: &CameraId,
        halt: &dyn Fn() -> Halt,
        watch: &mut Watch,
    ) -> Option<(Vec<(String, Vec<Vec<f32>>)>, Detection)> {
        let ask = Ask {
            always_turn: false,
            color_only: false,
            skip_color: false,
            halt,
        };
        let largest = |faces: Vec<Detection>| {
            faces
                .into_iter()
                .max_by(|a, b| a.width().total_cmp(&b.width()))
                .filter(|f| pose(&f.landmarks).1.abs() <= STRAIGHT)
        };
        let mut galleries: Vec<(String, Vec<Vec<f32>>)> = Vec::new();
        let mut first = None;
        let mut place = None;
        for _ in 0..3 {
            let mut trace = ColorTrace::default();
            let Ok(Ok((picture, face))) =
                self.color_picture(camera, id, &largest, &ask, &mut trace, watch)
            else {
                if trace.brightness.is_none_or(|b| b < color::MIN_BRIGHTNESS) {
                    break;
                }
                continue;
            };
            let natural = color::color_variation(&picture);
            if natural.is_none_or(|v| v < color::MIN_VARIATION) {
                continue;
            }
            let seen = self.embed_color(&picture).ok().filter(|s| !s.is_empty())?;
            if !color::same_person(first.get_or_insert_with(|| seen.clone()), &seen) {
                return None;
            }
            for (i, (id, e)) in seen.into_iter().enumerate() {
                if galleries.len() <= i {
                    galleries.push((id, Vec::new()));
                }
                galleries[i].1.push(e);
            }
            place = Some(face);
        }
        Some((galleries, place?))
    }

    pub fn enroll_stream(
        &self,
        stream: &mut dyn FrameStream,
        samples: usize,
        deadline: Instant,
        watch: &mut Watch,
    ) -> Result<Template> {
        Ok(self.enroll_from(stream, samples, deadline, watch)?.0)
    }

    /// The infrared part of enrolling, and where the face was when it looked straight ahead.
    fn enroll_from(
        &self,
        stream: &mut dyn FrameStream,
        samples: usize,
        deadline: Instant,
        watch: &mut Watch,
    ) -> Result<(Template, Option<Detection>)> {
        if samples == 0 {
            return Err(Error::Template(
                "enrollment needs at least one sample".into(),
            ));
        }
        let camera = stream.camera().clone();
        let mut enrollment = Enrollment::new(self, samples);
        let mut failure = None;
        let seen = self.scan(stream, deadline, watch, |_, face, aligned, watch| {
            failure = enrollment.add(face, aligned, watch).err();
            failure.is_some() || enrollment.complete()
        })?;
        if let Some(e) = failure {
            return Err(e);
        }
        if !seen.saw_warm {
            return Err(Error::Template("the camera sees only darkness".into()));
        }
        let front = enrollment.front_face.clone();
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
        Ok((
            Template {
                camera,
                galleries,
                color: None,
            },
            front,
        ))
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
    if s.iter().any(|value| !value.is_finite()) {
        return f32::NAN;
    }
    s.sort_by(|a, b| b.total_cmp(a));
    match s.len() {
        0 => f32::NAN,
        1 => s[0],
        _ => (s[0] + s[1]) / 2.0,
    }
}

/// What to report after a comparison. It counts as an attempt however it ends. Keep a specific
/// message for a required color check in the dark, but never report a match after a stop.
fn settled(verdict: Result<Verdict>, stopped: bool) -> Verdict {
    match verdict {
        Ok(v @ (Verdict::NoMatch | Verdict::Suspicious { .. })) => v,
        _ if stopped => Verdict::Suspicious {
            reason: "stopped halfway".into(),
        },
        Ok(Verdict::Match) => Verdict::Match,
        Ok(Verdict::Inconclusive { reason }) if reason == NOT_IN_COLOR => {
            Verdict::Inconclusive { reason }
        }
        Ok(Verdict::Inconclusive { reason }) => Verdict::Suspicious { reason },
        Err(e) => Verdict::Suspicious {
            reason: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_has_its_own_message_and_a_stopped_comparison_never_matches() {
        let unsure = |reason: &str| {
            Ok(Verdict::Inconclusive {
                reason: reason.into(),
            })
        };
        let failed = |v| matches!(v, Verdict::Suspicious { .. });
        assert!(!failed(settled(unsure(NOT_IN_COLOR), false)));
        assert!(failed(settled(unsure(NOT_IN_COLOR), true)));
        assert!(failed(settled(unsure("lost sight of your face"), false)));
        assert!(failed(settled(Err(Error::Stopped), false)));
        assert!(failed(settled(Ok(Verdict::Match), true)));
        assert_eq!(settled(Ok(Verdict::Match), false), Verdict::Match);
    }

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
    fn face_is_lock_screen_only_and_never_passive_by_default() {
        let c: FaceConfig = toml::from_str(CONFIG).unwrap();
        assert_eq!(c.services, ["gdm-tess-face"]);
        assert_eq!(c.liveness, Liveness::Color);
    }

    #[test]
    fn config_rejects_unknown_fields() {
        assert!(toml::from_str::<FaceConfig>(&format!("typo_field = 1\n{CONFIG}")).is_err());
    }

    #[test]
    fn typed_sign_in_limit_and_service_scope_are_enforced_at_load() {
        let mut c: FaceConfig = toml::from_str(CONFIG).unwrap();
        c.services = vec!["tess-e2e".into()];
        assert!(c.validate().is_ok());
        for disallowed in ["sudo", "polkit-1", "other"] {
            c.services = vec![disallowed.into()];
            assert!(c.validate().is_err());
        }
        c.camera = "v4l2:auto".into();
        for disallowed in ["tess-e2e", "sudo", "polkit-1", "other"] {
            c.services = vec!["gdm-tess-face".into(), disallowed.into()];
            assert!(c.validate().is_err());
        }
        c.services = d_services();
        c.reauth_after_secs = 72 * 3600;
        assert!(c.validate().is_ok());
        c.reauth_after_secs += 1;
        assert!(c.validate().is_err());
        c.reauth_after_secs = 72 * 3600;
        c.verify_deadline_ms = u64::MAX;
        assert!(c.validate().is_err());
        c.verify_deadline_ms = d_deadline();
        c.enroll_deadline_ms = u64::MAX;
        assert!(c.validate().is_err());
    }

    #[test]
    fn invalid_calibration_quality_and_cutoffs_are_rejected() {
        for (old, bad) in [
            ("threshold = 3.5", "threshold = nan"),
            ("part_threshold = 2.0", "part_threshold = -inf"),
            ("threshold = 3.5", "threshold = 0.0"),
            ("0.1, 0.1", "inf, 0.1"),
            ("0.2, 0.2", "nan, 0.2"),
            ("0.2, 0.2", "-0.1, 0.2"),
            ("[[recognizer]]", "quality.frames = 0\n[[recognizer]]"),
            (
                "[[recognizer]]",
                "quality.max_surround_ratio = nan\n[[recognizer]]",
            ),
            ("[[recognizer]]", "quality.min_score = 1.5\n[[recognizer]]"),
            ("[[recognizer]]", "pad_threshold = -1.0\n[[recognizer]]"),
            ("[[recognizer]]", "color_threshold = inf\n[[recognizer]]"),
            (
                "[[recognizer]]",
                "[[recognizer]]\nstranger_color = [0.5, 0.0]",
            ),
            (
                "[[recognizer]]",
                "[[recognizer]]\nstranger_color = [nan, 0.1]",
            ),
        ] {
            let c: FaceConfig = toml::from_str(&CONFIG.replace(old, bad)).unwrap();
            assert!(c.validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn scoring_rejects_incomplete_and_nonfinite_comparisons() {
        let mut c: FaceConfig = toml::from_str(CONFIG).unwrap();
        assert!(c.accepts(c.scores(&[1.0; 4]).unwrap()));
        for bad in [f32::INFINITY, f32::NEG_INFINITY, f32::NAN] {
            assert!(c.scores(&[1.0, bad, 1.0, 1.0]).is_none());
            assert!(!best_similarity(&[1.0], &[vec![1.0], vec![bad]]).is_finite());
        }
        assert!(!best_similarity(&[1.0, 0.0], &[vec![1.0]]).is_finite());
        assert!(c.scores(&[1.0; 3]).is_none());
        c.recognizers[0].stranger_spread[1] = f32::from_bits(1);
        assert!(c.scores(&[1.0; 4]).is_none(), "overflow is not a match");
    }

    #[test]
    fn machine_and_user_choices_preserve_every_required_check() {
        use Checks::{Color, Infrared, Turn};
        let c = Color {
            required: false,
            turn: false,
        };
        let ct = Color {
            required: false,
            turn: true,
        };
        let r = Color {
            required: true,
            turn: false,
        };
        let rt = Color {
            required: true,
            turn: true,
        };
        for (mode, expected) in [
            (
                Liveness::Passive,
                [Infrared, Infrared, r, r, Turn, Turn, rt, rt],
            ),
            (Liveness::Color, [c, Infrared, r, r, ct, Turn, rt, rt]),
            (Liveness::Turn, [ct, Turn, rt, rt, ct, Turn, rt, rt]),
        ] {
            for (bits, want) in expected.into_iter().enumerate() {
                let ask = Ask {
                    always_turn: bits & 4 != 0,
                    color_only: bits & 2 != 0,
                    skip_color: bits & 1 != 0,
                    halt: &|| Halt::Continue,
                };
                assert_eq!(Checks::for_attempt(mode, &ask), want, "{mode:?} / {bits}");
            }
        }
    }

    #[test]
    fn color_outcomes_cannot_satisfy_a_mandatory_turn() {
        for required in [false, true] {
            for turn in [false, true] {
                assert_eq!(
                    after_color(Look::Convincing, required, turn),
                    (!turn).then_some(Verdict::Match)
                );
                assert_eq!(
                    after_color(Look::Blind("dark"), required, turn),
                    required.then(|| inconclusive(NOT_IN_COLOR))
                );
                assert_eq!(
                    after_color(Look::Doubtful("gray"), required, turn),
                    (required || turn).then(|| Verdict::Suspicious {
                        reason: "gray".into()
                    })
                );
                assert_eq!(
                    after_color(Look::Stranger, required, turn),
                    Some(Verdict::NoMatch)
                );
            }
        }
    }
}
