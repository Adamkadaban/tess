//! ONNX models run with tract (pure Rust, no native runtime): YuNet face detection, a face
//! recognizer producing an L2-normalized embedding, and an optional NIR presentation-attack model.

use std::path::Path;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tract_onnx::prelude::*;

use crate::align::{ALIGNED, align};
use crate::image::{Gray, Rgb};
use crate::{Error, Result};

type Plan = Arc<TypedRunnableModel>;

fn load(path: &Path, shape: [usize; 4]) -> Result<Plan> {
    let ctx = |e: TractError| Error::Model(format!("{}: {e}", path.display()));
    let model = if path.parent() == Some(Path::new("/usr/share/tess/models")) {
        let expected = include_str!("../../../deploy/models.sha256")
            .lines()
            .filter_map(|line| line.split_once("  "))
            .find(|(_, name)| Some(*name) == path.file_name().and_then(|n| n.to_str()))
            .ok_or_else(|| Error::Model("unknown installed face model".into()))?
            .0;
        let bytes =
            std::fs::read(path).map_err(|e| Error::Model(format!("{}: {e}", path.display())))?;
        if format!("{:x}", Sha256::digest(&bytes)) != expected {
            return Err(Error::Model(format!(
                "{}: checksum mismatch",
                path.display()
            )));
        }
        tract_onnx::onnx().model_for_read(&mut bytes.as_slice())
    } else {
        tract_onnx::onnx().model_for_path(path)
    };
    model
        .map_err(ctx)?
        .with_input_fact(0, f32::fact(shape).into())
        .map_err(ctx)?
        .into_optimized()
        .map_err(ctx)?
        .into_runnable()
        .map_err(ctx)
}

fn run(plan: &Plan, shape: [usize; 4], data: Vec<f32>) -> Result<TVec<Vec<f32>>> {
    let input = Tensor::from_shape(&shape, &data).map_err(|e| Error::Model(e.to_string()))?;
    let outputs = plan
        .run(tvec!(input.into()))
        .map_err(|e| Error::Model(e.to_string()))?;
    outputs
        .into_iter()
        .map(|t| {
            let tensor = t.into_tensor();
            let plain = tensor
                .try_as_plain_ram()
                .map_err(|e| Error::Model(e.to_string()))?;
            plain
                .as_slice::<f32>()
                .map(<[f32]>::to_vec)
                .map_err(|e| Error::Model(e.to_string()))
        })
        .collect()
}

/// Grayscale replicated into three planes, as RGB-trained models expect.
fn planes3(values: impl Iterator<Item = f32> + Clone, n: usize) -> Vec<f32> {
    let mut out = Vec::with_capacity(3 * n);
    for _ in 0..3 {
        out.extend(values.clone());
    }
    out
}

#[derive(Clone, Debug)]
pub struct Detection {
    pub bbox: (f32, f32, f32, f32),
    pub landmarks: [(f32, f32); 5],
    pub score: f32,
}

impl Detection {
    pub fn width(&self) -> f32 {
        self.bbox.2 - self.bbox.0
    }

    fn valid_for(&self, frame: &Gray) -> bool {
        // A face may extend past the edge, but cannot be many frames wide. Bound the crop
        // before its dimensions are used to allocate memory.
        let side = frame.width.max(frame.height) as f32;
        let near_frame = |v: f32| (-side..=2.0 * side).contains(&v);
        let (x0, y0, x1, y1) = self.bbox;
        x0 < x1
            && y0 < y1
            && [x0, y0, x1, y1].into_iter().all(near_frame)
            && self
                .landmarks
                .iter()
                .all(|&(x, y)| near_frame(x) && near_frame(y))
    }
}

const STRIDES: [usize; 3] = [8, 16, 32];

pub struct Detector {
    plan: Plan,
    size: usize,
    pub score_threshold: f32,
}

impl Detector {
    /// YuNet (OpenCV zoo, 2023mar) at a fixed square input; frames are letterboxed into it.
    pub fn load(path: &Path, size: usize) -> Result<Self> {
        if size == 0 || STRIDES.iter().any(|s| !size.is_multiple_of(*s)) {
            return Err(Error::Model(format!(
                "detector size {size} must be a multiple of 32"
            )));
        }
        Ok(Self {
            plan: load(path, [1, 3, size, size])?,
            size,
            score_threshold: 0.6,
        })
    }

    pub fn detect(&self, img: &Gray) -> Result<Vec<Detection>> {
        let scale = self.size as f32 / img.width.max(img.height) as f32;
        let (w, h) = (
            (img.width as f32 * scale) as usize,
            (img.height as f32 * scale) as usize,
        );
        let resized = img.resize(w.max(1), h.max(1));
        let n = self.size * self.size;
        let mut plane = vec![0f32; n];
        for y in 0..resized.height {
            for x in 0..resized.width {
                plane[y * self.size + x] = f32::from(resized.at(x, y));
            }
        }
        let outs = run(
            &self.plan,
            [1, 3, self.size, self.size],
            planes3(plane.iter().copied(), n),
        )?;
        if outs.len() != 12 {
            return Err(Error::Model("expected twelve YuNet outputs".into()));
        }

        let mut raw = Vec::new();
        for (si, &s) in STRIDES.iter().enumerate() {
            let cells = (self.size / s) * (self.size / s);
            // 2023mar output order: cls_8, cls_16, cls_32, obj_8.., bbox_8.., kps_8..
            let (cls, obj, bbox, kps) = (&outs[si], &outs[3 + si], &outs[6 + si], &outs[9 + si]);
            if cls.len() != cells
                || obj.len() != cells
                || bbox.len() != cells * 4
                || kps.len() != cells * 10
            {
                return Err(Error::Model("unexpected YuNet output layout".into()));
            }
            let cols = self.size / s;
            for idx in 0..cells {
                if !cls[idx].is_finite() || !obj[idx].is_finite() {
                    return Err(Error::Model("invalid face confidence".into()));
                }
                let score = (cls[idx].clamp(0.0, 1.0) * obj[idx].clamp(0.0, 1.0)).sqrt();
                if score < self.score_threshold {
                    continue;
                }
                let (c, r) = ((idx % cols) as f32, (idx / cols) as f32);
                let sf = s as f32;
                let cx = (c + bbox[idx * 4]) * sf;
                let cy = (r + bbox[idx * 4 + 1]) * sf;
                let bw = bbox[idx * 4 + 2].exp() * sf;
                let bh = bbox[idx * 4 + 3].exp() * sf;
                let mut lm = [(0.0, 0.0); 5];
                for (k, p) in lm.iter_mut().enumerate() {
                    *p = (
                        ((c + kps[idx * 10 + 2 * k]) * sf) / scale,
                        ((r + kps[idx * 10 + 2 * k + 1]) * sf) / scale,
                    );
                }
                let det = Detection {
                    bbox: (
                        (cx - bw / 2.0) / scale,
                        (cy - bh / 2.0) / scale,
                        (cx + bw / 2.0) / scale,
                        (cy + bh / 2.0) / scale,
                    ),
                    landmarks: lm,
                    score,
                };
                if !det.valid_for(img) {
                    return Err(Error::Model("invalid face geometry".into()));
                }
                raw.push(det);
            }
        }
        Ok(nms(raw, 0.3))
    }
}

fn iou(a: &Detection, b: &Detection) -> f32 {
    let ix = (a.bbox.2.min(b.bbox.2) - a.bbox.0.max(b.bbox.0)).max(0.0);
    let iy = (a.bbox.3.min(b.bbox.3) - a.bbox.1.max(b.bbox.1)).max(0.0);
    let inter = ix * iy;
    let area = |d: &Detection| (d.bbox.2 - d.bbox.0) * (d.bbox.3 - d.bbox.1);
    let union = area(a) + area(b) - inter;
    if union <= 0.0 { 0.0 } else { inter / union }
}

fn nms(mut dets: Vec<Detection>, thresh: f32) -> Vec<Detection> {
    dets.sort_by(|a, b| b.score.total_cmp(&a.score));
    let mut keep: Vec<Detection> = Vec::new();
    for d in dets {
        if keep.iter().all(|k| iou(&d, k) <= thresh) {
            keep.push(d);
        }
    }
    keep
}

/// How a recognizer expects pixels scaled.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PixelNorm {
    /// Raw 0..255 (OpenCV SFace).
    Raw,
    /// (p - 127.5) / 127.5 (ArcFace family, EdgeFace, FRIR).
    Symmetric,
}

pub struct Recognizer {
    plan: Plan,
    norm: PixelNorm,
}

impl Recognizer {
    pub fn load(path: &Path, norm: PixelNorm) -> Result<Self> {
        Ok(Self {
            plan: load(path, [1, 3, ALIGNED, ALIGNED])?,
            norm,
        })
    }

    pub fn embed_aligned(&self, crop: &Gray) -> Result<Vec<f32>> {
        let vals = crop.data.iter().map(|&p| self.scale(p));
        self.embed_planes(planes3(vals, ALIGNED * ALIGNED))
    }

    /// The same for a color picture, for recognizers that were trained on those.
    pub fn embed_rgb(&self, crop: &Rgb) -> Result<Vec<f32>> {
        let plane = |c: usize| crop.data[c..].iter().step_by(3).map(|&p| self.scale(p));
        self.embed_planes((0..3).flat_map(plane).collect())
    }

    fn scale(&self, p: u8) -> f32 {
        match self.norm {
            PixelNorm::Raw => f32::from(p),
            PixelNorm::Symmetric => (f32::from(p) - 127.5) / 127.5,
        }
    }

    fn embed_planes(&self, planes: Vec<f32>) -> Result<Vec<f32>> {
        let out = run(&self.plan, [1, 3, ALIGNED, ALIGNED], planes)?;
        let mut v = out
            .into_iter()
            .next()
            .ok_or_else(|| Error::Model("no embedding output".into()))?;
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        if !norm.is_finite() || norm <= f32::EPSILON {
            return Err(Error::Model("degenerate embedding".into()));
        }
        v.iter_mut().for_each(|x| *x /= norm);
        Ok(v)
    }

    pub fn embed(&self, img: &Gray, det: &Detection) -> Result<Vec<f32>> {
        self.embed_aligned(&align(img, &det.landmarks))
    }
}

pub fn cosine(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() || a.len() != b.len() {
        return f32::NAN;
    }
    let score: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    // Unit vectors, allowing for rounding in normalization and the dot product.
    if (-1.001..=1.001).contains(&score) {
        score.clamp(-1.0, 1.0)
    } else {
        f32::NAN
    }
}

/// NIR presentation-attack model with the FLIR input contract: square face crop padded by 16/112,
/// resized to 128, center 112, (p - 127.5) / 128; outputs [spoof, live] logits.
pub struct PadModel {
    plan: Plan,
}

const PAD_IN: usize = 112;
const PAD_RESIZE: usize = 128;

impl PadModel {
    pub fn load(path: &Path) -> Result<Self> {
        Ok(Self {
            plan: load(path, [1, 3, PAD_IN, PAD_IN])?,
        })
    }

    pub fn live_probability(&self, img: &Gray, det: &Detection) -> Result<f32> {
        let crop = square_crop(img, det.bbox, 16.0 / 112.0, 127).resize(PAD_RESIZE, PAD_RESIZE);
        let off = (PAD_RESIZE - PAD_IN) / 2;
        let mut vals = Vec::with_capacity(PAD_IN * PAD_IN);
        for y in 0..PAD_IN {
            for x in 0..PAD_IN {
                vals.push((f32::from(crop.at(x + off, y + off)) - 127.5) / 128.0);
            }
        }
        let out = run(
            &self.plan,
            [1, 3, PAD_IN, PAD_IN],
            planes3(vals.iter().copied(), PAD_IN * PAD_IN),
        )?;
        let logits = out
            .into_iter()
            .next()
            .ok_or_else(|| Error::Model("no PAD output".into()))?;
        if logits.len() != 2 || logits.iter().any(|l| !l.is_finite()) {
            return Err(Error::Model(format!(
                "PAD model produced {} logits",
                logits.len()
            )));
        }
        let m = logits[0].max(logits[1]);
        let (s, l) = ((logits[0] - m).exp(), (logits[1] - m).exp());
        Ok(l / (s + l))
    }
}

/// Square crop around `bbox` grown by `pad` of its size on each side; out-of-frame pixels = `fill`.
pub fn square_crop(img: &Gray, bbox: (f32, f32, f32, f32), pad: f32, fill: u8) -> Gray {
    let (x0, y0, x1, y1) = bbox;
    let (w, h) = (x1 - x0, y1 - y0);
    let side = (w.max(h) * (1.0 + 2.0 * pad)).max(1.0);
    let (cx, cy) = ((x0 + x1) / 2.0, (y0 + y1) / 2.0);
    let n = side.round() as usize;
    let (ox, oy) = (cx - side / 2.0, cy - side / 2.0);
    let mut data = Vec::with_capacity(n * n);
    for y in 0..n {
        for x in 0..n {
            let (sx, sy) = (ox + x as f32, oy + y as f32);
            if sx < 0.0 || sy < 0.0 || sx > (img.width - 1) as f32 || sy > (img.height - 1) as f32 {
                data.push(fill);
            } else {
                data.push(img.at(sx as usize, sy as usize));
            }
        }
    }
    Gray {
        width: n,
        height: n,
        data,
    }
}
