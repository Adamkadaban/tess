//! A look at the same face through the camera's ordinary color sensor.
//!
//! Prints that look right in infrared are usually gray in color, and ordinary color prints vanish in
//! infrared. So a face that was recognized in infrared must also look like the same person in color, in
//! the same place, with the small differences in color that skin, lips and eyes have. Someone who
//! overprints one picture for both, or is quick with two, can get past this, so it is quicker than a
//! head turn, not stronger.

use serde::{Deserialize, Serialize};

use crate::align::ALIGNED;
use crate::image::{Gray, Rgb};
use crate::models::{Detection, cosine};
use crate::pipeline::best_similarity;

/// Least [`color_variation`] of a face. Measured on 8,993 photos of people of all skin tones: 2% of
/// faces have less, and so do all gray or evenly tinted prints. See docs/face-evaluation.md.
pub const MIN_VARIATION: f32 = 0.0325;
/// Below this likeness in color, it is not the enrolled person, whatever infrared says and however they
/// turn their head. On LFW, 1.3% of strangers score higher and 1.8% of the right people lower, comparing
/// one old photo with another; enrolling keeps three fresh views.
pub const STRANGER: f32 = 2.0;
/// Aligned faces darker than this on average are too dark to judge.
pub const MIN_BRIGHTNESS: f32 = 35.0;
/// How far from the expected place, in face widths, the face may be. People move a little between the
/// two pictures, and the two lenses are a few centimetres apart.
const MAX_AWAY: f32 = 0.6;

/// What enrolling keeps from the color sensor.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ColorTemplate {
    /// Per recognizer that was trained on color pictures: its id and the enrolled views.
    pub galleries: Vec<(String, Vec<Vec<f32>>)>,
    pub place: Place,
}

/// Where a face seen in infrared appears in color: `color = infrared * scale + offset`.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq)]
pub struct Place {
    pub scale: f32,
    pub offset: (f32, f32),
}

fn centre(d: &Detection) -> (f32, f32) {
    ((d.bbox.0 + d.bbox.2) / 2.0, (d.bbox.1 + d.bbox.3) / 2.0)
}

impl Place {
    pub fn learn(infrared: &Detection, color: &Detection) -> Self {
        let scale = color.width() / infrared.width().max(1.0);
        let (i, c) = (centre(infrared), centre(color));
        Self {
            scale,
            offset: (c.0 - i.0 * scale, c.1 - i.1 * scale),
        }
    }

    /// How far, in face widths, `color` is from where `infrared` would appear, or `None` if its size
    /// does not fit.
    pub fn distance(&self, infrared: &Detection, color: &Detection) -> Option<f32> {
        let expected = infrared.width() * self.scale;
        if !expected.is_finite()
            || expected <= 0.0
            || !(0.7..=1.4).contains(&(color.width() / expected.max(1.0)))
        {
            return None;
        }
        let (i, c) = (centre(infrared), centre(color));
        let (x, y) = (
            i.0 * self.scale + self.offset.0,
            i.1 * self.scale + self.offset.1,
        );
        let distance = (c.0 - x).hypot(c.1 - y) / expected;
        distance.is_finite().then_some(distance)
    }

    /// The face that is where `infrared` was, if any. Not simply the largest: a big color photo held
    /// next to an infrared print must not be taken for it.
    pub fn find(&self, infrared: &Detection, faces: Vec<Detection>) -> Option<Detection> {
        faces
            .into_iter()
            .filter_map(|f| Some((self.distance(infrared, &f)?, f)))
            .filter(|(away, _)| *away <= MAX_AWAY)
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|(_, f)| f)
    }
}

/// Blocks of the inner face, forehead to chin and cheek to cheek.
const BLOCK: usize = 7;
const COLUMNS: std::ops::Range<usize> = 3..13;
const ROWS: std::ops::Range<usize> = 4..15;

/// How much the color of an aligned face varies beyond what brightness and smooth room light explain.
/// A gray or tinted picture has one color at each brightness; a face does not. `None` if too much of
/// it is dark or blown out.
pub fn color_variation(aligned: &Rgb) -> Option<f32> {
    let mut rows: Vec<([f64; 5], [f64; 2])> = Vec::new();
    for by in ROWS {
        for bx in COLUMNS {
            let mut sum = [0.0f64; 3];
            for y in by * BLOCK..(by + 1) * BLOCK {
                for x in bx * BLOCK..(bx + 1) * BLOCK {
                    for (s, v) in sum.iter_mut().zip(aligned.at(x, y)) {
                        *s += f64::from(v);
                    }
                }
            }
            let [r, g, b] = sum.map(|s| s / (BLOCK * BLOCK) as f64);
            let luma = 0.299 * r + 0.587 * g + 0.114 * b;
            if luma <= 25.0 || r.max(g).max(b) >= 245.0 {
                continue;
            }
            // Ratios, so that a brighter light changes nothing; +4 keeps noise in dark parts small.
            let (lr, lg, lb) = ((r + 4.0).ln(), (g + 4.0).ln(), (b + 4.0).ln());
            let l = (luma + 4.0).ln() - 4.5;
            let place = |v: usize| v as f64 / 10.0 - 0.8;
            rows.push(([1.0, l, l * l, place(bx), place(by)], [lr - lg, lb - lg]));
        }
    }
    if rows.len() < 50 {
        return None;
    }
    let fit = least_squares(&rows)?;
    let left: Vec<[f64; 2]> = rows
        .iter()
        .map(|(a, c)| [0, 1].map(|k| c[k] - a.iter().zip(&fit).map(|(a, f)| a * f[k]).sum::<f64>()))
        .collect();
    let n = (left.len() - 1) as f64;
    let cov = |i: usize, j: usize| left.iter().map(|e| e[i] * e[j]).sum::<f64>() / n;
    let area = (cov(0, 0) * cov(1, 1) - cov(0, 1).powi(2)).max(0.0);
    Some(area.powf(0.25) as f32)
}

/// Fit both columns of the right-hand side by the normal equations, with Gaussian elimination.
fn least_squares(rows: &[([f64; 5], [f64; 2])]) -> Option<[[f64; 2]; 5]> {
    let mut m = [[0.0f64; 7]; 5];
    for (a, c) in rows {
        for i in 0..5 {
            for j in 0..5 {
                m[i][j] += a[i] * a[j];
            }
            m[i][5] += a[i] * c[0];
            m[i][6] += a[i] * c[1];
        }
    }
    for (i, row) in m.iter_mut().enumerate() {
        row[i] += 1e-6; // an evenly lit, featureless picture would otherwise be singular
    }
    for i in 0..5 {
        let pivot = (i..5).max_by(|&a, &b| m[a][i].abs().total_cmp(&m[b][i].abs()))?;
        m.swap(i, pivot);
        if m[i][i].abs() < 1e-12 {
            return None;
        }
        let top = m[i];
        for (k, row) in m.iter_mut().enumerate() {
            if k != i {
                let f = row[i] / top[i];
                for (v, t) in row.iter_mut().zip(top) {
                    *v -= f * t;
                }
            }
        }
    }
    let mut out = [[0.0; 2]; 5];
    for (i, o) in out.iter_mut().enumerate() {
        *o = [m[i][5] / m[i][i], m[i][6] / m[i][i]];
    }
    Some(out)
}

/// Averages a few aligned color pictures of one face.
pub struct ColorAverage {
    sum: Vec<f32>,
    pub count: usize,
    pub last: Option<Detection>,
}

impl Default for ColorAverage {
    fn default() -> Self {
        Self {
            sum: vec![0.0; 3 * ALIGNED * ALIGNED],
            count: 0,
            last: None,
        }
    }
}

impl ColorAverage {
    pub fn push(&mut self, face: &Detection, aligned: &Rgb) -> usize {
        for (s, v) in self.sum.iter_mut().zip(&aligned.data) {
            *s += f32::from(*v);
        }
        self.count += 1;
        self.last = Some(face.clone());
        self.count
    }

    pub fn picture(&self) -> Rgb {
        let n = self.count.max(1) as f32;
        Rgb {
            width: ALIGNED,
            height: ALIGNED,
            data: self.sum.iter().map(|s| (s / n).round() as u8).collect(),
        }
    }
}

/// Likeness in color, in the same unit as the infrared score: standard deviations above strangers,
/// averaged over the recognizers. `None` if the template is from other recognizers.
pub fn score(
    template: &ColorTemplate,
    seen: &[(String, Vec<f32>)],
    strangers: &[(f32, f32)],
) -> Option<f32> {
    if template.galleries.len() != seen.len() || seen.is_empty() || strangers.len() != seen.len() {
        return None;
    }
    let mut sum = 0.0;
    for (((id, gallery), (model, e)), (mean, spread)) in
        template.galleries.iter().zip(seen).zip(strangers)
    {
        if id != model || !mean.is_finite() || !spread.is_finite() || *spread <= 0.0 {
            return None;
        }
        sum += (best_similarity(e, gallery) - mean) / spread;
    }
    let score = sum / seen.len() as f32;
    score.is_finite().then_some(score)
}

/// Whether two sets of embeddings show one person, for collecting enrollment views.
pub fn same_person(a: &[(String, Vec<f32>)], b: &[(String, Vec<f32>)]) -> bool {
    !a.is_empty()
        && a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|((id, a), (other, b))| id == other && cosine(a, b) > crate::pipeline::SAME_PERSON)
}

pub fn brightness(aligned: &Rgb) -> f32 {
    let gray: Gray = aligned.gray();
    gray.mean()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(f: impl Fn(f32, f32) -> [f32; 3]) -> Rgb {
        let mut data = Vec::new();
        for y in 0..ALIGNED {
            for x in 0..ALIGNED {
                let c = f(x as f32 / 111.0, y as f32 / 111.0);
                data.extend(c.map(|v| v.clamp(0.0, 255.0) as u8));
            }
        }
        Rgb {
            width: ALIGNED,
            height: ALIGNED,
            data,
        }
    }

    /// Brightness of something face-like: darker eyes and mouth.
    fn shade(x: f32, y: f32) -> f32 {
        let dark =
            |cx: f32, cy: f32, r: f32| (-((x - cx).powi(2) + (y - cy).powi(2)) / (r * r)).exp();
        170.0
            - 90.0 * (dark(0.34, 0.46, 0.1) + dark(0.66, 0.46, 0.1))
            - 60.0 * dark(0.5, 0.82, 0.13)
    }

    #[test]
    fn a_print_has_one_color_at_each_brightness() {
        let gray = picture(|x, y| [shade(x, y); 3]);
        let tinted = picture(|x, y| [shade(x, y), shade(x, y) * 0.8, shade(x, y) * 0.65]);
        let side_light = picture(|x, y| {
            let s = shade(x, y);
            [s * (0.8 + 0.3 * x), s, s * (1.1 - 0.3 * x)]
        });
        for p in [gray, tinted, side_light] {
            assert!(color_variation(&p).unwrap() < MIN_VARIATION);
        }
    }

    #[test]
    fn a_face_has_red_lips_and_neutral_eyes() {
        let face = picture(|x, y| {
            let s = shade(x, y);
            let lips = (-((x - 0.5).powi(2) + (y - 0.82).powi(2)) / 0.012).exp();
            let eyes = (-((y - 0.46).powi(2)) / 0.006).exp();
            let (g, b) = (
                0.78 + 0.18 * eyes - 0.2 * lips,
                0.62 + 0.3 * eyes - 0.05 * lips,
            );
            [s, s * g, s * b]
        });
        assert!(color_variation(&face).unwrap() > MIN_VARIATION);
        assert_eq!(color_variation(&picture(|_, _| [5.0; 3])), None);
    }

    fn at(x: f32, y: f32, w: f32) -> Detection {
        Detection {
            bbox: (x - w / 2.0, y - w / 2.0, x + w / 2.0, y + w / 2.0),
            landmarks: [(0.0, 0.0); 5],
            score: 0.9,
        }
    }

    #[test]
    fn a_photo_beside_the_print_is_not_the_face() {
        let place = Place::learn(&at(170.0, 170.0, 100.0), &at(320.0, 240.0, 90.0));
        let infrared = at(180.0, 170.0, 110.0);
        let (own, beside) = (at(332.0, 240.0, 98.0), at(480.0, 240.0, 120.0));
        let found = place
            .find(&infrared, vec![beside.clone(), own.clone()])
            .unwrap();
        assert_eq!(found.bbox, own.bbox);
        assert!(place.find(&infrared, vec![beside]).is_none());
        assert!(
            place
                .find(&infrared, vec![at(332.0, 240.0, 220.0)])
                .is_none()
        );
    }

    #[test]
    fn an_invalid_color_comparison_is_never_convincing() {
        let template = ColorTemplate {
            place: Place::learn(&at(5.0, 5.0, 3.0), &at(5.0, 5.0, 3.0)),
            galleries: vec![("color".into(), vec![vec![1.0]])],
        };
        let score_with =
            |e, spread| score(&template, &[("color".into(), vec![e])], &[(0.0, spread)]);
        assert_eq!(score_with(1.0, 0.25), Some(4.0));
        for (value, spread) in [
            (f32::INFINITY, 1.0),
            (f32::NAN, 1.0),
            (1.0, f32::from_bits(1)),
            (1.0, 0.0),
        ] {
            assert_eq!(score_with(value, spread), None);
        }
    }
}
