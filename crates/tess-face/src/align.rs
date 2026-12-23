//! Five-point similarity alignment onto the standard 112x112 ArcFace landmark template.

use crate::image::{Gray, Rgb};

pub const ALIGNED: usize = 112;

/// Image-left eye, image-right eye, nose tip, image-left mouth corner, image-right mouth corner.
pub const TEMPLATE: [(f32, f32); 5] = [
    (38.2946, 51.6963),
    (73.5318, 51.5014),
    (56.0252, 71.7366),
    (41.5493, 92.3655),
    (70.7299, 92.2041),
];

/// Least-squares similarity (scale, rotation, translation) mapping `src` onto `dst` (Umeyama,
/// closed form for 2-D). Returns `[a, -b, tx; b, a, ty]` as `(a, b, tx, ty)`.
pub fn similarity(src: &[(f32, f32); 5], dst: &[(f32, f32); 5]) -> (f32, f32, f32, f32) {
    let n = 5.0;
    let (mut sx, mut sy, mut dx, mut dy) = (0.0, 0.0, 0.0, 0.0);
    for i in 0..5 {
        sx += src[i].0;
        sy += src[i].1;
        dx += dst[i].0;
        dy += dst[i].1;
    }
    let (sx, sy, dx, dy) = (sx / n, sy / n, dx / n, dy / n);
    let (mut num_a, mut num_b, mut den) = (0.0, 0.0, 0.0);
    for i in 0..5 {
        let (px, py) = (src[i].0 - sx, src[i].1 - sy);
        let (qx, qy) = (dst[i].0 - dx, dst[i].1 - dy);
        num_a += px * qx + py * qy;
        num_b += px * qy - py * qx;
        den += px * px + py * py;
    }
    if den <= f32::EPSILON {
        return (1.0, 0.0, dx - sx, dy - sy);
    }
    let a = num_a / den;
    let b = num_b / den;
    (a, b, dx - (a * sx - b * sy), dy - (b * sx + a * sy))
}

/// Warp `img` so `landmarks` land on [`TEMPLATE`], producing a 112x112 crop.
pub fn align(img: &Gray, landmarks: &[(f32, f32); 5]) -> Gray {
    let mut data = Vec::with_capacity(ALIGNED * ALIGNED);
    warp(landmarks, |x, y| {
        data.push(img.sample(x, y).round().clamp(0.0, 255.0) as u8);
    });
    Gray {
        width: ALIGNED,
        height: ALIGNED,
        data,
    }
}

/// The same for a color picture.
pub fn align_rgb(img: &Rgb, landmarks: &[(f32, f32); 5]) -> Rgb {
    let mut data = Vec::with_capacity(3 * ALIGNED * ALIGNED);
    warp(landmarks, |x, y| {
        let x = x.clamp(0.0, (img.width - 1) as f32);
        let y = y.clamp(0.0, (img.height - 1) as f32);
        let (x0, y0) = (x as usize, y as usize);
        let (x1, y1) = ((x0 + 1).min(img.width - 1), (y0 + 1).min(img.height - 1));
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        let corners = [
            img.at(x0, y0),
            img.at(x1, y0),
            img.at(x0, y1),
            img.at(x1, y1),
        ];
        for c in 0..3 {
            let [a, b, d, e] = corners.map(|p| f32::from(p[c]));
            let v = (a * (1.0 - fx) + b * fx) * (1.0 - fy) + (d * (1.0 - fx) + e * fx) * fy;
            data.push(v.round() as u8);
        }
    });
    Rgb {
        width: ALIGNED,
        height: ALIGNED,
        data,
    }
}

/// Call `pixel` with the source position of every pixel of the aligned face, row by row.
fn warp(landmarks: &[(f32, f32); 5], mut pixel: impl FnMut(f32, f32)) {
    let (a, b, tx, ty) = similarity(landmarks, &TEMPLATE);
    // Invert the similarity to sample source pixels for each destination pixel.
    let det = a * a + b * b;
    let (ia, ib) = (a / det, -b / det);
    for y in 0..ALIGNED {
        for x in 0..ALIGNED {
            let (u, v) = (x as f32 - tx, y as f32 - ty);
            pixel(ia * u - ib * v, ib * u + ia * v);
        }
    }
}

/// In-plane roll (degrees) and a yaw proxy (nose offset from the eye midline, as a fraction of
/// inter-ocular distance) for pose gating.
pub fn pose(lm: &[(f32, f32); 5]) -> (f32, f32) {
    let (l, r, nose) = (lm[0], lm[1], lm[2]);
    let roll = (r.1 - l.1).atan2(r.0 - l.0).to_degrees();
    let iod = ((r.0 - l.0).powi(2) + (r.1 - l.1).powi(2)).sqrt().max(1.0);
    let mid = ((l.0 + r.0) / 2.0, (l.1 + r.1) / 2.0);
    (roll, (nose.0 - mid.0) / iod)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn similarity_recovers_known_transform() {
        let (s, th, tx, ty) = (1.7f32, 0.3f32, 12.0f32, -4.0f32);
        let (a, b) = (s * th.cos(), s * th.sin());
        let mut src = [(0.0, 0.0); 5];
        for (i, p) in TEMPLATE.iter().enumerate() {
            // Inverse map template points into "source" space.
            let (u, v) = (p.0 - tx, p.1 - ty);
            let det = a * a + b * b;
            src[i] = ((a * u + b * v) / det, (-b * u + a * v) / det);
        }
        let (ea, eb, etx, ety) = similarity(&src, &TEMPLATE);
        assert!((ea - a).abs() < 1e-3 && (eb - b).abs() < 1e-3);
        assert!((etx - tx).abs() < 1e-2 && (ety - ty).abs() < 1e-2);
    }

    #[test]
    fn frontal_pose_is_near_zero() {
        let (roll, yaw) = pose(&TEMPLATE);
        assert!(roll.abs() < 1.0 && yaw.abs() < 0.05);
    }
}
