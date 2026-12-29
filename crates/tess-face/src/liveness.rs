//! Telling a head from a picture of one by geometry.
//!
//! When a head turns, the nose moves sideways relative to the eyes and mouth because it sticks out.
//! On a flat print the five points stay in one plane, so the eyes and mouth predict where the nose
//! goes. Landmark detectors expect real faces and misplace points on a steeply tilted print, which
//! can look like depth, but such a print is also squashed along some direction far more than a head
//! that turned a little.

use std::time::Duration;

type Landmarks = [(f32, f32); 5];

/// Smallest nose shift, in eye distances, that counts as a turned head.
pub const MIN_NOSE_SHIFT: f32 = 0.18;
/// Most squashed the face may look compared with the frontal view (1 is not at all).
pub const MIN_ROUNDNESS: f32 = 0.8;
/// How long the turn must be held, in at least this many views. Prints reach the limits only briefly,
/// at lucky angles. It is a time so that the check is equally strict on fast and slow machines. All
/// values are measured against tilted and bent prints in docs/face-evaluation.md.
pub const HOLD: Duration = Duration::from_millis(160);
pub const VIEWS: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Turn {
    pub nose_shift: f32,
    /// Shortest over longest stretch of the eye and mouth plane since the frontal view. A plane
    /// tilted by an angle in any direction gives its cosine.
    pub roundness: f32,
}

impl Turn {
    pub fn shows_depth(&self) -> bool {
        self.nose_shift.is_finite()
            && self.nose_shift >= MIN_NOSE_SHIFT
            && (MIN_ROUNDNESS..=1.0).contains(&self.roundness)
    }
}

/// Least-squares affine map from the eyes and mouth of one view to another: `[a, b, c, d]` as
/// `u = a x + b y`, `v = c x + d y` about the two centres.
struct Affine {
    from: (f32, f32),
    to: (f32, f32),
    m: [f32; 4],
}

const PLANE: [usize; 4] = [0, 1, 3, 4];

impl Affine {
    fn fit(from: &Landmarks, to: &Landmarks) -> Option<Self> {
        let centre = |p: &Landmarks| {
            let s = PLANE
                .iter()
                .fold((0.0, 0.0), |a, &i| (a.0 + p[i].0, a.1 + p[i].1));
            (s.0 / 4.0, s.1 / 4.0)
        };
        let (cf, ct) = (centre(from), centre(to));
        let (mut xx, mut xy, mut yy) = (0.0, 0.0, 0.0);
        let (mut ux, mut uy, mut vx, mut vy) = (0.0, 0.0, 0.0, 0.0);
        for i in PLANE {
            let (x, y) = (from[i].0 - cf.0, from[i].1 - cf.1);
            let (u, v) = (to[i].0 - ct.0, to[i].1 - ct.1);
            xx += x * x;
            xy += x * y;
            yy += y * y;
            ux += u * x;
            uy += u * y;
            vx += v * x;
            vy += v * y;
        }
        let det = xx * yy - xy * xy;
        (det > f32::EPSILON).then_some(Self {
            from: cf,
            to: ct,
            m: [
                (ux * yy - uy * xy) / det,
                (uy * xx - ux * xy) / det,
                (vx * yy - vy * xy) / det,
                (vy * xx - vx * xy) / det,
            ],
        })
    }

    fn apply(&self, p: (f32, f32)) -> (f32, f32) {
        let (x, y) = (p.0 - self.from.0, p.1 - self.from.1);
        let [a, b, c, d] = self.m;
        (self.to.0 + a * x + b * y, self.to.1 + c * x + d * y)
    }

    /// Ratio of the singular values.
    fn roundness(&self) -> f32 {
        let [a, b, c, d] = self.m;
        let sum = (a + d).hypot(c - b);
        let difference = (a - d).hypot(c + b);
        (sum - difference).abs() / (sum + difference).max(f32::EPSILON)
    }
}

/// How far the nose moved against the eyes and mouth since the frontal view, in eye distances:
/// sideways (positive when people turn to their own left) and downwards.
pub fn facing(front: &Landmarks, now: &Landmarks) -> Option<(f32, f32)> {
    shift(&Affine::fit(front, now)?, front, now)
}

fn shift(map: &Affine, front: &Landmarks, now: &Landmarks) -> Option<(f32, f32)> {
    let predicted = map.apply(front[2]);
    let eyes = (now[1].0 - now[0].0, now[1].1 - now[0].1);
    let width = eyes.0.hypot(eyes.1);
    if width < 1.0 {
        return None;
    }
    let error = (now[2].0 - predicted.0, now[2].1 - predicted.1);
    let scale = width * width;
    let (x, y) = (
        (error.0 * eyes.0 + error.1 * eyes.1) / scale,
        (error.1 * eyes.0 - error.0 * eyes.1) / scale,
    );
    (x.is_finite() && y.is_finite()).then_some((x, y))
}

pub fn turn(front: &Landmarks, now: &Landmarks) -> Option<Turn> {
    let map = Affine::fit(front, now)?;
    Some(Turn {
        nose_shift: shift(&map, front, now)?.0.abs(),
        roundness: map.roundness(),
    })
}

pub fn average(all: &[Landmarks]) -> Landmarks {
    let mut out = [(0.0, 0.0); 5];
    for p in all {
        for (o, q) in out.iter_mut().zip(p) {
            o.0 += q.0 / all.len() as f32;
            o.1 += q.1 / all.len() as f32;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Points in eye distances: x right, y down, z towards the camera.
    const FACE: [(f32, f32, f32); 5] = [
        (-0.5, 0.0, 0.0),
        (0.5, 0.0, 0.0),
        (0.0, 0.57, 0.45),
        (-0.41, 1.15, 0.05),
        (0.41, 1.15, 0.05),
    ];

    fn photograph(points: &[(f32, f32, f32); 5], yaw: f32, pitch: f32) -> Landmarks {
        let (sy, cy) = yaw.to_radians().sin_cos();
        let (sp, cp) = pitch.to_radians().sin_cos();
        points.map(|(x, y, z)| {
            let (x, z) = (x * cy + z * sy, z * cy - x * sy);
            let (y, z) = (y * cp - z * sp, z * cp + y * sp);
            let scale = 60.0 * 8.0 / (8.0 - z);
            (170.0 + x * scale, 150.0 + y * scale)
        })
    }

    #[test]
    fn a_turned_head_shows_depth() {
        let front = photograph(&FACE, 0.0, 0.0);
        for yaw in [-30.0, 30.0] {
            let t = turn(&front, &photograph(&FACE, yaw, 5.0)).unwrap();
            assert!(t.shows_depth(), "{yaw}: {t:?}");
        }
        let still = turn(&front, &photograph(&FACE, 3.0, 0.0)).unwrap();
        assert!(!still.shows_depth());
    }

    #[test]
    fn facing_tells_the_directions_apart() {
        let front = photograph(&FACE, 0.0, 0.0);
        let at = |yaw, pitch| facing(&front, &photograph(&FACE, yaw, pitch)).unwrap();
        // Positive yaw moves the nose to the right of the picture, which is the person's left.
        assert!(at(20.0, 0.0).0 > 0.1 && at(-20.0, 0.0).0 < -0.1);
        // Positive pitch raises the nose.
        assert!(at(0.0, 20.0).1 < -0.1 && at(0.0, -20.0).1 > 0.1);
        assert!(at(20.0, 0.0).1.abs() < 0.05 && at(0.0, 20.0).0.abs() < 0.05);
    }

    #[test]
    fn a_print_does_not_however_it_is_tilted() {
        let print = FACE.map(|(x, y, _)| (x, y, 0.0));
        let front = photograph(&print, 0.0, 0.0);
        for yaw in (-75..=75).step_by(5) {
            for pitch in (-60..=60).step_by(5) {
                let t = turn(&front, &photograph(&print, yaw as f32, pitch as f32));
                assert!(!t.is_some_and(|t| t.shows_depth()), "{yaw} {pitch}: {t:?}");
            }
        }
    }

    #[test]
    fn roundness_catches_a_tilt_that_keeps_the_proportions() {
        // Tilted equally sideways and backwards, width over height hardly changes.
        let print = FACE.map(|(x, y, _)| (x, y, 0.0));
        let front = photograph(&print, 0.0, 0.0);
        let t = turn(&front, &photograph(&print, 45.0, 45.0)).unwrap();
        assert!(t.roundness < 0.7, "{t:?}");
    }

    #[test]
    fn moving_closer_or_leaning_is_not_depth() {
        let front = photograph(&FACE, 0.0, 0.0);
        let (s, c) = 0.3f32.sin_cos();
        let leaned = front.map(|(x, y)| (1.4 * (c * x - s * y) + 9.0, 1.4 * (s * x + c * y)));
        let t = turn(&front, &leaned).unwrap();
        assert!(t.nose_shift < 0.01 && t.roundness > 0.99, "{t:?}");
    }

    #[test]
    fn depth_needs_two_finite_measurements() {
        assert!(
            !Turn {
                nose_shift: f32::INFINITY,
                roundness: 1.0
            }
            .shows_depth()
        );
        assert!(
            !Turn {
                nose_shift: 0.5,
                roundness: f32::INFINITY
            }
            .shows_depth()
        );
        let front = photograph(&FACE, 0.0, 0.0);
        let mut now = photograph(&FACE, 30.0, 1.0);
        now[2].0 = f32::NAN;
        assert!(turn(&front, &now).is_none());
    }
}
