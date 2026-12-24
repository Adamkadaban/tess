//! Minimal 8-bit grayscale image type and the few operations the pipeline needs.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gray {
    pub width: usize,
    pub height: usize,
    pub data: Vec<u8>,
}

/// 8-bit color image, three bytes per pixel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rgb {
    pub width: usize,
    pub height: usize,
    pub data: Vec<u8>,
}

impl Rgb {
    pub fn new(width: usize, height: usize, data: Vec<u8>) -> Result<Self> {
        if width == 0 || height == 0 || data.len() != 3 * width * height {
            return Err(Error::Frame(format!(
                "bad color frame {width}x{height} with {} bytes",
                data.len()
            )));
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    /// From a webcam's YUYV: two pixels share one pair of color values. BT.601, limited range.
    pub fn from_yuyv(width: usize, height: usize, yuyv: &[u8]) -> Result<Self> {
        if !width.is_multiple_of(2) || yuyv.len() != 2 * width * height {
            return Err(Error::Frame(format!(
                "bad YUYV frame {width}x{height} with {} bytes",
                yuyv.len()
            )));
        }
        let mut data = Vec::with_capacity(3 * width * height);
        for p in yuyv.as_chunks::<4>().0 {
            let (u, v) = (f32::from(p[1]) - 128.0, f32::from(p[3]) - 128.0);
            for y in [p[0], p[2]] {
                let y = 1.164 * (f32::from(y) - 16.0);
                for c in [y + 1.596 * v, y - 0.392 * u - 0.813 * v, y + 2.017 * u] {
                    data.push(c.round().clamp(0.0, 255.0) as u8);
                }
            }
        }
        Self::new(width, height, data)
    }

    #[inline]
    pub fn at(&self, x: usize, y: usize) -> [u8; 3] {
        let i = 3 * (y * self.width + x);
        [self.data[i], self.data[i + 1], self.data[i + 2]]
    }

    pub fn gray(&self) -> Gray {
        Gray {
            width: self.width,
            height: self.height,
            data: self
                .data
                .as_chunks::<3>()
                .0
                .iter()
                .map(|p| {
                    let [r, g, b] = [p[0], p[1], p[2]].map(f32::from);
                    (0.299 * r + 0.587 * g + 0.114 * b).round() as u8
                })
                .collect(),
        }
    }

    /// Binary PPM (P6), for recorded sessions.
    pub fn read_ppm(path: &Path) -> Result<Self> {
        let (w, h, data) = read_netpbm(path, "P6", 3)?;
        Self::new(w, h, data)
    }
}

impl Gray {
    pub fn new(width: usize, height: usize, data: Vec<u8>) -> Result<Self> {
        if width == 0 || height == 0 || data.len() != width * height {
            return Err(Error::Frame(format!(
                "bad frame {width}x{height} with {} bytes",
                data.len()
            )));
        }
        Ok(Self {
            width,
            height,
            data,
        })
    }

    pub fn filled(width: usize, height: usize, v: u8) -> Self {
        Self {
            width,
            height,
            data: vec![v; width * height],
        }
    }

    #[inline]
    pub fn at(&self, x: usize, y: usize) -> u8 {
        self.data[y * self.width + x]
    }

    /// Bilinear sample with edge clamping.
    pub fn sample(&self, x: f32, y: f32) -> f32 {
        let x = x.clamp(0.0, (self.width - 1) as f32);
        let y = y.clamp(0.0, (self.height - 1) as f32);
        let (x0, y0) = (x.floor() as usize, y.floor() as usize);
        let (x1, y1) = ((x0 + 1).min(self.width - 1), (y0 + 1).min(self.height - 1));
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        let p = |xx, yy| f32::from(self.at(xx, yy));
        let top = p(x0, y0) * (1.0 - fx) + p(x1, y0) * fx;
        let bot = p(x0, y1) * (1.0 - fx) + p(x1, y1) * fx;
        top * (1.0 - fy) + bot * fy
    }

    pub fn resize(&self, w: usize, h: usize) -> Gray {
        let sx = self.width as f32 / w as f32;
        let sy = self.height as f32 / h as f32;
        let mut data = Vec::with_capacity(w * h);
        for y in 0..h {
            for x in 0..w {
                let v = self.sample((x as f32 + 0.5) * sx - 0.5, (y as f32 + 0.5) * sy - 0.5);
                data.push(v.round().clamp(0.0, 255.0) as u8);
            }
        }
        Gray {
            width: w,
            height: h,
            data,
        }
    }

    /// Mean over an axis-aligned box clipped to the image; `None` if the box misses the image.
    pub fn box_mean(&self, x0: f32, y0: f32, x1: f32, y1: f32) -> Option<f32> {
        let xa = x0.max(0.0) as usize;
        let ya = y0.max(0.0) as usize;
        let xb = (x1.min(self.width as f32) as usize).min(self.width);
        let yb = (y1.min(self.height as f32) as usize).min(self.height);
        if xb <= xa || yb <= ya {
            return None;
        }
        let mut sum = 0u64;
        for y in ya..yb {
            sum += self.data[y * self.width + xa..y * self.width + xb]
                .iter()
                .map(|&v| u64::from(v))
                .sum::<u64>();
        }
        Some(sum as f32 / ((xb - xa) * (yb - ya)) as f32)
    }

    pub fn mean(&self) -> f32 {
        self.data.iter().map(|&v| u64::from(v)).sum::<u64>() as f32 / self.data.len() as f32
    }

    /// Variance of the 4-neighbour Laplacian: a standard focus/blur measure.
    pub fn laplacian_var(&self) -> f32 {
        if self.width < 3 || self.height < 3 {
            return 0.0;
        }
        let mut vals = Vec::with_capacity((self.width - 2) * (self.height - 2));
        for y in 1..self.height - 1 {
            for x in 1..self.width - 1 {
                let c = 4.0 * f32::from(self.at(x, y));
                let n = f32::from(self.at(x - 1, y))
                    + f32::from(self.at(x + 1, y))
                    + f32::from(self.at(x, y - 1))
                    + f32::from(self.at(x, y + 1));
                vals.push(c - n);
            }
        }
        let m = vals.iter().sum::<f32>() / vals.len() as f32;
        vals.iter().map(|v| (v - m) * (v - m)).sum::<f32>() / vals.len() as f32
    }

    pub fn saturated_fraction(&self) -> f32 {
        self.data.iter().filter(|&&v| v >= 250).count() as f32 / self.data.len() as f32
    }

    pub fn read_pgm(path: &Path) -> Result<Gray> {
        let (w, h, data) = read_netpbm(path, "P5", 1)?;
        Gray::new(w, h, data)
    }

    pub fn write_pgm(&self, path: &Path) -> Result<()> {
        let mut out = format!("P5\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend_from_slice(&self.data);
        std::fs::write(path, out).map_err(|e| Error::Frame(e.to_string()))
    }
}

fn read_netpbm(path: &Path, kind: &str, channels: usize) -> Result<(usize, usize, Vec<u8>)> {
    let f =
        std::fs::File::open(path).map_err(|e| Error::Frame(format!("{}: {e}", path.display())))?;
    let mut r = BufReader::new(f);
    let mut header = Vec::new();
    while header.len() < 4 {
        let mut line = String::new();
        if r.read_line(&mut line)
            .map_err(|e| Error::Frame(e.to_string()))?
            == 0
        {
            return Err(Error::Frame("truncated PGM header".into()));
        }
        let line = line.split('#').next().unwrap_or("");
        header.extend(line.split_whitespace().map(str::to_string));
    }
    if header[0] != kind || header[3] != "255" {
        return Err(Error::Frame(format!(
            "only 8-bit binary {kind} files are supported"
        )));
    }
    let w: usize = header[1]
        .parse()
        .map_err(|_| Error::Frame("bad PGM width".into()))?;
    let h: usize = header[2]
        .parse()
        .map_err(|_| Error::Frame("bad PGM height".into()))?;
    if w > 8192 || h > 8192 {
        return Err(Error::Frame("picture too large".into()));
    }
    let mut data = vec![0u8; w * h * channels];
    r.read_exact(&mut data)
        .map_err(|e| Error::Frame(e.to_string()))?;
    Ok((w, h, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pgm_round_trip() {
        let img = Gray::new(3, 2, vec![0, 50, 100, 150, 200, 250]).unwrap();
        let p = std::env::temp_dir().join(format!("tess-face-{}.pgm", std::process::id()));
        img.write_pgm(&p).unwrap();
        assert_eq!(Gray::read_pgm(&p).unwrap(), img);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn yuyv_becomes_the_right_colors() {
        // White, black, then two pixels of the BT.601 red.
        let img = Rgb::from_yuyv(4, 1, &[235, 128, 16, 128, 81, 90, 81, 240]).unwrap();
        assert_eq!(img.at(0, 0), [255, 255, 255]);
        assert_eq!(img.at(1, 0), [0, 0, 0]);
        let [r, g, b] = img.at(2, 0);
        assert!(r > 250 && g < 5 && b < 5, "{r} {g} {b}");
        assert!(Rgb::from_yuyv(4, 1, &[0; 7]).is_err());
    }

    #[test]
    fn blur_lowers_laplacian_variance() {
        let mut sharp = Gray::filled(32, 32, 0);
        for (i, v) in sharp.data.iter_mut().enumerate() {
            *v = if (i / 32 + i % 32) % 2 == 0 { 255 } else { 0 };
        }
        let blurred = sharp.resize(8, 8).resize(32, 32);
        assert!(sharp.laplacian_var() > 10.0 * blurred.laplacian_var());
    }

    #[test]
    fn box_mean_clips() {
        let img = Gray::filled(10, 10, 7);
        assert_eq!(img.box_mean(-5.0, -5.0, 5.0, 5.0), Some(7.0));
        assert_eq!(img.box_mean(20.0, 20.0, 30.0, 30.0), None);
    }
}
