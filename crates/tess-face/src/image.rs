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
        let f = std::fs::File::open(path)
            .map_err(|e| Error::Frame(format!("{}: {e}", path.display())))?;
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
        if header[0] != "P5" || header[3] != "255" {
            return Err(Error::Frame(
                "only 8-bit binary PGM (P5, maxval 255) is supported".into(),
            ));
        }
        let w: usize = header[1]
            .parse()
            .map_err(|_| Error::Frame("bad PGM width".into()))?;
        let h: usize = header[2]
            .parse()
            .map_err(|_| Error::Frame("bad PGM height".into()))?;
        if w > 8192 || h > 8192 {
            return Err(Error::Frame("PGM too large".into()));
        }
        let mut data = vec![0u8; w * h];
        r.read_exact(&mut data)
            .map_err(|e| Error::Frame(e.to_string()))?;
        Gray::new(w, h, data)
    }

    pub fn write_pgm(&self, path: &Path) -> Result<()> {
        let mut out = format!("P5\n{} {}\n255\n", self.width, self.height).into_bytes();
        out.extend_from_slice(&self.data);
        std::fs::write(path, out).map_err(|e| Error::Frame(e.to_string()))
    }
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
