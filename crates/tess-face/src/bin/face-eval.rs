//! Evaluation harness for tess-face, driving the exact pipeline code that ships.
//!
//! face-eval recog    --detector D --recognizer R --norm raw|symmetric --raw DIR [--far 1e-4]
//! face-eval sessions --config CFG --mock DIR [--far-templates N]
//! face-eval stats    --detector D --mock DIR

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use tess_face::camera::{FrameStream, session_frames};
use tess_face::image::Gray;
use tess_face::models::{Detector, PixelNorm, Recognizer};
use tess_face::pipeline::{
    Decider, Pipeline, ScanOutcome, Template, Verdict, best_similarity, median,
};

type Scanned = Result<(Vec<(usize, Vec<f32>)>, ScanOutcome), String>;
type KindStats = (usize, usize, usize, Vec<f32>, BTreeMap<String, usize>);
type StatRow = (f32, f32, usize, Option<f32>, Option<f32>, f32);
type CueRow = (Option<f32>, Option<f32>, Option<f32>);

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn req(args: &[String], name: &str) -> anyhow::Result<String> {
    arg(args, name).with_context(|| format!("missing {name}"))
}

fn threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
}

/// Run `f` over `items` on all cores, preserving order.
fn par_map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let chunk = items.len().div_ceil(threads()).max(1);
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk)
            .map(|c| s.spawn(|| c.iter().map(&f).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("worker panicked"))
            .collect()
    })
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("recog") => recog(&args),
        Some("sessions") => sessions(&args),
        Some("stats") => stats(&args),
        Some("pad-stats") => pad_stats(&args),
        _ => bail!("usage: face-eval recog|sessions|stats ..."),
    }
}

struct Scores {
    genuine: Vec<f32>,
    impostor: Vec<f32>,
}

/// Threshold whose false-accept rate on `impostor` is at most `far` (ties resolved strictly above).
fn threshold_at_far(impostor: &[f32], far: f64) -> f32 {
    let mut s = impostor.to_vec();
    s.sort_by(|a, b| b.total_cmp(a));
    let allowed = (far * s.len() as f64).floor() as usize;
    s.get(allowed).map(|v| v + 1e-6).unwrap_or(1.0)
}

fn rate(v: &[f32], thr: f32) -> f64 {
    v.iter().filter(|&&x| x >= thr).count() as f64 / v.len().max(1) as f64
}

fn eer(s: &Scores) -> (f64, f32) {
    let mut best = (f64::MAX, 0.0, 0.0);
    for i in 0..=1200 {
        let t = -0.2 + i as f32 * 0.001;
        let far = rate(&s.impostor, t);
        let frr = 1.0 - rate(&s.genuine, t);
        if (far - frr).abs() < best.0 {
            best = ((far - frr).abs(), (far + frr) / 2.0, t);
        }
    }
    (best.1, best.2)
}

fn recog(args: &[String]) -> anyhow::Result<()> {
    let detector = Detector::load(Path::new(&req(args, "--detector")?), 640)?;
    let norm = match req(args, "--norm")?.as_str() {
        "raw" => PixelNorm::Raw,
        "symmetric" => PixelNorm::Symmetric,
        o => bail!("unknown norm {o}"),
    };
    let recognizer = Recognizer::load(Path::new(&req(args, "--recognizer")?), norm)?;
    let far: f64 = arg(args, "--far")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(1e-4);
    let split_pid: u32 = arg(args, "--split")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(98);
    let root = PathBuf::from(req(args, "--raw")?);

    let mut files = Vec::new();
    for d in std::fs::read_dir(&root)? {
        let d = d?.path();
        let Some(pid) = d
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.parse::<u32>().ok())
        else {
            continue;
        };
        for f in std::fs::read_dir(&d)? {
            let f = f?.path();
            let name = f.file_name().unwrap().to_string_lossy().to_string();
            files.push((pid, name.starts_with("gallery-"), f));
        }
    }
    files.sort();
    let t0 = Instant::now();
    let embedded = par_map(&files, |(pid, gallery, path)| {
        let img = Gray::read_pgm(path).ok()?;
        let det = detector
            .detect(&img)
            .ok()?
            .into_iter()
            .max_by(|a, b| a.width().total_cmp(&b.width()))?;
        recognizer
            .embed(&img, &det)
            .ok()
            .map(|e| (*pid, *gallery, e))
    });
    let detected = embedded.iter().filter(|e| e.is_some()).count();
    let per_img_ms = t0.elapsed().as_secs_f64() * 1000.0 * threads() as f64 / files.len() as f64;
    let embedded: Vec<_> = embedded.into_iter().flatten().collect();

    let mut templates: BTreeMap<u32, Template> = BTreeMap::new();
    for (pid, gallery, e) in &embedded {
        if *gallery {
            templates
                .entry(*pid)
                .or_insert_with(|| Template {
                    model_id: String::new(),
                    embeddings: Vec::new(),
                    threshold: 0.0,
                })
                .embeddings
                .push(e.clone());
        }
    }
    let score = |calib: bool| {
        let in_split = |p: u32| (p <= split_pid) == calib;
        let mut s = Scores {
            genuine: Vec::new(),
            impostor: Vec::new(),
        };
        for (pid, gallery, e) in &embedded {
            if *gallery || !in_split(*pid) {
                continue;
            }
            for (tp, t) in &templates {
                if !in_split(*tp) {
                    continue;
                }
                let v = best_similarity(e, t);
                if tp == pid {
                    s.genuine.push(v)
                } else {
                    s.impostor.push(v)
                }
            }
        }
        s
    };
    let calib = score(true);
    let test = score(false);
    let thr = threshold_at_far(&calib.impostor, far);
    let (eer_v, eer_t) = eer(&test);
    let out = serde_json::json!({
        "recognizer": req(args, "--recognizer")?,
        "images": files.len(),
        "detection_rate": detected as f64 / files.len() as f64,
        "ms_per_image_single_core": per_img_ms,
        "target_far": far,
        "threshold_from_calibration": thr,
        "test_tar": rate(&test.genuine, thr),
        "test_far": rate(&test.impostor, thr),
        "test_genuine_pairs": test.genuine.len(),
        "test_impostor_pairs": test.impostor.len(),
        "test_eer": eer_v,
        "test_eer_threshold": eer_t,
    });
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// Plays a session as fast as possible while counting frames, so latency can be reported in camera
/// time (frames / 30 fps) independent of evaluation speed.
struct Counted {
    frames: std::vec::IntoIter<PathBuf>,
    consumed: usize,
    max: usize,
}

impl FrameStream for Counted {
    fn next_frame(&mut self, _deadline: Instant) -> tess_face::Result<Option<Gray>> {
        if self.consumed >= self.max {
            return Ok(None);
        }
        match self.frames.next() {
            Some(p) => {
                self.consumed += 1;
                Gray::read_pgm(&p).map(Some)
            }
            None => Ok(None),
        }
    }
}

fn counted(dir: &Path, max: usize) -> anyhow::Result<Counted> {
    Ok(Counted {
        frames: session_frames(dir)?.into_iter(),
        consumed: 0,
        max,
    })
}

fn list(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|r| {
            r.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_dir())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn pid_of(p: &Path) -> u32 {
    p.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.split('-').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0)
}

fn sessions(args: &[String]) -> anyhow::Result<()> {
    let mut cfg = tess_face::load_config(Path::new(&req(args, "--config")?))?;
    if let Some(t) = arg(args, "--threshold") {
        cfg.threshold = t.parse()?;
    }
    let far_templates: usize = arg(args, "--far-templates")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(10);
    let min_pid: u32 = arg(args, "--min-pid")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(0);
    let max_pid: u32 = arg(args, "--max-pid")
        .map(|s| s.parse())
        .transpose()?
        .unwrap_or(u32::MAX);
    let max_frames = (cfg.verify_deadline_ms as usize * 30) / 1000;
    let pipeline = Pipeline::load(cfg.clone())?;
    let root = PathBuf::from(req(args, "--mock")?).join("sessions");
    let far_deadline = Instant::now() + Duration::from_secs(3600);

    let enroll_dirs: Vec<PathBuf> = list(&root.join("enroll"))
        .into_iter()
        .filter(|d| pid_of(d) > min_pid && pid_of(d) <= max_pid)
        .collect();
    let enrolled: Vec<(u32, Result<Template, String>)> = par_map(&enroll_dirs, |d| {
        let r = counted(d, usize::MAX)
            .map_err(|e| e.to_string())
            .and_then(|mut s| {
                pipeline
                    .enroll_stream(&mut s, 5, far_deadline)
                    .map_err(|e| e.to_string())
            });
        (pid_of(d), r)
    });
    let enroll_fail = enrolled.iter().filter(|(_, r)| r.is_err()).count();
    for (pid, r) in &enrolled {
        if let Err(e) = r {
            eprintln!("enroll {pid}: {e}");
        }
    }
    let templates: BTreeMap<u32, Template> = enrolled
        .into_iter()
        .filter_map(|(p, r)| r.ok().map(|t| (p, t)))
        .collect();
    let pids: Vec<u32> = templates.keys().copied().collect();

    // (session dir, template pid, expected-accept)
    let mut jobs: Vec<(String, PathBuf, u32)> = Vec::new();
    for d in list(&root.join("genuine")) {
        let p = pid_of(&d);
        if !templates.contains_key(&p) {
            continue;
        }
        jobs.push(("genuine".into(), d.clone(), p));
        let idx = pids.iter().position(|&x| x == p).unwrap_or(0);
        for k in 1..=far_templates.min(pids.len() - 1) {
            let other = pids[(idx + k * 7) % pids.len()];
            if other != p {
                jobs.push(("impostor".into(), d.clone(), other));
            }
        }
    }
    for kind in ["print_nir", "print_dye", "screen"] {
        for d in list(&root.join(kind)) {
            if templates.contains_key(&pid_of(&d)) {
                jobs.push((kind.into(), d.clone(), pid_of(&d)));
            }
        }
    }
    for (i, d) in list(&root.join("empty")).into_iter().enumerate() {
        jobs.push(("empty".into(), d, pids[i % pids.len()]));
    }

    // Analyze every session once; the decision rule is then replayed per template.
    let mut dirs: Vec<PathBuf> = jobs.iter().map(|j| j.1.clone()).collect();
    dirs.sort();
    dirs.dedup();
    let scanned: BTreeMap<PathBuf, Scanned> = dirs
        .iter()
        .cloned()
        .zip(par_map(&dirs, |d| {
            let mut s = counted(d, max_frames).map_err(|e| e.to_string())?;
            let mut frames = Vec::new();
            let o = pipeline
                .scan(&mut s, far_deadline, |i, e| {
                    frames.push((i, e));
                    false
                })
                .map_err(|e| e.to_string())?;
            Ok((frames, o))
        }))
        .collect();
    let mut calib_sims: BTreeMap<String, Vec<f32>> = BTreeMap::new();
    let results: Vec<(String, Result<Verdict, String>, usize, PathBuf)> = jobs
        .iter()
        .map(|(kind, dir, tp)| match &scanned[dir] {
            Err(e) => (kind.clone(), Err(e.clone()), 0, dir.clone()),
            Ok((frames, outcome)) => {
                let t = &templates[tp];
                let mut d = Decider::new(&cfg.quality, cfg.threshold);
                let mut at = frames.last().map(|f| f.0).unwrap_or(max_frames);
                let mut verdict = None;
                let mut all = Vec::new();
                for (i, e) in frames {
                    let sim = best_similarity(e, t);
                    all.push(sim);
                    if verdict.is_none() {
                        verdict = d.push(sim);
                        if verdict.is_some() {
                            at = *i;
                        }
                    }
                }
                if all.len() >= cfg.quality.min_frames {
                    let n = all.len().min(cfg.quality.max_frames);
                    calib_sims
                        .entry(kind.clone())
                        .or_default()
                        .push(median(&all[..n]));
                }
                (
                    kind.clone(),
                    Ok(verdict.unwrap_or_else(|| d.finish(outcome))),
                    at,
                    dir.clone(),
                )
            }
        })
        .collect();
    let mut calibration = serde_json::Map::new();
    if let Some(imp) = calib_sims.get("impostor") {
        for far in [1e-2, 1e-3, 1e-4] {
            let thr = threshold_at_far(imp, far);
            let tar = calib_sims
                .get("genuine")
                .map(|g| rate(g, thr))
                .unwrap_or(0.0);
            calibration.insert(
                format!("far_{far:e}"),
                serde_json::json!({"threshold": thr, "tar": tar}),
            );
        }
        calibration.insert("impostor_sessions".into(), serde_json::json!(imp.len()));
    }

    let mut table: BTreeMap<String, KindStats> = BTreeMap::new();
    for (kind, v, frames, dir) in &results {
        let e = table.entry(kind.clone()).or_default();
        e.0 += 1;
        match v {
            Ok(Verdict::Match { .. }) => {
                e.1 += 1;
                e.3.push(*frames as f32 / 30.0);
                if kind != "genuine" {
                    eprintln!("ACCEPTED {kind}: {}", dir.display());
                }
            }
            Ok(Verdict::Inconclusive { reason }) => {
                e.2 += 1;
                *e.4.entry(reason.clone()).or_default() += 1;
            }
            Ok(Verdict::NoMatch { .. }) => *e.4.entry("no match".into()).or_default() += 1,
            Err(err) => *e.4.entry(format!("error: {err}")).or_default() += 1,
        }
    }
    let mut out = serde_json::Map::new();
    out.insert("threshold".into(), serde_json::json!(cfg.threshold));
    out.insert(
        "pad_model".into(),
        serde_json::json!(cfg.pad_model.is_some()),
    );
    out.insert("enrolled".into(), serde_json::json!(templates.len()));
    out.insert("enroll_failures".into(), serde_json::json!(enroll_fail));
    out.insert(
        "session_score_calibration".into(),
        serde_json::Value::Object(calibration),
    );
    for (kind, (n, acc, inc, lat, reasons)) in table {
        let mut lat = lat;
        lat.sort_by(f32::total_cmp);
        let pct = |q: f32| {
            lat.get(((lat.len() as f32 - 1.0) * q).round() as usize)
                .copied()
        };
        out.insert(
            kind,
            serde_json::json!({
                "sessions": n,
                "accept_rate": acc as f64 / n as f64,
                "inconclusive_rate": inc as f64 / n as f64,
                "accept_latency_s_median": pct(0.5),
                "accept_latency_s_p95": pct(0.95),
                "outcomes": reasons,
            }),
        );
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn stats(args: &[String]) -> anyhow::Result<()> {
    let detector = Detector::load(Path::new(&req(args, "--detector")?), 640)?;
    let root = PathBuf::from(req(args, "--mock")?).join("sessions");
    let kinds = ["genuine", "print_nir", "print_dye", "screen", "empty"];
    let mut out = serde_json::Map::new();
    for kind in kinds {
        let dirs: Vec<PathBuf> = list(&root.join(kind))
            .into_iter()
            .step_by(if kind == "genuine" { 6 } else { 2 })
            .collect();
        let rows = par_map(&dirs, |d| -> Option<StatRow> {
            let frames = session_frames(d).ok()?;
            let first = Gray::read_pgm(&frames[0]).ok()?;
            let last = Gray::read_pgm(frames.last()?).ok()?;
            let warm = frames
                .iter()
                .position(|f| Gray::read_pgm(f).map(|g| g.mean() >= 20.0).unwrap_or(false))
                .unwrap_or(frames.len());
            let det = detector
                .detect(&last)
                .ok()?
                .into_iter()
                .max_by(|a, b| a.width().total_cmp(&b.width()));
            let (delta, iod) = match &det {
                Some(d) => {
                    let (x0, y0, x1, y1) = d.bbox;
                    let (ix, iy) = ((x1 - x0) * 0.2, (y1 - y0) * 0.15);
                    let on = last.box_mean(x0 + ix, y0 + iy, x1 - ix, y1 - iy);
                    let off = first.box_mean(x0 + ix, y0 + iy, x1 - ix, y1 - iy);
                    let (l, r) = (d.landmarks[0], d.landmarks[1]);
                    (
                        on.zip(off).map(|(a, b)| a - b),
                        Some(((r.0 - l.0).powi(2) + (r.1 - l.1).powi(2)).sqrt()),
                    )
                }
                None => (None, None),
            };
            Some((
                first.mean(),
                last.mean(),
                warm,
                delta,
                iod,
                if det.is_some() { 1.0 } else { 0.0 },
            ))
        });
        let rows: Vec<_> = rows.into_iter().flatten().collect();
        let col = |f: &dyn Fn(&StatRow) -> Option<f32>| {
            let mut v: Vec<f32> = rows.iter().filter_map(f).collect();
            v.sort_by(f32::total_cmp);
            if v.is_empty() {
                return serde_json::Value::Null;
            }
            let q = |p: f32| v[((v.len() as f32 - 1.0) * p).round() as usize];
            serde_json::json!({"p05": q(0.05), "median": q(0.5), "p95": q(0.95)})
        };
        out.insert(kind.into(), serde_json::json!({
            "sessions": rows.len(),
            "cold_frame_mean": col(&|r| Some(r.0)),
            "lit_frame_mean": col(&|r| Some(r.1)),
            "frames_until_warm": col(&|r| Some(r.2 as f32)),
            "face_detected_on_lit_frame": rows.iter().map(|r| r.5).sum::<f32>() / rows.len().max(1) as f32,
            "face_emitter_delta": col(&|r| r.3),
            "inter_ocular_px": col(&|r| r.4),
        }));
    }
    out.insert(
        "real_brio_reference".into(),
        serde_json::json!({
            "source": "measured on a Logitech Brio (046d:085e) IR node in the previous project",
            "frame": "340x340 GREY, 30 fps",
            "cold_frame_mean": "about 1 (0-10)",
            "lit_frame_mean": "about 91",
            "frames_until_warm": "30-39",
            "face_emitter_delta": "about 157 on a live face",
            "phone_screen_and_glossy_photo": "not detected as a face (9/9 and 15/15)",
        }),
    );
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// Distribution of each presentation-attack cue on lit frames, per session kind.
fn pad_stats(args: &[String]) -> anyhow::Result<()> {
    let cfg = tess_face::load_config(Path::new(&req(args, "--config")?))?;
    let pipeline = Pipeline::load(cfg)?;
    let root = PathBuf::from(req(args, "--mock")?).join("sessions");
    let mut out = serde_json::Map::new();
    for (kind, step) in [("genuine", 6), ("print_nir", 1)] {
        let dirs: Vec<PathBuf> = list(&root.join(kind)).into_iter().step_by(step).collect();
        let rows: Vec<Vec<CueRow>> = par_map(&dirs, |d| {
            let frames = session_frames(d).unwrap_or_default();
            let cold = frames.first().and_then(|f| Gray::read_pgm(f).ok());
            frames
                .iter()
                .filter_map(|f| Gray::read_pgm(f).ok())
                .filter(|g| g.mean() >= pipeline.config.quality.warm_min_mean)
                .take(5)
                .filter_map(|g| pipeline.analyze(&g, cold.as_ref()).ok())
                .filter(|r| r.detection.is_some())
                .map(|r| (r.pad_live, r.emitter_delta, r.surround_ratio))
                .collect()
        });
        let flat: Vec<_> = rows.into_iter().flatten().collect();
        let dist = |f: &dyn Fn(&CueRow) -> Option<f32>| {
            let mut v: Vec<f32> = flat.iter().filter_map(f).collect();
            v.sort_by(f32::total_cmp);
            if v.is_empty() {
                return serde_json::Value::Null;
            }
            let q = |p: f32| v[((v.len() as f32 - 1.0) * p).round() as usize];
            serde_json::json!({"p01": q(0.01), "p05": q(0.05), "p25": q(0.25), "median": q(0.5), "p75": q(0.75), "p95": q(0.95), "p99": q(0.99)})
        };
        out.insert(
            kind.into(),
            serde_json::json!({
                "frames": flat.len(),
                "pad_live": dist(&|r| r.0),
                "emitter_delta": dist(&|r| r.1),
                "surround_ratio": dist(&|r| r.2),
            }),
        );
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
