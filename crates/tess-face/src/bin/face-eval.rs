//! Evaluation harness for tess-face, driving the exact pipeline code that ships.
//!
//! face-eval recog    --detector D --recognizer R --norm raw|symmetric --raw DIR [--far 1e-4]
//! face-eval sessions --config CFG --mock DIR [--dump FILE]
//! face-eval verify   --config CFG --mock DIR --kind KIND
//! face-eval stats    --detector D --mock DIR
//! face-eval color    --config CFG --photos DIR      (DIR/PERSON/*.ppm, for example LFW)

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use tess_face::camera::{FrameStream, MOCK_FPS, session_frames};
use tess_face::camera_id::CameraId;
use tess_face::color::{MIN_VARIATION, STRANGER};
use tess_face::image::{Gray, Rgb};
use tess_face::models::{Detector, PixelNorm, Recognizer};
use tess_face::pipeline::{Embeddings, Pipeline, Template, best_similarity, similarities};

const ENROLL_SAMPLES: usize = 5;
/// Identities in the CBSR data that are one volunteer photographed twice. Counted on their own, or they
/// would look like strangers who are always accepted. See docs/face-evaluation.md.
const SAME_VOLUNTEER: (u32, u32) = (19, 101);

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

/// The complete sign-in decision, including the head turn, for every KIND session against the person
/// it shows.
fn verify(args: &[String]) -> anyhow::Result<()> {
    let pipeline = Pipeline::load(tess_face::load_config(Path::new(&req(args, "--config")?))?)?;
    let root = PathBuf::from(req(args, "--mock")?).join("sessions");
    let deadline = Instant::now() + Duration::from_secs(24 * 3600);
    let dirs = list(&root.join(req(args, "--kind")?));
    let verdicts = par_map(&dirs, |d| -> anyhow::Result<String> {
        let enroll = root.join("enroll").join(format!("{:04}", pid_of(d)));
        let template = pipeline.enroll_stream(
            &mut counted(&enroll, usize::MAX)?,
            ENROLL_SAMPLES,
            deadline,
            &mut |_| {},
        )?;
        let verdict = pipeline.verify_stream(&mut counted(d, usize::MAX)?, &template, deadline)?;
        Ok(format!("{verdict:?}"))
    });
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for v in verdicts {
        *count
            .entry(v.unwrap_or_else(|e| format!("error: {e}")))
            .or_default() += 1;
    }
    println!("{}", serde_json::to_string_pretty(&count)?);
    Ok(())
}

fn median(v: &[f32]) -> f32 {
    let mut s = v.to_vec();
    s.sort_by(f32::total_cmp);
    s.get(s.len() / 2).copied().unwrap_or(f32::NAN)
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
        Some("verify") => verify(&args),
        Some("stats") => stats(&args),
        Some("color") => color(&args),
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

    let mut templates: BTreeMap<u32, Vec<Vec<f32>>> = BTreeMap::new();
    for (pid, gallery, e) in &embedded {
        if *gallery {
            templates.entry(*pid).or_default().push(e.clone());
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
    fn time(&self) -> Duration {
        Duration::from_secs(1) * self.consumed as u32 / MOCK_FPS
    }

    fn camera(&self) -> &CameraId {
        &CameraId::Mock
    }

    fn read_while(
        &mut self,
        deadline: Instant,
        keep: &dyn Fn() -> bool,
    ) -> tess_face::Result<Option<Gray>> {
        if !keep() || Instant::now() >= deadline || self.consumed >= self.max {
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

/// Every session against every enrolled person: how often the right person is recognized, and how
/// often anyone or anything else is. `--dump` writes one line per attempt for choosing thresholds.
fn sessions(args: &[String]) -> anyhow::Result<()> {
    let cfg = tess_face::load_config(Path::new(&req(args, "--config")?))?;
    let max_frames = (cfg.verify_deadline_ms as usize * 30) / 1000;
    let pipeline = Pipeline::load(cfg.clone())?;
    let root = PathBuf::from(req(args, "--mock")?).join("sessions");
    let far_deadline = Instant::now() + Duration::from_secs(24 * 3600);

    let enroll_dirs = list(&root.join("enroll"));
    let enrolled = par_map(&enroll_dirs, |d| {
        let r = counted(d, usize::MAX).and_then(|mut s| {
            Ok(pipeline.enroll_stream(&mut s, ENROLL_SAMPLES, far_deadline, &mut |_| {})?)
        });
        (pid_of(d), r)
    });
    let mut templates: BTreeMap<u32, Template> = BTreeMap::new();
    let mut enroll_failures = 0;
    for (pid, r) in enrolled {
        match r {
            Ok(t) => {
                templates.insert(pid, t);
            }
            Err(e) => {
                enroll_failures += 1;
                eprintln!("enroll {pid}: {e}");
            }
        }
    }

    let kinds = ["genuine", "print_nir", "print_dye", "screen", "empty"];
    let jobs: Vec<(&str, PathBuf)> = kinds
        .iter()
        .flat_map(|k| list(&root.join(k)).into_iter().map(move |d| (*k, d)))
        .collect();
    // Analyze each session once, exactly as a real attempt would; then score it per person.
    let scanned = par_map(
        &jobs,
        |(_, d)| -> anyhow::Result<Option<(Embeddings, usize)>> {
            Ok(pipeline.first_picture(&mut counted(d, max_frames)?, far_deadline)?)
        },
    );

    let mut dump = arg(args, "--dump")
        .map(|p| std::fs::File::create(p).map(std::io::BufWriter::new))
        .transpose()?;
    // kind -> (attempts, accepted, never compared)
    let mut table: BTreeMap<&str, (usize, usize, usize)> = BTreeMap::new();
    let mut seconds = Vec::new();
    for ((kind, dir), scan) in jobs.iter().zip(scanned) {
        let picture = scan?;
        for (person, template) in &templates {
            let own = pid_of(dir) == *person;
            let pair = (pid_of(dir).min(*person), pid_of(dir).max(*person));
            let label = match (*kind, own) {
                ("genuine", false) if pair == SAME_VOLUNTEER => "same volunteer, listed twice",
                ("genuine", false) => "impostor",
                ("genuine" | "empty", _) | (_, true) => kind,
                (_, false) => continue,
            };
            let row = table.entry(label).or_default();
            row.0 += 1;
            let Some((embeddings, at)) = &picture else {
                row.2 += 1;
                continue;
            };
            let sims = similarities(embeddings, template);
            if pipeline.accepts(&sims) {
                row.1 += 1;
                if label == "genuine" {
                    seconds.push(*at as f32 / 30.0);
                } else {
                    eprintln!("ACCEPTED {label}: {} as {person}", dir.display());
                }
            }
            if let Some(out) = &mut dump {
                let sims: Vec<String> = sims.iter().map(f32::to_string).collect();
                writeln!(out, "{label},{},{person},{}", pid_of(dir), sims.join(","))?;
            }
        }
    }
    let mut out = serde_json::Map::new();
    out.insert("people".into(), templates.len().into());
    out.insert("enroll_failures".into(), enroll_failures.into());
    out.insert(
        "median_camera_seconds_to_recognize".into(),
        median(&seconds).into(),
    );
    for (kind, (n, accepted, not_compared)) in table {
        out.insert(
            kind.into(),
            serde_json::json!({
                "attempts": n,
                "accepted": accepted,
                "rate": accepted as f64 / n.max(1) as f64,
                "never_compared": not_compared,
            }),
        );
    }
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// The likeness in color between photos of the same person and between different people, one photo of
/// each. Photos too gray to judge are left out, as they are when unlocking.
fn color(args: &[String]) -> anyhow::Result<()> {
    let pipeline = Pipeline::load(tess_face::load_config(Path::new(&req(args, "--config")?))?)?;
    let people = list(&PathBuf::from(req(args, "--photos")?));
    let seen = par_map(&people, |dir| -> anyhow::Result<Vec<Vec<Vec<f32>>>> {
        let mut photos: Vec<PathBuf> = std::fs::read_dir(dir)?
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "ppm"))
            .collect();
        photos.sort();
        let mut usable = Vec::new();
        for p in photos {
            if let Some((Some(v), e)) = pipeline.color_photo(&Rgb::read_ppm(&p)?)?
                && v >= MIN_VARIATION
            {
                usable.push(e.into_iter().map(|(_, e)| e).collect());
            }
        }
        Ok(usable)
    });
    let seen: Vec<_> = seen.into_iter().collect::<Result<_, _>>()?;
    let strangers = pipeline.color_strangers();
    let score = |a: &[Vec<f32>], b: &[Vec<f32>]| {
        let z = a.iter().zip(b).zip(&strangers);
        z.map(|((a, b), (mean, spread))| {
            (best_similarity(a, std::slice::from_ref(b)) - mean) / spread
        })
        .sum::<f32>()
            / strangers.len() as f32
    };
    // Per person: a few of them have hundreds of photos and would drown out the rest.
    let same: Vec<Vec<f32>> = par_map(&seen, |photos| {
        let pairs = photos.iter().enumerate();
        pairs
            .flat_map(|(i, a)| photos[i + 1..].iter().map(move |b| (a, b)))
            .map(|(a, b)| score(a, b))
            .collect::<Vec<_>>()
    })
    .into_iter()
    .filter(|scores| !scores.is_empty())
    .collect();
    let first: Vec<_> = seen.iter().filter_map(|p| p.first()).collect();
    let rows: Vec<usize> = (0..first.len()).collect();
    let limits = [STRANGER, 3.5, pipeline.config().color_threshold];
    let above = par_map(&rows, |&i| {
        let mut n = [0usize; 3];
        for b in &first[i + 1..] {
            let s = score(first[i], b);
            for (n, limit) in n.iter_mut().zip(limits) {
                *n += usize::from(s >= limit);
            }
        }
        n
    });
    let pairs = first.len() * first.len().saturating_sub(1) / 2;
    let limits: Vec<_> = limits
        .iter()
        .enumerate()
        .map(|(k, &limit)| {
            let n: usize = above.iter().map(|a| a[k]).sum();
            serde_json::json!({
                "limit": limit,
                "strangers_at_or_above": n,
                "stranger_rate": n as f64 / pairs.max(1) as f64,
                "same_person_rate": same.iter().map(|s| rate(s, limit)).sum::<f64>() / same.len().max(1) as f64,
            })
        })
        .collect();
    let out = serde_json::json!({
        "people": first.len(), "stranger_pairs": pairs, "people_with_several_photos": same.len(), "limits": limits,
    });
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
                .filter(|g| g.mean() >= pipeline.config().quality.warm_min_mean)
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
