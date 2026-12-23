//! Guided test of face unlock with a real infrared camera. It makes the decisions the lock screen
//! would, but touches no TPM, PAM, or keyring. The enrolled face stays in memory; only numbers are
//! written, never pictures or anything a face could be recovered from.
//!
//! face-live CONFIG RESULTS.json      (normally started by tools/camera-test.sh)

use std::io::{BufRead, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use serde_json::{Value, json};
use tess_face::pipeline::{Trace, Verdict};
use tess_face::{Camera, CameraId, Pipeline, Template};

const SAMPLES: usize = 8;
const VIEW_NAMES: [&str; 4] = ["whole face", "no forehead", "no eyes", "no mouth"];

fn ask(prompt: &str) -> anyhow::Result<Option<String>> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

/// Watch the camera for a few seconds and describe what it delivers.
fn check(pipeline: &Pipeline, camera: &mut dyn Camera) -> anyhow::Result<Value> {
    let quality = &pipeline.config.quality;
    let mut stream = camera.stream()?;
    let id = match stream.camera() {
        CameraId::Usb {
            vendor, product, ..
        } => format!("USB {vendor}:{product}"),
        CameraId::Mock => "recording".into(),
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    let (mut frames, mut dark, mut lit) = (0usize, Vec::new(), Vec::new());
    let (mut lit_at, mut cold, mut last) = (None, None, None);
    while let Some(frame) = stream.next_frame(deadline)? {
        frames += 1;
        let mean = frame.mean();
        if mean < quality.warm_min_mean {
            dark.push(mean);
            cold = Some(frame);
        } else {
            lit.push(mean);
            lit_at.get_or_insert(stream.time());
            last = Some(frame);
        }
    }
    let seconds = stream.time().as_secs_f32().max(0.001);
    drop(stream);
    let average = |v: &[f32]| v.iter().sum::<f32>() / v.len().max(1) as f32;
    let fps = frames as f32 / seconds;
    println!("  camera: {id}, {fps:.0} frames per second");
    println!(
        "  emitter off: {} frames, brightness {:.0}. On: {} frames, brightness {:.0}",
        dark.len(),
        average(&dark),
        lit.len(),
        average(&lit)
    );
    let mut face = Value::Null;
    if let Some(frame) = &last {
        let t = Instant::now();
        let r = pipeline.analyze(frame, cold.as_ref())?;
        let took = t.elapsed().as_millis() as u64;
        let width = r.detection.as_ref().map(|d| d.width());
        let problem = r.reject.as_ref().map(ToString::to_string);
        match (width, &problem) {
            (Some(w), None) => println!("  your face: {w:.0} pixels wide, all checks passed"),
            (Some(w), Some(p)) => println!("  your face: {w:.0} pixels wide, but: {p}"),
            (None, _) => println!("  no face found in the last frame"),
        }
        println!("  this computer needs {took} ms per frame");
        face = json!({
            "width": width,
            "problem": problem,
            "milliseconds": took,
            "emitter_rise": r.emitter_delta,
            "surround": r.surround_ratio,
            "picture_model": r.pad_live,
        });
    }
    if lit.is_empty() {
        println!("  The infrared light never came on. Is the lens cover open?");
    } else if dark.is_empty() {
        println!("  The light was already on in the first frame; tess needs to see it switch on.");
    }
    Ok(json!({
        "camera": id,
        "fps": fps,
        "dark_frames": dark.len(),
        "dark_mean": average(&dark),
        "lit_frames": lit.len(),
        "lit_mean": average(&lit),
        "lit_after": lit_at.map(|t| t.as_secs_f32()),
        "face": face,
    }))
}

fn attempt(
    pipeline: &Pipeline,
    camera: &mut dyn Camera,
    template: &Template,
) -> anyhow::Result<(Verdict, Trace)> {
    let deadline = Instant::now() + Duration::from_millis(pipeline.config.verify_deadline_ms);
    let mut stream = camera.stream()?;
    if *stream.camera() != template.camera {
        bail!("this is not the camera you enrolled with");
    }
    let mut trace = Trace {
        on_recognized: Some(|| println!("  Recognized. Turn your head a little to one side now.")),
        ..Trace::default()
    };
    let verdict = pipeline.verify_traced(stream.as_mut(), template, deadline, &mut trace)?;
    Ok((verdict, trace))
}

fn describe(pipeline: &Pipeline, verdict: &Verdict, trace: &Trace) {
    let result = match verdict {
        Verdict::Match => "UNLOCKED".into(),
        Verdict::NoMatch => "refused: not recognized".into(),
        Verdict::Suspicious { reason } | Verdict::Inconclusive { reason } => {
            format!("refused: {reason}")
        }
    };
    println!("  {result} ({:.1} s)", trace.ended_at.as_secs_f32());
    if let Some(scores) = trace.scores {
        let part = pipeline.config.part_threshold;
        let needed = [pipeline.config.threshold, part, part, part];
        let parts: Vec<String> = VIEW_NAMES
            .iter()
            .zip(scores)
            .zip(needed)
            .map(|((name, s), n)| {
                format!("{name} {s:.1}/{n:.1}{}", if s < n { " LOW" } else { "" })
            })
            .collect();
        println!("  scores/needed: {}", parts.join(", "));
    }
    if let Some(t) = trace.best_turn {
        println!(
            "  furthest head turn: {:.2} (needs {:.2}, held briefly)",
            t.nose_shift,
            tess_face::liveness::MIN_NOSE_SHIFT
        );
    }
    if !trace.scan.rejects.is_empty() {
        let list: Vec<String> = trace
            .scan
            .rejects
            .iter()
            .map(|(why, n)| format!("{why} x{n}"))
            .collect();
        println!("  frames skipped: {}", list.join(", "));
    }
    if trace
        .scan
        .rejects
        .get("overexposed")
        .is_some_and(|n| *n > 5)
    {
        println!("  Your face is too bright for the camera. Moving back a little helps.");
    }
}

fn record(shown: &str, verdict: &Verdict, trace: &Trace) -> Value {
    let seconds = |t: Option<Duration>| t.map(|t| t.as_secs_f32());
    json!({
        "shown": shown,
        "verdict": format!("{verdict:?}"),
        "scores": trace.scores,
        "lit_after": seconds(trace.scan.first_lit_at),
        "compared_after": seconds(trace.compared_at),
        "ended_after": trace.ended_at.as_secs_f32(),
        "frames": trace.scan.frames,
        "skipped": trace.scan.rejects,
        "turn_frames": trace.turn_frames,
        "nose_shift": trace.best_turn.map(|t| t.nose_shift),
        "roundness": trace.best_turn.map(|t| t.roundness),
        "recognizing": trace.scan.notes,
        "turning": trace.turn_notes,
    })
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [config, results] = args.as_slice() else {
        bail!("usage: face-live CONFIG RESULTS.json");
    };
    let config = tess_face::load_config(Path::new(config))?;
    let mut camera = tess_face::open_camera(&config)?;
    println!("Loading the face models...");
    let pipeline = Pipeline::load(config)?;

    println!();
    println!(
        "This uses your infrared camera, which is on only while a step is running. No pictures"
    );
    println!("are saved, only scores and timings. Ctrl+C stops at any time.");
    println!();
    if ask("1. Camera check. Sit as you normally would and press Enter. ")?.is_none() {
        return Ok(());
    }
    let camera_check = check(&pipeline, camera.as_mut())?;

    let template = loop {
        println!();
        println!(
            "2. Enroll. Look at the camera and slowly move your head a little: closer, further,"
        );
        println!("   slightly left, right, up and down. It stops by itself once it has {SAMPLES}");
        println!("   different views, often within seconds, and after 30 seconds at most.");
        if ask("   Press Enter to start. ")?.is_none() {
            return Ok(());
        }
        match pipeline.enroll(camera.as_mut(), SAMPLES) {
            Ok(t) => break t,
            Err(e) => println!("  That did not work: {e}. Try again."),
        }
    };
    let views = template.galleries.first().map_or(0, |g| g.embeddings.len());
    println!("  Enrolled with {views} of {SAMPLES} views.");

    println!();
    println!(
        "3. Unlock. Press Enter and look at the camera. When it says so, turn your head a little"
    );
    println!("   to one side and hold it. Aim for ten normal tries. To test something else, first");
    println!("   type what it is (phone, photo, other person, glasses, dark room). q finishes.");
    let mut attempts: Vec<(String, bool, Value)> = Vec::new();
    while let Some(shown) = ask("\n> ")? {
        if shown == "q" {
            break;
        }
        let shown = if shown.is_empty() { "me" } else { &shown };
        match attempt(&pipeline, camera.as_mut(), &template) {
            Ok((verdict, trace)) => {
                describe(&pipeline, &verdict, &trace);
                let row = record(shown, &verdict, &trace);
                attempts.push((shown.to_string(), verdict == Verdict::Match, row));
            }
            Err(e) => println!("  Error: {e:#}"),
        }
        // Written after every try, so stopping early loses nothing.
        let all: Vec<&Value> = attempts.iter().map(|a| &a.2).collect();
        let out = json!({
            "camera_check": camera_check,
            "enrolled_views": views,
            "attempts": all,
        });
        std::fs::write(results, serde_json::to_string_pretty(&out)?)
            .with_context(|| format!("write {results}"))?;
    }

    println!();
    let mut seen: Vec<&str> = Vec::new();
    for (shown, _, _) in &attempts {
        if !seen.contains(&shown.as_str()) {
            seen.push(shown);
        }
    }
    for shown in seen {
        let tries: Vec<bool> = attempts
            .iter()
            .filter(|a| a.0 == shown)
            .map(|a| a.1)
            .collect();
        let unlocked = tries.iter().filter(|u| **u).count();
        println!("{shown}: unlocked {unlocked} of {}", tries.len());
    }
    if !attempts.is_empty() {
        println!("Scores and timings saved to {results}");
    }
    Ok(())
}
