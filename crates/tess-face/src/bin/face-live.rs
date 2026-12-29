//! Try face unlock with a real infrared camera. It makes the decisions the lock screen would, but
//! touches no TPM, PAM, or keyring. The enrolled face stays in memory; only numbers are written, never
//! pictures or anything a face could be recovered from.
//!
//! face-live CONFIG RESULTS.json            in the terminal
//! face-live CONFIG RESULTS.json --serve    driven by tools/face-window.py
//! face-live --find-camera                  print the infrared camera's device, without using it
//!
//! With --serve it reads one command per line (`check`, `enroll`, `try LABEL`, `strict on`, `stop`, `finish`) and writes one
//! JSON message per line. A message with "image": [width, height, channels] is followed by that many
//! bytes. `finish` ends an enrollment with the views it has; `stop` throws them away. The camera is on only while a command runs, and the program ends when its input does.

use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use serde_json::{Value, json};
use tess_face::pipeline::{Event, Pose, Trace, Verdict, Watch};
use tess_face::{Ask, Camera, CameraId, Halt, Pipeline, Template};

const SAMPLES: usize = 8;
const VIEW_NAMES: [&str; 4] = ["whole face", "no forehead", "no eyes", "no mouth"];

/// Everything one run of the program learns.
struct Session {
    pipeline: Pipeline,
    camera: Box<dyn Camera>,
    stop: Arc<AtomicBool>,
    finish: Arc<AtomicBool>,
    always_turn: bool,
    results: String,
    check: Value,
    enrolled: Value,
    template: Option<Template>,
    /// How many enrollments there were, so that tries can be told apart.
    enrollments: usize,
    attempts: Vec<(String, bool, Value)>,
}

impl Session {
    fn halt(&self) -> impl Fn() -> Halt + use<> {
        let (stop, finish) = (self.stop.clone(), self.finish.clone());
        move || {
            if !stop.load(Ordering::Relaxed) {
                Halt::Continue
            } else if finish.load(Ordering::Relaxed) {
                Halt::Finish
            } else {
                Halt::Stop
            }
        }
    }

    /// Watch the camera for `seconds` and measure what it delivers.
    fn check(&mut self, seconds: u64, watch: &mut Watch) -> anyhow::Result<Value> {
        let warm = self.pipeline.config().quality.warm_min_mean;
        let halt = self.halt();
        let mut stream = self.camera.stream()?;
        let camera = match stream.camera() {
            CameraId::Usb {
                vendor, product, ..
            } => format!("USB {vendor}:{product}"),
            CameraId::Mock => "recording".into(),
        };
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let (mut dark, mut lit) = (Vec::new(), Vec::new());
        let (mut lit_at, mut cold, mut last) = (None, None, None);
        while let Some(frame) = stream.read_while(deadline, &|| halt() == Halt::Continue)? {
            if halt() != Halt::Continue {
                bail!("stopped");
            }
            let brightness = frame.mean();
            if brightness < warm {
                dark.push(brightness);
                cold = Some(frame);
            } else {
                lit.push(brightness);
                lit_at.get_or_insert(stream.time());
                watch(Event::Frame {
                    image: &frame,
                    note: &tess_face::pipeline::Note {
                        seconds: stream.time().as_secs_f32(),
                        brightness,
                        ..Default::default()
                    },
                });
                last = Some(frame);
            }
        }
        let took = stream.time().as_secs_f32().max(0.001);
        drop(stream);
        let mut face = Value::Null;
        if let Some(frame) = &last {
            let t = Instant::now();
            let r = self.pipeline.analyze(frame, cold.as_ref())?;
            face = json!({
                "milliseconds": t.elapsed().as_millis() as u64,
                "width": r.detection.as_ref().map(|d| d.width()),
                "problem": r.reject.as_ref().map(ToString::to_string),
                "emitter_rise": r.emitter_delta,
                "surround": r.surround_ratio,
                "saturated": r.saturated,
                "picture_model": r.pad_live,
            });
        }
        let average = |v: &[f32]| v.iter().sum::<f32>() / v.len().max(1) as f32;
        self.check = json!({
            "camera": camera,
            "fps": (dark.len() + lit.len()) as f32 / took,
            "dark_frames": dark.len(),
            "dark_mean": average(&dark),
            "lit_frames": lit.len(),
            "lit_mean": average(&lit),
            "lit_after": lit_at.map(|t| t.as_secs_f32()),
            "face": face,
        });
        Ok(self.check.clone())
    }

    fn enroll(&mut self, watch: &mut Watch) -> anyhow::Result<Value> {
        let started = Instant::now();
        let halt = self.halt();
        let mut poses: Vec<Pose> = Vec::new();
        let template = self
            .pipeline
            .enroll(self.camera.as_mut(), SAMPLES, &halt, &mut |e| {
                if let Event::Kept(pose) = &e {
                    poses.push(*pose);
                }
                watch(e);
            })?;
        self.enrollments += 1;
        self.enrolled = json!({
            "views": template.galleries.first().map_or(0, |g| g.embeddings.len()),
            "poses": poses,
            "color_views": template.color.as_ref().map(|c| c.galleries[0].1.len()),
            "seconds": started.elapsed().as_secs_f32(),
        });
        self.template = Some(template);
        Ok(self.enrolled.clone())
    }

    /// One unlock try. `shown` is what the camera is looking at, in the user's words.
    fn attempt(&mut self, shown: &str, watch: &mut Watch) -> anyhow::Result<Value> {
        let template = self.template.as_ref().context("enroll first")?;
        let halt = self.halt();
        let ask = Ask {
            always_turn: self.always_turn,
            color_only: false,
            skip_color: false,
            halt: &halt,
        };
        let mut trace = Trace::default();
        let verdict =
            self.pipeline
                .check(self.camera.as_mut(), template, &ask, &mut trace, watch)?;
        let seconds = |t: Option<Duration>| t.map(|t| t.as_secs_f32());
        let part = self.pipeline.config().part_threshold;
        let row = json!({
            "shown": shown,
            "enrollment": self.enrollments,
            "unlocked": verdict == Verdict::Match,
            "reason": match &verdict {
                Verdict::Match => None,
                Verdict::NoMatch => Some("not recognized"),
                Verdict::Suspicious { reason } | Verdict::Inconclusive { reason } => Some(reason.as_str()),
            },
            "counts_as_failure": verdict != Verdict::Match && (trace.compared_at.is_some() || matches!(verdict, Verdict::NoMatch | Verdict::Suspicious { .. })),
            "scores": trace.scores,
            "needed": [self.pipeline.config().threshold, part, part, part],
            "lit_after": seconds(trace.scan.first_lit_at),
            "compared_after": seconds(trace.compared_at),
            "ended_after": trace.took.as_secs_f32(),
            "always_turn": self.always_turn,
            "checks": ask.checks(self.pipeline.config().liveness),
            "liveness": self.pipeline.config().liveness,
            "color_only": ask.color_only,
            "skip_color": ask.skip_color,
            "color": trace.color,
            "color_needed": {
                "variation": tess_face::color::MIN_VARIATION,
                "score": self.pipeline.config().color_threshold,
            },
            "frames": trace.scan.frames,
            "skipped": trace.scan.rejects,
            "nose_shift": trace.best_turn.map(|t| t.nose_shift),
            "nose_shift_needed": tess_face::liveness::MIN_NOSE_SHIFT,
            "roundness": trace.best_turn.map(|t| t.roundness),
            "roundness_needed": tess_face::liveness::MIN_ROUNDNESS,
            "recognizing": trace.scan.notes,
            "turning": trace.turn_notes,
        });
        self.attempts
            .push((shown.into(), verdict == Verdict::Match, row.clone()));
        self.save()?;
        Ok(row)
    }

    /// Called after every try, so stopping early loses nothing.
    fn save(&self) -> anyhow::Result<()> {
        let all: Vec<&Value> = self.attempts.iter().map(|a| &a.2).collect();
        let out = json!({
            "camera_check": self.check,
            "enrolled": self.enrolled,
            "attempts": all,
        });
        std::fs::write(&self.results, serde_json::to_string_pretty(&out)?)
            .with_context(|| format!("write {}", self.results))
    }
}

fn number(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

fn print_check(c: &Value) {
    println!(
        "  camera: {}, {:.0} frames per second",
        c["camera"].as_str().unwrap_or("?"),
        number(&c["fps"])
    );
    println!(
        "  emitter off: {} frames, brightness {:.0}. On: {} frames, brightness {:.0}",
        c["dark_frames"],
        number(&c["dark_mean"]),
        c["lit_frames"],
        number(&c["lit_mean"])
    );
    let face = &c["face"];
    match (face["width"].as_f64(), face["problem"].as_str()) {
        (Some(w), None) => println!("  your face: {w:.0} pixels wide, all checks passed"),
        (Some(w), Some(p)) => println!("  your face: {w:.0} pixels wide, but: {p}"),
        (None, _) => println!("  no face found in the last frame"),
    }
    if c["lit_frames"] == 0 {
        println!("  The infrared light never came on. Is the lens cover open?");
    } else if c["dark_frames"] == 0 {
        println!("  The light was already on in the first frame; tess needs to see it switch on.");
    }
}

fn print_attempt(a: &Value) {
    let result = match a["reason"].as_str() {
        None => "UNLOCKED".into(),
        Some(reason) => format!("refused: {reason}"),
    };
    println!("  {result} ({:.1} s)", number(&a["ended_after"]));
    if let Some(checks) = a["checks"].as_str() {
        println!("  Checks: {checks}");
    }
    if let (Some(scores), Some(needed)) = (a["scores"].as_array(), a["needed"].as_array()) {
        let parts: Vec<String> = VIEW_NAMES
            .iter()
            .zip(scores.iter().zip(needed))
            .map(|(name, (s, n))| {
                let (s, n) = (number(s), number(n));
                format!("{name} {s:.1}/{n:.1}{}", if s < n { " LOW" } else { "" })
            })
            .collect();
        println!("  scores/needed: {}", parts.join(", "));
    }
    let (color, needed) = (&a["color"], &a["color_needed"]);
    if !color.is_null() {
        println!(
            "  in color: likeness {:.1}/{:.1}, color variation {:.3}/{:.3}{}",
            number(&color["score"]),
            number(&needed["score"]),
            number(&color["variation"]),
            number(&needed["variation"]),
            color["problem"]
                .as_str()
                .map_or(String::new(), |p| format!(", but: {p}"))
        );
    }
    if let Some(shift) = a["nose_shift"].as_f64() {
        println!(
            "  furthest head turn: {shift:.2} (needs {:.2}, held briefly)",
            number(&a["nose_shift_needed"])
        );
    }
    if let Some(skipped) = a["skipped"].as_object().filter(|s| !s.is_empty()) {
        let list: Vec<String> = skipped
            .iter()
            .map(|(why, n)| format!("{why} x{n}"))
            .collect();
        println!("  frames skipped: {}", list.join(", "));
        if skipped.get("overexposed").is_some_and(|n| number(n) > 5.0) {
            println!("  Your face is too bright for the camera. Moving back a little helps.");
        }
    }
}

fn ask(prompt: &str) -> anyhow::Result<Option<String>> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

fn terminal(session: &mut Session) -> anyhow::Result<()> {
    println!();
    println!(
        "This uses your infrared camera, which is on only while a step is running. No pictures"
    );
    println!("are saved, only scores and timings. Ctrl+C stops at any time.");
    println!();
    if ask("1. Camera check. Sit as you normally would and press Enter. ")?.is_none() {
        return Ok(());
    }
    print_check(&session.check(4, &mut |_| {})?);

    loop {
        println!();
        println!(
            "2. Enroll. Look straight at the camera for a second. Then slowly turn your head a little"
        );
        println!("   left, right, up and down, and back to the middle. It says what it has got.");
        if ask("   Press Enter to start. ")?.is_none() {
            return Ok(());
        }
        let result = session.enroll(&mut |e| {
            if let Event::Kept(pose) = e {
                println!("  got: {pose:?}");
            }
        });
        match result {
            Ok(r) => {
                println!("  Enrolled with {} views.", r["views"]);
                break;
            }
            Err(e) => println!("  That did not work: {e}. Try again."),
        }
    }

    println!();
    println!(
        "3. Unlock. Press Enter and look at the camera. When it says so, turn your head a little"
    );
    println!("   to one side and hold it. Aim for ten normal tries. To test something else, first");
    println!("   type what it is (phone, photo, other person, glasses, dark room). q finishes.");
    while let Some(shown) = ask("\n> ")? {
        if shown == "q" {
            break;
        }
        let shown = if shown.is_empty() { "me" } else { &shown };
        let result = session.attempt(shown, &mut |e| {
            if let Event::TurnHead = e {
                println!("  Recognized. Turn your head a little to one side now.");
            }
        });
        match result {
            Ok(row) => print_attempt(&row),
            Err(e) => println!("  Error: {e:#}"),
        }
    }

    println!();
    let mut seen: Vec<&str> = Vec::new();
    for (shown, _, _) in &session.attempts {
        if !seen.contains(&shown.as_str()) {
            seen.push(shown);
        }
    }
    for shown in seen {
        let of = session.attempts.iter().filter(|a| a.0 == shown);
        let (tries, unlocked) = of.fold((0, 0), |n, a| (n.0 + 1, n.1 + usize::from(a.1)));
        println!("{shown}: unlocked {unlocked} of {tries}");
    }
    if !session.attempts.is_empty() {
        println!("Scores and timings saved to {}", session.results);
    }
    Ok(())
}

/// Write one message. If nobody is listening any more, end, which also switches the camera off.
fn send(message: &Value, image: Option<&[u8]>) {
    let mut out = std::io::stdout().lock();
    let sent = writeln!(out, "{message}")
        .and_then(|()| image.map_or(Ok(()), |i| out.write_all(i)))
        .and_then(|()| out.flush());
    if sent.is_err() {
        std::process::exit(0);
    }
}

fn send_event(event: Event) {
    match event {
        Event::Frame { image, note } => {
            let face = note
                .face
                .as_ref()
                .map(|f| json!({ "box": f.bbox, "points": f.landmarks }));
            send(
                &json!({
                    "event": "frame", "image": [image.width, image.height, 1], "note": note, "face": face,
                }),
                Some(&image.data),
            );
        }
        Event::Facing(x, y) => send(&json!({ "event": "facing", "left": x, "down": y }), None),
        Event::Kept(pose) => send(&json!({ "event": "kept", "pose": pose }), None),
        Event::TurnHead => send(&json!({ "event": "turn" }), None),
        Event::LookingInColor => send(&json!({ "event": "color" }), None),
        Event::Color { image, face } => {
            let face = face.map(|f| json!({ "box": f.bbox, "points": f.landmarks }));
            send(
                &json!({ "event": "frame", "image": [image.width, image.height, 3], "face": face }),
                Some(&image.data),
            );
        }
    }
}

fn serve(session: &mut Session) {
    let (commands, next) = mpsc::channel::<String>();
    let (stop, finish) = (session.stop.clone(), session.finish.clone());
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            if line == "stop" || line == "finish" {
                finish.store(line == "finish", Ordering::Relaxed);
                stop.store(true, Ordering::Relaxed);
            } else {
                // Cleared here rather than when the command starts, so a stop sent right after a
                // command is never lost.
                stop.store(false, Ordering::Relaxed);
                if commands.send(line).is_err() {
                    break;
                }
            }
        }
        // The window is gone, so the camera must not stay on.
        std::process::exit(0);
    });
    send(&json!({ "event": "ready" }), None);
    for line in next {
        let (command, label) = line.split_once(' ').unwrap_or((&line, "me"));
        let result = match command {
            "check" => session.check(3, &mut send_event),
            "enroll" => session.enroll(&mut send_event),
            "strict" => {
                session.always_turn = label == "on";
                continue;
            }
            "try" => session.attempt(label, &mut send_event),
            other => Err(anyhow::anyhow!("unknown command {other:?}")),
        };
        let done = match result {
            Ok(result) => json!({ "event": "done", "step": command, "result": result }),
            Err(e) => json!({ "event": "done", "step": command, "error": format!("{e:#}") }),
        };
        send(&done, None);
    }
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--find-camera"] {
        // For the installer: is there an infrared camera at all?
        let node = tess_face::v4l2::find_grey_node().context("no infrared camera found")?;
        println!("{}", node.display());
        return Ok(());
    }
    let (config, results, in_window) = match args.as_slice() {
        [config, results] => (config, results, false),
        [config, results, flag] if flag == "--serve" => (config, results, true),
        _ => bail!("usage: face-live CONFIG RESULTS.json [--serve]"),
    };
    let config = tess_face::load_config(Path::new(config))?;
    let camera = tess_face::open_camera(&config)?;
    if !in_window {
        println!("Loading the face models...");
    }
    let mut session = Session {
        pipeline: Pipeline::load(config)?,
        camera,
        stop: Arc::default(),
        finish: Arc::default(),
        always_turn: false,
        results: results.clone(),
        check: Value::Null,
        enrolled: Value::Null,
        template: None,
        enrollments: 0,
        attempts: Vec::new(),
    };
    if in_window {
        serve(&mut session);
        Ok(())
    } else {
        terminal(&mut session)
    }
}
