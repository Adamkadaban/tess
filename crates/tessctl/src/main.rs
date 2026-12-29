#![forbid(unsafe_code)]

use std::io::BufRead;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use tess_proto::{Progress, Proof, Request, Response, Secret, Status};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(30);
const FACE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Parser)]
#[command(
    name = "tessctl",
    about = "Sign in with a PIN that the TPM checks, and unlock with your face"
)]
struct Cli {
    /// Read secrets from stdin, one per line, instead of prompting (for automation).
    #[arg(long, global = true)]
    stdin: bool,
    /// Target user (defaults to the invoking user; other users require root).
    #[arg(long, global = true)]
    user: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show enrollment and TPM state.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Set up a PIN, or replace the one you have.
    SetPin {
        /// PCRs the PIN is bound to (default 7: Secure Boot state).
        #[arg(long, value_delimiter = ',')]
        pcrs: Option<Vec<u8>>,
    },
    /// Forget the PIN and the face. Your password stays as it is.
    TurnOff,
    /// Biometric re-authentication.
    Face {
        #[command(subcommand)]
        cmd: FaceCmd,
    },
}

#[derive(Subcommand)]
enum FaceCmd {
    Enroll {
        #[arg(long, default_value_t = 8)]
        samples: u32,
    },
    Remove,
    /// Always ask for a head turn. Slower, but harder to fool.
    AlwaysTurn {
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        on: bool,
    },
    /// Skip the color check. Faster, but easier to fool with an infrared photo.
    SkipColor {
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        on: bool,
    },
    /// Always check in color. Harder to fool, but won't work in the dark.
    ColorOnly {
        #[arg(value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::Set)]
        on: bool,
    },
}

struct Input {
    stdin: bool,
}

impl Input {
    fn secret(&self, prompt: &str) -> anyhow::Result<Secret> {
        let s = if self.stdin {
            let mut line = String::new();
            std::io::stdin().lock().read_line(&mut line)?;
            let trimmed = line.trim_end_matches(['\n', '\r']).to_string();
            zeroize::Zeroize::zeroize(&mut line);
            trimmed
        } else {
            rpassword::prompt_password(prompt)?
        };
        Ok(Zeroizing::new(s))
    }

    fn new_pin(&self) -> anyhow::Result<Secret> {
        let pin = self.secret("New PIN (4 to 16 digits, 6 or more is better): ")?;
        let again = self.secret("Repeat PIN: ")?;
        if *pin != *again {
            bail!("PINs do not match");
        }
        Ok(pin)
    }
}

fn call(req: &Request, timeout: Duration) -> anyhow::Result<Response> {
    accepted(tess_proto::call(req, timeout).context("cannot reach tessd (is it running?)")?)
}

fn accepted(answer: Response) -> anyhow::Result<Response> {
    match answer {
        Response::Denied { message, reason } => bail!("{message} ({reason:?})"),
        Response::Error { message } => bail!("tessd error: {message}"),
        other => Ok(other),
    }
}

fn expect_ok(r: Response) -> anyhow::Result<()> {
    match r {
        Response::Ok => Ok(()),
        other => bail!("unexpected response: {other:?}"),
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let user = match cli.user {
        Some(u) => u,
        None => {
            nix::unistd::User::from_uid(nix::unistd::getuid())?
                .context("cannot resolve current user")?
                .name
        }
    };
    let input = Input { stdin: cli.stdin };
    match cli.cmd {
        Cmd::Status { json } => status(&user, json),
        Cmd::SetPin { pcrs } => {
            let now = sign_in_status(&user)?;
            let token = input.secret(if now.enrolled && now.boot_state_ok {
                "Current PIN or login password: "
            } else {
                "Login password: "
            })?;
            let pin = input.new_pin()?;
            expect_ok(call(
                &Request::SetPin {
                    user,
                    proof: Proof::Typed(token),
                    pin,
                    pcrs,
                },
                TIMEOUT,
            )?)?;
            println!("PIN set. Your password still works.");
            Ok(())
        }
        Cmd::TurnOff => {
            expect_ok(call(&Request::TurnOff { user }, TIMEOUT)?)?;
            println!("Your PIN is off. Your password is unchanged.");
            Ok(())
        }
        Cmd::Face {
            cmd: FaceCmd::Enroll { samples },
        } => {
            let token = input.secret("PIN or login password: ")?;
            println!(
                "Look straight at the camera, then slowly turn your head left, right, up, and down..."
            );
            let request = Request::FaceEnroll {
                user,
                proof: Proof::Typed(token),
                samples,
                pictures: false,
            };
            let answer =
                tess_proto::call_with(tess_proto::SOCKET_PATH, &request, FACE_TIMEOUT, &mut |p| {
                    if let Progress::Kept { pose } = p {
                        println!("  got: {pose}");
                    }
                })
                .context("cannot reach tessd (is it running?)")?;
            expect_ok(accepted(answer)?)?;
            println!(
                "Face enrolled for this camera. It unlocks the lock screen after a PIN or password \
                 sign-in."
            );
            Ok(())
        }
        Cmd::Face {
            cmd: FaceCmd::Remove,
        } => {
            expect_ok(call(&Request::FaceRemove { user }, TIMEOUT)?)?;
            println!("Face removed.");
            Ok(())
        }
        Cmd::Face {
            cmd: FaceCmd::AlwaysTurn { on },
        } => face_setting(&input, user, [Some(on), None, None], on, !on),
        Cmd::Face {
            cmd: FaceCmd::ColorOnly { on },
        } => face_setting(&input, user, [None, Some(on), None], on, !on),
        Cmd::Face {
            cmd: FaceCmd::SkipColor { on },
        } => face_setting(&input, user, [None, None, Some(on)], on, on),
    }
}

fn face_setting(
    input: &Input,
    user: String,
    [always_turn, color_only, skip_color]: [Option<bool>; 3],
    on: bool,
    weaker: bool,
) -> anyhow::Result<()> {
    let proof = if weaker {
        Some(Proof::Typed(input.secret("PIN or login password: ")?))
    } else {
        None
    };
    let request = Request::FaceSettings {
        user,
        always_turn,
        color_only,
        skip_color,
        proof,
    };
    expect_ok(call(&request, TIMEOUT)?)?;
    println!("{}", if on { "On." } else { "Off." });
    Ok(())
}

/// What a sign-in is told, which leaves the cameras alone.
fn sign_in_status(user: &str) -> anyhow::Result<Status> {
    let request = Request::Status {
        user: user.into(),
        service: Some("tessctl".into()),
    };
    match call(&request, TIMEOUT)? {
        Response::Status(s) => Ok(s),
        other => bail!("unexpected response: {other:?}"),
    }
}

fn status(user: &str, json: bool) -> anyhow::Result<()> {
    let Response::Status(s) = call(
        &Request::Status {
            user: user.into(),
            service: None,
        },
        TIMEOUT,
    )?
    else {
        bail!("unexpected response");
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(());
    }
    if !s.enrolled {
        println!("PIN:           not set up");
    } else if !s.boot_state_ok {
        println!(
            "PIN:           {}",
            s.pin_note
                .as_deref()
                .unwrap_or("stopped working; set a new one")
        );
    } else if !s.pin_available {
        println!("PIN:           paused after too many wrong attempts; use your password");
    } else {
        println!("PIN:           on");
    }
    if s.enrolled {
        println!(
            "Face:          {}",
            match (&s.face_note, s.face_enrolled) {
                (_, false) => "not set up",
                (Some(note), true) => note,
                (None, true) => "on",
            }
        );
        println!("Bound to PCRs: {:?}", s.pcrs);
    }
    println!("TPM failures:  {}/{}", s.tpm_failures, s.tpm_max_failures);
    if s.tpm_resettable {
        println!("TPM lockout:   no password set, so this limit can be reset");
    }
    Ok(())
}
