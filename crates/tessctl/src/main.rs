#![forbid(unsafe_code)]

use std::io::BufRead;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use tess_proto::{Progress, Request, Response, Secret};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(30);
const FACE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Parser)]
#[command(name = "tessctl", about = "TPM-backed PIN login and keyring unlock")]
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
    /// Set up a PIN and move the login keyring onto a TPM-sealed secret.
    Enroll {
        /// PCRs the secret is bound to (default 7: Secure Boot state).
        #[arg(long, value_delimiter = ',')]
        pcrs: Option<Vec<u8>>,
        /// The login keyring's current password differs from the login password; ask for it.
        #[arg(long)]
        keyring_password_differs: bool,
        /// Enroll even if no gnome-keyring is running; the keyring is created at first sign-in.
        #[arg(long)]
        no_keyring: bool,
    },
    /// Change the PIN.
    ChangePin,
    /// Use the recovery code after a boot-state change, a forgotten PIN, or a password reset.
    Recover,
    /// Remove tess and give the login keyring the login password again.
    Unenroll {
        /// Unenroll even if no gnome-keyring is running (the keyring is not re-keyed).
        #[arg(long)]
        no_keyring: bool,
    },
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
    /// Always ask for a head turn: slower, and harder to fool with a picture of you.
    AlwaysTurn {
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
        let pin = self.secret("New PIN (4-16 digits): ")?;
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
        Cmd::Enroll {
            pcrs,
            keyring_password_differs,
            no_keyring,
        } => enroll(&user, &input, pcrs, keyring_password_differs, no_keyring),
        Cmd::ChangePin => {
            let old_pin = input.secret("Current PIN: ")?;
            let new_pin = input.new_pin()?;
            expect_ok(call(
                &Request::ChangePin {
                    user,
                    old_pin,
                    new_pin,
                },
                TIMEOUT,
            )?)?;
            println!("PIN changed.");
            Ok(())
        }
        Cmd::Recover => {
            let recovery_code = input.secret("Recovery code: ")?;
            let password = input.secret("Login password: ")?;
            let new_pin = input.new_pin()?;
            expect_ok(call(
                &Request::Recover {
                    user,
                    recovery_code,
                    password,
                    new_pin,
                },
                TIMEOUT,
            )?)?;
            println!("Recovered: PIN and password re-bound to the current boot state.");
            Ok(())
        }
        Cmd::Unenroll { no_keyring } => {
            let password = input.secret("Login password: ")?;
            expect_ok(call(
                &Request::Unenroll {
                    user,
                    password,
                    no_keyring,
                },
                TIMEOUT,
            )?)?;
            println!("Unenrolled. The login keyring uses your login password again.");
            Ok(())
        }
        Cmd::Face {
            cmd: FaceCmd::Enroll { samples },
        } => {
            let token = input.secret("PIN or login password: ")?;
            println!(
                "Look straight at the camera, then slowly turn your head a little left, right, up and down..."
            );
            let request = Request::FaceEnroll {
                user,
                token,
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
        } => {
            let token = if on {
                None
            } else {
                Some(input.secret("PIN or login password: ")?)
            };
            let request = Request::FaceSettings {
                user,
                always_turn: on,
                token,
            };
            expect_ok(call(&request, TIMEOUT)?)?;
            println!(
                "Face {}.",
                if on {
                    "now always asks for a head turn"
                } else {
                    "asks for a head turn only when it is too dark to check you in color"
                }
            );
            Ok(())
        }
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
    println!("user:            {user}");
    println!(
        "enrolled:        {}{}",
        s.enrolled,
        if s.enrolled && !s.committed {
            " (not finalized)"
        } else {
            ""
        }
    );
    if s.enrolled {
        println!("bound PCRs:      {:?}", s.pcrs);
        println!(
            "boot state:      {}",
            if s.boot_state_ok {
                "matches enrollment"
            } else {
                "CHANGED (run `tessctl recover`)"
            }
        );
        println!("PIN usable now:  {}", s.pin_available);
        println!(
            "face:            {}",
            if s.face_ready {
                "ready"
            } else if s.face_enrolled {
                "enrolled (after PIN/password sign-in)"
            } else {
                "not enrolled"
            }
        );
    }
    println!("TPM failures:    {}/{}", s.tpm_failures, s.tpm_max_failures);
    Ok(())
}

fn enroll(
    user: &str,
    input: &Input,
    pcrs: Option<Vec<u8>>,
    keyring_differs: bool,
    no_keyring: bool,
) -> anyhow::Result<()> {
    let password = input.secret("Login password: ")?;
    let keyring_password = if keyring_differs {
        Some(input.secret("Current login keyring password: ")?)
    } else {
        None
    };
    let pin = input.new_pin()?;
    let request = Request::Enroll {
        user: user.into(),
        password,
        pin,
        pcrs,
        keyring_password,
        no_keyring,
    };
    let Response::Enrolled { recovery_code } = call(&request, TIMEOUT)? else {
        bail!("unexpected response to enroll");
    };
    println!("Login keyring now unlocks with your PIN or password (all items preserved).");
    println!();
    println!("RECOVERY CODE (write it down and keep it offline):");
    println!();
    println!("    {}", recovery_code.as_str());
    println!();
    println!("You need it if Secure Boot settings change, or you forget your PIN.");
    println!("Enrolled.");
    Ok(())
}
