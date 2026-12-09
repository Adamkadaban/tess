#![forbid(unsafe_code)]

mod keyring;

use std::io::BufRead;
use std::time::Duration;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use tess_proto::{Request, Response, Secret};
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
        /// The login keyring's current password, if it differs from the login password.
        #[arg(long)]
        keyring_password_differs: bool,
    },
    /// Change the PIN.
    ChangePin,
    /// Use the recovery code after a boot-state change, a forgotten PIN, or a password reset.
    Recover,
    /// Remove tess and give the login keyring the login password again.
    Unenroll,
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
    let resp = tess_proto::call(req, timeout).context("cannot reach tessd (is it running?)")?;
    match resp {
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
        } => enroll(&user, &input, pcrs, keyring_password_differs),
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
        Cmd::Unenroll => unenroll(&user, &input),
        Cmd::Face {
            cmd: FaceCmd::Enroll { samples },
        } => {
            println!("Look at the camera; capturing {samples} samples...");
            expect_ok(call(&Request::FaceEnroll { user, samples }, FACE_TIMEOUT)?)?;
            println!(
                "Face enrolled. It will be offered after you sign in with your PIN or password."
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
    }
}

fn status(user: &str, json: bool) -> anyhow::Result<()> {
    let Response::Status(s) = call(&Request::Status { user: user.into() }, TIMEOUT)? else {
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
) -> anyhow::Result<()> {
    let password = input.secret("Login password: ")?;
    let keyring_password = if keyring_differs {
        input.secret("Current login keyring password: ")?
    } else {
        password.clone()
    };
    let pin = input.new_pin()?;
    let presence = keyring::connect();

    let Response::Enrolled {
        keyring_secret,
        recovery_code,
    } = call(
        &Request::Enroll {
            user: user.into(),
            password,
            pin,
            pcrs,
        },
        TIMEOUT,
    )?
    else {
        bail!("unexpected response to enroll");
    };

    match presence {
        keyring::Presence::Present(k) => {
            if let Err(e) = k.change_password(&keyring_password, &keyring_secret) {
                let _ = call(&Request::EnrollAbort { user: user.into() }, TIMEOUT);
                return Err(e.context("keyring unchanged; enrollment rolled back"));
            }
            println!("Login keyring now unlocks with your PIN or password (all items preserved).");
        }
        keyring::Presence::NoLoginKeyring => {
            println!("No login keyring yet; it will be created on your next sign-in.");
        }
        keyring::Presence::NoSecretService(why) => {
            let _ = call(&Request::EnrollAbort { user: user.into() }, TIMEOUT);
            bail!(
                "run this inside your desktop session (Secret Service unreachable: {why}); enrollment rolled back"
            );
        }
    }

    println!();
    println!("RECOVERY CODE (write it down and keep it offline):");
    println!();
    println!("    {}", recovery_code.as_str());
    println!();
    println!("You need it if Secure Boot settings change, or you forget your PIN.");
    expect_ok(call(&Request::EnrollCommit { user: user.into() }, TIMEOUT)?)?;
    println!("Enrolled.");
    Ok(())
}

fn unenroll(user: &str, input: &Input) -> anyhow::Result<()> {
    let password = input.secret("Login password: ")?;
    let Response::Unenrolling { keyring_secret } = call(
        &Request::Unenroll {
            user: user.into(),
            password: password.clone(),
        },
        TIMEOUT,
    )?
    else {
        bail!("unexpected response to unenroll");
    };
    match keyring::connect() {
        keyring::Presence::Present(k) => k
            .change_password(&keyring_secret, &password)
            .context("could not hand the keyring back to the login password; tess left enrolled")?,
        keyring::Presence::NoLoginKeyring => {}
        keyring::Presence::NoSecretService(why) => {
            bail!(
                "run this inside your desktop session (Secret Service unreachable: {why}); tess left enrolled"
            )
        }
    }
    expect_ok(call(
        &Request::UnenrollCommit { user: user.into() },
        TIMEOUT,
    )?)?;
    println!("Unenrolled. The login keyring uses your login password again.");
    Ok(())
}
