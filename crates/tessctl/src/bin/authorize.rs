//! The Tess app starts this with pkexec, so that people prove who they are in their system's own window.
//! It runs as root, takes no input but the user ID from pkexec, and prints a ticket for tessd.

#![forbid(unsafe_code)]

use std::time::Duration;

use anyhow::{Context as _, bail};
use tess_proto::{Request, Response};

fn main() -> anyhow::Result<()> {
    let uid = std::env::var("PKEXEC_UID")
        .ok()
        .and_then(|uid| uid.parse().ok())
        .context("this is only for the Tess app, through pkexec")?;
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid))?
        .context("unknown user")?
        .name;
    match tess_proto::call(&Request::Authorize { user }, Duration::from_secs(10))? {
        Response::Ticket { ticket } => println!("{}", *ticket),
        Response::Denied { message, .. } | Response::Error { message } => bail!(message),
        other => bail!("unexpected response: {other:?}"),
    }
    Ok(())
}
