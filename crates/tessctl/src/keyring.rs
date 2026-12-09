//! One-time in-place rekey of the GNOME login keyring at enroll/unenroll. Every existing item is
//! preserved; only the master password changes. Runtime unlock never uses this: at login the stock
//! `pam_gnome_keyring` receives the secret through `PAM_AUTHTOK`.

use anyhow::Context as _;
use zbus::zvariant::{OwnedObjectPath, Type, Value};
use zeroize::Zeroize;

const LOGIN_COLLECTION: &str = "/org/freedesktop/secrets/collection/login";

#[zbus::proxy(
    interface = "org.freedesktop.Secret.Service",
    default_service = "org.freedesktop.secrets",
    default_path = "/org/freedesktop/secrets",
    gen_async = false
)]
trait Service {
    fn open_session(
        &self,
        algorithm: &str,
        input: &Value<'_>,
    ) -> zbus::Result<(zbus::zvariant::OwnedValue, OwnedObjectPath)>;
    #[zbus(property)]
    fn collections(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
}

// GNOME's only interface for changing a collection password without an interactive prompt.
#[zbus::proxy(
    interface = "org.gnome.keyring.InternalUnsupportedGuiltRiddenInterface",
    default_service = "org.freedesktop.secrets",
    default_path = "/org/freedesktop/secrets",
    gen_async = false
)]
trait GnomeInternal {
    fn change_with_master_password(
        &self,
        collection: &OwnedObjectPath,
        original: &DbusSecret,
        master: &DbusSecret,
    ) -> zbus::Result<()>;
    fn unlock_with_master_password(
        &self,
        collection: &OwnedObjectPath,
        master: &DbusSecret,
    ) -> zbus::Result<()>;
}

#[derive(serde::Serialize, Type)]
struct DbusSecret {
    session: OwnedObjectPath,
    parameters: Vec<u8>,
    value: Vec<u8>,
    content_type: String,
}

impl Drop for DbusSecret {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

pub struct Keyring {
    conn: zbus::blocking::Connection,
}

pub enum Presence {
    Present(Keyring),
    NoLoginKeyring,
    NoSecretService(String),
}

pub fn connect() -> Presence {
    let conn = match zbus::blocking::Connection::session() {
        Ok(c) => c,
        Err(e) => return Presence::NoSecretService(e.to_string()),
    };
    let service = match ServiceProxy::new(&conn) {
        Ok(s) => s,
        Err(e) => return Presence::NoSecretService(e.to_string()),
    };
    match service.collections() {
        Ok(cols) if cols.iter().any(|c| c.as_str() == LOGIN_COLLECTION) => {
            Presence::Present(Keyring { conn })
        }
        Ok(_) => Presence::NoLoginKeyring,
        Err(e) => Presence::NoSecretService(e.to_string()),
    }
}

impl Keyring {
    fn secret(&self, session: &OwnedObjectPath, value: &str) -> DbusSecret {
        DbusSecret {
            session: session.clone(),
            parameters: Vec::new(),
            value: value.as_bytes().to_vec(),
            content_type: "text/plain".into(),
        }
    }

    pub fn change_password(&self, old: &str, new: &str) -> anyhow::Result<()> {
        // The "plain" session keeps this a same-user, same-bus exchange with the user's own daemon.
        let (_, session) = ServiceProxy::new(&self.conn)?
            .open_session("plain", &Value::new(""))
            .context("open Secret Service session")?;
        let collection = OwnedObjectPath::try_from(LOGIN_COLLECTION)?;
        GnomeInternalProxy::new(&self.conn)?
            .change_with_master_password(
                &collection,
                &self.secret(&session, old),
                &self.secret(&session, new),
            )
            .context("change login keyring password")
    }
}
