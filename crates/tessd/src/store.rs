//! What tess keeps for a user, in `/var/lib/tess/users/<uid>.json`, readable only by root.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tess_tpm::SealedBlob;

use crate::face::SealedTemplate;
use crate::vault::Locked;

pub const STATE_VERSION: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserState {
    pub version: u32,
    pub uid: u32,
    /// User IDs are given to new accounts once the old one is deleted, so the name has to match too.
    pub user: String,
    pub pcrs: Vec<u8>,
    /// A random key, sealed in the TPM under the PIN.
    pub pin: SealedBlob,
    /// That key, encrypted with the login password, once tessd has seen that.
    #[serde(default)]
    pub key: Option<Locked>,
    /// Encrypted with another key derived from it, so it is unreadable without a PIN or password sign-in.
    #[serde(default)]
    pub face: Option<SealedTemplate>,
    /// The face can also be checked in color.
    #[serde(default)]
    pub face_in_color: bool,
    #[serde(default)]
    pub face_always_turn: bool,
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(root: &Path) -> anyhow::Result<Self> {
        let dir = root.join("users");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        let store = Self { dir };
        for file in fs::read_dir(&store.dir)? {
            let path = file?.path();
            if let Err(e) = store.forget_password(&path) {
                eprintln!("tessd: cannot clean up {}: {e:#}", path.display());
            }
        }
        Ok(store)
    }

    /// Up to 0.3 the login password was kept too, encrypted with the user's key. Everything else still counts.
    fn forget_password(&self, path: &Path) -> anyhow::Result<()> {
        if path.extension().is_none_or(|e| e != "json") {
            // Left over from a crash, or set aside because it was damaged.
            return remove_if_there(path);
        }
        if let Ok(serde_json::Value::Object(mut state)) = serde_json::from_slice(&fs::read(path)?)
            && state.get("version") == Some(&2.into())
        {
            state.remove("password");
            state.remove("shadow");
            state.insert("version".into(), STATE_VERSION.into());
            self.write(path, &serde_json::to_vec_pretty(&state)?)?;
        }
        Ok(())
    }

    fn path(&self, uid: u32) -> PathBuf {
        self.dir.join(format!("{uid}.json"))
    }

    pub fn anyone_uses_face(&self) -> bool {
        let users = fs::read_dir(&self.dir).into_iter().flatten().flatten();
        users
            .filter_map(|f| f.file_name().to_str()?.strip_suffix(".json")?.parse().ok())
            .any(|uid| matches!(self.read(uid), Ok(Some(s)) if s.face.is_some()))
    }

    pub fn load(&self, uid: u32, user: &str) -> anyhow::Result<Option<UserState>> {
        Ok(self.read(uid)?.filter(|s| s.user == user))
    }

    fn read(&self, uid: u32) -> anyhow::Result<Option<UserState>> {
        match fs::read(self.path(uid)) {
            Ok(bytes) => {
                let mut state: UserState = serde_json::from_slice(&bytes)?;
                // Version 2 only has more in it, and is still here if it could not be cleaned up.
                anyhow::ensure!(
                    matches!(state.version, 2 | STATE_VERSION),
                    "unsupported state version {}",
                    state.version
                );
                anyhow::ensure!(state.uid == uid, "state file uid mismatch");
                state.version = STATE_VERSION;
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, state: &UserState) -> anyhow::Result<()> {
        self.write(&self.path(state.uid), &serde_json::to_vec_pretty(state)?)
    }

    /// Write-to-temp, fsync, rename, fsync dir: a crash leaves either the old or the new state.
    fn write(&self, path: &Path, state: &[u8]) -> anyhow::Result<()> {
        let tmp = path.with_extension("json.tmp");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(state)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub fn remove(&self, uid: u32) -> anyhow::Result<()> {
        remove_if_there(&self.path(uid))
    }
}

fn remove_if_there(path: &Path) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::PasswordKey;

    fn state(uid: u32, user: &str) -> UserState {
        let locked = PasswordKey::new("x").and_then(|p| p.lock(uid, &[1; 32]));
        UserState {
            version: STATE_VERSION,
            uid,
            user: user.into(),
            pcrs: vec![7],
            pin: SealedBlob {
                public: vec![],
                private: vec![],
                primary_name: vec![],
                pcrs: vec![7],
                pcr_digest: vec![],
            },
            key: Some(locked.unwrap()),
            face: None,
            face_in_color: false,
            face_always_turn: false,
        }
    }

    #[test]
    fn a_new_account_does_not_inherit_a_user_id() {
        let dir = std::env::temp_dir().join(format!("tess-store-{}", std::process::id()));
        let store = Store::new(&dir).unwrap();
        store.save(&state(1001, "alice")).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_some());
        assert!(store.load(1001, "bob").unwrap().is_none());

        fs::write(store.path(1001), b"{").unwrap();
        assert!(store.load(1001, "alice").is_err());
        store.remove(1001).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_upgrade_forgets_the_password_and_keeps_the_rest() {
        let dir = std::env::temp_dir().join(format!("tess-upgrade-{}", std::process::id()));
        let store = Store::new(&dir).unwrap();
        let mut old = serde_json::to_value(state(1001, "alice")).unwrap();
        old["version"] = 2.into();
        old["password"] = old["key"].clone();
        old["face_always_turn"] = true.into();
        fs::write(store.path(1001), old.to_string()).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_some());
        fs::write(store.path(1001).with_extension("json.tmp"), b"{").unwrap();
        fs::write(store.path(1002), b"{").unwrap();
        fs::write(store.path(1003).with_extension("json.unreadable"), b"{").unwrap();

        let store = Store::new(&dir).unwrap();
        assert!(
            !fs::read_to_string(store.path(1001))
                .unwrap()
                .contains("password")
        );
        assert!(store.load(1001, "alice").unwrap().unwrap().face_always_turn);
        assert!(store.load(1002, "bob").is_err());
        assert_eq!(fs::read_dir(&store.dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }
}
