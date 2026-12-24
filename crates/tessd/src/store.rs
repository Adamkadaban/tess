//! What tess keeps for a user, in `/var/lib/tess/users/<uid>.json`, readable only by root. None of it is
//! needed to open the keyring: that stays encrypted with the login password, as GNOME left it.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tess_tpm::SealedBlob;

use crate::face::SealedTemplate;
use crate::vault::Locked;

pub const STATE_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserState {
    pub version: u32,
    pub uid: u32,
    /// User IDs are given to new accounts once the old one is deleted, so the name has to match too.
    pub user: String,
    /// Fingerprint of the shadow entry that `password` belongs to.
    #[serde(default)]
    pub shadow: String,
    pub pcrs: Vec<u8>,
    /// A random key, sealed in the TPM under the PIN.
    pub pin: SealedBlob,
    /// The login password, encrypted with that key.
    pub password: Locked,
    /// That key, encrypted with the login password.
    pub key: Locked,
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
        Ok(Self { dir })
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
                let state: UserState = serde_json::from_slice(&bytes)?;
                anyhow::ensure!(
                    state.version == STATE_VERSION,
                    "unsupported state version {}",
                    state.version
                );
                anyhow::ensure!(state.uid == uid, "state file uid mismatch");
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Write-to-temp, fsync, rename, fsync dir: a crash leaves either the old or the new state.
    pub fn save(&self, state: &UserState) -> anyhow::Result<()> {
        let path = self.path(state.uid);
        let tmp = path.with_extension("json.tmp");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(state)?)?;
        f.sync_all()?;
        fs::rename(&tmp, &path)?;
        fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// A file that cannot be read is kept aside, because it may hold the only copy of an old password.
    pub fn remove(&self, uid: u32) -> anyhow::Result<()> {
        let path = self.path(uid);
        if self.read(uid).is_err() && path.exists() {
            fs::rename(&path, path.with_extension("json.unreadable"))?;
            return Ok(());
        }
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault;

    fn state(uid: u32, user: &str) -> UserState {
        let locked = vault::lock_password(&[1; 32], uid, "x").unwrap();
        UserState {
            version: STATE_VERSION,
            uid,
            user: user.into(),
            shadow: String::new(),
            pcrs: vec![7],
            pin: SealedBlob {
                public: vec![],
                private: vec![],
                primary_name: vec![],
                pcrs: vec![7],
                pcr_digest: vec![],
            },
            password: locked.clone(),
            key: locked,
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
        assert!(store.path(1001).with_extension("json.unreadable").exists());
        fs::remove_dir_all(dir).unwrap();
    }
}
