//! What tess keeps for a user, in `/var/lib/tess/users/<uid>.json`, readable only by root.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tess_tpm::{LockoutState, SealedBlob};

use crate::face::SealedTemplate;
use crate::vault::Locked;

pub const STATE_VERSION: u32 = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserState {
    pub version: u32,
    pub uid: u32,
    /// User IDs are given to new accounts once the old one is deleted, so the name has to match too.
    pub user: String,
    pub pcrs: Vec<u8>,
    /// A random key, sealed in the TPM under the PIN.
    pub pin: SealedBlob,
    /// How slowly the TPM let anyone guess when the PIN was set.
    pub limits: LockoutState,
    /// How many digits the PIN has.
    pub pin_length: usize,
    /// That key, encrypted with the login password, once tessd has seen that.
    pub key: Option<Locked>,
    /// Encrypted with another key derived from it, so it is unreadable without a PIN or password sign-in.
    pub face: Option<SealedTemplate>,
    /// The face can also be checked in color.
    pub face_in_color: bool,
    pub face_always_turn: bool,
    pub face_color_only: bool,
    #[serde(default = "yes")]
    pub face_skip_color: bool,
}

fn yes() -> bool {
    true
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

    /// Everyone whose state can be read.
    pub fn users(&self) -> impl Iterator<Item = UserState> {
        let files = fs::read_dir(&self.dir).into_iter().flatten().flatten();
        files
            .filter_map(|f| f.file_name().to_str()?.strip_suffix(".json")?.parse().ok())
            .filter_map(|uid| self.read(uid).ok().flatten())
    }

    pub fn load(&self, uid: u32, user: &str) -> anyhow::Result<Option<UserState>> {
        Ok(self.read(uid)?.filter(|s| s.user == user))
    }

    fn read(&self, uid: u32) -> anyhow::Result<Option<UserState>> {
        match fs::read(self.path(uid)) {
            Ok(bytes) => {
                #[derive(Deserialize)]
                struct Version {
                    version: u32,
                }
                if serde_json::from_slice::<Version>(&bytes)?.version != STATE_VERSION {
                    return Ok(None); // From another version of tess, so the PIN has to be set up again.
                }
                let mut state: UserState = serde_json::from_slice(&bytes)?;
                // From before there was a choice to skip it.
                state.face_skip_color &= !state.face_color_only;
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

    pub fn remove(&self, uid: u32) -> anyhow::Result<()> {
        match fs::remove_file(self.path(uid)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        }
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
            limits: LockoutState {
                counter: 0,
                max_auth_fail: 32,
                interval_secs: 600,
                recovery_secs: 86400,
                resettable: false,
            },
            pin_length: 4,
            key: Some(locked.unwrap()),
            face: None,
            face_in_color: false,
            face_always_turn: false,
            face_color_only: false,
            face_skip_color: true,
        }
    }

    #[test]
    fn a_new_account_does_not_inherit_a_user_id() {
        let dir = std::env::temp_dir().join(format!("tess-store-{}", std::process::id()));
        let store = Store::new(&dir).unwrap();
        store.save(&state(1001, "alice")).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_some());
        assert!(store.load(1001, "bob").unwrap().is_none());

        let mut old = serde_json::to_value(state(1001, "alice")).unwrap();
        old["version"] = 3.into();
        fs::write(store.path(1001), old.to_string()).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_none());

        // Version 0.6.0 did not know `face_skip_color`.
        for color_only in [true, false] {
            let mut old = serde_json::to_value(state(1001, "alice")).unwrap();
            old.as_object_mut().unwrap().remove("face_skip_color");
            old["face_color_only"] = color_only.into();
            fs::write(store.path(1001), old.to_string()).unwrap();
            let loaded = store.load(1001, "alice").unwrap().unwrap();
            assert_eq!(loaded.face_skip_color, !color_only);
        }

        fs::write(store.path(1001), b"{").unwrap();
        assert!(store.load(1001, "alice").is_err());
        store.remove(1001).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }
}
