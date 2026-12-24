//! Per-user enrollment state in `/var/lib/tess/users/<uid>.json`, root-only. Contains TPM-sealed
//! blobs and the recovery ciphertext; nothing here is usable without the TPM or the recovery code.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tess_tpm::SealedBlob;

use crate::face::SealedTemplate;
use crate::recovery::RecoveryBlob;

pub const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserState {
    pub version: u32,
    pub uid: u32,
    pub user: String,
    pub committed: bool,
    pub pcrs: Vec<u8>,
    pub pin: SealedBlob,
    pub password: Option<SealedBlob>,
    /// The `/etc/shadow` hash the password binding was sealed for. If shadow changes without tess
    /// seeing it (e.g. root ran `passwd user`), the binding is stale and must not be tried, since a
    /// stale authValue would cost a TPM dictionary-attack attempt on every login.
    #[serde(default)]
    pub password_hash: String,
    pub recovery: RecoveryBlob,
    /// Encrypted under a key derived from the keyring secret, so it is unreadable without a PIN or
    /// password sign-in.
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
            .any(|uid| matches!(self.load(uid), Ok(Some(s)) if s.face.is_some()))
    }

    pub fn load(&self, uid: u32) -> anyhow::Result<Option<UserState>> {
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

    pub fn remove(&self, uid: u32) -> anyhow::Result<()> {
        match fs::remove_file(self.path(uid)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
