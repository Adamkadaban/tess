//! What tess keeps for a user, in `/var/lib/tess/users/<uid>.json`, readable only by root.

use std::cell::Cell;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tess_tpm::{LockoutState, SealedBlob};

use crate::boot::Record;
use crate::face::SealedTemplate;
use crate::vault::Locked;

const LEGACY_VERSION: u32 = 4;
// The older face engine must not interpret an enrollment accepted under the new checks.
pub const STATE_VERSION: u32 = 5;

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("damaged settings: {0}")]
    Unreadable(anyhow::Error),
    #[error("settings unavailable: {0}")]
    Unavailable(anyhow::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserState {
    pub version: u32,
    pub uid: u32,
    /// User IDs are given to new accounts once the old one is deleted, so the name has to match too.
    pub user: String,
    pub pcrs: Vec<u8>,
    /// A random key, sealed in the TPM under the PIN.
    pub pin: SealedBlob,
    /// What was measured in the boot state that the PIN is good for, to compare the next one with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot: Option<Record>,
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
    // Older versions checked color when available. A missing preference is not consent to skip it.
    #[serde(default)]
    pub face_skip_color: bool,
}

pub struct Store {
    dir: PathBuf,
    // The previous daemon might have stopped between rename and directory sync.
    sync_needed: Cell<bool>,
}

impl Store {
    pub fn new(root: &Path) -> anyhow::Result<Self> {
        let dir = root.join("users");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(Self {
            dir,
            sync_needed: Cell::new(true),
        })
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

    pub fn load(&self, uid: u32, user: &str) -> Result<Option<UserState>, LoadError> {
        let Some(mut state) = self.read(uid)?.filter(|s| s.user == user) else {
            return Ok(None);
        };
        // Only migrate the account being used, never a different owner or a directory listing.
        // Don't use its face or PIN under the new policy until the old reader will refuse it.
        if state.version == LEGACY_VERSION {
            state.version = STATE_VERSION;
            self.save(&state).map_err(LoadError::Unavailable)?;
        } else if self.sync_needed.get() {
            self.sync_dir().map_err(LoadError::Unavailable)?;
        }
        Ok(Some(state))
    }

    fn read(&self, uid: u32) -> Result<Option<UserState>, LoadError> {
        match fs::read(self.path(uid)) {
            Ok(bytes) => {
                #[derive(Deserialize)]
                struct Version {
                    version: u32,
                }
                if !matches!(
                    serde_json::from_slice::<Version>(&bytes)
                        .map_err(|e| LoadError::Unreadable(e.into()))?
                        .version,
                    LEGACY_VERSION | STATE_VERSION
                ) {
                    return Ok(None); // From another version of tess, so the PIN has to be set up again.
                }
                let mut state: UserState =
                    serde_json::from_slice(&bytes).map_err(|e| LoadError::Unreadable(e.into()))?;
                // An explicit requirement to check color always wins.
                state.face_skip_color &= !state.face_color_only;
                if state.uid != uid {
                    return Err(LoadError::Unreadable(anyhow::anyhow!(
                        "state file uid mismatch"
                    )));
                }
                Ok(Some(state))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(LoadError::Unavailable(e.into())),
        }
    }

    /// Write-to-temp, fsync, rename, fsync dir: a crash leaves either the old or the new state.
    pub fn save(&self, state: &UserState) -> anyhow::Result<()> {
        anyhow::ensure!(
            state.version == STATE_VERSION,
            "cannot write old state format"
        );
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
        self.sync_dir()
    }

    pub fn remove(&self, uid: u32) -> anyhow::Result<()> {
        match fs::remove_file(self.path(uid)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        // Also sync on a retry after an earlier unlink whose directory sync failed.
        self.sync_dir()
    }

    fn sync_dir(&self) -> anyhow::Result<()> {
        self.sync_needed.set(true);
        fs::File::open(&self.dir)?.sync_all()?;
        self.sync_needed.set(false);
        Ok(())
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
                approval: None,
            },
            boot: None,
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
            face_skip_color: false,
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

        fs::write(store.path(1001), b"{").unwrap();
        assert!(matches!(
            store.load(1001, "alice"),
            Err(LoadError::Unreadable(_))
        ));
        let corrupt = br#"{"version":4,"uid":1001,"user":"alice","pin":{}}"#;
        fs::write(store.path(1001), corrupt).unwrap();
        assert!(matches!(
            store.load(1001, "alice"),
            Err(LoadError::Unreadable(_))
        ));
        assert_eq!(fs::read(store.path(1001)).unwrap(), corrupt);
        store.remove(1001).unwrap();
        assert!(store.load(1001, "alice").unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    // The fields written by 0.6, independent of the current serializer.
    fn legacy() -> serde_json::Value {
        serde_json::json!({
            "version":4, "uid":1001, "user":"alice", "pcrs":[7],
            "pin":{"public":"AQ==","private":"Ag==","primary_name":"Aw==","pcrs":[7],"pcr_digest":"BA=="},
            "limits":{"counter":1,"max_auth_fail":4,"interval_secs":600,"recovery_secs":3600,"resettable":false},
            "pin_length":6, "key":{"salt":"AQ==","nonce":"Ag==","ciphertext":"Aw=="},
            "face":{"nonce":"BA==","ciphertext":"BQ=="}, "face_in_color":true,
            "face_always_turn":true, "face_color_only":false
        })
    }

    // Both historical readers check version 4 before decoding the enrollment. On save 0.6
    // drops the skip preference; 0.7 writes the value it read, defaulting to !color_only.
    fn historical_round_trip(
        mut v: serde_json::Value,
        knows_skip: bool,
    ) -> Option<serde_json::Value> {
        if v["version"] != 4 {
            return None;
        }
        if knows_skip {
            let only = v["face_color_only"].as_bool().unwrap();
            v["face_skip_color"] = (!only && v["face_skip_color"].as_bool().unwrap_or(true)).into();
        } else {
            v.as_object_mut().unwrap().remove("face_skip_color");
        }
        Some(v)
    }

    #[test]
    fn both_historical_formats_upgrade_once_and_refuse_the_new_record() {
        let dir = std::env::temp_dir().join(format!("tess-store-upgrade-{}", std::process::id()));
        let store = Store::new(&dir).unwrap();
        // What was on disk, whether a historical release last rewrote it, expected choice.
        for (only, skip, writer, expected_skip) in [
            (false, None, None, false), // Unmodified 0.6
            (true, None, None, false),
            (false, Some(false), None, false), // Unmodified 0.7
            (false, Some(true), None, true),
            (true, Some(true), None, false), // Conflicting flags: require color
            (false, Some(true), Some(false), false), // 0.6 dropped the newer field
            (true, Some(false), Some(false), false),
            (false, None, Some(true), true), // 0.7 wrote its old default explicitly
            (true, None, Some(true), false),
            (false, Some(false), Some(true), false),
        ] {
            let mut old = legacy();
            old["face_color_only"] = only.into();
            if let Some(skip) = skip {
                old["face_skip_color"] = skip.into();
            }
            if let Some(knows_skip) = writer {
                old = historical_round_trip(old, knows_skip).unwrap();
            }
            fs::write(store.path(1001), old.to_string()).unwrap();
            let mut expected = old;
            expected["version"] = 5.into();
            expected["face_skip_color"] = expected_skip.into();
            let mut current = store.load(1001, "alice").unwrap().unwrap();
            assert_eq!(serde_json::to_value(&current).unwrap(), expected);
            let disk = || {
                serde_json::from_slice::<serde_json::Value>(&fs::read(store.path(1001)).unwrap())
                    .unwrap()
            };
            assert_eq!(
                disk(),
                expected,
                "PIN, key, face, and requirements survive migration"
            );
            for strengthens in [false, true] {
                if strengthens {
                    current.face_always_turn = true;
                    current.face_color_only = true;
                    current.face_skip_color = false;
                    store.save(&current).unwrap();
                }
                for old_reader in [false, true] {
                    assert!(historical_round_trip(disk(), old_reader).is_none());
                }
                assert_eq!(
                    serde_json::to_value(store.load(1001, "alice").unwrap().unwrap()).unwrap(),
                    disk()
                );
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interrupted_conversion_does_not_publish_partial_or_unrelated_state() {
        use std::io::Read as _;
        let dir =
            std::env::temp_dir().join(format!("tess-store-interrupted-{}", std::process::id()));
        let store = Store::new(&dir).unwrap();
        let old = legacy().to_string();
        let path = store.path(1001);
        fs::write(&path, &old).unwrap();
        let mut other = legacy();
        other["uid"] = 1002.into();
        other["user"] = "bob".into();
        let other = other.to_string();
        fs::write(store.path(1002), &other).unwrap();
        assert_eq!(store.users().count(), 2);
        assert!(store.load(1001, "bob").unwrap().is_none());
        assert_eq!(fs::read_to_string(&path).unwrap(), old);

        let staged = path.with_extension("json.tmp");
        fs::create_dir(&staged).unwrap(); // Writing the replacement cannot finish.
        assert!(matches!(
            store.load(1001, "alice"),
            Err(LoadError::Unavailable(_))
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), old);
        fs::remove_dir(&staged).unwrap();
        fs::write(&staged, b"{").unwrap(); // A previous writer stopped before the rename.
        let mut previous = fs::File::open(&path).unwrap();
        let recovered = store.load(1001, "alice").unwrap().unwrap();
        assert!(!recovered.face_skip_color);
        assert_eq!(recovered.version, 5);
        let mut original = String::new();
        previous.read_to_string(&mut original).unwrap();
        assert_eq!(
            original, old,
            "the published file is replaced, never truncated"
        );
        assert!(!staged.exists());
        assert_eq!(fs::read_to_string(store.path(1002)).unwrap(), other);
        fs::remove_dir_all(dir).unwrap();
    }
}
