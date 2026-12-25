//! A random key, sealed in the TPM under the PIN, protects the face. It is also kept encrypted with the login
//! password, so that a password sign-in turns on face too. The password itself is never stored.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// 64 MiB and three passes: about as slow to guess as the yescrypt hash in /etc/shadow, which whoever can
/// read this can read too.
const MEMORY_KIB: u32 = if cfg!(test) { 8 } else { 64 * 1024 };
const PASSES: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Locked {
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// Made from a login password. Can lock the user's key later, without anyone keeping the password.
pub struct PasswordKey {
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
}

impl PasswordKey {
    pub fn new(password: &str) -> anyhow::Result<Self> {
        let salt = random()?;
        let key = from_password(password, &salt)?;
        Ok(Self { salt, key })
    }

    pub fn lock(&self, uid: u32, key: &[u8]) -> anyhow::Result<Locked> {
        lock(&self.key, &self.salt, uid, key)
    }
}

/// `None` if the password is not the one it was locked with.
pub fn unlock_key(
    password: &str,
    uid: u32,
    locked: &Locked,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let salt = STANDARD.decode(&locked.salt)?;
    unlock(&*from_password(password, &salt)?, uid, locked)
}

fn random<const N: usize>() -> anyhow::Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out)?;
    Ok(out)
}

fn from_password(password: &str, salt: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32))
        .map_err(|e| anyhow::anyhow!("argon2 parameters: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))?;
    Ok(out)
}

fn lock(key: &[u8; 32], salt: &[u8], uid: u32, secret: &[u8]) -> anyhow::Result<Locked> {
    let nonce = random::<12>()?;
    let ciphertext = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &uid.to_le_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    Ok(Locked {
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
    })
}

fn unlock(key: &[u8; 32], uid: u32, locked: &Locked) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let nonce = STANDARD.decode(&locked.nonce)?;
    anyhow::ensure!(nonce.len() == 12, "corrupt nonce");
    let ciphertext = STANDARD.decode(&locked.ciphertext)?;
    Ok(ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ciphertext,
                aad: &uid.to_le_bytes(),
            },
        )
        .ok()
        .map(Zeroizing::new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_opens_only_with_its_own_password_and_user() {
        let key = [7u8; 32];
        let by_password = PasswordKey::new("correct horse")
            .and_then(|p| p.lock(1000, &key))
            .unwrap();
        let open = |password, uid| unlock_key(password, uid, &by_password).unwrap();
        assert_eq!(open("correct horse", 1000).unwrap().as_slice(), key);
        assert!(open("wrong", 1000).is_none());
        assert!(open("correct horse", 1001).is_none());
    }
}
