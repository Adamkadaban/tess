//! Encryption of what is stored for a user. A random key, sealed in the TPM under the PIN, encrypts the
//! login password. The same key is also kept encrypted with the login password itself, so that a password
//! change or a new PIN needs no old PIN.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

/// 64 MiB and three passes: about as slow to guess as the yescrypt hash in /etc/shadow, which whoever can
/// read this can read too.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Locked {
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// The login password, encrypted with the key that the TPM releases for the PIN.
pub fn lock_password(key: &[u8], uid: u32, password: &str) -> anyhow::Result<Locked> {
    let salt = random::<16>()?;
    lock(&from_key(key, &salt), &salt, uid, password.as_bytes())
}

pub fn unlock_password(key: &[u8], uid: u32, locked: &Locked) -> anyhow::Result<Zeroizing<String>> {
    let salt = STANDARD.decode(&locked.salt)?;
    let plain = unlock(&from_key(key, &salt), uid, locked)?
        .ok_or_else(|| anyhow::anyhow!("the stored password does not match the PIN's key"))?;
    Ok(Zeroizing::new(std::str::from_utf8(&plain)?.to_string()))
}

/// That key, encrypted with the login password.
pub fn lock_key(password: &str, uid: u32, key: &[u8]) -> anyhow::Result<Locked> {
    let salt = random::<16>()?;
    lock(&*from_password(password, &salt)?, &salt, uid, key)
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

fn from_key(key: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), key)
        .expand(b"tess login password", out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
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
    fn each_half_opens_only_with_its_own_key_and_user() {
        let key = [7u8; 32];
        let by_password = lock_key("correct horse", 1000, &key).unwrap();
        let open = |password, uid| unlock_key(password, uid, &by_password).unwrap();
        assert_eq!(open("correct horse", 1000).unwrap().as_slice(), key);
        assert!(open("wrong", 1000).is_none());
        assert!(open("correct horse", 1001).is_none());

        let password = lock_password(&key, 1000, "correct horse").unwrap();
        assert_eq!(
            unlock_password(&key, 1000, &password).unwrap().as_str(),
            "correct horse"
        );
        assert!(unlock_password(&[8u8; 32], 1000, &password).is_err());
        assert!(unlock_password(&key, 1001, &password).is_err());
    }
}
