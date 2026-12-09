//! Offline recovery: the keyring secret encrypted under a key derived from a 160-bit random
//! recovery code the user writes down. The code's entropy (not a KDF work factor) is what makes the
//! on-disk ciphertext infeasible to brute force, so HKDF is sufficient.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

const CODE_BYTES: usize = 20;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const INFO: &[u8] = b"tess-v2 recovery";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryBlob {
    salt: String,
    nonce: String,
    ciphertext: String,
}

pub fn new_code() -> anyhow::Result<(Zeroizing<String>, Zeroizing<Vec<u8>>)> {
    let mut raw = Zeroizing::new(vec![0u8; CODE_BYTES]);
    getrandom::fill(&mut raw)?;
    Ok((format_code(&raw), raw))
}

pub fn seal(code: &[u8], secret: &[u8], uid: u32) -> anyhow::Result<RecoveryBlob> {
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt)?;
    getrandom::fill(&mut nonce)?;
    let cipher = cipher(code, &salt)?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &uid.to_le_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("recovery encryption failed"))?;
    Ok(RecoveryBlob {
        salt: STANDARD.encode(salt),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
    })
}

/// `None` on a wrong code (authentication tag mismatch).
pub fn open(
    blob: &RecoveryBlob,
    typed_code: &str,
    uid: u32,
) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
    let Some(code) = parse_code(typed_code) else {
        return Ok(None);
    };
    let salt = STANDARD.decode(&blob.salt)?;
    let nonce = STANDARD.decode(&blob.nonce)?;
    let ciphertext = STANDARD.decode(&blob.ciphertext)?;
    anyhow::ensure!(nonce.len() == 12, "corrupt recovery nonce");
    let cipher = cipher(&code, &salt)?;
    Ok(cipher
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

fn cipher(code: &[u8], salt: &[u8]) -> anyhow::Result<ChaCha20Poly1305> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), code)
        .expand(INFO, key.as_mut())
        .map_err(|_| anyhow::anyhow!("hkdf expand failed"))?;
    Ok(ChaCha20Poly1305::new(Key::from_slice(key.as_ref())))
}

/// Crockford base32 in groups of four: 160 bits -> 32 symbols.
fn format_code(raw: &[u8]) -> Zeroizing<String> {
    let mut bits = 0u32;
    let mut nbits = 0;
    let mut symbols = Zeroizing::new(Vec::with_capacity(32));
    for &b in raw {
        bits = (bits << 8) | u32::from(b);
        nbits += 8;
        while nbits >= 5 {
            nbits -= 5;
            symbols.push(ALPHABET[((bits >> nbits) & 31) as usize]);
        }
    }
    let mut out = Zeroizing::new(String::with_capacity(40));
    for (i, s) in symbols.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(char::from(*s));
    }
    out
}

/// Tolerates lower case, dashes, spaces, and the usual Crockford confusables (O/0, I/L/1).
fn parse_code(typed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut bits = 0u32;
    let mut nbits = 0;
    let mut out = Zeroizing::new(Vec::with_capacity(CODE_BYTES));
    let mut count = 0;
    for c in typed.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let v = ALPHABET.iter().position(|&a| char::from(a) == c)? as u32;
        bits = (bits << 5) | v;
        nbits += 5;
        count += 1;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    (count == 32 && out.len() == CODE_BYTES).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_round_trips_and_tolerates_formatting() {
        let (code, raw) = new_code().unwrap();
        assert_eq!(code.len(), 39);
        assert_eq!(parse_code(&code).unwrap().as_slice(), raw.as_slice());
        let sloppy = code.to_lowercase().replace('-', " ");
        assert_eq!(parse_code(&sloppy).unwrap().as_slice(), raw.as_slice());
    }

    #[test]
    fn recovery_blob_opens_only_with_right_code_and_uid() {
        let (code, raw) = new_code().unwrap();
        let blob = seal(&raw, b"keyring-secret", 1000).unwrap();
        assert_eq!(
            open(&blob, &code, 1000).unwrap().unwrap().as_slice(),
            b"keyring-secret"
        );
        assert!(open(&blob, &code, 1001).unwrap().is_none());
        let (other, _) = new_code().unwrap();
        assert!(open(&blob, &other, 1000).unwrap().is_none());
        assert!(open(&blob, "short", 1000).unwrap().is_none());
    }
}
