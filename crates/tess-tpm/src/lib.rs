//! TPM 2.0 sealing for tess.
//!
//! A secret is sealed as a keyedhash object under an ECC P-256 storage primary in the owner
//! hierarchy. Its authPolicy is `PolicyPCR(selected PCRs) AND PolicyAuthValue`, so the TPM releases
//! it only when (a) the boot state measured into the selected PCRs matches enrollment and (b) the
//! caller proves the authValue. The object is dictionary-attack protected, so wrong authValues are
//! rate-limited by the TPM itself. Every command that carries secret material runs in a session
//! salted to the storage primary with AES-128-CFB parameter encryption in both directions, and the
//! primary's Name is pinned at seal time so a substituted salt key (active bus interposer) is
//! detected before anything is released.

#![forbid(unsafe_code)]

use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tss_esapi::Context;
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::{CapabilityType, PropertyTag, SessionType, Tss2ResponseCodeKind};
use tss_esapi::handles::{KeyHandle, ObjectHandle, SessionHandle};
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::Hierarchy;
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Auth, CapabilityData, Digest, EccPoint, KeyedHashScheme, PcrSelectionList,
    PcrSelectionListBuilder, PcrSlot, Private, Public, PublicBuilder, PublicEccParametersBuilder,
    PublicKeyedHashParameters, SensitiveData, SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use zeroize::Zeroizing;

const DEFAULT_TCTI: &str = "device:/dev/tpmrm0";
const TCTI_ENV: &str = "TESS_TCTI";
const MAX_SEALED_LEN: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong authorization value")]
    WrongAuth,
    #[error("TPM is in dictionary-attack lockout")]
    Lockout,
    #[error("boot state (PCR values) differs from enrollment")]
    BootStateChanged,
    #[error("storage primary Name differs from enrollment (different TPM or bus interposer)")]
    PrimaryMismatch,
    #[error(
        "the TPM has an owner password, set by another operating system or an administrator; tess needs \
         it to be empty"
    )]
    OwnerPassword,
    #[error("invalid sealed blob: {0}")]
    Blob(String),
    #[error("TPM error during {op}: {detail}")]
    Tpm { op: &'static str, detail: String },
}

pub type Result<T> = std::result::Result<T, Error>;

fn tpm_err(op: &'static str) -> impl FnOnce(tss_esapi::Error) -> Error {
    move |e| Error::Tpm {
        op,
        detail: e.to_string(),
    }
}

fn rc_kind(e: &tss_esapi::Error) -> Option<Tss2ResponseCodeKind> {
    match e {
        tss_esapi::Error::Tss2Error(rc) => rc.kind(),
        _ => None,
    }
}

/// Everything needed to unseal later. Public material only: the private blob is encrypted by the
/// TPM to its storage primary and is useless off this TPM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedBlob {
    #[serde(with = "b64")]
    pub public: Vec<u8>,
    #[serde(with = "b64")]
    pub private: Vec<u8>,
    #[serde(with = "b64")]
    pub primary_name: Vec<u8>,
    pub pcrs: Vec<u8>,
    #[serde(with = "b64")]
    pub pcr_digest: Vec<u8>,
}

/// TPM dictionary-attack parameters and current failure count.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockoutState {
    pub counter: u32,
    pub max_auth_fail: u32,
    pub interval_secs: u32,
    pub recovery_secs: u32,
    /// Nobody set the TPM's lockout password. Whoever boots another system on this computer can then take the
    /// limits above away, or set the counter back.
    pub resettable: bool,
}

impl LockoutState {
    /// Whether guessing got easier than it was `before`.
    pub fn weaker_than(&self, before: &Self) -> bool {
        self.max_auth_fail > before.max_auth_fail || self.interval_secs < before.interval_secs
    }

    pub fn locked_out(&self) -> bool {
        self.max_auth_fail != 0 && self.counter >= self.max_auth_fail
    }
}

/// An open TPM connection with the storage primary loaded for the connection's lifetime.
pub struct Tpm {
    ctx: Context,
    primary: KeyHandle,
    /// For reading what anyone may know. Around every command, the kernel loads and saves all that a connection
    /// has in the TPM, which is slow on a real one. This connection has nothing there.
    reads: Option<Context>,
    ready: Option<Ready>,
}

/// All that comes before the PIN when unsealing, done ahead.
struct Ready {
    blob: SealedBlob,
    object: ObjectHandle,
    /// Good for one attempt.
    session: Option<AuthSession>,
}

impl Tpm {
    /// Open the TPM named by `TESS_TCTI` (default the kernel resource manager `/dev/tpmrm0`).
    pub fn open() -> Result<Self> {
        let conf = std::env::var(TCTI_ENV).unwrap_or_else(|_| DEFAULT_TCTI.to_string());
        let tcti = TctiNameConf::from_str(&conf).map_err(tpm_err("parse TCTI"))?;
        // A software TPM takes one connection at a time.
        let reads = match &tcti {
            TctiNameConf::Device(_) => {
                Some(Context::new(tcti.clone()).map_err(tpm_err("open context"))?)
            }
            _ => None,
        };
        let mut ctx = Context::new(tcti).map_err(tpm_err("open context"))?;
        let primary = create_primary(&mut ctx)?;
        Ok(Self {
            ctx,
            primary,
            reads,
            ready: None,
        })
    }

    fn reads(&mut self) -> &mut Context {
        self.reads.as_mut().unwrap_or(&mut self.ctx)
    }

    pub fn primary_name(&mut self) -> Result<Vec<u8>> {
        self.ctx
            .tr_get_name(self.primary.into())
            .map(|n| n.value().to_vec())
            .map_err(tpm_err("read primary Name"))
    }

    /// 32 bytes of OS randomness XORed with TPM randomness: unpredictable unless both are broken.
    pub fn random_key(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = Zeroizing::new(vec![0u8; 32]);
        getrandom::fill(&mut key).map_err(|e| Error::Tpm {
            op: "getrandom",
            detail: e.to_string(),
        })?;
        let mut filled = 0;
        while filled < key.len() {
            let chunk = self
                .ctx
                .get_random(key.len() - filled)
                .map_err(tpm_err("GetRandom"))?;
            let bytes = Zeroizing::new(chunk.value().to_vec());
            if bytes.is_empty() {
                return Err(Error::Tpm {
                    op: "GetRandom",
                    detail: "TPM returned no bytes".into(),
                });
            }
            for (k, t) in key[filled..].iter_mut().zip(bytes.iter()) {
                *k ^= t;
            }
            filled += bytes.len().min(key.len() - filled);
        }
        Ok(key)
    }

    /// SHA-256 over the SHA-256-bank values of `pcrs` in ascending order: the same digest the TPM
    /// computes for `PolicyPCR`.
    pub fn pcr_digest(&mut self, pcrs: &[u8]) -> Result<Vec<u8>> {
        let mut sorted = pcrs.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut hasher = Sha256::new();
        // PCR_Read returns at most 8 PCRs per call, so read in chunks to stay correct for any set.
        for chunk in sorted.chunks(8) {
            let selection = pcr_selection(chunk)?;
            let (_, _, digests) = self
                .reads()
                .execute_without_session(|ctx| ctx.pcr_read(selection))
                .map_err(tpm_err("PCR_Read"))?;
            if digests.value().len() != chunk.len() {
                return Err(Error::Tpm {
                    op: "PCR_Read",
                    detail: format!(
                        "asked for {} PCRs, got {}",
                        chunk.len(),
                        digests.value().len()
                    ),
                });
            }
            for d in digests.value() {
                hasher.update(d.value());
            }
        }
        Ok(hasher.finalize().to_vec())
    }

    /// Seal `secret` so it can be released only with `auth` while `pcrs` hold their current values.
    pub fn seal(&mut self, secret: &[u8], auth: &[u8], pcrs: &[u8]) -> Result<SealedBlob> {
        if secret.is_empty() || secret.len() > MAX_SEALED_LEN {
            return Err(Error::Blob(format!(
                "secret length {} out of range",
                secret.len()
            )));
        }
        let mut pcrs = pcrs.to_vec();
        pcrs.sort_unstable();
        pcrs.dedup();
        let pcr_digest = self.pcr_digest(&pcrs)?;
        let policy = self.trial_policy(&pcrs, &pcr_digest)?;
        let template = sealed_template(policy)?;
        let auth = Auth::try_from(auth.to_vec()).map_err(tpm_err("authValue"))?;
        let sensitive = SensitiveData::try_from(secret.to_vec()).map_err(tpm_err("sensitive"))?;
        let primary_name = self.primary_name()?;

        self.forget();
        let session = self.salted_session(SessionType::Hmac, true)?;
        let created = self.ctx.execute_with_session(Some(session), |ctx| {
            ctx.create(
                self.primary,
                template,
                Some(auth),
                Some(sensitive),
                None,
                None,
            )
        });
        self.flush(SessionHandle::from(session).into());
        let created = created.map_err(tpm_err("Create"))?;

        Ok(SealedBlob {
            public: created
                .out_public
                .marshall()
                .map_err(tpm_err("marshal public"))?,
            private: created.out_private.value().to_vec(),
            primary_name,
            pcrs,
            pcr_digest,
        })
    }

    /// Do everything that [`Tpm::unseal`] needs before the PIN, so that it is fast once someone typed it. Says whether
    /// that opened a session.
    pub fn prepare(&mut self, blob: &SealedBlob) -> Result<bool> {
        if blob.primary_name.is_empty() || self.primary_name()? != blob.primary_name {
            return Err(Error::PrimaryMismatch);
        }
        if self.ready.as_ref().is_none_or(|r| r.blob != *blob) {
            self.forget();
            let object = self.load(blob)?;
            self.ready = Some(Ready {
                blob: blob.clone(),
                object,
                session: None,
            });
        }
        if self.ready.as_ref().is_some_and(|r| r.session.is_some()) {
            return Ok(false);
        }
        let session = self.approved_session(blob)?;
        if let Some(ready) = &mut self.ready {
            ready.session = Some(session);
        }
        Ok(true)
    }

    /// End a session that nobody used. While one is open, a TPM can only save so many others for other programs.
    pub fn relax(&mut self) {
        if let Some(session) = self.ready.as_mut().and_then(|r| r.session.take()) {
            self.flush(SessionHandle::from(session).into());
        }
    }

    /// Take what [`Tpm::prepare`] left in the TPM out again.
    pub fn forget(&mut self) {
        if let Some(ready) = self.ready.take() {
            self.flush(ready.object);
            if let Some(session) = ready.session {
                self.flush(SessionHandle::from(session).into());
            }
        }
    }

    /// Release a sealed secret. Checks the pinned primary Name and the PCR digest before any
    /// authorization is attempted, so neither a substituted primary nor a changed boot state costs
    /// a dictionary-attack attempt.
    pub fn unseal(&mut self, blob: &SealedBlob, auth: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if blob.primary_name.is_empty() || self.primary_name()? != blob.primary_name {
            return Err(Error::PrimaryMismatch);
        }
        if self.pcr_digest(&blob.pcrs)? != blob.pcr_digest {
            return Err(Error::BootStateChanged);
        }
        let auth = Auth::try_from(auth.to_vec()).map_err(tpm_err("authValue"))?;
        // Any PCR that changed since the session was approved, also one that does not matter here, makes the TPM
        // refuse it before it looks at the PIN.
        match self.unseal_once(blob, auth.clone())? {
            Some(secret) => Ok(secret),
            None => self.unseal_once(blob, auth)?.ok_or(Error::BootStateChanged),
        }
    }

    /// The sealed object, loaded. ESAPI checks its Name against the public part, and nothing in it is secret.
    fn load(&mut self, blob: &SealedBlob) -> Result<ObjectHandle> {
        let public = Public::unmarshall(&blob.public).map_err(|e| Error::Blob(e.to_string()))?;
        let private =
            Private::try_from(blob.private.clone()).map_err(|e| Error::Blob(e.to_string()))?;

        self.ctx
            .execute_with_nullauth_session(|ctx| ctx.load(self.primary, private, public))
            .map(ObjectHandle::from)
            .map_err(|e| match rc_kind(&e) {
                Some(Tss2ResponseCodeKind::Lockout) => Error::Lockout,
                _ => tpm_err("Load")(e),
            })
    }

    /// A session for which the boot state was checked, and which still needs the PIN.
    fn approved_session(&mut self, blob: &SealedBlob) -> Result<AuthSession> {
        let selection = pcr_selection(&blob.pcrs)?;
        let expected = Digest::try_from(blob.pcr_digest.clone()).map_err(tpm_err("digest"))?;
        let session = self.policy_session()?;
        let approved = (|| {
            let policy = PolicySession::try_from(session)?;
            self.ctx.policy_pcr(policy, expected, selection)?;
            self.ctx.policy_auth_value(policy)
        })();
        match approved {
            Ok(()) => Ok(session),
            Err(e) => {
                self.flush(SessionHandle::from(session).into());
                Err(match rc_kind(&e) {
                    // The PCRs no longer have the expected digest.
                    Some(Tss2ResponseCodeKind::Value) => Error::BootStateChanged,
                    _ => tpm_err("approve session")(e),
                })
            }
        }
    }

    /// `None` if the TPM did not look at the PIN, because some PCR changed since [`Tpm::prepare`].
    fn unseal_once(&mut self, blob: &SealedBlob, auth: Auth) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.prepare(blob)?;
        let Some((object, session)) = self
            .ready
            .as_mut()
            .and_then(|r| Some((r.object, r.session.take()?)))
        else {
            return Ok(None);
        };
        self.ctx
            .tr_set_auth(object, auth)
            .map_err(tpm_err("set authValue"))?;
        let result = self
            .ctx
            .execute_with_session(Some(session), |ctx| ctx.unseal(object));
        // The object stays loaded, and must not remember the PIN.
        self.ctx
            .tr_set_auth(object, Auth::default())
            .map_err(tpm_err("clear authValue"))?;
        let mut session: ObjectHandle = SessionHandle::from(session).into();
        if result.is_ok() {
            // The TPM ended the session, but the library still has it, with what the PIN became. It complains that
            // this should have been a flush, and forgets it all the same.
            let _ = self.ctx.tr_close(&mut session);
        } else {
            self.flush(session);
        }

        match result {
            Ok(data) => Ok(Some(Zeroizing::new(data.value().to_vec()))),
            Err(e) => Err(match rc_kind(&e) {
                Some(Tss2ResponseCodeKind::PcrChanged) => return Ok(None),
                Some(Tss2ResponseCodeKind::AuthFail) | Some(Tss2ResponseCodeKind::BadAuth) => {
                    Error::WrongAuth
                }
                Some(Tss2ResponseCodeKind::Lockout) => Error::Lockout,
                // PolicyPCR with a stale expected digest fails with TPM_RC_VALUE; a policy digest
                // mismatch at Unseal is TPM_RC_POLICY_FAIL. Neither touches the DA counter.
                Some(Tss2ResponseCodeKind::Value) | Some(Tss2ResponseCodeKind::PolicyFail) => {
                    Error::BootStateChanged
                }
                _ => tpm_err("Unseal")(e),
            }),
        }
    }

    pub fn lockout_state(&mut self) -> Result<LockoutState> {
        // All of them in one command, from the first to the last.
        let first = u32::from(PropertyTag::Permanent);
        let count = u32::from(PropertyTag::LockoutRecovery) - first + 1;
        let (data, _) = self
            .reads()
            .get_capability(CapabilityType::TpmProperties, first, count)
            .map_err(tpm_err("GetCapability"))?;
        let CapabilityData::TpmProperties(props) = data else {
            return Err(Error::Tpm {
                op: "GetCapability",
                detail: "unexpected capability type".into(),
            });
        };
        let property = |tag: PropertyTag| {
            props
                .iter()
                .find(|p| p.property() == tag)
                .map(|p| p.value())
                .ok_or(Error::Tpm {
                    op: "GetCapability",
                    detail: format!("property {tag:?} missing"),
                })
        };
        Ok(LockoutState {
            counter: property(PropertyTag::LockoutCounter)?,
            max_auth_fail: property(PropertyTag::MaxAuthFail)?,
            interval_secs: property(PropertyTag::LockoutInterval)?,
            recovery_secs: property(PropertyTag::LockoutRecovery)?,
            // TPMA_PERMANENT, lockoutAuthSet
            resettable: property(PropertyTag::Permanent)? & 0b100 == 0,
        })
    }

    fn trial_policy(&mut self, pcrs: &[u8], pcr_digest: &[u8]) -> Result<Digest> {
        let trial = self
            .ctx
            .execute_without_session(|ctx| {
                ctx.start_auth_session(
                    None,
                    None,
                    None,
                    SessionType::Trial,
                    SymmetricDefinition::AES_128_CFB,
                    HashingAlgorithm::Sha256,
                )
            })
            .map_err(tpm_err("start trial session"))?
            .ok_or(Error::Tpm {
                op: "start trial session",
                detail: "no handle".into(),
            })?;
        let selection = pcr_selection(pcrs)?;
        let expected = Digest::try_from(pcr_digest.to_vec()).map_err(tpm_err("digest"))?;
        let digest = (|| {
            let policy = PolicySession::try_from(trial)?;
            self.ctx.policy_pcr(policy, expected, selection)?;
            self.ctx.policy_auth_value(policy)?;
            self.ctx.policy_get_digest(policy)
        })();
        self.flush(SessionHandle::from(trial).into());
        digest.map_err(tpm_err("compute policy"))
    }

    /// Ends with the command that it authorizes.
    fn policy_session(&mut self) -> Result<AuthSession> {
        self.salted_session(SessionType::Policy, false)
    }

    /// `nonce_caller` stays `None`: tss-esapi < 7.1.0 had a use-after-free (GHSA-w3vw-ccc5-qr8v)
    /// reachable only through an explicit caller nonce.
    fn salted_session(&mut self, kind: SessionType, stays: bool) -> Result<AuthSession> {
        let session = self
            .ctx
            .start_auth_session(
                Some(self.primary),
                None,
                None,
                kind,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )
            .map_err(tpm_err("start salted session"))?
            .ok_or(Error::Tpm {
                op: "start salted session",
                detail: "no handle".into(),
            })?;
        let (attrs, mask) = SessionAttributesBuilder::new()
            .with_decrypt(true)
            .with_encrypt(true)
            .with_continue_session(stays)
            .build();
        self.ctx
            .tr_sess_set_attributes(session, attrs, mask)
            .map_err(tpm_err("set session attributes"))?;
        Ok(session)
    }

    /// Best-effort: a failed flush of a transient handle is not actionable and the resource manager
    /// reclaims it when the connection closes.
    fn flush(&mut self, handle: ObjectHandle) {
        let _ = self.ctx.flush_context(handle);
    }
}

fn pcr_selection(pcrs: &[u8]) -> Result<PcrSelectionList> {
    let slots = pcrs
        .iter()
        .map(|&i| {
            if i > 23 {
                return Err(Error::Blob(format!("PCR index {i} out of range")));
            }
            PcrSlot::try_from(1u32 << i).map_err(tpm_err("PCR slot"))
        })
        .collect::<Result<Vec<_>>>()?;
    PcrSelectionListBuilder::new()
        .with_selection(HashingAlgorithm::Sha256, &slots)
        .build()
        .map_err(tpm_err("PCR selection"))
}

fn create_primary(ctx: &mut Context) -> Result<KeyHandle> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build()
        .map_err(tpm_err("primary attributes"))?;
    let params = PublicEccParametersBuilder::new_restricted_decryption_key(
        SymmetricDefinitionObject::AES_128_CFB,
        EccCurve::NistP256,
    )
    .build()
    .map_err(tpm_err("primary parameters"))?;
    let public = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(params)
        .with_ecc_unique_identifier(EccPoint::default())
        .build()
        .map_err(tpm_err("primary template"))?;
    ctx.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, public, None, None, None, None)
    })
    .map(|r| r.key_handle)
    .map_err(|e| match rc_kind(&e) {
        Some(Tss2ResponseCodeKind::BadAuth | Tss2ResponseCodeKind::AuthFail) => {
            Error::OwnerPassword
        }
        _ => tpm_err("CreatePrimary")(e),
    })
}

/// No `noDA`: wrong authValues count toward the TPM's dictionary-attack lockout.
fn sealed_template(policy: Digest) -> Result<Public> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_user_with_auth(false)
        .build()
        .map_err(tpm_err("sealed attributes"))?;
    PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::KeyedHash)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_auth_policy(policy)
        .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
        .with_keyed_hash_unique_identifier(Digest::default())
        .build()
        .map_err(tpm_err("sealed template"))
}

mod b64 {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        STANDARD.decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_template_requires_policy_and_is_da_protected() {
        let public = sealed_template(Digest::try_from(vec![1u8; 32]).unwrap()).unwrap();
        let Public::KeyedHash {
            object_attributes, ..
        } = public
        else {
            panic!("expected keyedhash");
        };
        assert!(
            !object_attributes.user_with_auth(),
            "a plain authValue HMAC must not bypass the PCR policy"
        );
        assert!(!object_attributes.no_da(), "must count toward DA lockout");
        assert!(object_attributes.fixed_tpm());
    }

    #[test]
    fn pcr_selection_rejects_out_of_range() {
        assert!(pcr_selection(&[24]).is_err());
        assert!(pcr_selection(&[7]).is_ok());
    }
}
