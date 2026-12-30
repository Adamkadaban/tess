//! What the firmware and shim measured about Secure Boot, and whether a change of it is harmless.
//!
//! The kernel keeps the log of what was measured. It is only believed if replaying it gives the value that the TPM
//! has. Whoever can write to PCR 7 can only add to it, so the log cannot hide anything from the TPM.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub const LOG: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
/// The PCR that this is about.
const PCR: u32 = 7;
/// Real logs are below 100 kB, most of it the blocklist.
pub const MAX_LOG: usize = 4 << 20;
const MAX_EVENTS: usize = 256;

const SHA256: u16 = 0xb;
const NO_ACTION: u32 = 3;
const SEPARATOR: u32 = 4;
/// A variable that configures Secure Boot, whole.
const CONFIGURES: u32 = 0x8000_0001;
/// The entry of a variable that something was let through with.
const AUTHORITY: u32 = 0x8000_00e0;

const GLOBAL: Guid = guid(0x8be4_df61, 0x93ca, 0x11d2, 0xaa0d_00e0_9803_2b8c);
const DATABASE: Guid = guid(0xd719_b2cb, 0x3d3a, 0x4596, 0xa3bc_dad0_0e67_656f);
const SHIM: Guid = guid(0x605d_ab50, 0xe046, 0x4300, 0xabb6_3dd8_10dd_8b23);
const X509: Guid = guid(0xa5c0_59a1, 0x94e4, 0x4aa7, 0x87b5_ab15_5c2b_f072);

type Guid = [u8; 16];
pub type Hash = [u8; 32];

/// As the firmware writes it: the first three numbers are little endian.
const fn guid(a: u32, b: u16, c: u16, d: u64) -> Guid {
    let (a, b, c, d) = (
        a.to_le_bytes(),
        b.to_le_bytes(),
        c.to_le_bytes(),
        d.to_be_bytes(),
    );
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d[0], d[1], d[2], d[3], d[4], d[5], d[6],
        d[7],
    ]
}

/// Microsoft's certificates of 2011 ran out in 2026. Each of these takes the place of an older one, for the same
/// purpose and from the same owner. SHA-256 of the certificates that Microsoft publishes.
const SUCCESSORS: [(Hash, Hash); 4] = [
    // KEK CA 2011, KEK 2K CA 2023
    (
        hash("a1117f516a32cefcba3f2d1ace10a87972fd6bbe8fe0d0b996e09e65d802a503"),
        hash("3cd3f0309edae228767a976dd40d9f4affc4fbd5218f2e8cc3c9dd97e8ac6f9d"),
    ),
    // Windows Production PCA 2011, Windows UEFI CA 2023
    (
        hash("e8e95f0733a55e8bad7be0a1413ee23c51fcea64b3c8fa6a786935fddcc71961"),
        hash("076f1fea90ac29155ebf77c17682f75f1fdd1be196da302dc8461e350a9ae330"),
    ),
    // UEFI CA 2011, UEFI CA 2023
    (
        hash("48e99b991f57fc52f76149599bff0a58c47154229b9f8d603ac40d3500248507"),
        hash("f6124e34125bee3fe6d79a574eaa7b91c0e7bd9d929c1a321178efd611dad901"),
    ),
    // UEFI CA 2011, Option ROM UEFI CA 2023
    (
        hash("48e99b991f57fc52f76149599bff0a58c47154229b9f8d603ac40d3500248507"),
        hash("e5be3e64c6e66a281457ecdece0d6d0787577aad2a3a0144262c10c14ba8d8f1"),
    ),
];

const fn hash(hex: &str) -> Hash {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a hex digit"),
        }
    }
    let (hex, mut out, mut i) = (hex.as_bytes(), [0; 32], 0);
    assert!(hex.len() == 64);
    while i < 32 {
        out[i] = digit(hex[2 * i]) << 4 | digit(hex[2 * i + 1]);
        i += 1;
    }
    out
}

/// One measurement into PCR 7.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    kind: u32,
    #[serde(with = "b64")]
    digest: Vec<u8>,
    #[serde(with = "b64")]
    data: Vec<u8>,
}

/// What was measured when a PIN was last approved. Whoever can write to the disk could make up another past, so this
/// counts only with a MAC that takes the user's key.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub events: Vec<Event>,
    #[serde(with = "b64")]
    pub mac: Vec<u8>,
}

/// For a MAC: no two lists of measurements give the same bytes.
pub fn bytes(events: &[Event]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in events {
        out.extend(e.kind.to_le_bytes());
        for part in [&e.digest, &e.data] {
            out.extend((part.len() as u64).to_le_bytes());
            out.extend(part);
        }
    }
    out
}

/// Why a PIN does not come back by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Reason {
    /// Secure Boot is off.
    Off,
    /// Someone else decides about the keys now.
    Owner,
    /// A certificate is trusted that was not, and that does not replace one which was.
    Certificate,
    /// Something that was blocked no longer is.
    Unblocked,
    /// shim started a kernel or boot loader with another key.
    Kernel,
    /// Anything that is not understood.
    Unknown,
}

/// What Secure Boot trusts. Generic, so that it can be checked for all small cases.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Setup<T> {
    on: bool,
    owner: T,
    /// Who may change the two lists below.
    updaters: Vec<T>,
    allowed: Vec<T>,
    blocked: Vec<T>,
    /// What was needed of `allowed` to start this computer.
    used: Vec<T>,
    /// The blocklist that shim has of its own: which generation of each program may start at the earliest.
    shim_blocks: Vec<(T, u64)>,
    /// Everything else, in order.
    rest: Vec<T>,
}

/// Whether nobody can start more on this computer than before, except with a certificate that takes the place of one
/// which could already.
pub fn harmless<T: PartialEq>(
    before: &Setup<T>,
    now: &Setup<T>,
    successors: &[(T, T)],
) -> Result<(), Reason> {
    let known = |old: &[T], new: &T| {
        old.contains(new) || successors.iter().any(|(o, n)| n == new && old.contains(o))
    };
    if !now.on {
        return Err(Reason::Off);
    }
    if !before.on || before.rest != now.rest {
        return Err(Reason::Unknown);
    }
    if before.owner != now.owner {
        return Err(Reason::Owner);
    }
    if !now.updaters.iter().all(|c| known(&before.updaters, c))
        || !now.allowed.iter().all(|c| known(&before.allowed, c))
        || !now.used.iter().all(|c| known(&before.used, c))
    {
        return Err(Reason::Certificate);
    }
    let still = |(program, from): &(T, u64)| {
        now.shim_blocks
            .iter()
            .any(|(p, f)| p == program && f >= from)
    };
    if !before.blocked.iter().all(|b| now.blocked.contains(b))
        || !before.shim_blocks.iter().all(still)
    {
        return Err(Reason::Unblocked);
    }
    Ok(())
}

/// [`harmless`] for two logs. Whoever calls this has compared both with what the TPM says.
pub fn compare(before: &[Event], now: &[Event]) -> Result<(), Reason> {
    let is = setup(now).ok_or(Reason::Unknown)?;
    if !is.on {
        return Err(Reason::Off);
    }
    let was = setup(before).ok_or(Reason::Unknown)?;
    harmless(&was, &is, &SUCCESSORS).map_err(|reason| {
        // Only says why. It is refused either way.
        let another = was.on && started_with(before) != started_with(now);
        match reason {
            Reason::Unknown if another => Reason::Kernel,
            reason => reason,
        }
    })
}

/// The keys that shim started the kernel and boot loader with.
fn started_with(events: &[Event]) -> Vec<&[u8]> {
    let by_shim = |e: &&Event| {
        e.kind == AUTHORITY
            && Sha256::digest(&e.data).as_slice() == e.digest
            && variable(&e.data)
                .is_some_and(|(owner, name, _)| owner == SHIM && name != b"SbatLevel")
    };
    events.iter().filter(by_shim).map(|e| &*e.digest).collect()
}

/// What `PolicyPCR` compares, for PCR 7 alone, if these are all that was measured into it.
pub fn pcr_digest(events: &[Event]) -> Hash {
    let value = events.iter().fold([0; 32], |value: Hash, e| {
        Sha256::new()
            .chain_update(value)
            .chain_update(&e.digest)
            .finalize()
            .into()
    });
    Sha256::digest(value).into()
}

/// Reads a little further each time. `None` at the end.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    /// A length that something of that size follows.
    fn sized(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n.try_into().ok()?)
    }
}

/// What was measured into PCR 7, from a log in the format of the TCG PC Client Platform Firmware Profile.
pub fn read(log: &[u8]) -> Option<Vec<Event>> {
    let mut log = Bytes(log);
    // The first event has the format of TPM 1.2, and says which hashes the others have.
    let (_, first) = (log.u32()?, log.u32()?);
    log.take(20)?;
    let mut header = Bytes(log.sized()?);
    if first != NO_ACTION || header.take(16)? != b"Spec ID Event03\0" {
        return None;
    }
    header.take(8)?;
    let count = header.u32()?;
    if count > 16 {
        return None;
    }
    let sizes: Vec<(u16, usize)> = (0..count)
        .map(|_| Some((header.u16()?, header.u16()?.into())))
        .collect::<Option<_>>()?;

    let mut events = Vec::new();
    while !log.0.is_empty() {
        let (pcr, kind, hashes) = (log.u32()?, log.u32()?, log.u32()?);
        if hashes as usize > sizes.len() {
            return None;
        }
        let mut digest = None;
        for _ in 0..hashes {
            let algorithm = log.u16()?;
            let (_, size) = sizes.iter().find(|(a, _)| *a == algorithm)?;
            let value = log.take(*size)?;
            if algorithm == SHA256 {
                digest = Some(value);
            }
        }
        let data = log.sized()?;
        if pcr == PCR && kind != NO_ACTION {
            if events.len() == MAX_EVENTS {
                return None;
            }
            events.push(Event {
                kind,
                digest: digest.filter(|d| d.len() == 32)?.to_vec(),
                data: data.to_vec(),
            });
        }
    }
    Some(events)
}

/// The variable in `UEFI_VARIABLE_DATA`.
fn variable(data: &[u8]) -> Option<(Guid, Vec<u8>, &[u8])> {
    let mut data = Bytes(data);
    let owner = data.array()?;
    let (name, value) = (
        u64::from_le_bytes(data.array()?),
        u64::from_le_bytes(data.array()?),
    );
    let name = data.take(usize::try_from(name).ok()?.checked_mul(2)?)?;
    let value = data.take(value.try_into().ok()?)?;
    // All names here are ASCII.
    let name = name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| (c[1] == 0).then_some(c[0]))
        .collect::<Option<_>>()?;
    data.0.is_empty().then_some((owner, name, value))
}

/// The entries of an `EFI_SIGNATURE_LIST` array. A certificate is known by its own hash. For anything else its type
/// counts too, so that it is never taken for a certificate.
fn entries(value: &[u8]) -> Option<Vec<Hash>> {
    let mut lists = Bytes(value);
    let mut out = Vec::new();
    while !lists.0.is_empty() {
        let kind: Guid = lists.array()?;
        let (total, header, size) = (lists.u32()?, lists.u32()?, lists.u32()?);
        let body = lists.take(usize::try_from(total).ok()?.checked_sub(28)?)?;
        let (_, body) = body.split_at_checked(header.try_into().ok()?)?;
        let size = usize::try_from(size).ok()?;
        // Who added it does not change what it does.
        if size <= 16 || !body.len().is_multiple_of(size) {
            return None;
        }
        for entry in body.chunks_exact(size) {
            out.push(entry_hash(&kind, &entry[16..]));
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

fn entry_hash(kind: &Guid, data: &[u8]) -> Hash {
    let mut hasher = Sha256::new();
    if *kind != X509 {
        hasher.update(kind);
    }
    hasher.update(data);
    hasher.finalize().into()
}

/// shim's own blocklist: `sbat,1,2025021800`, and then a line like `grub,5` for each program. The date counts as one more.
/// Only what shim cannot read in another way: it stops at a zero byte, and takes a generation of more than 16 bits for 0.
fn generations(value: &[u8]) -> Option<Vec<(Hash, u64)>> {
    let number = |digits: &str| {
        let plain = digits.bytes().all(|b| b.is_ascii_digit()) && !digits.starts_with('0');
        plain.then(|| digits.parse::<u64>().ok()).flatten()
    };
    let named = |program: &str| {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
        !program.is_empty() && program.bytes().all(plain)
    };
    let text = std::str::from_utf8(value).ok()?;
    let mut lines = text.strip_suffix('\n').unwrap_or(text).split('\n');
    let date = lines.next()?.strip_prefix("sbat,1,")?;
    if date.len() != 10 {
        return None;
    }
    let mut out = vec![(Sha256::digest("sbat,1,").into(), number(date)?)];
    for line in lines {
        let (program, from) = line.split_once(',')?;
        let from = number(from).filter(|from| *from <= u16::MAX.into())?;
        if !named(program) {
            return None;
        }
        let program = Sha256::digest(program).into();
        // Whichever of two shim would go by is not for us to guess.
        if out.iter().any(|(p, _)| *p == program) {
            return None;
        }
        out.push((program, from));
    }
    Some(out)
}

/// `None` if anything that matters is missing, twice, or not what was measured.
fn setup(events: &[Event]) -> Option<Setup<Hash>> {
    let (mut on, mut owner, mut updaters, mut allowed, mut blocked) =
        (None, None, None, None, None);
    let (mut started, mut shim_blocks) = (false, None);
    let mut out = Setup::default();
    fn once<T>(slot: &mut Option<T>, value: Option<T>) -> Option<()> {
        slot.replace(value?).is_none().then_some(())
    }
    for e in events {
        // Otherwise what it says is not what the TPM knows about.
        let true_data = Sha256::digest(&e.data).as_slice() == e.digest;
        let parts = variable(&e.data).filter(|_| true_data);
        match (e.kind, &parts) {
            (CONFIGURES, Some((GLOBAL, name, value))) if !started && name == b"SecureBoot" => {
                once(&mut on, Some(*value == [1]))?;
            }
            (CONFIGURES, Some((GLOBAL, name, value))) if !started && name == b"PK" => {
                once(&mut owner, Some(Sha256::digest(value).into()))?;
            }
            (CONFIGURES, Some((GLOBAL, name, value))) if !started && name == b"KEK" => {
                once(&mut updaters, entries(value))?;
            }
            (CONFIGURES, Some((DATABASE, name, value))) if !started && name == b"db" => {
                once(&mut allowed, entries(value))?;
            }
            (CONFIGURES, Some((DATABASE, name, value))) if !started && name == b"dbx" => {
                once(&mut blocked, entries(value))?;
            }
            (SEPARATOR, _) if !started && true_data && e.data == [0; 4] => started = true,
            (AUTHORITY, Some((DATABASE, name, value))) if started && name == b"db" => {
                // One entry without its list, so a certificate if it is one of those.
                out.used.push(entry_hash(&X509, value.get(16..)?));
            }
            (AUTHORITY, Some((SHIM, name, value))) if started && name == b"SbatLevel" => {
                once(&mut shim_blocks, generations(value))?;
            }
            // Also the certificate that shim has for the rest of the system.
            _ => out.rest.push(
                Sha256::new()
                    .chain_update(e.kind.to_le_bytes())
                    .chain_update(&e.digest)
                    .finalize()
                    .into(),
            ),
        }
    }
    out.used.sort_unstable();
    out.used.dedup();
    let allowed = allowed?;
    (started && out.used.iter().all(|c| allowed.contains(c))).then_some(Setup {
        on: on?,
        owner: owner?,
        updaters: updaters?,
        allowed,
        blocked: blocked?,
        shim_blocks: shim_blocks.unwrap_or_default(),
        ..out
    })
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

#[cfg(kani)]
mod proofs;
#[cfg(test)]
pub mod tests;
