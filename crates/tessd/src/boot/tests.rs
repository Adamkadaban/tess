use super::*;

/// What an Azure VM with Secure Boot measured into PCR 7, and the value that its TPM then had.
const REAL: &[u8] = include_bytes!("azure.log");
const VALUE: Hash = hash("02211dcd1618de18381f434aecd15cd18c35bb69ef1a83c6458d1b75dfcba45b");

const SIGNER: Guid = [9; 16];
const HASHES: Guid = guid(0xc1c4_1626, 0x504c, 0x4092, 0xaca9_41f9_3693_4328);

fn event(kind: u32, data: Vec<u8>) -> Event {
    Event {
        kind,
        digest: Sha256::digest(&data).to_vec(),
        data,
    }
}

fn named(kind: u32, owner: Guid, name: &str, value: &[u8]) -> Event {
    let mut data = owner.to_vec();
    data.extend((name.len() as u64).to_le_bytes());
    data.extend((value.len() as u64).to_le_bytes());
    data.extend(name.bytes().flat_map(|b| [b, 0]));
    data.extend(value);
    event(kind, data)
}

fn list(kind: Guid, by: Guid, entry: &[u8]) -> Vec<u8> {
    let size = 16 + entry.len() as u32;
    let mut out = kind.to_vec();
    for n in [28 + size, 0, size] {
        out.extend(n.to_le_bytes());
    }
    out.extend(by);
    out.extend(entry);
    out
}

/// A made-up computer. Its certificates are text.
#[derive(Clone)]
pub struct Computer {
    pub on: u8,
    pub owner: &'static [u8],
    pub updaters: Vec<&'static [u8]>,
    pub allowed: Vec<&'static [u8]>,
    pub blocked: Vec<[u8; 32]>,
    pub used: Vec<&'static [u8]>,
    pub shim: Option<&'static str>,
    pub vendor: &'static [u8],
    pub by: Guid,
    pub more: Vec<Event>,
}

pub fn computer() -> Computer {
    Computer {
        on: 1,
        owner: b"maker",
        updaters: vec![b"updater"],
        allowed: vec![b"windows", b"others"],
        blocked: vec![[1; 32], [2; 32]],
        used: vec![b"others"],
        shim: Some("sbat,1,2024010900\nshim,4\n"),
        vendor: b"debian",
        by: SIGNER,
        more: vec![],
    }
}

impl Computer {
    pub fn log(&self) -> Vec<Event> {
        let all = |c: &[&[u8]]| {
            c.iter()
                .flat_map(|c| list(X509, self.by, c))
                .collect::<Vec<_>>()
        };
        let blocked: Vec<u8> = self
            .blocked
            .iter()
            .flat_map(|h| list(HASHES, self.by, h))
            .collect();
        let mut log = vec![
            named(CONFIGURES, GLOBAL, "SecureBoot", &[self.on]),
            named(CONFIGURES, GLOBAL, "PK", self.owner),
            named(CONFIGURES, GLOBAL, "KEK", &all(&self.updaters)),
            named(CONFIGURES, DATABASE, "db", &all(&self.allowed)),
            named(CONFIGURES, DATABASE, "dbx", &blocked),
        ];
        log.extend(self.more.clone());
        log.push(event(SEPARATOR, vec![0; 4]));
        for c in &self.used {
            log.push(named(
                AUTHORITY,
                DATABASE,
                "db",
                &[&self.by[..], c].concat(),
            ));
        }
        if let Some(level) = self.shim {
            log.push(named(AUTHORITY, SHIM, "SbatLevel", level.as_bytes()));
        }
        log.push(named(AUTHORITY, SHIM, "MokListRT", self.vendor));
        log
    }
}

fn after(change: impl FnOnce(&mut Computer)) -> Result<(), Reason> {
    let mut now = computer();
    change(&mut now);
    compare(&computer().log(), &now.log())
}

#[test]
fn a_real_log_replays_to_the_value_of_its_tpm() {
    let events = read(REAL).unwrap();
    assert_eq!(events.len(), 9);
    assert_eq!(pcr_digest(&events), *Sha256::digest(VALUE));
    let real = setup(&events).unwrap();
    assert!(real.on && real.rest.len() == 1);
    let blocks = generations(b"sbat,1,2025021800\nshim,4\ngrub,5\n");
    assert_eq!(real.shim_blocks, blocks.unwrap());
    let sizes = [&real.updaters, &real.allowed, &real.blocked, &real.used].map(Vec::len);
    assert_eq!(sizes, [2, 3, 431, 1]);
    // It has the certificates that Microsoft publishes.
    assert!(real.updaters.contains(&SUCCESSORS[0].0) && real.updaters.contains(&SUCCESSORS[0].1));
    assert!(real.allowed.contains(&SUCCESSORS[2].0) && real.allowed.contains(&SUCCESSORS[2].1));
    assert_eq!(real.used, [SUCCESSORS[2].0]);
    assert_eq!(compare(&events, &events), Ok(()));
}

#[test]
fn updates_that_only_block_more_are_harmless() {
    assert_eq!(after(|_| {}), Ok(()));
    assert_eq!(after(|c| c.blocked.push([3; 32])), Ok(()));
    assert_eq!(after(|c| c.blocked.reverse()), Ok(()));
    let newer = Some("sbat,1,2025021800\nshim,5\n");
    assert_eq!(after(|c| c.shim = newer), Ok(()));
    let more = Some("sbat,1,2024010900\ngrub,3\nshim,4\n");
    assert_eq!(after(|c| c.shim = more), Ok(()));
    // Not trusting something any more.
    assert_eq!(after(|c| c.allowed.retain(|c| *c != b"windows")), Ok(()));
    // Who added an entry says nothing about what it does.
    assert_eq!(after(|c| c.by = [8; 16]), Ok(()));
}

#[test]
fn a_blocklist_that_shim_reads_in_another_way_is_not_believed() {
    let list = |rest: &str| generations(format!("sbat,1,2025021800\n{rest}").as_bytes());
    assert_eq!(list("grub,65535\n").unwrap()[1].1, 65535);
    assert_eq!(list("grub.debian13-x,1").unwrap().len(), 2);
    for odd in [
        "grub,65536\n",
        "grub,18446744073709551621\n",
        "\0,1\ngrub,5\n",
        "grub\0,5\n",
        "grub,5\0\n",
        "grub,\n",
        "grub,0\n",
        "grub,05\n",
        "grub, 5\n",
        "grub,5\r\n",
        "grub,5,6\n",
        ",5\n",
        "grub\n",
        "\ngrub,5\n",
        "grüb,5\n",
    ] {
        assert_eq!(list(odd), None, "{odd:?}");
    }
}

#[test]
fn whatever_lets_more_start_needs_a_new_pin() {
    use Reason::*;
    let more = |e: Event| after(|c| c.more.push(e));
    for (what, found, reason) in [
        ("off", after(|c| c.on = 0), Off),
        ("another owner", after(|c| c.owner = b"thief"), Owner),
        ("updater", after(|c| c.updaters.push(b"thief")), Certificate),
        ("allowed", after(|c| c.allowed.push(b"thief")), Certificate),
        (
            "used another",
            after(|c| c.used = vec![b"windows"]),
            Certificate,
        ),
        ("unblocked", after(|c| c.blocked.truncate(1)), Unblocked),
        ("all unblocked", after(|c| c.blocked.clear()), Unblocked),
        (
            "older shim list",
            after(|c| c.shim = Some("sbat,1,2023012900\n")),
            Unblocked,
        ),
        ("no shim list", after(|c| c.shim = None), Unblocked),
        (
            "same date, older programs",
            after(|c| c.shim = Some("sbat,1,2024010900\nshim,3\n")),
            Unblocked,
        ),
        (
            "newer date, a program less",
            after(|c| c.shim = Some("sbat,1,2025021800\ngrub,5\n")),
            Unblocked,
        ),
        (
            "a program twice",
            after(|c| c.shim = Some("sbat,1,2025021800\nshim,1\nshim,5\n")),
            Unknown,
        ),
        (
            "no number",
            after(|c| c.shim = Some("sbat,1,2025021800\nshim,+5\n")),
            Unknown,
        ),
        (
            "odd shim list",
            after(|c| c.shim = Some("sbat,1,99999999999\n")),
            Unknown,
        ),
        ("another vendor", after(|c| c.vendor = b"thief"), Kernel),
        (
            "used what is not allowed",
            after(|c| c.allowed.retain(|c| *c != b"others")),
            Unknown,
        ),
        (
            "more than we know",
            more(event(0x8000_0007, b"DMA Protection Disabled".to_vec())),
            Unknown,
        ),
        (
            "a variable twice",
            more(named(CONFIGURES, GLOBAL, "SecureBoot", &[1])),
            Unknown,
        ),
    ] {
        assert_eq!(found, Err(reason), "{what}");
    }
    // Set up with Secure Boot off, so nothing was promised about what may start.
    let mut off = computer();
    off.on = 0;
    assert_eq!(compare(&off.log(), &computer().log()), Err(Unknown));
}

/// A kernel that someone signed on their own computer, and the way back. Upgrades of the kernel come with the same
/// certificate, so nothing is measured that was not before.
#[test]
fn a_kernel_with_another_key_needs_a_new_pin() {
    let stock = computer().log();
    let mut own = stock.clone();
    own.push(named(AUTHORITY, SHIM, "MokListRT", b"mine"));
    assert_eq!(compare(&own, &stock), Err(Reason::Kernel));
    assert_eq!(compare(&stock, &own), Err(Reason::Kernel));
    assert_eq!(compare(&own, &own), Ok(()));
    // What is not what the TPM knows does not get to say why.
    *own.last_mut().unwrap().data.last_mut().unwrap() ^= 1;
    assert_eq!(compare(&stock, &own), Err(Reason::Unknown));
}

/// The certificates themselves would be real here, so only their hashes.
#[test]
fn a_successor_needs_its_predecessor() {
    let [_, windows, others, roms] = SUCCESSORS;
    let before = Setup {
        on: true,
        allowed: vec![windows.0],
        used: vec![windows.0],
        ..Setup::default()
    };
    let with = |extra: Hash| Setup {
        allowed: vec![windows.0, extra],
        ..before.clone()
    };
    assert_eq!(harmless(&before, &with(windows.1), &SUCCESSORS), Ok(()));
    for stranger in [others.1, roms.1, others.0, SUCCESSORS[0].1] {
        let found = harmless(&before, &with(stranger), &SUCCESSORS);
        assert_eq!(found, Err(Reason::Certificate));
    }
    // It may also take over completely.
    let moved = Setup {
        allowed: vec![windows.1],
        used: vec![windows.1],
        ..before.clone()
    };
    assert_eq!(harmless(&before, &moved, &SUCCESSORS), Ok(()));
    // But there is no way back to what ran out.
    assert_eq!(
        harmless(&moved, &before, &SUCCESSORS),
        Err(Reason::Certificate)
    );
}

#[test]
fn an_event_that_says_something_else_than_was_measured_is_not_believed() {
    for i in 0..5 {
        let mut log = computer().log();
        let last = log[i].data.len() - 1;
        log[i].data[last] ^= 1;
        assert_eq!(pcr_digest(&log), pcr_digest(&computer().log()));
        assert_eq!(
            compare(&computer().log(), &log),
            Err(Reason::Unknown),
            "{i}"
        );
    }
}

/// A real log with a few bytes changed: it is refused, or the TPM would not agree, or it means the same.
#[test]
fn damaged_logs_neither_crash_nor_pass() {
    let real = read(REAL).unwrap();
    let good = pcr_digest(&real);
    let mut random = 1u64;
    let mut next = |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random as usize % below
    };
    let mut kept = 0;
    for _ in 0..3000 {
        let mut log = REAL.to_vec();
        for _ in 0..=next(3) {
            // Most lengths are near the start.
            let near = next(2) == 0;
            let at = next(if near { log.len().min(400) } else { log.len() });
            match next(3) {
                0 => log[at] = next(256) as u8,
                1 => log.truncate(at + 1),
                _ => log.insert(at, next(256) as u8),
            }
        }
        if let Some(events) = read(&log)
            && pcr_digest(&events) == good
        {
            kept += 1;
            let same = setup(&events) == setup(&real);
            assert_eq!(compare(&real, &events).is_ok(), same);
        }
    }
    assert!(kept > 0);
    assert!(read(&[]).is_none() && read(&[0xff; 4096]).is_none());
}
