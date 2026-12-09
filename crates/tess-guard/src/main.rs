//! Loads and arms the tess-guard BPF-LSM policy. Once armed, the policy forbids further `bpf()` use
//! (except by PID 1), so it cannot be inspected, changed, or detached until the next boot.

#![deny(unsafe_code)]

// libbpf-cargo's generated skeleton is the only unsafe code in this crate.
#[allow(unsafe_code)]
mod guard {
    include!(concat!(env!("OUT_DIR"), "/guard.skel.rs"));
}

use std::mem::MaybeUninit;
use std::path::Path;

use anyhow::{Context as _, bail};
use libbpf_rs::skel::{OpenSkel as _, SkelBuilder as _};
use libbpf_rs::{Link, MapCore as _, MapFlags};
use nix::sys::stat::{major, minor, stat};

const PIN_DIR: &str = "/sys/fs/bpf/tess-guard";
const TESSD: &str = "/usr/libexec/tess/tessd";
const TPM_DEVICES: [&str; 2] = ["/dev/tpm0", "/dev/tpmrm0"];

/// The kernel's internal dev_t layout (MKDEV), which is what `inode->i_rdev` and `sb->s_dev` hold.
fn kernel_dev(dev: u64) -> u32 {
    ((major(dev) as u32) << 20) | (minor(dev) as u32 & 0xfffff)
}

fn config_bytes(tpm: [u32; 2], tessd_dev: u32, tessd_ino: u64) -> [u8; 24] {
    let mut b = [0u8; 24];
    b[0..4].copy_from_slice(&1u32.to_ne_bytes());
    b[4..8].copy_from_slice(&tpm[0].to_ne_bytes());
    b[8..12].copy_from_slice(&tpm[1].to_ne_bytes());
    b[12..16].copy_from_slice(&tessd_dev.to_ne_bytes());
    b[16..24].copy_from_slice(&tessd_ino.to_ne_bytes());
    b
}

fn arm(tessd: &str) -> anyhow::Result<()> {
    if Path::new(PIN_DIR).exists() {
        bail!("tess-guard is already armed for this boot");
    }
    let exe = stat(tessd).with_context(|| format!("stat {tessd}"))?;
    let mut tpm = [u32::MAX; 2];
    for (slot, dev) in tpm.iter_mut().zip(TPM_DEVICES) {
        if let Ok(st) = stat(dev) {
            *slot = kernel_dev(st.st_rdev);
        }
    }
    if tpm == [u32::MAX; 2] {
        bail!("no TPM character device found");
    }

    let mut storage = MaybeUninit::uninit();
    let open = guard::GuardSkelBuilder::default()
        .open(&mut storage)
        .context("open BPF object")?;
    let skel = open
        .load()
        .context("load BPF programs (is the bpf LSM enabled?)")?;

    let progs = &skel.progs;
    let links: Vec<(&str, Link)> = vec![
        ("file_open", progs.guard_file_open.attach_lsm()?),
        ("ptrace", progs.guard_ptrace.attach_lsm()?),
        ("kill", progs.guard_kill.attach_lsm()?),
        ("bpf", progs.guard_bpf.attach_lsm()?),
        ("unlink", progs.guard_unlink.attach_lsm()?),
        ("rename", progs.guard_rename.attach_lsm()?),
        ("umount", progs.guard_umount.attach_lsm()?),
        ("kexec_file", progs.guard_kexec_file.attach_lsm()?),
        ("kexec_load", progs.guard_kexec_load.attach_lsm()?),
    ];
    std::fs::create_dir_all(PIN_DIR).context("create bpffs pin directory")?;
    for (name, mut link) in links {
        link.pin(format!("{PIN_DIR}/{name}"))
            .with_context(|| format!("pin {name}"))?;
    }

    // Arming is the last bpf() call this process is allowed to make.
    let value = config_bytes(tpm, kernel_dev(exe.st_dev), exe.st_ino);
    skel.maps
        .guard_cfg
        .update(&0u32.to_ne_bytes(), &value, MapFlags::ANY)
        .context("arm guard")?;
    println!(
        "tess-guard armed: TPM restricted to {tessd} (dev {:#x} ino {}), tessd and PID 1 unptraceable, bpf() locked",
        kernel_dev(exe.st_dev),
        exe.st_ino
    );
    Ok(())
}

fn status() -> anyhow::Result<()> {
    match std::fs::read_dir(PIN_DIR) {
        Ok(entries) => {
            println!("tess-guard: ARMED until reboot");
            for entry in entries {
                println!("  hook {}", entry?.file_name().to_string_lossy());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("tess-guard: DISARMED"),
        Err(e) => bail!("cannot inspect {PIN_DIR} ({e}); run as root"),
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("arm") => arm(args.get(2).map(String::as_str).unwrap_or(TESSD)),
        Some("status") | None => status(),
        Some(other) => bail!("unknown command {other:?}; use `arm` or `status`"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_dev_matches_mkdev() {
        let dev = nix::sys::stat::makedev(254, 65536);
        assert_eq!(kernel_dev(dev), (254 << 20) | 65536);
    }

    #[test]
    fn config_layout_matches_c_struct() {
        let b = config_bytes([1, 2], 3, 4);
        assert_eq!(u32::from_ne_bytes(b[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(b[12..16].try_into().unwrap()), 3);
        assert_eq!(u64::from_ne_bytes(b[16..24].try_into().unwrap()), 4);
    }
}
