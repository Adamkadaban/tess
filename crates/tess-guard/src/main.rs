//! Loads and arms the tess-guard BPF-LSM policy. Once armed, the policy forbids further `bpf()` use
//! (except by PID 1), so it cannot be inspected, changed, or detached until the next boot.

#![deny(unsafe_code)]

// libbpf-cargo's generated skeleton is the only unsafe code in this crate.
#[allow(unsafe_code)]
mod guard {
    include!(concat!(env!("OUT_DIR"), "/guard.skel.rs"));
}

use std::fs::File;
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::Path;

use anyhow::{Context as _, bail};
use libbpf_rs::skel::{OpenSkel as _, SkelBuilder as _};
use libbpf_rs::{Link, MapCore as _, MapFlags};

use nix::sys::stat::{major, minor, stat};

const PIN_DIR: &str = "/sys/fs/bpf/tess-guard";
const TESSD: &str = "/usr/libexec/tess/tessd";
const KEYRING_DAEMON: &str = "/usr/bin/gnome-keyring-daemon";
const STATE_DIR: &str = "/var/lib/tess";
const TPM_DEVICES: [&str; 2] = ["/dev/tpm0", "/dev/tpmrm0"];
const LOCKDOWN: &str = "/sys/kernel/security/lockdown";

/// The kernel's internal dev_t layout (MKDEV), which is what `inode->i_rdev` and `sb->s_dev` hold.
fn kernel_dev(dev: u64) -> u64 {
    (u64::from(major(dev) as u32) << 20) | (minor(dev) & 0xfffff)
}

/// Mirrors `struct guard_config`: eleven `u64` fields, no padding.
fn config_bytes(fields: [u64; 11]) -> [u8; 88] {
    let mut b = [0u8; 88];
    for (i, f) in fields.iter().enumerate() {
        b[i * 8..i * 8 + 8].copy_from_slice(&f.to_ne_bytes());
    }
    b
}

fn identity(path: &str) -> anyhow::Result<(u64, u64)> {
    let file = File::open(path).with_context(|| format!("open {path}"))?;
    let meta = file.metadata()?;
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?;
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")?;
    let mounted = mount_device(&fdinfo, &mountinfo)
        .with_context(|| format!("cannot find the file system of {path}"))?;
    let dev = kernel_dev(meta.dev());
    // The policy compares device numbers inside the kernel. Btrfs shows programs different ones.
    if mounted != dev {
        bail!("{path} is on a file system that the guard does not support, such as Btrfs");
    }
    Ok((dev, meta.ino()))
}

/// The device number the kernel itself uses for the mount that an open file is on.
fn mount_device(fdinfo: &str, mountinfo: &str) -> Option<u64> {
    let id = fdinfo
        .lines()
        .find_map(|l| l.strip_prefix("mnt_id:"))?
        .trim();
    let line = mountinfo
        .lines()
        .find(|l| l.split(' ').next() == Some(id))?;
    let (major, minor) = line.split(' ').nth(2)?.split_once(':')?;
    Some((major.parse::<u64>().ok()? << 20) | minor.parse::<u64>().ok()?)
}

/// Without confidentiality lockdown, root could read process memory through kprobes, perf, or
/// tracefs and the guard would protect nothing.
fn lockdown_is_confidentiality() -> bool {
    std::fs::read_to_string(LOCKDOWN).is_ok_and(|s| s.contains("[confidentiality]"))
}

fn arm(allow_integrity: bool) -> anyhow::Result<()> {
    if Path::new(PIN_DIR).exists() {
        bail!("tess-guard is already armed for this boot");
    }
    if !lockdown_is_confidentiality() && !allow_integrity {
        bail!(
            "kernel lockdown is not in confidentiality mode; add lockdown=confidentiality to the kernel command line"
        );
    }
    let mut tpm = [u64::MAX; 2];
    for (slot, dev) in tpm.iter_mut().zip(TPM_DEVICES) {
        if let Ok(st) = stat(dev) {
            *slot = kernel_dev(st.st_rdev);
        }
    }
    if tpm == [u64::MAX; 2] {
        bail!("no TPM character device found");
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(STATE_DIR)?;
    let (tessd_dev, tessd_ino) = identity(TESSD)?;
    let (keyring_dev, keyring_ino) = if Path::new(KEYRING_DAEMON).exists() {
        identity(KEYRING_DAEMON)?
    } else {
        (0, 0)
    };
    let (usr_dev, usr_ino) = identity("/usr")?;
    let (state_dev, state_ino) = identity(STATE_DIR)?;

    let mut storage = MaybeUninit::uninit();
    let open = guard::GuardSkelBuilder::default()
        .open(&mut storage)
        .context("open BPF object")?;
    let skel = open
        .load()
        .context("load BPF programs (is the bpf LSM enabled?)")?;

    let p = &skel.progs;
    let links: Vec<(&str, Link)> = vec![
        ("file_open", p.guard_file_open.attach_lsm()?),
        ("ioctl", p.guard_ioctl.attach_lsm()?),
        ("ioctl_compat", p.guard_ioctl_compat.attach_lsm()?),
        ("uring_cmd", p.guard_uring_cmd.attach_lsm()?),
        ("prctl", p.guard_prctl.attach_lsm()?),
        ("setrlimit", p.guard_setrlimit.attach_lsm()?),
        ("ptrace", p.guard_ptrace.attach_lsm()?),
        ("exec", p.guard_exec.attach_lsm()?),
        ("kill", p.guard_kill.attach_lsm()?),
        ("sigio", p.guard_sigio.attach_lsm()?),
        ("mmap", p.guard_mmap.attach_lsm()?),
        ("mprotect", p.guard_mprotect.attach_lsm()?),
        ("bpf", p.guard_bpf.attach_lsm()?),
        ("unlink", p.guard_unlink.attach_lsm()?),
        ("rmdir", p.guard_rmdir.attach_lsm()?),
        ("create", p.guard_create.attach_lsm()?),
        ("mkdir", p.guard_mkdir.attach_lsm()?),
        ("symlink", p.guard_symlink.attach_lsm()?),
        ("link", p.guard_link.attach_lsm()?),
        ("rename", p.guard_rename.attach_lsm()?),
        ("setattr", p.guard_setattr.attach_lsm()?),
        ("setxattr", p.guard_setxattr.attach_lsm()?),
        ("umount", p.guard_umount.attach_lsm()?),
        ("kexec_file", p.guard_kexec_file.attach_lsm()?),
        ("kexec_load", p.guard_kexec_load.attach_lsm()?),
    ];
    std::fs::create_dir_all(PIN_DIR).context("create bpffs pin directory")?;
    for (name, mut link) in links {
        link.pin(format!("{PIN_DIR}/{name}"))
            .with_context(|| format!("pin {name}"))?;
    }

    // Arming is the last bpf() call this process is allowed to make.
    let value = config_bytes([
        1,
        tpm[0],
        tpm[1],
        tessd_dev,
        tessd_ino,
        keyring_dev,
        keyring_ino,
        usr_dev,
        usr_ino,
        state_dev,
        state_ino,
    ]);
    skel.maps
        .guard_cfg
        .update(&0u32.to_ne_bytes(), &value, MapFlags::ANY)
        .context("arm guard")?;
    println!(
        "tess-guard armed: TPM only for {TESSD}; tessd and {} protected; /usr immutable; bpf() locked",
        if keyring_ino != 0 {
            KEYRING_DAEMON
        } else {
            "(no gnome-keyring-daemon found)"
        }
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
        Some("arm") => arm(args.iter().any(|a| a == "--allow-integrity-lockdown")),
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
    fn the_device_comes_from_the_mount_the_file_is_on() {
        let mounts =
            "28 1 0:25 / / rw - btrfs /dev/sda2 rw\n280 28 8:1 / /usr rw - ext4 /dev/sda1 rw\n";
        let fdinfo = |id: &str| format!("pos:\t0\nflags:\t0100000\nmnt_id:\t{id}\nino:\t2\n");
        assert_eq!(mount_device(&fdinfo("28"), mounts), Some(25));
        assert_eq!(mount_device(&fdinfo("280"), mounts), Some((8 << 20) | 1));
        assert_eq!(mount_device(&fdinfo("8"), mounts), None);
    }

    #[test]
    fn config_layout_is_eleven_u64() {
        let b = config_bytes([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
        assert_eq!(u64::from_ne_bytes(b[0..8].try_into().unwrap()), 1);
        assert_eq!(u64::from_ne_bytes(b[80..88].try_into().unwrap()), 11);
    }
}
