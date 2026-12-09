use std::path::PathBuf;
use std::process::Command;

use libbpf_cargo::SkeletonBuilder;

const SRC: &str = "src/bpf/guard.bpf.c";

fn main() {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR"));
    let vmlinux = out.join("vmlinux.h");
    let btf = std::env::var("TESS_GUARD_BTF").unwrap_or_else(|_| "/sys/kernel/btf/vmlinux".into());
    let dump = ["bpftool", "/usr/sbin/bpftool"]
        .iter()
        .find_map(|tool| {
            Command::new(tool)
                .args(["btf", "dump", "file", &btf, "format", "c"])
                .output()
                .ok()
        })
        .expect("bpftool is required to build tess-guard (apt install bpftool)");
    assert!(dump.status.success(), "bpftool btf dump failed");
    std::fs::write(&vmlinux, dump.stdout).expect("write vmlinux.h");

    SkeletonBuilder::new()
        .source(SRC)
        .clang_args([format!("-I{}", out.display())])
        .build_and_generate(out.join("guard.skel.rs"))
        .expect("compile BPF program");
    println!("cargo:rerun-if-changed={SRC}");
}
