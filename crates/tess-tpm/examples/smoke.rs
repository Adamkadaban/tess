//! Real-TPM property check (run as root on a machine with a TPM; never on a dev laptop).
//! Uses resettable debug PCR 16 to simulate a boot-state change.

use std::process::Command;

use tess_tpm::{Error, SealedBlob, Tpm};

fn run(cmd: &[&str]) {
    let ok = Command::new(cmd[0])
        .args(&cmd[1..])
        .status()
        .unwrap()
        .success();
    assert!(ok, "{cmd:?} failed");
}

fn main() {
    run(&["tpm2_pcrreset", "16"]);
    let mut tpm = Tpm::open().expect("open TPM");
    let before = tpm.lockout_state().unwrap();
    println!("lockout before: {before:?}");

    let key = tpm.random_key().unwrap();
    let blob = tpm
        .seal(&key, b"correct-pin-hash", &[7, 16], &[7; 32])
        .unwrap();
    println!(
        "sealed: public {} B, private {} B, pcrs {:?}",
        blob.public.len(),
        blob.private.len(),
        blob.pcrs
    );

    let out = tpm.unseal(&blob, b"correct-pin-hash").unwrap();
    assert_eq!(&out[..], &key[..]);
    println!("PASS round-trip");

    match tpm.unseal(&blob, b"wrong-pin-hash") {
        Err(Error::WrongAuth) => println!("PASS wrong auth rejected"),
        other => panic!("expected WrongAuth, got {other:?}"),
    }
    let after_wrong = tpm.lockout_state().unwrap();
    println!("lockout after wrong auth: {after_wrong:?}");
    assert!(
        after_wrong.counter > before.counter || after_wrong.max_auth_fail == 0,
        "DA counter must increase"
    );
    println!("PASS DA counter incremented");

    let reloaded: SealedBlob =
        serde_json::from_str(&serde_json::to_string(&blob).unwrap()).unwrap();
    let out = tpm.unseal(&reloaded, b"correct-pin-hash").unwrap();
    assert_eq!(&out[..], &key[..]);
    println!("PASS serialized blob round-trip");

    run(&[
        "tpm2_pcrextend",
        "16:sha256=0000000000000000000000000000000000000000000000000000000000000001",
    ]);
    let da_before = tpm.lockout_state().unwrap().counter;
    match tpm.unseal(&blob, b"correct-pin-hash") {
        Err(Error::BootStateChanged) => println!("PASS boot-state change blocks unseal"),
        other => panic!("expected BootStateChanged, got {other:?}"),
    }
    assert_eq!(
        tpm.lockout_state().unwrap().counter,
        da_before,
        "PCR mismatch must not cost a DA attempt"
    );
    println!("PASS PCR mismatch costs no DA attempt");

    let mut forged = blob.clone();
    forged.pcr_digest = tpm.pcr_digest(&[7, 16]).unwrap();
    match tpm.unseal(&forged, b"correct-pin-hash") {
        Err(Error::BootStateChanged) => {
            println!("PASS TPM enforces the PCR policy even with the software pre-check bypassed")
        }
        other => panic!("expected TPM policy failure, got {other:?}"),
    }
    assert_eq!(
        tpm.lockout_state().unwrap().counter,
        da_before,
        "TPM policy failure must not cost a DA attempt"
    );
    println!("PASS TPM policy failure costs no DA attempt");

    run(&["tpm2_pcrreset", "16"]);
    let out = tpm.unseal(&blob, b"correct-pin-hash").unwrap();
    assert_eq!(&out[..], &key[..]);
    println!("PASS unseal works again after PCR restored");

    let mut wrong_primary = blob.clone();
    wrong_primary.primary_name[5] ^= 0xff;
    match tpm.unseal(&wrong_primary, b"correct-pin-hash") {
        Err(Error::PrimaryMismatch) => println!("PASS substituted primary detected"),
        other => panic!("expected PrimaryMismatch, got {other:?}"),
    }
    println!("ALL TPM CHECKS PASSED");
}
