//! AT-SCR-01: signed scripts verify in an independent Authenticode implementation.
#![cfg(feature = "tool-tests")]
use brigalow_core::Purpose;
use brigalow_crypto::{
    authenticode, certificates, software::Software, Algorithm, DigestAlgorithm, KeyBackend,
};
use std::{path::Path, process::Command};

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
fn verifies(dir: &Path, bytes: &[u8]) -> bool {
    std::fs::write(dir.join("signed.ps1"), bytes).unwrap();
    Command::new("osslsigncode")
        .current_dir(dir)
        .args(["verify", "-CAfile", "ca.pem", "-in", "signed.ps1"])
        .output()
        .expect("osslsigncode is required")
        .status
        .success()
}
#[test]
fn at_scr_01_signed_scripts_verify_independently_and_tampering_fails() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let backend = Software::new(true).unwrap();
    let key = backend
        .generate(Algorithm::Rsa3072, Purpose::Intake)
        .unwrap();
    std::fs::write(
        dir.join("leaf.csr"),
        certificates::csr(&backend, &key, "CN=Brigalow script test").unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=Test root",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ],
    );
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-outform",
            "DER",
            "-out",
            "leaf.der",
        ],
    );
    let chain = vec![std::fs::read(dir.join("leaf.der")).unwrap()];
    let utf16: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(
            "Write-Output 'caf\u{e9}'\r\n"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        )
        .collect();
    let scripts: [(&str, Vec<u8>); 5] = [
        ("ascii crlf", b"Write-Output 'hello'\r\n".to_vec()),
        ("ascii lf", b"Write-Output 'hello'\nGet-Date\n".to_vec()),
        ("no final newline", b"Write-Output 'hello'".to_vec()),
        (
            "utf-8 bom",
            "\u{feff}Write-Output 'caf\u{e9} \u{1f33f}'\r\n"
                .as_bytes()
                .to_vec(),
        ),
        ("utf-16", utf16),
    ];
    for (name, script) in scripts {
        let digest = authenticode::digest(&script).unwrap();
        let signature = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &digest)
            .unwrap();
        let signed = authenticode::embed(&script, &chain, &signature, None).unwrap();
        assert!(signed.starts_with(&script), "{name}: content changed");
        assert!(verifies(dir, &signed), "{name}: independent verification");
        let mut tampered = signed.clone();
        let at = script.len() - 2 - script.len() % 2;
        tampered[at] ^= 1;
        assert!(!verifies(dir, &tampered), "{name}: tampering accepted");
        // A signature for one script must never be attached to another.
        let other = [script.as_slice(), &script[script.len() - 2..]].concat();
        assert!(authenticode::embed(&other, &chain, &signature, None).is_err());
    }
}
