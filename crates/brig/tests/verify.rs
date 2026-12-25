use brigalow_core::Purpose;
use brigalow_crypto::{
    authenticode, certificates, cms, software::Software, Algorithm, DigestAlgorithm, KeyBackend,
};
use sha2::{Digest, Sha256};
use std::{path::Path, process::Command};

fn run_openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn brig_verify_verifies_detached_cms_and_powershell_and_rejects_tampering_or_wrong_ca() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();

    let backend = Software::new(true).unwrap();
    let key = backend
        .generate(Algorithm::Rsa3072, Purpose::Intake)
        .unwrap();
    std::fs::write(
        d.join("leaf.csr"),
        certificates::csr(&backend, &key, "CN=Example Release Publisher").unwrap(),
    )
    .unwrap();
    std::fs::write(
        d.join("ext.cnf"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
    )
    .unwrap();
    run_openssl(
        d,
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
            "5",
            "-subj",
            "/CN=Example Corp Root CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    run_openssl(
        d,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-keyout",
            "other.key",
            "-out",
            "other-ca.pem",
            "-days",
            "5",
            "-subj",
            "/CN=Untrusted Other CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
    );
    run_openssl(
        d,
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
            "-outform",
            "DER",
            "-out",
            "leaf.der",
            "-days",
            "5",
            "-extfile",
            "ext.cnf",
        ],
    );
    run_openssl(
        d,
        &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
    );
    let chain = vec![
        std::fs::read(d.join("leaf.der")).unwrap(),
        std::fs::read(d.join("ca.der")).unwrap(),
    ];

    // 1. Detached CMS verification via `brig verify --json`
    let payload = b"example-release-artifact-v1\n";
    let digest = Sha256::digest(payload);
    let detached = cms::detached(&backend, &key, &digest, &chain).unwrap();
    std::fs::write(d.join("app.tar.gz"), payload).unwrap();
    std::fs::write(d.join("app.tar.gz.p7s"), &detached.der).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args([
            "verify",
            "--ca-file",
            "ca.pem",
            "--signature",
            "app.tar.gz.p7s",
            "--json",
            "app.tar.gz",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["verified"], true);
    assert_eq!(parsed["kind"], "detached_cms");
    assert!(parsed["subject"]
        .as_str()
        .unwrap()
        .contains("Example Release Publisher"));

    // Untrusted CA must fail!
    let wrong_ca = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args([
            "verify",
            "--ca-file",
            "other-ca.pem",
            "--signature",
            "app.tar.gz.p7s",
            "app.tar.gz",
        ])
        .output()
        .unwrap();
    assert!(!wrong_ca.status.success());

    // 2. Embedded PowerShell Authenticode verification
    let script = b"Write-Output 'verified'\r\n";
    let ps_digest = authenticode::digest(script).unwrap();
    let ps_sig = backend
        .sign_digest(&key, DigestAlgorithm::Sha256, &ps_digest)
        .unwrap();
    let signed_ps = authenticode::embed(script, &chain, &ps_sig, None).unwrap();
    std::fs::write(d.join("Check-Host.ps1"), &signed_ps).unwrap();

    let ps_ok = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args(["verify", "--ca-file", "ca.pem", "Check-Host.ps1"])
        .output()
        .unwrap();
    assert!(
        ps_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ps_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&ps_ok.stdout).contains("PowerShell Authenticode"));

    // Tampered PowerShell script must fail!
    let mut tampered = signed_ps;
    tampered[0] ^= 0x20;
    std::fs::write(d.join("Tampered.ps1"), &tampered).unwrap();
    let ps_bad = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args(["verify", "--ca-file", "ca.pem", "Tampered.ps1"])
        .output()
        .unwrap();
    assert!(!ps_bad.status.success());
}
