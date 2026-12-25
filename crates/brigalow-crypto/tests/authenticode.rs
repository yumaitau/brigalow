//! AT-SCR-01: signed scripts verify in an independent Authenticode implementation.
#![cfg(feature = "tool-tests")]
use brigalow_core::Purpose;
use brigalow_crypto::{
    artifact, authenticode, certificates,
    program::sample::{Installer, Program},
    software::Software,
    Algorithm, DigestAlgorithm, Key, KeyBackend,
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
fn verify(dir: &Path, name: &str, bytes: &[u8]) -> std::process::Output {
    std::fs::write(dir.join(name), bytes).unwrap();
    Command::new("osslsigncode")
        .current_dir(dir)
        .args(["verify", "-CAfile", "ca.pem", "-in", name])
        .output()
        .expect("osslsigncode is required")
}
/// The file's hash, as `osslsigncode` works it out.
fn hash_of(dir: &Path, name: &str, bytes: &[u8]) -> String {
    let out = verify(dir, name, bytes);
    let said = String::from_utf8_lossy(&out.stdout).to_lowercase();
    // It has another name for an installer's.
    let line = said.lines().find(|l| {
        l.starts_with("calculated message digest") || l.starts_with("calculated digitalsignature")
    });
    let line = line.unwrap_or_else(|| panic!("{said}"));
    line.rsplit(':').next().unwrap().trim().to_string()
}
fn fingerprint(name: &str, content: &[u8]) -> String {
    let hash = artifact::fingerprint(name, content).unwrap();
    hash.map(|b| format!("{b:02x}")).concat()
}
fn verifies(dir: &Path, name: &str, bytes: &[u8]) -> bool {
    verify(dir, name, bytes).status.success()
}
/// A key, and a certificate for it from a throwaway authority.
fn publisher(dir: &Path) -> (Software, Key, Vec<Vec<u8>>) {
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
    (backend, key, chain)
}
#[test]
fn at_scr_01_signed_scripts_verify_independently_and_tampering_fails() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let (backend, key, chain) = publisher(dir);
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
        assert!(
            verifies(dir, "signed.ps1", &signed),
            "{name}: independent verification"
        );
        // The block list names it by this, so that Windows recognises it.
        assert_eq!(
            fingerprint("signed.ps1", &script),
            hash_of(dir, "signed.ps1", &signed),
            "{name}"
        );
        let mut tampered = signed.clone();
        let at = script.len() - 2 - script.len() % 2;
        tampered[at] ^= 1;
        assert!(
            !verifies(dir, "signed.ps1", &tampered),
            "{name}: tampering accepted"
        );
        // A signature for one script must never be attached to another.
        let other = [script.as_slice(), &script[script.len() - 2..]].concat();
        assert!(authenticode::embed(&other, &chain, &signature, None).is_err());
    }
}
#[test]
fn at_prg_01_signed_programs_verify_independently_and_tampering_fails() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    let (backend, key, chain) = publisher(dir);
    let installer = Installer {
        maker: "Example Department",
        actions: vec![("Hello", 38, "", "MsgBox 1"), ("Tool", 6, "ToolScript", "")],
        binaries: vec![("ToolScript", "x = 1"), ("Other", "y = 2")],
        files: vec![("tool.exe", 100)],
        ..Default::default()
    };
    // An odd length needs padding before the signature.
    let odd = Program {
        extra: 1235,
        ..Default::default()
    };
    let library = Program {
        library: true,
        ..Default::default()
    };
    for (name, file) in [
        ("Tool.exe", Program::default().build()),
        ("Odd.exe", odd.build()),
        ("Tool.dll", library.build()),
        ("Control.ocx", library.build()),
        ("Setup.msi", installer.build()),
    ] {
        let digest = artifact::digest(name, &file).unwrap();
        let signature = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &digest)
            .unwrap();
        let signed = artifact::embed(name, &file, &chain, &signature, None).unwrap();
        assert!(
            verifies(dir, name, &signed),
            "{name}: independent verification"
        );
        assert_eq!(
            fingerprint(name, &file),
            hash_of(dir, name, &signed),
            "{name}"
        );
        // Windows shows an administrator the name in an installer's signature, not the file's own.
        let said = String::from_utf8_lossy(&verify(dir, name, &signed).stdout).into_owned();
        assert_eq!(
            said.contains("Text description: Setup.msi"),
            name == "Setup.msi",
            "{said}"
        );
        // It can't be signed twice, and it says who signed it first.
        let again = artifact::check(name, &signed).unwrap_err();
        assert!(
            again.starts_with("Brigalow script test has already signed"),
            "{again}"
        );
        // One changed byte in the middle of what the file holds.
        let mut tampered = signed.clone();
        let at = match name {
            "Setup.msi" => signed.windows(6).position(|w| w == b"MsgBox").unwrap(),
            _ => 0x401,
        };
        tampered[at] ^= 1;
        assert!(
            !verifies(dir, name, &tampered),
            "{name}: tampering accepted"
        );
        let mut other = file.clone();
        let at = if name == "Setup.msi" {
            file.windows(6).position(|w| w == b"MsgBox").unwrap()
        } else {
            0x401
        };
        other[at] ^= 1;
        assert!(
            artifact::embed(name, &other, &chain, &signature, None).is_err(),
            "{name}"
        );
    }
}
