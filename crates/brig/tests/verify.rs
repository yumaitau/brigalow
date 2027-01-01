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
    let ps_digest = authenticode::digest(
        authenticode::Comments::Hash,
        script,
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    let ps_sig = backend
        .sign_digest(&key, DigestAlgorithm::Sha256, &ps_digest)
        .unwrap();
    let signed_ps = authenticode::embed(
        authenticode::Comments::Hash,
        script,
        &chain,
        &ps_sig,
        None,
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    std::fs::write(d.join("Check-Host.ps1"), &signed_ps).unwrap();

    // With the authority's own list, it also says whether the certificate was revoked.
    std::fs::write(d.join("index"), "").unwrap();
    std::fs::write(d.join("number"), "01\n").unwrap();
    std::fs::write(d.join("crl.cnf"), "[ca]\ndefault_ca=it\n[it]\ndatabase=index\ncrlnumber=number\ndefault_md=sha256\ndefault_crl_days=1\n").unwrap();
    let publish = |name: &str| {
        let words = format!("ca -gencrl -config crl.cnf -cert ca.pem -keyfile ca.key -out {name}");
        run_openssl(d, &words.split(' ').collect::<Vec<_>>());
    };
    publish("good.crl");
    let pem = [
        "x509", "-inform", "DER", "-in", "leaf.der", "-out", "leaf.pem",
    ];
    run_openssl(d, &pem);
    let words = "ca -config crl.cnf -cert ca.pem -keyfile ca.key -revoke leaf.pem";
    run_openssl(d, &words.split(' ').collect::<Vec<_>>());
    publish("bad.crl");
    for (lists, fine, says) in [
        (&["good.crl"][..], true, "isn\u{2019}t on its authority"),
        (&["bad.crl"], false, "has revoked the certificate"),
        (
            &["good.crl", "bad.crl"],
            false,
            "has revoked the certificate",
        ),
        (&["ca.pem"], false, "isn\u{2019}t a complete list"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_brig"))
            .current_dir(d)
            .args(["verify", "--ca-file", "ca.pem"])
            .args(lists.iter().flat_map(|l| ["--crl-file", l]))
            .arg("Check-Host.ps1")
            .output()
            .unwrap();
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said);
        assert!(
            out.status.success() == fine && said.contains(says),
            "{lists:?}: {said}"
        );
    }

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

    // 3. RFC 3161 timestamp verification & Long-Term Validity (LTV) after cert expiry!
    // Mint a dedicated TSA root CA + TSA leaf cert with critical timeStamping EKU.
    run_openssl(
        d,
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-keyout",
            "tsa-ca.key",
            "-out",
            "tsa-ca.pem",
            "-days",
            "10",
            "-subj",
            "/CN=Example TSA Root CA",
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
            "-new",
            "-newkey",
            "rsa:3072",
            "-nodes",
            "-keyout",
            "tsa.key",
            "-out",
            "tsa.csr",
            "-subj",
            "/CN=Example RFC3161 TSA",
        ],
    );
    std::fs::write(
        d.join("tsa-ext.cnf"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n",
    )
    .unwrap();
    run_openssl(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "tsa-ca.pem",
            "-CAkey",
            "tsa-ca.key",
            "-CAcreateserial",
            "-out",
            "tsa.pem",
            "-days",
            "10",
            "-extfile",
            "tsa-ext.cnf",
        ],
    );
    std::fs::write(
        d.join("tsa.cnf"),
        "[ tsa ]\ndefault_tsa = tsa_config\n[ tsa_config ]\nserial = tsa.serial\ncrypto_device = builtin\nsigner_cert = tsa.pem\ncerts = tsa-ca.pem\nsigner_key = tsa.key\ndefault_policy = 1.2.3.4.1\ndigests = sha256\nsigner_digest = sha256\ness_cert_id_alg = sha256\naccuracy = secs:1\nclock_precision_digits = 0\nordering = no\ntsa_name = yes\ness_cert_id_chain = no\n",
    )
    .unwrap();
    std::fs::write(d.join("tsa.serial"), "01\n").unwrap();

    let stamp = |sig_bytes: &[u8], stem: &str| -> Vec<u8> {
        let sig_file = format!("{stem}.sigbytes");
        let tsq = format!("{stem}.tsq");
        let tst = format!("{stem}.tst");
        std::fs::write(d.join(&sig_file), sig_bytes).unwrap();
        run_openssl(
            d,
            &[
                "ts", "-query", "-data", &sig_file, "-sha256", "-cert", "-out", &tsq,
            ],
        );
        run_openssl(
            d,
            &[
                "ts",
                "-reply",
                "-config",
                "tsa.cnf",
                "-queryfile",
                &tsq,
                "-token_out",
                "-out",
                &tst,
            ],
        );
        std::fs::read(d.join(&tst)).unwrap()
    };

    // 3a. Embedded RFC 3161 countersignature on PowerShell script
    let ps_tst = stamp(&ps_sig, "ps");
    let ts_signed_ps = authenticode::embed(
        authenticode::Comments::Hash,
        script,
        &chain,
        &ps_sig,
        Some(&ps_tst),
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    std::fs::write(d.join("Check-Timestamped.ps1"), &ts_signed_ps).unwrap();

    let ts_ok = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args([
            "verify",
            "--ca-file",
            "ca.pem",
            "--tsa-ca-file",
            "tsa-ca.pem",
            "--json",
            "Check-Timestamped.ps1",
        ])
        .output()
        .unwrap();
    assert!(
        ts_ok.status.success(),
        "embedded timestamp verify failed: {}",
        String::from_utf8_lossy(&ts_ok.stderr)
    );
    let ts_json: serde_json::Value = serde_json::from_slice(&ts_ok.stdout).unwrap();
    assert_eq!(ts_json["verified"], true);
    assert_eq!(ts_json["has_timestamp"], true);
    assert!(ts_json["timestamp_verified_at"].as_u64().unwrap() > 1_700_000_000);
    assert!(ts_json["tsa_subject"]
        .as_str()
        .unwrap()
        .contains("Example RFC3161 TSA"));

    // Untrusted TSA CA must fail!
    let wrong_tsa = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args([
            "verify",
            "--ca-file",
            "ca.pem",
            "--tsa-ca-file",
            "other-ca.pem",
            "Check-Timestamped.ps1",
        ])
        .output()
        .unwrap();
    assert!(!wrong_tsa.status.success());

    // Requiring --tsa-ca-file on an untimestamped script must fail closed!
    let missing_ts = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args([
            "verify",
            "--ca-file",
            "ca.pem",
            "--tsa-ca-file",
            "tsa-ca.pem",
            "Check-Host.ps1",
        ])
        .output()
        .unwrap();
    assert!(!missing_ts.status.success());

    // 3b. Standalone detached `.tst` token for detached CMS signature
    let cms_tst = stamp(&detached.signature, "cms");
    std::fs::write(d.join("app.tar.gz.tst"), &cms_tst).unwrap();
    let detached_ts_ok = Command::new(env!("CARGO_BIN_EXE_brig"))
        .current_dir(d)
        .args([
            "verify",
            "--ca-file",
            "ca.pem",
            "--signature",
            "app.tar.gz.p7s",
            "--tsa-ca-file",
            "tsa-ca.pem",
            "--timestamp",
            "app.tar.gz.tst",
            "--json",
            "app.tar.gz",
        ])
        .output()
        .unwrap();
    assert!(
        detached_ts_ok.status.success(),
        "detached timestamp verify failed: {}",
        String::from_utf8_lossy(&detached_ts_ok.stderr)
    );
    let dts_json: serde_json::Value = serde_json::from_slice(&detached_ts_ok.stdout).unwrap();
    assert_eq!(dts_json["verified"], true);
    assert_eq!(dts_json["has_timestamp"], true);
    assert!(dts_json["timestamp_verified_at"].as_u64().is_some());

    // 3c. True Long-Term Validity (LTV): after leaf cert expires, untimestamped verification FAILS,
    // while verified RFC 3161 timestamp verification SUCCEEDS!
    let anchors =
        brigalow_crypto::verify::parse_anchors(&std::fs::read(d.join("ca.pem")).unwrap()).unwrap();
    let tsa_anchors =
        brigalow_crypto::verify::parse_anchors(&std::fs::read(d.join("tsa-ca.pem")).unwrap())
            .unwrap();
    let leaf_not_after = u64::try_from(ts_json["not_after"].as_i64().unwrap()).unwrap();
    let after_expiry = leaf_not_after + 86_400;
    assert!(
        brigalow_crypto::verify::verify_powershell(
            brigalow_crypto::authenticode::Comments::Hash,
            &ts_signed_ps,
            &anchors,
            after_expiry
        )
        .is_err(),
        "expired cert without TSA verification must fail"
    );
    let ltv = brigalow_crypto::verify::verify_powershell_with(
        brigalow_crypto::authenticode::Comments::Hash,
        &ts_signed_ps,
        &anchors,
        after_expiry,
        &brigalow_crypto::verify::VerifyOptions {
            tsa_anchors: Some(&tsa_anchors),
            detached_timestamp: None,
        },
    )
    .expect("timestamped signature must verify after cert expiry via LTV");
    assert!(ltv.timestamp_verified_at.unwrap() < leaf_not_after);

    // Windows doesn't let a timestamp extend a certificate marked for lifetime signing, so neither does this.
    std::fs::write(
        d.join("lifetime.cnf"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning,1.3.6.1.4.1.311.10.3.13\n",
    )
    .unwrap();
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
            "lifetime.der",
            "-days",
            "3",
            "-extfile",
            "lifetime.cnf",
        ],
    );
    let lifetime = vec![
        std::fs::read(d.join("lifetime.der")).unwrap(),
        chain[1].clone(),
    ];
    let file = authenticode::embed(
        authenticode::Comments::Hash,
        script,
        &lifetime,
        &ps_sig,
        Some(&ps_tst),
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    let at = |time| {
        brigalow_crypto::verify::verify_powershell_with(
            brigalow_crypto::authenticode::Comments::Hash,
            &file,
            &anchors,
            time,
            &brigalow_crypto::verify::VerifyOptions {
                tsa_anchors: Some(&tsa_anchors),
                detached_timestamp: None,
            },
        )
    };
    assert!(at(leaf_not_after - 4 * 86_400).is_ok());
    assert!(at(leaf_not_after - 86_400).is_err());
}
