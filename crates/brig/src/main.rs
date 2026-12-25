mod scan;
mod sign;
use brigalow_core::audit::{Entry, Verifier};
use std::io::{BufRead, BufReader, Read};

fn verify(
    path: &std::ffi::OsStr,
    checkpoint: Option<(&std::ffi::OsStr, &std::ffi::OsStr)>,
) -> Result<u64, String> {
    let file = std::fs::File::open(path).map_err(|_| "cannot open audit export")?;
    let mut reader = BufReader::new(file);
    let mut verifier = Verifier::default();
    loop {
        let mut line = Vec::new();
        let size = reader
            .by_ref()
            .take(1_048_577)
            .read_until(b'\n', &mut line)
            .map_err(|_| "cannot read audit export")?;
        if size == 0 {
            break;
        }
        let seq = verifier.count() + 1;
        if size > 1_048_576 {
            return Err(format!(
                "audit verification failed at seq {seq}: line too large"
            ));
        }
        let entry: Entry = serde_json::from_slice(&line)
            .map_err(|_| format!("audit verification failed at seq {seq}: invalid entry"))?;
        verifier.push(&entry).map_err(|e| e.to_string())?;
    }
    if let Some((checkpoint, public)) = checkpoint {
        let read = |path: &std::ffi::OsStr| -> Result<Vec<u8>, String> {
            let mut bytes = vec![];
            std::fs::File::open(path)
                .map_err(|_| "cannot open checkpoint input")?
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read checkpoint input")?;
            if bytes.len() > 65536 {
                return Err("checkpoint input too large".into());
            }
            Ok(bytes)
        };
        let signed: brigalow_core::audit::SignedCheckpoint =
            serde_json::from_slice(&read(checkpoint)?).map_err(|_| "invalid checkpoint")?;
        brigalow_crypto::audit::verify(&signed, &read(public)?)
            .map_err(|_| "checkpoint signature invalid")?;
        if !verifier.matches_checkpoint(&signed.checkpoint) {
            return Err("audit export does not match exact signed checkpoint".into());
        }
    }
    verifier.finish().map_err(|e| e.to_string())
}

const USAGE: &str = "\
usage:
  brig sign --server <https://origin> --org <uuid> --project <uuid> --policy <id|name> --output <file> [--format raw|cms] [--sbom <sbom.json>] [--ca-file <pem>] [--] <artifact>
  brig verify --ca-file <anchor.pem|der> [--signature <detached.p7s>] [--json] [--] <artifact>
  brig scan [--format table|json|csv|sarif|html] [--output <file>] [--max-files <N>] [--submit --server <https://origin> --org <uuid> --project <uuid> [--ca-file <pem>] [--reference <ticket>] [--origin <source>]] [--] <directory-or-file>
  brig attestation verify --public-key <key.der> [--algorithm p256|rsa3072|ed25519] [--artifact <file>] [--] <envelope.dsse.json>
  brig audit verify [--checkpoint <checkpoint.json> --public-key <trusted.der>] [--] <export.jsonl>
  brig --version";

fn verify_artifact(args: &[std::ffi::OsString]) -> Result<String, String> {
    use brigalow_core::intake::{self, Kind};
    use brigalow_crypto::verify;

    let mut ca_file: Option<&std::ffi::OsStr> = None;
    let mut sig_file: Option<&std::ffi::OsStr> = None;
    let mut as_json = false;
    let mut artifact_path: Option<&std::ffi::OsStr> = None;
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let arg = args[i].as_os_str();
        if !flags_done && arg == "--" {
            flags_done = true;
            i += 1;
            continue;
        }
        if !flags_done && arg == "--json" {
            as_json = true;
            i += 1;
            continue;
        }
        if !flags_done && arg.to_str().is_some_and(|s| s.starts_with("--")) {
            if i + 1 >= args.len() {
                return Err(USAGE.into());
            }
            match arg.to_str() {
                Some("--ca-file") if ca_file.is_none() => ca_file = Some(args[i + 1].as_os_str()),
                Some("--signature") if sig_file.is_none() => {
                    sig_file = Some(args[i + 1].as_os_str());
                }
                _ => return Err(USAGE.into()),
            }
            i += 2;
        } else {
            if artifact_path.replace(arg).is_some() {
                return Err(USAGE.into());
            }
            i += 1;
        }
    }
    let ca_path = ca_file.ok_or_else(|| USAGE.to_string())?;
    let artifact_path = artifact_path.ok_or_else(|| USAGE.to_string())?;

    let read_capped =
        |path: &std::ffi::OsStr, max: usize, label: &str| -> Result<Vec<u8>, String> {
            let mut buf = Vec::new();
            std::fs::File::open(path)
                .map_err(|_| format!("cannot open {label}"))?
                .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|_| format!("cannot read {label}"))?;
            if buf.len() > max {
                return Err(format!("{label} exceeds size limit"));
            }
            Ok(buf)
        };

    let ca_bytes = read_capped(ca_path, 262_144, "CA file")?;
    let anchors = verify::parse_anchors(&ca_bytes)
        .map_err(|_| "invalid PEM or DER trust anchor in --ca-file".to_string())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock before Unix epoch".to_string())?
        .as_secs();

    let name = std::path::Path::new(artifact_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let artifact = read_capped(artifact_path, 50 * 1_048_576, "artifact")?;

    let verified = if let Some(sig_path) = sig_file {
        let sig_bytes = read_capped(sig_path, 1_048_576, "signature file")?;
        verify::verify_detached_cms(&artifact, &sig_bytes, &anchors, now).map_err(|_| {
            "detached CMS signature or certificate chain verification failed".to_string()
        })?
    } else if intake::file_type(name).is_some() {
        match intake::kind(name) {
            Kind::Script => verify::verify_powershell(&artifact, &anchors, now)
                .map_err(|_| "PowerShell Authenticode verification failed".to_string())?,
            Kind::Macros => verify::verify_office_macro(name, &artifact, &anchors, now)
                .map_err(|_| "Office Macro V3 signature verification failed (unsigned, legacy V1/V2, tampered, or untrusted CA)".to_string())?,
            Kind::Program => verify::verify_program(name, &artifact, &anchors, now)
                .map_err(|_| "Windows Authenticode signature verification failed".to_string())?,
        }
    } else {
        return Err(
            "unsupported embedded format; pass --signature <file.p7s> for detached CMS verification"
                .into(),
        );
    };

    if as_json {
        let payload = serde_json::json!({
            "verified": true,
            "kind": verified.kind.as_str(),
            "kind_label": verified.kind.label(),
            "subject": verified.subject,
            "issuer": verified.issuer,
            "serial_hex": verified.serial_hex,
            "cert_sha256_hex": verified.cert_sha256_hex,
            "not_after": verified.not_after,
            "algorithm": format!("{:?}", verified.algorithm),
            "has_timestamp": verified.has_timestamp,
            "artifact_sha256": verified.artifact_sha256,
        });
        Ok(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()))
    } else {
        Ok(format!(
            "Verified {} signature\n  Subject:   {}\n  Issuer:    {}\n  Algorithm: {:?}\n  Timestamp: {}\n  SHA-256:   {}",
            verified.kind.label(),
            verified.subject,
            verified.issuer,
            verified.algorithm,
            if verified.has_timestamp { "RFC 3161 present" } else { "none" },
            verified.artifact_sha256
        ))
    }
}

fn verify_attestation(args: &[std::ffi::OsString]) -> Result<String, String> {
    use brigalow_core::keys::Algorithm;
    use sha2::{Digest, Sha256};
    let mut public_key: Option<&std::ffi::OsStr> = None;
    let mut artifact: Option<&std::ffi::OsStr> = None;
    let mut algorithm = Algorithm::P256;
    let mut envelope_path: Option<&std::ffi::OsStr> = None;
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let arg = args[i].as_os_str();
        if !flags_done && arg == "--" {
            flags_done = true;
            i += 1;
            continue;
        }
        if !flags_done && arg.to_str().is_some_and(|s| s.starts_with("--")) {
            if i + 1 >= args.len() {
                return Err(USAGE.into());
            }
            match arg.to_str() {
                Some("--public-key") if public_key.is_none() => {
                    public_key = Some(args[i + 1].as_os_str());
                }
                Some("--artifact") if artifact.is_none() => {
                    artifact = Some(args[i + 1].as_os_str());
                }
                Some("--algorithm") => {
                    algorithm = match args[i + 1].to_str() {
                        Some("p256") => Algorithm::P256,
                        Some("rsa3072") => Algorithm::Rsa3072,
                        Some("ed25519") => Algorithm::Ed25519,
                        _ => return Err("algorithm must be p256, rsa3072, or ed25519".into()),
                    };
                }
                _ => return Err(USAGE.into()),
            }
            i += 2;
        } else {
            if envelope_path.replace(arg).is_some() {
                return Err(USAGE.into());
            }
            i += 1;
        }
    }
    let public_key_path = public_key.ok_or_else(|| USAGE.to_string())?;
    let envelope_path = envelope_path.ok_or_else(|| USAGE.to_string())?;

    let mut pub_bytes = Vec::new();
    std::fs::File::open(public_key_path)
        .map_err(|_| "cannot open public key")?
        .take(65537)
        .read_to_end(&mut pub_bytes)
        .map_err(|_| "cannot read public key")?;
    if pub_bytes.is_empty() || pub_bytes.len() > 65536 {
        return Err("invalid public key file".into());
    }

    let mut env_bytes = Vec::new();
    std::fs::File::open(envelope_path)
        .map_err(|_| "cannot open DSSE envelope")?
        .take(2_097_153)
        .read_to_end(&mut env_bytes)
        .map_err(|_| "cannot read DSSE envelope")?;
    if env_bytes.len() > 2_097_152 {
        return Err("DSSE envelope too large".into());
    }
    let envelope: serde_json::Value =
        serde_json::from_slice(&env_bytes).map_err(|_| "DSSE envelope is not valid JSON")?;

    let expected_sha256 = if let Some(art_path) = artifact {
        let mut reader =
            std::fs::File::open(art_path).map_err(|_| "cannot open artifact for hashing")?;
        let mut hash = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = reader.read(&mut buf).map_err(|_| "cannot hash artifact")?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
        }
        let digest = hash.finalize();
        Some(
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        )
    } else {
        None
    };

    let verified = brigalow_crypto::attestation::verify_dsse(
        &envelope,
        algorithm,
        &pub_bytes,
        expected_sha256.as_deref(),
    )
    .map_err(|_| "DSSE attestation signature or digest verification failed".to_string())?;
    Ok(format!(
        "Verified DSSE v1 attestation ({}) for {} [sha256:{}] signed by key {}",
        verified.predicate_type, verified.subject_name, verified.subject_sha256, verified.key_id
    ))
}

type AuditVerifyArgs<'a> = (
    &'a std::ffi::OsStr,
    Option<(&'a std::ffi::OsStr, &'a std::ffi::OsStr)>,
);

fn parse_audit_verify(args: &[std::ffi::OsString]) -> Result<AuditVerifyArgs<'_>, ()> {
    let mut export = None;
    let mut checkpoint = None;
    let mut public_key = None;
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let arg = args[i].as_os_str();
        if !flags_done && arg == "--" {
            flags_done = true;
            i += 1;
            continue;
        }
        if !flags_done && arg.to_str().is_some_and(|s| s.starts_with("--")) {
            if i + 1 >= args.len() {
                return Err(());
            }
            match arg.to_str() {
                Some("--checkpoint") if checkpoint.is_none() => {
                    checkpoint = Some(args[i + 1].as_os_str());
                }
                Some("--public-key") if public_key.is_none() => {
                    public_key = Some(args[i + 1].as_os_str());
                }
                _ => return Err(()),
            }
            i += 2;
        } else {
            if export.replace(arg).is_some() {
                return Err(());
            }
            i += 1;
        }
    }
    let export = export.ok_or(())?;
    let pair = match (checkpoint, public_key) {
        (None, None) => None,
        (Some(c), Some(p)) => Some((c, p)),
        _ => return Err(()),
    };
    Ok((export, pair))
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.first().is_some_and(|arg| arg == "sign") {
        return match sign::run(&args[1..]).await {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if args.first().is_some_and(|arg| arg == "scan") {
        return match scan::run(&args[1..]).await {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if args.first().is_some_and(|arg| arg == "verify") {
        if args.len() == 2 && (args[1] == "--help" || args[1] == "-h") {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        return match verify_artifact(&args[1..]) {
            Ok(msg) => {
                println!("{msg}");
                std::process::ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if args.first().is_some_and(|arg| arg == "attestation") {
        if (args.len() == 2 && (args[1] == "--help" || args[1] == "-h"))
            || (args.len() == 3 && args[1] == "verify" && (args[2] == "--help" || args[2] == "-h"))
        {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        if args.len() < 3 || args[1] != "verify" {
            eprintln!("{USAGE}");
            return std::process::ExitCode::FAILURE;
        }
        return match verify_attestation(&args[2..]) {
            Ok(msg) => {
                println!("{msg}");
                std::process::ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("brig {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    if args.first().is_some_and(|a| a == "audit")
        && ((args.len() == 2 && (args[1] == "--help" || args[1] == "-h"))
            || (args.len() == 3 && args[1] == "verify" && (args[2] == "--help" || args[2] == "-h")))
    {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.len() < 3 || args[0] != "audit" || args[1] != "verify" {
        eprintln!("{USAGE}");
        return std::process::ExitCode::FAILURE;
    }
    let Ok((export, checkpoint)) = parse_audit_verify(&args[2..]) else {
        eprintln!("{USAGE}");
        return std::process::ExitCode::FAILURE;
    };
    match verify(export, checkpoint) {
        Ok(count) => {
            if checkpoint.is_some() {
                println!("Verified {count} audit entries and exact signed checkpoint.");
            } else {
                println!(
                    "Verified {count} audit entries (chain integrity only; no signed checkpoint)."
                );
            }
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_audit_verify_accepts_flexible_flag_order_and_double_dash() {
        let a = os(&["export.jsonl"]);
        assert_eq!(
            parse_audit_verify(&a),
            Ok((OsStr::new("export.jsonl"), None))
        );

        let b = os(&[
            "export.jsonl",
            "--checkpoint",
            "c.json",
            "--public-key",
            "k.der",
        ]);
        assert_eq!(
            parse_audit_verify(&b),
            Ok((
                OsStr::new("export.jsonl"),
                Some((OsStr::new("c.json"), OsStr::new("k.der")))
            ))
        );

        let c = os(&[
            "--public-key",
            "k.der",
            "--checkpoint",
            "c.json",
            "--",
            "--weird.jsonl",
        ]);
        assert_eq!(
            parse_audit_verify(&c),
            Ok((
                OsStr::new("--weird.jsonl"),
                Some((OsStr::new("c.json"), OsStr::new("k.der")))
            ))
        );

        // Missing pair, unknown flags, duplicate flags, or extra positionals are rejected.
        assert!(parse_audit_verify(&os(&["export.jsonl", "--checkpoint", "c.json"])).is_err());
        assert!(parse_audit_verify(&os(&["export.jsonl", "--unknown", "x"])).is_err());
        assert!(parse_audit_verify(&os(&[
            "export.jsonl",
            "--checkpoint",
            "a.json",
            "--checkpoint",
            "b.json",
            "--public-key",
            "k.der",
        ]))
        .is_err());
        assert!(parse_audit_verify(&os(&["a.jsonl", "b.jsonl"])).is_err());
        assert!(parse_audit_verify(&os(&[])).is_err());
    }

    #[test]
    fn verify_attestation_verifies_signed_sbom_and_rejects_wrong_artifact() {
        use brigalow_core::{
            keys::{Algorithm, DigestAlgorithm},
            policy::{Format, RequestState, SignRequest, Submission},
            Purpose,
        };
        use brigalow_crypto::{software::Software, KeyBackend};
        use sha2::{Digest, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let artifact_path = dir.path().join("release.bin");
        let wrong_path = dir.path().join("other.bin");
        std::fs::write(&artifact_path, b"signed release payload").unwrap();
        std::fs::write(&wrong_path, b"tampered release payload").unwrap();
        let digest: [u8; 32] = Sha256::digest(b"signed release payload").into();

        let backend = Software::new(true).unwrap();
        let key = backend
            .generate(Algorithm::P256, Purpose::Attestation)
            .unwrap();
        let pub_path = dir.path().join("attest.der");
        std::fs::write(&pub_path, backend.public_key(&key).unwrap()).unwrap();

        let req = SignRequest {
            submission: Submission {
                request_id: uuid::Uuid::new_v4(),
                policy: uuid::Uuid::new_v4(),
                digest_alg: DigestAlgorithm::Sha256,
                digest,
                artifact_name: "release.bin".into(),
                format: Format::Raw,
                metadata: Default::default(),
                sbom: Some(serde_json::json!({
                    "spdxVersion": "SPDX-2.3",
                    "SPDXID": "SPDXRef-DOCUMENT",
                    "name": "release-sbom",
                    "packages": [{"name": "brigalow", "SPDXID": "SPDXRef-Pkg"}]
                })),
            },
            project: uuid::Uuid::new_v4(),
            requester: "ci".into(),
            verified_claims: Default::default(),
            state: RequestState::Signing,
            policy: None,
            key: None,
            output: None,
            timestamp: None,
            failure: None,
            approval: None,
            principal: None,
            window: None,
            gate_results: vec![],
            attestation: None,
            sbom_attestation: None,
        };
        let env = brigalow_crypto::attestation::sbom(&backend, &key, &req).unwrap();
        let env_path = dir.path().join("release.sbom.dsse.json");
        std::fs::write(&env_path, serde_json::to_vec(&env).unwrap()).unwrap();

        let ok = verify_attestation(&os(&[
            "--public-key",
            pub_path.to_str().unwrap(),
            "--algorithm",
            "p256",
            "--artifact",
            artifact_path.to_str().unwrap(),
            "--",
            env_path.to_str().unwrap(),
        ]))
        .unwrap();
        assert!(ok.contains("https://spdx.dev/Document") && ok.contains("release.bin"));

        assert!(verify_attestation(&os(&[
            "--public-key",
            pub_path.to_str().unwrap(),
            "--artifact",
            wrong_path.to_str().unwrap(),
            env_path.to_str().unwrap(),
        ]))
        .is_err());
    }
}
