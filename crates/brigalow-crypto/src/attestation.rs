//! DSSE framing is protocol encoding; signatures use the configured custody backend.
use crate::{Error, Key, KeyBackend, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::{
    build::{Build, Provenance},
    policy::SignRequest,
};
use serde_json::{json, Value};

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

/// Whether a build record is about the signed file that people download, and not only about the hash that was signed. Version
/// 1.122 made the second kind for uploads too. Nobody can compare those with their file.
pub fn is_about_a_file(envelope: &Value) -> bool {
    let payload = envelope["payload"].as_str();
    let payload = payload.and_then(|p| STANDARD.decode(p).ok());
    let statement = payload.and_then(|p| serde_json::from_slice::<Value>(&p).ok());
    statement.is_some_and(|s| {
        let made_from = &s["predicate"]["buildDefinition"]["internalParameters"]["unsignedSha256"];
        made_from.as_str().is_some_and(is_sha256_hex)
    })
}
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn verified_claims(request: &SignRequest) -> Result<Provenance> {
    if let Some(principal) = &request.principal {
        let build = Build::of(principal).ok_or(Error::Unavailable)?;
        return build.provenance(principal).ok_or(Error::Unavailable);
    }
    let claims = &request.verified_claims;
    let claim = |name| {
        claims
            .get(name)
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .ok_or(Error::Unavailable)
    };
    Ok(Provenance {
        issuer: claim("iss")?,
        subject: claim("sub")?,
        repository: claim("repository")?,
        commit: claim("sha")?,
        workflow: claim("workflow")?,
        reference: claims.get("ref").filter(|s| !s.trim().is_empty()).cloned(),
    })
}

fn sign_provenance(
    backend: &dyn KeyBackend,
    key: &Key,
    request: &SignRequest,
    subject_name: &str,
    subject_sha256: &str,
    internal_parameters: Value,
) -> Result<Value> {
    if key.purpose != brigalow_core::Purpose::Attestation {
        return Err(Error::Unavailable);
    }
    if subject_name.trim().is_empty() || !is_sha256_hex(subject_sha256) {
        return Err(Error::Algorithm);
    }
    let claims = verified_claims(request)?;
    let payload = serde_json::to_vec(&json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": subject_name, "digest": {"sha256": subject_sha256}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/yumaitau/brigalow/blob/main/docs/attestation-v1.md",
                "externalParameters": {
                    "repository": claims.repository,
                    "commit": claims.commit,
                    "workflow": claims.workflow,
                    "ref": claims.reference
                },
                "internalParameters": internal_parameters,
                "resolvedDependencies": [{"name": claims.repository, "digest": {"gitCommit": claims.commit}}]
            },
            "runDetails": {
                "builder": {"id": claims.issuer},
                "metadata": {"invocationId": request.submission.request_id.to_string()},
                "byproducts": [{
                    "name": "verified-identity",
                    "content": STANDARD.encode(
                        serde_json::to_vec(&json!({
                            "issuer": claims.issuer,
                            "subject": claims.subject,
                            "workflow": claims.workflow
                        }))
                        .map_err(|_| Error::Algorithm)?
                    )
                }]
            }
        }
    }))
    .map_err(|_| Error::Algorithm)?;
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        PAYLOAD_TYPE.len(),
        PAYLOAD_TYPE,
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(&payload);
    let signature = backend.sign_message(key, &pae)?;
    crate::audit::verify_message(key.algorithm, &backend.public_key(key)?, &pae, &signature)?;
    Ok(json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": STANDARD.encode(payload),
        "signatures": [{"keyid": key.id.to_string(), "sig": STANDARD.encode(signature)}]
    }))
}

/// Builds and signs a DSSE provenance envelope for a digest signing request.
pub fn provenance(backend: &dyn KeyBackend, key: &Key, request: &SignRequest) -> Result<Value> {
    // The record calls it SHA-256, so it has to be one.
    if !request.submission.digest_alg.is_usual() {
        return Err(Error::Algorithm);
    }
    let digest = request
        .submission
        .digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    sign_provenance(
        backend,
        key,
        request,
        &request.submission.artifact_name,
        &digest,
        json!({}),
    )
}

/// Builds and signs a DSSE provenance envelope for an uploaded file.
/// `signed_sha256` is the SHA-256 of the exact signed file served for download;
/// `unsigned_sha256` is the verified SHA-256 of the stored unsigned upload.
pub fn provenance_for_file(
    backend: &dyn KeyBackend,
    key: &Key,
    request: &SignRequest,
    subject_name: &str,
    signed_sha256: &str,
    unsigned_sha256: &str,
) -> Result<Value> {
    if !is_sha256_hex(unsigned_sha256) {
        return Err(Error::Algorithm);
    }
    sign_provenance(
        backend,
        key,
        request,
        subject_name,
        signed_sha256,
        json!({"unsignedSha256": unsigned_sha256}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::Software;
    use brigalow_core::{
        keys::{Algorithm, DigestAlgorithm},
        policy::{Format, RequestState, Submission},
        rbac::{Principal, Role},
        Purpose,
    };
    use std::collections::BTreeMap;
    use uuid::Uuid;

    fn workload_request(
        issuer: &str,
        claims: &[(&str, &str)],
        digest_alg: DigestAlgorithm,
    ) -> SignRequest {
        let claims: BTreeMap<String, String> = claims
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let actor = serde_json::to_string(&(issuer, "workload")).unwrap();
        let principal = Principal {
            org_id: Uuid::new_v4(),
            credential_owner: None,
            actor: actor.clone(),
            roles: vec![Role::Submitter],
            scope: None,
            human: false,
            claims: claims.clone(),
            in_projects: Default::default(),
            groups: Default::default(),
        };
        SignRequest {
            submission: Submission {
                request_id: Uuid::new_v4(),
                policy: Uuid::new_v4(),
                digest_alg,
                digest: vec![0xab; digest_alg.length()],
                artifact_name: "Get-Report.ps1".into(),
                format: Format::Raw,
                metadata: BTreeMap::from([
                    ("repository".into(), "attacker/fake".into()),
                    (
                        "sha".into(),
                        "0000000000000000000000000000000000000000".into(),
                    ),
                ]),
            },
            project: Uuid::new_v4(),
            requester: actor,
            verified_claims: claims,
            state: RequestState::Signing,
            policy: None,
            key: None,
            output: None,
            timestamp: None,
            failure: None,
            approval: None,
            principal: Some(principal),
            window: None,
            gate_results: vec![],
            attestation: None,
        }
    }

    fn verify_envelope(backend: &dyn KeyBackend, key: &Key, envelope: &Value) -> Value {
        let payload_type = envelope["payloadType"].as_str().unwrap();
        assert_eq!(payload_type, PAYLOAD_TYPE);
        let payload = STANDARD
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap();
        let sig = STANDARD
            .decode(envelope["signatures"][0]["sig"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            envelope["signatures"][0]["keyid"].as_str().unwrap(),
            key.id.to_string()
        );
        let mut pae = format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload.len()
        )
        .into_bytes();
        pae.extend_from_slice(&payload);
        let pub_key = backend.public_key(key).unwrap();
        crate::audit::verify_message(key.algorithm, &pub_key, &pae, &sig).unwrap();
        // Tampering with PAE fails verification.
        let mut bad_pae = pae;
        *bad_pae.last_mut().unwrap() ^= 0xff;
        assert!(crate::audit::verify_message(key.algorithm, &pub_key, &bad_pae, &sig).is_err());
        serde_json::from_slice(&payload).unwrap()
    }

    /// AT-ATT-02: what the guide tells people to run, word for word. It may only say "Good" if everything fits.
    #[cfg(unix)]
    #[test]
    fn the_guides_check_of_a_build_record_never_passes_by_mistake() {
        use sha2::{Digest, Sha256};
        let guide = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/attestation-v1.md");
        let guide = std::fs::read_to_string(guide).unwrap();
        let script = guide.split("```bash\n").skip(1);
        let script = script.map(|b| b.split("```").next().unwrap());
        let script = script
            .filter(|b| b.contains("# check-record.sh"))
            .collect::<Vec<_>>();
        assert_eq!(script.len(), 1);
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let write = |name: &str, bytes: &[u8]| std::fs::write(d.join(name), bytes).unwrap();
        write("check-record.sh", script[0].as_bytes());

        const GITHUB: &str = "https://token.actions.githubusercontent.com";
        let commit = "1".repeat(40);
        let backend = Software::new(true).unwrap();
        let key = |algorithm| backend.generate(algorithm, Purpose::Attestation).unwrap();
        let (ours, theirs) = (key(Algorithm::Rsa3072), key(Algorithm::Rsa3072));
        write("key", &backend.public_key(&ours).unwrap());
        let request = workload_request(
            GITHUB,
            &[
                ("iss", GITHUB),
                ("sub", "repo:example/tools:ref:refs/heads/main"),
                ("repository", "example/tools"),
                ("ref", "refs/heads/main"),
                ("sha", &commit),
                ("workflow", "Sign"),
            ],
            DigestAlgorithm::Sha256,
        );
        let record_of = |key: &Key, file: &[u8]| {
            let hash: String = Sha256::digest(file)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            provenance_for_file(
                &backend,
                key,
                &request,
                "Get-Report.ps1",
                &hash,
                &"b".repeat(64),
            )
            .unwrap()
        };
        let (file, other) = (b"Get-Date\r\n".as_slice(), b"Get-Date #\r\n".as_slice());
        write("file", file);
        write("other", other);
        let good = record_of(&ours, file);
        write("record", good.to_string().as_bytes());

        let run = |args: &[&str]| {
            let out = std::process::Command::new("bash")
                .current_dir(d)
                .arg("check-record.sh")
                .args(args)
                .output()
                .unwrap();
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            (out.status.success(), text(&out.stdout), text(&out.stderr))
        };
        let fits = ["file", "record", "key", GITHUB, "example/tools", &commit];
        let (ok, said, wrong) = run(&fits);
        assert!(ok && said.starts_with("Good: "), "{said}{wrong}");
        assert!(said.contains("example/tools") && said.contains("refs/heads/main"));

        // What the guide used to leave behind, from a check of the file that does fit.
        let payload = STANDARD.decode(good["payload"].as_str().unwrap()).unwrap();
        let mut signed = format!(
            "DSSEv1 {} {PAYLOAD_TYPE} {} ",
            PAYLOAD_TYPE.len(),
            payload.len()
        );
        signed.push_str(std::str::from_utf8(&payload).unwrap());
        let signature = STANDARD
            .decode(good["signatures"][0]["sig"].as_str().unwrap())
            .unwrap();
        for (name, left) in [
            ("pae.bin", signed.as_bytes()),
            ("signed", signed.as_bytes()),
            ("sig.bin", &signature),
            ("signature", &signature),
            ("payload", &payload),
        ] {
            write(name, left);
        }

        // The record says it's for the other file, and nobody has signed that.
        let mut swapped = good.clone();
        let for_other = record_of(&ours, other);
        swapped["payload"] = for_other["payload"].clone();
        let mut another_kind = good.clone();
        another_kind["payloadType"] = "text/plain".into();
        let mut unsigned = good.clone();
        unsigned["signatures"] = serde_json::json!([]);
        let whole = good.to_string();
        for (name, bytes) in [
            ("swapped", swapped.to_string()),
            ("another-key", record_of(&theirs, file).to_string()),
            ("another-kind", another_kind.to_string()),
            ("unsigned", unsigned.to_string()),
            ("cut-off", whole[..whole.len() / 2].to_string()),
            ("empty", String::new()),
            ("a-list", "[]".into()),
        ] {
            write(name, bytes.as_bytes());
        }
        let with = |at: usize, what: &'static str| {
            let mut args = fits;
            args[at] = what;
            args
        };
        let all = [
            with(0, "other"),
            with(0, "missing"),
            with(1, "swapped"),
            with(1, "another-key"),
            with(1, "another-kind"),
            with(1, "unsigned"),
            with(1, "cut-off"),
            with(1, "empty"),
            with(1, "a-list"),
            with(1, "missing"),
            with(2, "file"),
            with(2, "missing"),
            with(3, "https://gitlab.example"),
            with(4, "example/other"),
            with(5, "2222222222222222222222222222222222222222"),
        ];
        for args in &all {
            let (ok, said, wrong) = run(args);
            assert!(
                !ok && said.is_empty() && !wrong.is_empty(),
                "{args:?}: {said}"
            );
        }
        // Both files wrong in the same way still isn't good: the other file, with its record changed to fit.
        let mut args = with(0, "other");
        args[1] = "swapped";
        let (ok, said, _) = run(&args);
        assert!(!ok && said.is_empty(), "{said}");
        for few in [&fits[..0], &fits[..3], &fits[..5]] {
            let (ok, said, _) = run(few);
            assert!(!ok && said.is_empty());
        }
    }

    #[test]
    fn provenance_for_file_works_across_ci_systems_and_algorithms() {
        let backend = Software::new(true).unwrap();
        let signed_hex = "a".repeat(64);
        let unsigned_hex = "b".repeat(64);

        let gh_iss = "https://token.actions.githubusercontent.com";
        let gl_iss = "https://gitlab.example";
        let ado_iss = "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6";

        let cases = [
            (
                Algorithm::P256,
                DigestAlgorithm::Sha256,
                workload_request(
                    gh_iss,
                    &[
                        ("iss", gh_iss),
                        ("sub", "repo:acme/scripts:ref:refs/heads/main"),
                        ("repository", "acme/scripts"),
                        ("ref", "refs/heads/main"),
                        ("sha", "1111111111111111111111111111111111111111"),
                        ("workflow", "Sign"),
                    ],
                    DigestAlgorithm::Sha256,
                ),
                "acme/scripts",
                "1111111111111111111111111111111111111111",
                "Sign",
                Some("refs/heads/main"),
            ),
            (
                Algorithm::Ed25519,
                DigestAlgorithm::Sha384,
                workload_request(
                    gl_iss,
                    &[
                        ("iss", gl_iss),
                        ("sub", "project_path:acme/scripts:ref_type:branch:ref:main"),
                        ("project_path", "acme/scripts"),
                        ("ref", "main"),
                        ("ref_type", "branch"),
                        ("sha", "2222222222222222222222222222222222222222"),
                        (
                            "ci_config_ref_uri",
                            "gitlab.example/acme/scripts//.gitlab-ci.yml@refs/heads/main",
                        ),
                    ],
                    DigestAlgorithm::Sha384,
                ),
                "acme/scripts",
                "2222222222222222222222222222222222222222",
                "gitlab.example/acme/scripts//.gitlab-ci.yml@refs/heads/main",
                Some("main"),
            ),
            (
                Algorithm::Rsa3072,
                DigestAlgorithm::Sha512,
                workload_request(
                    ado_iss,
                    &[
                        ("iss", ado_iss),
                        ("sub", "p://example/tools/Sign scripts"),
                        (
                            "rpo_uri",
                            "https://example@dev.azure.com/example/tools/_git/scripts",
                        ),
                        ("rpo_ref", "refs/heads/main"),
                        ("rpo_ver", "3333333333333333333333333333333333333333"),
                    ],
                    DigestAlgorithm::Sha512,
                ),
                "https://dev.azure.com/example/tools/_git/scripts",
                "3333333333333333333333333333333333333333",
                "Sign scripts",
                Some("refs/heads/main"),
            ),
        ];

        for (alg, _, req, expected_repo, expected_sha, expected_wf, expected_ref) in cases {
            let key = backend.generate(alg, Purpose::Attestation).unwrap();
            let env = provenance_for_file(
                &backend,
                &key,
                &req,
                "Get-Report.ps1",
                &signed_hex,
                &unsigned_hex,
            )
            .unwrap();
            let statement = verify_envelope(&backend, &key, &env);
            assert_eq!(statement["subject"][0]["name"], "Get-Report.ps1");
            assert_eq!(statement["subject"][0]["digest"]["sha256"], signed_hex);
            let bd = &statement["predicate"]["buildDefinition"];
            assert_eq!(bd["externalParameters"]["repository"], expected_repo);
            assert_eq!(bd["externalParameters"]["commit"], expected_sha);
            assert_eq!(bd["externalParameters"]["workflow"], expected_wf);
            assert_eq!(bd["externalParameters"]["ref"], json!(expected_ref));
            assert_eq!(bd["internalParameters"]["unsignedSha256"], unsigned_hex);
            assert!(is_about_a_file(&env));
            // Attacker metadata never leaks into the build record.
            assert!(!statement.to_string().contains("attacker"));
        }
    }

    #[test]
    fn rejects_non_attestation_keys_humans_tokens_and_invalid_hashes() {
        let backend = Software::new(true).unwrap();
        let att_key = backend
            .generate(Algorithm::P256, Purpose::Attestation)
            .unwrap();
        let intake_key = backend.generate(Algorithm::P256, Purpose::Intake).unwrap();
        let gh_iss = "https://token.actions.githubusercontent.com";
        let req = workload_request(
            gh_iss,
            &[
                ("iss", gh_iss),
                ("sub", "repo:acme/scripts:ref:refs/heads/main"),
                ("repository", "acme/scripts"),
                ("sha", "1111111111111111111111111111111111111111"),
                ("workflow", "Sign"),
            ],
            DigestAlgorithm::Sha256,
        );
        // A record of the hash that was signed, as 1.122 made for uploads too, and something that isn't a record.
        let hash_only = provenance(&backend, &att_key, &req).unwrap();
        assert!(!is_about_a_file(&hash_only) && !is_about_a_file(&json!({"payload": "no"})));
        let good = "a".repeat(64);
        assert!(provenance_for_file(&backend, &intake_key, &req, "a.ps1", &good, &good).is_err());
        assert!(provenance_for_file(&backend, &att_key, &req, "a.ps1", "short", &good).is_err());
        assert!(provenance_for_file(&backend, &att_key, &req, "a.ps1", &good, "SHORT").is_err());
        assert!(provenance_for_file(&backend, &att_key, &req, "  ", &good, &good).is_err());

        let mut human_req = req.clone();
        human_req.principal.as_mut().unwrap().human = true;
        assert!(
            provenance_for_file(&backend, &att_key, &human_req, "a.ps1", &good, &good).is_err()
        );

        let mut token_req = req;
        token_req.principal.as_mut().unwrap().actor = format!("api:{}", Uuid::new_v4());
        assert!(
            provenance_for_file(&backend, &att_key, &token_req, "a.ps1", &good, &good).is_err()
        );
    }
}
