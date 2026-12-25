//! DSSE framing is protocol encoding; signatures use the configured custody backend.
use crate::{Algorithm, Error, Key, KeyBackend, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::policy::SignRequest;
use serde_json::{json, Value};
use uuid::Uuid;

pub const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    pae.extend_from_slice(payload);
    pae
}

fn sign_statement(backend: &dyn KeyBackend, key: &Key, statement: &Value) -> Result<Value> {
    if key.purpose != brigalow_core::Purpose::Attestation {
        return Err(Error::Unavailable);
    }
    let payload = serde_json::to_vec(statement).map_err(|_| Error::Algorithm)?;
    let pae = dsse_pae(PAYLOAD_TYPE, &payload);
    let signature = backend.sign_message(key, &pae)?;
    crate::audit::verify_message(key.algorithm, &backend.public_key(key)?, &pae, &signature)?;
    Ok(json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": STANDARD.encode(payload),
        "signatures": [{
            "keyid": key.id.to_string(),
            "sig": STANDARD.encode(signature)
        }]
    }))
}

pub fn provenance(backend: &dyn KeyBackend, key: &Key, request: &SignRequest) -> Result<Value> {
    if key.purpose != brigalow_core::Purpose::Attestation {
        return Err(Error::Unavailable);
    }
    let claims = &request.verified_claims;
    let claim = |name| {
        claims
            .get(name)
            .filter(|s| !s.is_empty())
            .ok_or(Error::Unavailable)
    };
    let issuer = claim("iss")?;
    let actor = claim("sub")?;
    let repository = claim("repository")?;
    let commit = claim("sha")?;
    let workflow = claim("workflow")?;
    let digest = request
        .submission
        .digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let statement = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": request.submission.artifact_name, "digest": {"sha256": digest}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://github.com/yumaitau/brigalow/blob/main/docs/attestation-v1.md",
                "externalParameters": {"repository": repository, "commit": commit, "workflow": workflow, "ref": claims.get("ref")},
                "internalParameters": {},
                "resolvedDependencies": [{"name": repository, "digest": {"gitCommit": commit}}]
            },
            "runDetails": {
                "builder": {"id": issuer},
                "metadata": {"invocationId": request.submission.request_id.to_string()},
                "byproducts": [{
                    "name": "verified-identity",
                    "content": STANDARD.encode(
                        serde_json::to_vec(&json!({"issuer": issuer, "subject": actor, "workflow": workflow}))
                            .map_err(|_| Error::Algorithm)?
                    )
                }]
            }
        }
    });
    sign_statement(backend, key, &statement)
}

/// Wraps a validated CycloneDX or SPDX JSON SBOM in an in-toto v1 Statement and signs it as a
/// DSSE v1 envelope bound to the signed artifact's SHA-256 digest.
pub fn sbom(backend: &dyn KeyBackend, key: &Key, request: &SignRequest) -> Result<Value> {
    let sbom_doc = request.submission.sbom.as_ref().ok_or(Error::Unavailable)?;
    let digest = request
        .submission
        .digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let statement =
        brigalow_core::sbom::statement(&request.submission.artifact_name, &digest, sbom_doc)
            .map_err(|_| Error::Algorithm)?;
    sign_statement(backend, key, &statement)
}

/// Verified contents of a DSSE v1 in-toto Statement envelope (SLSA provenance or CycloneDX/SPDX SBOM).
#[derive(Debug, Clone)]
pub struct VerifiedEnvelope {
    pub predicate_type: String,
    pub subject_name: String,
    pub subject_sha256: String,
    pub key_id: Uuid,
    pub statement: Value,
}

/// Cryptographically verifies a DSSE v1 envelope and its in-toto v1 Statement subject binding.
pub fn verify_dsse(
    envelope: &Value,
    algorithm: Algorithm,
    public_key: &[u8],
    expected_artifact_sha256: Option<&str>,
) -> Result<VerifiedEnvelope> {
    let payload_type = envelope["payloadType"].as_str().ok_or(Error::Certificate)?;
    if payload_type != PAYLOAD_TYPE {
        return Err(Error::Certificate);
    }
    let payload_b64 = envelope["payload"].as_str().ok_or(Error::Certificate)?;
    let payload = STANDARD
        .decode(payload_b64)
        .map_err(|_| Error::Certificate)?;
    if payload.is_empty() || payload.len() > 1_048_576 {
        return Err(Error::Certificate);
    }
    let sigs = envelope["signatures"]
        .as_array()
        .filter(|s| !s.is_empty() && s.len() <= 8)
        .ok_or(Error::Certificate)?;
    let pae = dsse_pae(payload_type, &payload);
    let mut verified_key_id = None;
    for entry in sigs {
        let Some(sig_b64) = entry["sig"].as_str() else {
            continue;
        };
        let Ok(sig) = STANDARD.decode(sig_b64) else {
            continue;
        };
        if crate::audit::verify_message(algorithm, public_key, &pae, &sig).is_ok() {
            let key_id = entry["keyid"]
                .as_str()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(Error::Certificate)?;
            verified_key_id = Some(key_id);
            break;
        }
    }
    let key_id = verified_key_id.ok_or(Error::Certificate)?;
    let statement: Value = serde_json::from_slice(&payload).map_err(|_| Error::Certificate)?;
    if statement["_type"].as_str() != Some("https://in-toto.io/Statement/v1") {
        return Err(Error::Certificate);
    }
    let predicate_type = statement["predicateType"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Certificate)?
        .to_string();
    let subject = statement["subject"]
        .as_array()
        .and_then(|arr| arr.first())
        .ok_or(Error::Certificate)?;
    let subject_name = subject["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Error::Certificate)?
        .to_string();
    let subject_sha256 = subject["digest"]["sha256"]
        .as_str()
        .filter(|h| h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .ok_or(Error::Certificate)?
        .to_string();
    if let Some(expected) = expected_artifact_sha256 {
        if !subject_sha256.eq_ignore_ascii_case(expected) {
            return Err(Error::Certificate);
        }
    }
    Ok(VerifiedEnvelope {
        predicate_type,
        subject_name,
        subject_sha256,
        key_id,
        statement,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::Software;
    use brigalow_core::{
        keys::DigestAlgorithm,
        policy::{Format, RequestState, Submission},
        Purpose,
    };
    use std::collections::BTreeMap;

    #[test]
    fn sbom_dsse_signs_verifies_and_detects_tampering_and_digest_mismatch() {
        let backend = Software::new(true).unwrap();
        let key = backend
            .generate(Algorithm::P256, Purpose::Attestation)
            .unwrap();
        let public = backend.public_key(&key).unwrap();
        let digest = [0x42u8; 32];
        let digest_hex = "42".repeat(32);
        let cdx = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "brigalow-core", "version": "0.0.1"}]
        });
        let request = SignRequest {
            submission: Submission {
                request_id: Uuid::new_v4(),
                policy: Uuid::new_v4(),
                digest_alg: DigestAlgorithm::Sha256,
                digest,
                artifact_name: "brigalow-release.tar.gz".into(),
                format: Format::Cms,
                metadata: BTreeMap::new(),
                sbom: Some(cdx),
            },
            project: Uuid::new_v4(),
            requester: "ci".into(),
            verified_claims: BTreeMap::new(),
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
        let env = sbom(&backend, &key, &request).unwrap();
        let verified = verify_dsse(&env, Algorithm::P256, &public, Some(&digest_hex)).unwrap();
        assert_eq!(verified.predicate_type, "https://cyclonedx.org/bom");
        assert_eq!(verified.subject_name, "brigalow-release.tar.gz");
        assert_eq!(verified.key_id, key.id);

        // Wrong artifact digest fails verification.
        assert!(verify_dsse(&env, Algorithm::P256, &public, Some(&"00".repeat(32))).is_err());

        // Tampered payload fails cryptographic verification.
        let mut tampered = env.clone();
        let mut raw = STANDARD
            .decode(tampered["payload"].as_str().unwrap())
            .unwrap();
        raw[0] ^= 0x01;
        tampered["payload"] = Value::String(STANDARD.encode(raw));
        assert!(verify_dsse(&tampered, Algorithm::P256, &public, Some(&digest_hex)).is_err());

        // Non-attestation key is refused.
        let wrong_key = backend.generate(Algorithm::P256, Purpose::Test).unwrap();
        assert!(sbom(&backend, &wrong_key, &request).is_err());
    }
}
