//! Policy decisions use verified identity claims, never request metadata.
use crate::{
    keys::{binding_allowed, Algorithm, DigestAlgorithm, KeyRecord, KeyState},
    rbac::{Action, Principal},
    Purpose,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Raw,
    Cms,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Timestamp {
    Disabled,
    Optional,
    Required,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub id: Uuid,
    pub name: String,
    pub project: Uuid,
    pub key: Uuid,
    pub purpose: Purpose,
    pub claims: BTreeMap<String, String>,
    pub algorithms: Vec<Algorithm>,
    pub timestamp: Timestamp,
    #[serde(default)]
    pub approval: Option<crate::approvals::Rule>,
    #[serde(default)]
    pub gates: Vec<String>,
    #[serde(default)]
    pub attestation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_key: Option<Uuid>,
    /// Only for uploads with a key for build records: people and API tokens can use it too, and their files get no record.
    /// Without this only builds can, as in 1.122, which also can't read a policy that has it. So it's left out when it's off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub people_and_tokens: bool,
    /// The hash in the signatures it allows. Left out when it's SHA-256, so that older versions can read the policy. They
    /// refuse one that has it, instead of signing with another hash.
    #[serde(default, skip_serializing_if = "DigestAlgorithm::is_usual")]
    pub digest: DigestAlgorithm,
}
impl Policy {
    pub fn valid(&self) -> bool {
        self.purpose != Purpose::Attestation
            && self.attestation == self.attestation_key.is_some()
            && self.attestation_key != Some(self.key)
            && (!self.people_and_tokens || self.attestation && self.purpose == Purpose::Intake)
            && self.approval.as_ref().is_none_or(|r| r.valid())
            && self.gates.len() <= 8
            && self.gates.iter().all(|g| {
                !g.is_empty()
                    && g.len() <= 64
                    && g.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            && self
                .gates
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == self.gates.len()
            && !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !self.algorithms.is_empty()
            // Only for uploads, where Brigalow works the hash out itself.
            // Their build records use the SHA-256 of the signed file, so another hash works with them too.
            && (self.digest.is_usual()
                || self.purpose == Purpose::Intake
                    && self.algorithms.iter().all(|a| self.digest.suits(*a)))
            && self.algorithms.len() <= 3
            && self
                .algorithms
                .iter()
                .enumerate()
                .all(|(i, a)| !self.algorithms[..i].contains(a))
            && self.claims.len() <= 16
            && self
                .claims
                .iter()
                .all(|(k, v)| !k.is_empty() && k.len() <= 100 && !v.is_empty() && v.len() <= 1024)
            && (matches!(self.purpose, Purpose::Test | Purpose::Intake)
                || ["repository", "ref", "environment"]
                    .iter()
                    .all(|key| self.claims.contains_key(*key))
                    && self
                        .claims
                        .get("ref_protected")
                        .is_some_and(|v| v == "true"))
    }
    /// Whether a request may use this hash. It has to be the policy's own. Macros under a policy for uploads are the one
    /// exception, because they always use SHA-256.
    pub fn accepts(&self, hash: DigestAlgorithm) -> bool {
        hash == self.digest || self.purpose == Purpose::Intake && hash.is_usual()
    }
    /// The key that signs a build record for what this sender sends, if it gets one.
    pub fn record_key_for(&self, sender: Option<&Principal>) -> Option<Uuid> {
        let from_a_build = || sender.and_then(crate::build::Build::of).is_some();
        self.attestation_key
            .filter(|_| !self.people_and_tokens || from_a_build())
    }
    pub fn authorise(
        &self,
        key: &KeyRecord,
        principal: &Principal,
        lab: bool,
    ) -> Result<(), String> {
        if !principal.allows_in(Action::Submit, self.project) {
            return Err("role".into());
        }
        if !principal.permits_scope(self.project, Some(self.id)) {
            return Err("scope".into());
        }
        // Someone turned it off on purpose, so nobody should go looking for a mistake.
        if self.key == key.key.id && matches!(key.state, KeyState::Disabled | KeyState::Retired) {
            return Err("key_off".into());
        }
        if !self.valid()
            || self.key != key.key.id
            || self.project != key.project
            || !binding_allowed(key, self.purpose, lab)
        {
            return Err("key_binding".into());
        }
        if !self.algorithms.contains(&key.key.algorithm) {
            return Err("algorithm".into());
        }
        if self.attestation {
            match crate::build::Build::of(principal) {
                None if self.people_and_tokens => {}
                Some(build) if build.provenance(principal).is_some() => {}
                _ => return Err("attestation_claims_required".into()),
            }
        }
        for (name, value) in &self.claims {
            if principal.claims.get(name) != Some(value) {
                return Err(format!("claim:{name}"));
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub request_id: Uuid,
    pub policy: Uuid,
    pub digest_alg: DigestAlgorithm,
    pub digest: Vec<u8>,
    pub artifact_name: String,
    pub format: Format,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}
impl Submission {
    pub fn valid(&self) -> bool {
        self.digest.len() == self.digest_alg.length()
            && !self.artifact_name.trim().is_empty()
            && self.artifact_name.chars().count() <= 200
            && !self.artifact_name.chars().any(char::is_control)
            && self.metadata.len() <= 16
            && self.metadata.iter().all(|(k, v)| {
                !k.is_empty()
                    && k.len() <= 100
                    && !k.chars().any(char::is_control)
                    && v.len() <= 1024
            })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequestState {
    AwaitingApproval,
    Gating,
    Expired,
    Signing,
    Signed,
    Failed,
    Rejected,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignRequest {
    pub submission: Submission,
    pub project: Uuid,
    pub requester: String,
    pub verified_claims: BTreeMap<String, String>,
    pub state: RequestState,
    pub policy: Option<Policy>,
    pub key: Option<KeyRecord>,
    pub output: Option<Vec<u8>>,
    pub timestamp: Option<Vec<u8>>,
    pub failure: Option<String>,
    #[serde(default)]
    pub approval: Option<crate::approvals::Approval>,
    #[serde(default)]
    pub principal: Option<Principal>,
    #[serde(default)]
    pub window: Option<Uuid>,
    #[serde(default)]
    pub gate_results: Vec<crate::gates::Result>,
    #[serde(default)]
    pub attestation: Option<serde_json::Value>,
}
/// Why a request ended, if whoever sent it took it back.
pub const WITHDRAWN: &str = "withdrawn";
/// Why a request ended, if whoever rejected it says that was a mistake. It isn't opened again. It only stops counting as a
/// person's no to the file, so the same file can be sent again, and a reviewer decides then.
pub const MISTAKEN: &str = "rejected_by_mistake";
impl SignRequest {
    /// The key for its build record, if it needs one. Once that key is off for good, this can't be signed any more, just as
    /// if the signing key were. Everything else under the same policy goes on.
    pub fn record_key(&self) -> Option<Uuid> {
        self.policy
            .as_ref()?
            .record_key_for(self.principal.as_ref())
    }
    /// Whether this is the person who sent it. An API token or a build pipeline is used by more than one person or run, so
    /// neither can take a request back. A reviewer can still reject it.
    pub fn may_withdraw(&self, p: &Principal) -> bool {
        p.human
            && p.scope.is_none()
            && self.requester == p.actor
            && self.principal.as_ref().is_some_and(|sent| sent.human)
    }
}

impl RequestState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gating => "gating",
            Self::Signing => "signing",
            Self::Signed => "signed",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Expired => "expired",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_algorithms_and_empty_metadata_keys() {
        let mut policy = Policy {
            id: Uuid::new_v4(),
            name: "test".into(),
            project: Uuid::new_v4(),
            key: Uuid::new_v4(),
            purpose: Purpose::Test,
            claims: BTreeMap::new(),
            algorithms: vec![Algorithm::P256, Algorithm::P256],
            timestamp: Timestamp::Disabled,
            approval: None,
            gates: vec![],
            attestation: false,
            attestation_key: None,
            people_and_tokens: false,
            digest: Default::default(),
        };
        assert!(!policy.valid());
        policy.algorithms = vec![Algorithm::P256, Algorithm::Rsa3072];
        assert!(policy.valid());
        // Another hash is for uploads, with an RSA key, with or without a build record. Nothing else can be sent with it.
        for hash in [DigestAlgorithm::Sha384, DigestAlgorithm::Sha512] {
            assert!(policy.accepts(DigestAlgorithm::Sha256) && !policy.accepts(hash));
            let rsa = Policy {
                digest: hash,
                purpose: Purpose::Intake,
                algorithms: vec![Algorithm::Rsa3072],
                ..policy.clone()
            };
            assert!(rsa.valid() && rsa.accepts(hash) && rsa.accepts(DigestAlgorithm::Sha256));
            let rsa_attested = Policy {
                attestation: true,
                attestation_key: Some(Uuid::new_v4()),
                ..rsa.clone()
            };
            assert!(rsa_attested.valid());
            let wrong = [
                Policy {
                    purpose: Purpose::Test,
                    ..rsa.clone()
                },
                Policy {
                    algorithms: vec![Algorithm::P256],
                    ..rsa.clone()
                },
            ];
            assert!(wrong.iter().all(|p| !p.valid()));
        }

        let mut submission = Submission {
            request_id: Uuid::new_v4(),
            policy: policy.id,
            digest_alg: DigestAlgorithm::Sha256,
            digest: vec![0; 32],
            artifact_name: "artifact.bin".into(),
            format: Format::Raw,
            metadata: BTreeMap::from([("".into(), "v".into())]),
        };
        assert!(!submission.valid());
        submission.metadata = BTreeMap::from([("k".into(), "v".into())]);
        assert!(submission.valid());
        for bad_name in ["   ", "a\nb.bin", "a\rb.bin", "a\0b.bin"] {
            submission.artifact_name = bad_name.into();
            assert!(!submission.valid(), "{bad_name:?}");
        }
        submission.artifact_name = "artifact.bin".into();
        submission.metadata = BTreeMap::from([("bad\nkey".into(), "v".into())]);
        assert!(!submission.valid());
        submission.metadata = BTreeMap::from([("k".into(), "v".into())]);
        assert!(submission.valid());

        let request = SignRequest {
            submission,
            project: policy.project,
            requester: "alice".into(),
            verified_claims: BTreeMap::new(),
            state: RequestState::Gating,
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
        };
        let mut value = serde_json::to_value(&request).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<SignRequest>(value).is_err());
    }

    #[test]
    fn intake_attestation_policy_allows_humans_tokens_and_verified_builds() {
        use crate::{
            keys::{Key, KeyRecord, KeyState},
            rbac::{Principal, Role},
            TrustTier,
        };
        let project = Uuid::new_v4();
        let make_key = |purpose| KeyRecord {
            key: Key {
                id: Uuid::new_v4(),
                algorithm: Algorithm::Rsa3072,
                purpose,
            },
            project,
            backend: "lab".into(),
            state: KeyState::Active,
            offline: false,
            trust: TrustTier::Lab,
            anchor: None,
            public_key: vec![1, 2, 3],
            chain: vec![],
            revision: 0,
            profile_ekus: vec![],
        };
        let intake_key = make_key(Purpose::Intake);
        let test_key = make_key(Purpose::Test);
        let make_policy = |key: &KeyRecord| Policy {
            id: Uuid::new_v4(),
            name: "attested".into(),
            project,
            key: key.key.id,
            purpose: key.key.purpose,
            claims: BTreeMap::new(),
            algorithms: vec![Algorithm::Rsa3072],
            timestamp: Timestamp::Disabled,
            approval: None,
            gates: vec![],
            attestation: true,
            attestation_key: Some(Uuid::new_v4()),
            people_and_tokens: key.key.purpose == Purpose::Intake,
            digest: DigestAlgorithm::Sha256,
        };
        let intake_policy = make_policy(&intake_key);
        // As 1.122 made them, and as the API does when nobody says otherwise.
        let only_builds = Policy {
            people_and_tokens: false,
            ..intake_policy.clone()
        };
        let test_policy = make_policy(&test_key);

        let human = Principal {
            org_id: Uuid::new_v4(),
            credential_owner: None,
            actor: serde_json::to_string(&("https://idp.test", "alice")).unwrap(),
            roles: vec![Role::Submitter],
            scope: None,
            human: true,
            claims: BTreeMap::new(),
            in_projects: Default::default(),
            groups: Default::default(),
        };
        let token = Principal {
            actor: format!("api:{}", Uuid::new_v4()),
            human: false,
            credential_owner: Some("alice".into()),
            ..human.clone()
        };
        let old_token = Principal {
            credential_owner: None,
            ..token.clone()
        };
        // People and API tokens can use a policy for uploads that says so, and get no build record. Any other policy with a
        // key for build records refuses them.
        for non_build in [&human, &token, &old_token] {
            assert_eq!(
                intake_policy.authorise(&intake_key, non_build, true),
                Ok(())
            );
            assert_eq!(
                test_policy.authorise(&test_key, non_build, true),
                Err("attestation_claims_required".into())
            );
            assert_eq!(
                only_builds.authorise(&intake_key, non_build, true),
                Err("attestation_claims_required".into())
            );
            assert_eq!(intake_policy.record_key_for(Some(non_build)), None);
            assert_eq!(
                only_builds.record_key_for(Some(non_build)),
                only_builds.attestation_key
            );
        }

        let workload = |issuer: &str, claims: &[(&str, &str)]| Principal {
            actor: serde_json::to_string(&(issuer, "workload")).unwrap(),
            human: false,
            credential_owner: None,
            claims: claims
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            ..human.clone()
        };
        let gh_iss = "https://token.actions.githubusercontent.com";
        let gh = workload(
            gh_iss,
            &[
                ("iss", gh_iss),
                ("sub", "repo:acme/scripts:ref:refs/heads/main"),
                ("repository", "acme/scripts"),
                ("sha", "deadbeef"),
                ("workflow", "Sign"),
            ],
        );
        let gl_iss = "https://gitlab.example";
        let gl = workload(
            gl_iss,
            &[
                ("iss", gl_iss),
                ("sub", "project_path:acme/scripts:ref_type:branch:ref:main"),
                ("project_path", "acme/scripts"),
                ("sha", "deadbeef"),
                (
                    "ci_config_ref_uri",
                    "gitlab.example/acme/scripts//.gitlab-ci.yml@refs/heads/main",
                ),
            ],
        );
        let ado_iss = "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6";
        let ado = workload(
            ado_iss,
            &[
                ("iss", ado_iss),
                ("sub", "p://example/tools/Sign scripts"),
                (
                    "rpo_uri",
                    "https://example@dev.azure.com/example/tools/_git/scripts",
                ),
                ("rpo_ver", "deadbeef"),
                ("rpo_ref", "refs/heads/main"),
            ],
        );
        for build in [&gh, &gl, &ado] {
            assert_eq!(intake_policy.authorise(&intake_key, build, true), Ok(()));
            assert_eq!(test_policy.authorise(&test_key, build, true), Ok(()));
            assert_eq!(only_builds.authorise(&intake_key, build, true), Ok(()));
            for policy in [&intake_policy, &only_builds, &test_policy] {
                assert_eq!(policy.record_key_for(Some(build)), policy.attestation_key);
            }
        }

        // Verified builds missing required claims fail closed on both Intake and Test policies.
        for missing in ["iss", "sub", "repository", "sha", "workflow"] {
            let mut bad = gh.clone();
            bad.claims.remove(missing);
            assert_eq!(
                intake_policy.authorise(&intake_key, &bad, true),
                Err("attestation_claims_required".into()),
                "missing {missing}"
            );
            assert_eq!(
                test_policy.authorise(&test_key, &bad, true),
                Err("attestation_claims_required".into()),
                "missing {missing}"
            );
        }
    }

    #[test]
    fn a_policy_from_1_122_reads_and_compares_as_it_was() {
        let old = serde_json::json!({
            "id": Uuid::from_u128(1), "name": "uploads", "project": Uuid::from_u128(2), "key": Uuid::from_u128(3),
            "purpose": "intake", "claims": {}, "algorithms": ["rsa3072"], "timestamp": "required", "approval": null,
            "gates": [], "attestation": true, "attestation_key": Uuid::from_u128(4)
        });
        let policy: Policy = serde_json::from_value(old.clone()).unwrap();
        assert!(policy.valid() && !policy.people_and_tokens);
        assert_eq!(serde_json::to_value(&policy).unwrap(), old);
        let open = Policy {
            people_and_tokens: true,
            ..policy.clone()
        };
        assert!(open.valid());
        assert_eq!(
            serde_json::to_value(&open).unwrap()["people_and_tokens"],
            true
        );
        // It means nothing without a key for build records, or for anything but uploads.
        let wrong = [
            Policy {
                attestation: false,
                attestation_key: None,
                ..open.clone()
            },
            Policy {
                purpose: Purpose::Test,
                ..open
            },
        ];
        assert!(wrong.iter().all(|p| !p.valid()));
    }
}
