//! Public key metadata and lifecycle. No private material or I/O.
use crate::{Purpose, TrustTier};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    Rsa3072,
    P256,
    Ed25519,
}
/// The hash inside a signature. Requests and policies from before version 1.115 say nothing or SHA-256.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    #[default]
    Sha256,
    Sha384,
    Sha512,
}
impl DigestAlgorithm {
    /// In bytes.
    pub fn length(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
    pub fn is_usual(&self) -> bool {
        *self == Self::Sha256
    }
    /// An RSA signature can have any of them. The others are made for one.
    pub fn suits(self, algorithm: Algorithm) -> bool {
        self.is_usual() || algorithm == Algorithm::Rsa3072
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Key {
    pub id: Uuid,
    pub algorithm: Algorithm,
    pub purpose: Purpose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    Generated,
    Certified,
    Active,
    Disabled,
    Retired,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyRecord {
    pub key: Key,
    pub project: Uuid,
    pub backend: String,
    pub state: KeyState,
    pub offline: bool,
    pub trust: TrustTier,
    pub anchor: Option<String>,
    pub public_key: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    /// Durable certificate identity, only for services that replace the certificate themselves.
    /// `public_key` and `chain` then describe the latest check, and each signature carries its own.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_ekus: Vec<String>,
    pub revision: i64,
}
impl KeyRecord {
    pub fn can_attest(&self, project: Uuid) -> bool {
        self.key.purpose == Purpose::Attestation
            && self.project == project
            && !self.offline
            && self.state == KeyState::Active
    }
    pub fn activate(&mut self) -> bool {
        if !matches!(self.state, KeyState::Generated | KeyState::Certified) {
            return false;
        }
        if self.key.purpose == Purpose::Release
            && (self.state != KeyState::Certified
                || self.backend == "software"
                || !matches!(self.trust, TrustTier::Private | TrustTier::ExternalCa))
        {
            return false;
        }
        if self.key.purpose == Purpose::Intake && self.trust == TrustTier::Untrusted {
            return false;
        }
        self.state = KeyState::Active;
        true
    }
}

/// Recheck at both policy binding and each sign decision.
pub fn binding_allowed(key: &KeyRecord, purpose: Purpose, lab: bool) -> bool {
    key.state == KeyState::Active
        && crate::purpose_compatible(key.key.purpose, purpose)
        && (purpose == Purpose::Test
            || (purpose == Purpose::Intake && lab && key.trust == TrustTier::Lab)
            || (!lab
                && key.backend != "software"
                && matches!(key.trust, TrustTier::Private | TrustTier::ExternalCa)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn release_bindings_require_matching_purpose_active_key_and_trusted_hsm() {
        let mut key = KeyRecord {
            key: Key {
                id: Uuid::new_v4(),
                algorithm: Algorithm::P256,
                purpose: Purpose::Release,
            },
            project: Uuid::new_v4(),
            backend: "hsm".into(),
            state: KeyState::Active,
            offline: false,
            trust: TrustTier::Untrusted,
            anchor: None,
            public_key: vec![],
            chain: vec![],
            profile_ekus: vec![],
            revision: 0,
        };
        assert!(!binding_allowed(&key, Purpose::Release, false));
        key.trust = TrustTier::Private;
        assert!(binding_allowed(&key, Purpose::Release, false));
        assert!(!binding_allowed(&key, Purpose::Release, true));
        assert!(!binding_allowed(&key, Purpose::Test, false));
        key.state = KeyState::Disabled;
        assert!(!binding_allowed(&key, Purpose::Release, false));
        key.state = KeyState::Generated;
        key.trust = TrustTier::Private;
        assert!(!key.activate());
        key.state = KeyState::Certified;
        key.backend = "software".into();
        assert!(!key.activate());
        key.state = KeyState::Active;
        assert!(!binding_allowed(&key, Purpose::Release, false));
        key.backend = "hsm".into();
        key.state = KeyState::Certified;
        assert!(key.activate());
        assert_eq!(key.state, KeyState::Active);

        let mut value = serde_json::to_value(&key.key).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .insert("unexpected".into(), serde_json::Value::Bool(true));
        assert!(serde_json::from_value::<Key>(value).is_err());
    }

    #[test]
    fn exhaustive_key_binding_and_activation_invariants() {
        let purposes = [
            Purpose::Test,
            Purpose::Release,
            Purpose::Attestation,
            Purpose::Intake,
        ];
        let states = [
            KeyState::Generated,
            KeyState::Certified,
            KeyState::Active,
            KeyState::Disabled,
            KeyState::Retired,
        ];
        let trusts = [
            TrustTier::Lab,
            TrustTier::Private,
            TrustTier::Untrusted,
            TrustTier::ExternalCa,
        ];
        for key_purpose in purposes {
            for state in states {
                for trust in trusts {
                    for backend in ["software", "hsm", "azure-key-vault"] {
                        let record = KeyRecord {
                            key: Key {
                                id: Uuid::from_u128(1),
                                algorithm: Algorithm::P256,
                                purpose: key_purpose,
                            },
                            project: Uuid::from_u128(2),
                            backend: backend.into(),
                            state,
                            offline: false,
                            trust,
                            anchor: None,
                            public_key: vec![],
                            chain: vec![],
                            profile_ekus: vec![],
                            revision: 0,
                        };
                        for policy_purpose in purposes {
                            for lab in [false, true] {
                                let ok = binding_allowed(&record, policy_purpose, lab);
                                if ok {
                                    assert_eq!(state, KeyState::Active);
                                    assert_eq!(key_purpose, policy_purpose);
                                    assert_ne!(policy_purpose, Purpose::Attestation);
                                    if policy_purpose == Purpose::Release {
                                        assert!(!lab);
                                        assert_ne!(backend, "software");
                                        assert!(matches!(
                                            trust,
                                            TrustTier::Private | TrustTier::ExternalCa
                                        ));
                                    }
                                    if policy_purpose == Purpose::Intake && !lab {
                                        assert_ne!(backend, "software");
                                        assert!(matches!(
                                            trust,
                                            TrustTier::Private | TrustTier::ExternalCa
                                        ));
                                    }
                                }
                            }
                        }
                        let mut copy = record.clone();
                        if copy.activate() {
                            assert_eq!(copy.state, KeyState::Active);
                            assert!(matches!(state, KeyState::Generated | KeyState::Certified));
                            if key_purpose == Purpose::Release {
                                assert_eq!(state, KeyState::Certified);
                                assert_ne!(backend, "software");
                                assert!(matches!(
                                    trust,
                                    TrustTier::Private | TrustTier::ExternalCa
                                ));
                            }
                            if key_purpose == Purpose::Intake {
                                assert_ne!(trust, TrustTier::Untrusted);
                            }
                        }
                    }
                }
            }
        }
    }
}
