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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DigestAlgorithm {
    Sha256,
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
}
