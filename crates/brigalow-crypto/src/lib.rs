//! Signing custody boundary. This API deliberately has no private-key export operation.
pub mod artifact;
pub mod artifact_signing;
pub mod attestation;
pub mod audit;
pub mod authenticode;
pub mod azure;
pub mod certificates;
pub mod cms;
pub mod csc_mock;
mod hash;
pub mod office;
pub mod pkcs11;
pub mod private_ca;
pub mod program;
pub mod revocation;
pub mod software;
pub mod timestamp;
pub mod verify;
pub use brigalow_core::keys::{Algorithm, DigestAlgorithm, Key};
use brigalow_core::Purpose;
use der::{
    asn1::{Any, OctetString},
    Encode, Sequence,
};
use spki::AlgorithmIdentifierOwned;
use uuid::Uuid;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("key backend operation failed")]
    Backend,
    #[error("key not found or disabled")]
    Unavailable,
    #[error("algorithm or digest not allowed")]
    Algorithm,
    #[error("software keys are restricted to lab mode and test purpose")]
    LabOnly,
    #[error("invalid certificate or CSR")]
    Certificate,
}
pub type Result<T> = std::result::Result<T, Error>;
/// A signature and the certificate path that belongs to it, leaf first.
#[derive(Debug)]
pub struct Certified {
    pub signature: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
}
pub trait KeyBackend: Send + Sync {
    /// Readiness is explicit for production backends; no signature or key mutation.
    fn healthy(&self) -> bool {
        false
    }

    /// Explicit pre-provisioned remote reference, scoped by operator configuration.
    fn remote_key(&self, _id: Uuid, _org: Uuid, _project: Uuid) -> Result<Key> {
        Err(Error::Unavailable)
    }
    fn generate(&self, algorithm: Algorithm, purpose: Purpose) -> Result<Key>;
    /// What `generate` can make. Empty means keys are made somewhere else and added with `remote_key`.
    fn makes(&self) -> &'static [Algorithm] {
        &[Algorithm::Rsa3072, Algorithm::P256]
    }
    fn public_key(&self, key: &Key) -> Result<Vec<u8>>;
    /// The same, but only if the key could sign now, as far as can be told without signing anything. It's an error that can pass if
    /// the key is off.
    fn public_key_if_on(&self, key: &Key) -> Result<Vec<u8>> {
        self.public_key(key)
    }
    fn sign_digest(&self, key: &Key, algorithm: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>>;
    /// Message signing for PKCS#10 and other ASN.1 protocols. Ed25519 must override this.
    fn sign_message(&self, key: &Key, message: &[u8]) -> Result<Vec<u8>> {
        use sha2::Digest;
        if key.algorithm == Algorithm::Ed25519 {
            return Err(Error::Algorithm);
        }
        self.sign_digest(key, DigestAlgorithm::Sha256, &sha2::Sha256::digest(message))
    }
    /// True when the service holds the key and replaces its certificate on its own schedule.
    /// `public_key` and `sign_digest` must refuse such keys: use `sign_certified`.
    fn managed(&self, _key: &Key) -> bool {
        false
    }
    fn sign_certified(&self, _key: &Key, _digest: &[u8]) -> Result<Certified> {
        Err(Error::Unavailable)
    }
    fn disable(&self, key: &Key) -> Result<()>;
    /// The keys that Brigalow is connected to and that somebody turned off where they're kept. Nothing is signed with them meanwhile.
    fn off_where_kept(&self) -> std::collections::BTreeSet<Uuid> {
        Default::default()
    }
    /// What somebody still has to do where the key is kept, if `disable` only stops Brigalow from using it.
    fn stays_on(&self, _key: &Key) -> Option<String> {
        None
    }
    fn is_lab(&self) -> bool;
}
pub fn check_digest(hash: DigestAlgorithm, digest: &[u8]) -> Result<()> {
    if digest.len() != hash.length() {
        Err(Error::Algorithm)
    } else {
        Ok(())
    }
}
pub fn signature_algorithm(algorithm: Algorithm) -> AlgorithmIdentifierOwned {
    let (oid, parameters) = match algorithm {
        Algorithm::Rsa3072 => ("1.2.840.113549.1.1.11", Some(Any::null())),
        Algorithm::P256 => ("1.2.840.10045.4.3.2", None),
        Algorithm::Ed25519 => ("1.3.101.112", None),
    };
    AlgorithmIdentifierOwned {
        oid: oid.parse().expect("fixed OID"),
        parameters,
    }
}
// ASN.1 encoding only; PKCS#1 padding and signing are performed by the HSM.
#[derive(Sequence)]
struct DigestInfo {
    algorithm: AlgorithmIdentifierOwned,
    digest: OctetString,
}
pub(crate) fn digest_info(hash: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
    check_digest(hash, digest)?;
    DigestInfo {
        algorithm: hash::identifier(hash),
        digest: OctetString::new(digest).map_err(|_| Error::Algorithm)?,
    }
    .to_der()
    .map_err(|_| Error::Algorithm)
}
