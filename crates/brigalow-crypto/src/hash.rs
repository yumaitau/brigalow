//! The SHA-2 hashes that a signature can use. SHA-256 is what everything used before version 1.115.
use crate::{cms::oid, DigestAlgorithm, Error, Result};
use der::Any;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::spki::AlgorithmIdentifierOwned;

/// Works one out a piece at a time, for files that Windows doesn't hash in one go.
pub(crate) enum Hasher {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}
impl Hasher {
    pub fn new(hash: DigestAlgorithm) -> Self {
        match hash {
            DigestAlgorithm::Sha256 => Self::Sha256(Sha256::new()),
            DigestAlgorithm::Sha384 => Self::Sha384(Sha384::new()),
            DigestAlgorithm::Sha512 => Self::Sha512(Sha512::new()),
        }
    }
    pub fn update(&mut self, bytes: impl AsRef<[u8]>) {
        match self {
            Self::Sha256(h) => h.update(bytes),
            Self::Sha384(h) => h.update(bytes),
            Self::Sha512(h) => h.update(bytes),
        }
    }
    pub fn finish(self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha384(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
        }
    }
}
pub(crate) fn of(hash: DigestAlgorithm, bytes: impl AsRef<[u8]>) -> Vec<u8> {
    let mut hasher = Hasher::new(hash);
    hasher.update(bytes);
    hasher.finish()
}
const KNOWN: [(DigestAlgorithm, &str); 3] = [
    (DigestAlgorithm::Sha256, "2.16.840.1.101.3.4.2.1"),
    (DigestAlgorithm::Sha384, "2.16.840.1.101.3.4.2.2"),
    (DigestAlgorithm::Sha512, "2.16.840.1.101.3.4.2.3"),
];
pub(crate) fn identifier(hash: DigestAlgorithm) -> AlgorithmIdentifierOwned {
    let (_, value) = KNOWN.iter().find(|(h, _)| *h == hash).expect("every hash");
    AlgorithmIdentifierOwned {
        oid: oid(value),
        parameters: Some(Any::null()),
    }
}
/// The hash that a signature says it used. Anything else is refused, such as SHA-1.
pub(crate) fn named(identifier: &AlgorithmIdentifierOwned) -> Result<DigestAlgorithm> {
    let found = KNOWN.iter().find(|(_, o)| oid(o) == identifier.oid);
    found.map(|(hash, _)| *hash).ok_or(Error::Algorithm)
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The examples that NIST publishes for "abc".
    #[test]
    fn they_are_the_hashes_they_say_they_are() {
        let hex = |bytes: Vec<u8>| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (hash, starts, length) in [
            (DigestAlgorithm::Sha256, "ba7816bf8f01cfea", 32),
            (DigestAlgorithm::Sha384, "cb00753f45a35e8b", 48),
            (DigestAlgorithm::Sha512, "ddaf35a193617aba", 64),
        ] {
            let mut pieces = Hasher::new(hash);
            pieces.update("a");
            pieces.update("bc");
            let whole = of(hash, "abc");
            assert_eq!(pieces.finish(), whole);
            assert!(hex(whole.clone()).starts_with(starts));
            assert_eq!((whole.len(), hash.length()), (length, length));
            assert_eq!(named(&identifier(hash)).unwrap(), hash);
        }
        let mut sha1 = identifier(DigestAlgorithm::Sha256);
        sha1.oid = oid("1.3.14.3.2.26");
        assert!(named(&sha1).is_err());
    }
}
