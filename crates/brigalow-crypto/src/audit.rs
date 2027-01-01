use crate::{Error, Key, KeyBackend, Result};
use brigalow_core::audit::{Checkpoint, SignedCheckpoint};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
/// Vetted signature verification, shared by checkpoint and CSR consumers.
pub fn verify_message(
    algorithm: crate::Algorithm,
    public: &[u8],
    message: &[u8],
    sig: &[u8],
) -> Result<()> {
    let valid = match algorithm {
        crate::Algorithm::Rsa3072 => {
            use rsa::traits::PublicKeyParts;
            let key =
                rsa::PublicKey::from_public_key_der(public).map_err(|_| Error::Certificate)?;
            if key.n().bit_width() != 3072 {
                return Err(Error::Algorithm);
            }
            rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(key)
                .verify(
                    message,
                    &rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| Error::Certificate)?,
                )
                .is_ok()
        }
        crate::Algorithm::P256 => p256::ecdsa::VerifyingKey::from_public_key_der(public)
            .map_err(|_| Error::Certificate)?
            .verify(
                message,
                &p256::ecdsa::Signature::from_der(sig).map_err(|_| Error::Certificate)?,
            )
            .is_ok(),
        crate::Algorithm::Ed25519 => ed25519_dalek::VerifyingKey::from_public_key_der(public)
            .map_err(|_| Error::Certificate)?
            .verify_strict(
                message,
                &ed25519_dalek::Signature::try_from(sig).map_err(|_| Error::Certificate)?,
            )
            .is_ok(),
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Certificate)
    }
}
pub(crate) fn rsa_matches(
    key: &rsa::PublicKey,
    hash: crate::DigestAlgorithm,
    digest: &[u8],
    sig: &[u8],
) -> bool {
    use rsa::sha2::{Sha256, Sha384, Sha512};
    match hash {
        crate::DigestAlgorithm::Sha256 => key.pkcs1v15_verify_prehash::<Sha256>(digest, sig),
        crate::DigestAlgorithm::Sha384 => key.pkcs1v15_verify_prehash::<Sha384>(digest, sig),
        crate::DigestAlgorithm::Sha512 => key.pkcs1v15_verify_prehash::<Sha512>(digest, sig),
    }
    .is_ok()
}
/// Vetted pre-hashed digest signature verification (used to self-check backend signatures).
pub(crate) fn verify_digest(
    algorithm: crate::Algorithm,
    hash: crate::DigestAlgorithm,
    public: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> Result<()> {
    crate::check_digest(hash, digest)?;
    if !hash.suits(algorithm) {
        return Err(Error::Algorithm);
    }
    let valid = match algorithm {
        crate::Algorithm::Rsa3072 => {
            use rsa::traits::PublicKeyParts;
            let key =
                rsa::PublicKey::from_public_key_der(public).map_err(|_| Error::Certificate)?;
            if key.n().bit_width() != 3072 {
                return Err(Error::Algorithm);
            }
            rsa_matches(&key, hash, digest, sig)
        }
        crate::Algorithm::P256 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            p256::ecdsa::VerifyingKey::from_public_key_der(public)
                .map_err(|_| Error::Certificate)?
                .verify_prehash(
                    digest,
                    &p256::ecdsa::Signature::from_der(sig).map_err(|_| Error::Certificate)?,
                )
                .is_ok()
        }
        crate::Algorithm::Ed25519 => ed25519_dalek::VerifyingKey::from_public_key_der(public)
            .map_err(|_| Error::Certificate)?
            .verify_strict(
                digest,
                &ed25519_dalek::Signature::try_from(sig).map_err(|_| Error::Certificate)?,
            )
            .is_ok(),
    };
    if valid {
        Ok(())
    } else {
        Err(Error::Certificate)
    }
}
pub fn sign(
    backend: &dyn KeyBackend,
    key: &Key,
    checkpoint: Checkpoint,
) -> Result<SignedCheckpoint> {
    if checkpoint.key_id != key.id || checkpoint.algorithm != key.algorithm {
        return Err(Error::Algorithm);
    }
    let message = checkpoint.message().map_err(|_| Error::Certificate)?;
    let public = backend.public_key(key)?;
    let signature = backend.sign_message(key, &message)?;
    verify_message(key.algorithm, &public, &message, &signature)?;
    Ok(SignedCheckpoint {
        checkpoint,
        signature,
    })
}
pub fn verify(signed: &SignedCheckpoint, trusted_public_key: &[u8]) -> Result<()> {
    verify_message(
        signed.checkpoint.algorithm,
        trusted_public_key,
        &signed
            .checkpoint
            .message()
            .map_err(|_| Error::Certificate)?,
        &signed.signature,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{software::Software, Algorithm, DigestAlgorithm};
    use brigalow_core::Purpose;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    #[test]
    fn verify_digest_and_checkpoint_sign_reject_tampering_across_algorithms() {
        let backend = Software::new(true).unwrap();
        let digest = Sha256::digest(b"brigalow-test-payload");
        let wrong_digest = Sha256::digest(b"brigalow-other-payload");
        for algorithm in [Algorithm::P256, Algorithm::Ed25519, Algorithm::Rsa3072] {
            let key = backend.generate(algorithm, Purpose::Test).unwrap();
            let public = backend.public_key(&key).unwrap();
            let sig = backend
                .sign_digest(&key, DigestAlgorithm::Sha256, &digest)
                .unwrap();
            assert!(
                verify_digest(algorithm, DigestAlgorithm::Sha256, &public, &digest, &sig).is_ok()
            );
            assert!(verify_digest(
                algorithm,
                DigestAlgorithm::Sha256,
                &public,
                &wrong_digest,
                &sig
            )
            .is_err());
            let mut tampered = sig.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(verify_digest(
                algorithm,
                DigestAlgorithm::Sha256,
                &public,
                &digest,
                &tampered
            )
            .is_err());

            let checkpoint = Checkpoint {
                version: 1,
                org_id: Uuid::from_u128(1),
                seq: 1,
                entry_hash: "a".repeat(64),
                at: 1_700_000_000,
                key_id: key.id,
                algorithm,
            };
            let signed = sign(&backend, &key, checkpoint).unwrap();
            assert!(verify(&signed, &public).is_ok());
        }
    }
}
