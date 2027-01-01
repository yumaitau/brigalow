#![no_main]
use der::Decode;
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let _ = x509_cert::Certificate::from_der(data);
    let _ = cms::content_info::ContentInfo::from_der(data);
    let _ = brigalow_crypto::private_ca::csr_public_key(data);
    let _ = brigalow_crypto::private_ca::validate_public_key(data);
    let _ = brigalow_crypto::certificates::validate_chain(&[], &[data.to_vec()], &[], 1);
    let _ = brigalow_crypto::timestamp::token_info(data);
    let _ = brigalow_crypto::cms::attach_timestamp(data, data);
    if let Ok(req) = brigalow_crypto::timestamp::request(&[0u8; 32]) {
        let _ = brigalow_crypto::timestamp::verify(data, &req, data, &[data.to_vec()], 1);
    }
    use brigalow_core::keys::DigestAlgorithm;
    use brigalow_crypto::authenticode::{self, Comments};
    for comments in [Comments::Hash, Comments::Xml] {
        let _ = authenticode::check(comments, data);
        let _ = authenticode::source(comments, data);
        for hash in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
        ] {
            if let Ok(first) = authenticode::digest(comments, data, hash) {
                assert_eq!(first.len(), hash.length());
                let again = authenticode::digest(comments, data, hash).unwrap();
                assert_eq!(first, again);
            }
        }
    }
});
