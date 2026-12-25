use crate::*;
use brigalow_core::TrustTier;
use der::{asn1::BitString, Decode, Encode, EncodePem};
use std::str::FromStr;
use x509_cert::{
    name::Name,
    request::{CertReq, CertReqInfo, Version},
    Certificate,
};
/// Parse an X.509 Distinguished Name, tolerating spaces after unescaped commas (e.g. `CN=A, O=B`).
fn parse_subject(subject: &str) -> Result<Name> {
    if subject.trim().is_empty() {
        return Err(Error::Certificate);
    }
    if let Ok(name) = Name::from_str(subject) {
        return Ok(name);
    }
    let mut normalized = String::with_capacity(subject.len());
    let mut chars = subject.chars().peekable();
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        normalized.push(ch);
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ',' {
            while chars.peek().is_some_and(|c| *c == ' ') {
                chars.next();
            }
        }
    }
    Name::from_str(&normalized).map_err(|_| Error::Certificate)
}

/// A PKCS#10 request signed by the backend, without reading private key material.
pub fn csr(backend: &dyn KeyBackend, key: &Key, subject: &str) -> Result<String> {
    let subject = parse_subject(subject)?;
    let public_der = backend.public_key(key)?;
    let info = CertReqInfo {
        version: Version::V1,
        subject,
        public_key: spki::SubjectPublicKeyInfoOwned::from_der(&public_der)
            .map_err(|_| Error::Certificate)?,
        attributes: Default::default(),
    };
    let info_der = info.to_der().map_err(|_| Error::Certificate)?;
    let signature = backend.sign_message(key, &info_der)?;
    crate::audit::verify_message(key.algorithm, &public_der, &info_der, &signature)?;
    CertReq {
        info,
        algorithm: signature_algorithm(key.algorithm),
        signature: BitString::from_bytes(&signature).map_err(|_| Error::Certificate)?,
    }
    .to_pem(der::pem::LineEnding::LF)
    .map_err(|_| Error::Certificate)
}
/// RFC 5280 path validation is delegated to webpki, with a required code-signing EKU.
pub fn validate_chain(
    public_key: &[u8],
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    at: u64,
) -> Result<TrustTier> {
    if chain.is_empty() || chain.len() > 10 || chain.iter().chain(anchors).any(|c| c.len() > 65536)
    {
        return Err(Error::Certificate);
    }
    let leaf = Certificate::from_der(&chain[0]).map_err(|_| Error::Certificate)?;
    if leaf
        .tbs_certificate
        .get::<x509_cert::ext::pkix::BasicConstraints>()
        .map_err(|_| Error::Certificate)?
        .is_some_and(|(_, constraints)| constraints.ca)
    {
        return Err(Error::Certificate);
    }
    let validity = &leaf.tbs_certificate.validity;
    if at < validity.not_before.to_unix_duration().as_secs()
        || at > validity.not_after.to_unix_duration().as_secs()
    {
        return Err(Error::Certificate);
    }
    let (_, eku) = leaf
        .tbs_certificate
        .get::<x509_cert::ext::pkix::ExtendedKeyUsage>()
        .map_err(|_| Error::Certificate)?
        .ok_or(Error::Certificate)?;
    if !eku
        .0
        .contains(&"1.3.6.1.5.5.7.3.3".parse().expect("code-signing OID"))
    {
        return Err(Error::Certificate);
    }
    if let Some((_, usage)) = leaf
        .tbs_certificate
        .get::<x509_cert::ext::pkix::KeyUsage>()
        .map_err(|_| Error::Certificate)?
    {
        if !usage.digital_signature() {
            return Err(Error::Certificate);
        }
    }
    if leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| Error::Certificate)?
        != public_key
    {
        return Err(Error::Certificate);
    }
    let leaf_der = rustls_pki_types::CertificateDer::from(chain[0].as_slice());
    let end = webpki::EndEntityCert::try_from(&leaf_der).map_err(|_| Error::Certificate)?;
    for certificate in chain.iter().skip(1) {
        Certificate::from_der(certificate).map_err(|_| Error::Certificate)?;
    }
    // Without a configured anchor, no path can establish trust. In particular, do
    // not treat a supplied self-signed root as an intermediate in an empty trust store.
    if anchors.is_empty() {
        return Ok(TrustTier::Untrusted);
    }
    let intermediates: Vec<_> = chain
        .iter()
        .skip(1)
        .map(|c| rustls_pki_types::CertificateDer::from(c.as_slice()))
        .collect();
    let anchor_der: Vec<_> = anchors
        .iter()
        .map(|c| rustls_pki_types::CertificateDer::from(c.as_slice()))
        .collect();
    let roots: Vec<_> = anchor_der
        .iter()
        .map(|c| webpki::anchor_from_trusted_cert(c).map_err(|_| Error::Certificate))
        .collect::<Result<_>>()?;
    // The leaf's code-signing EKU is required above. RFC 5280 lets an issuer omit the extension,
    // and Microsoft's do; an issuer that has one must still allow code signing.
    let usage = webpki::KeyUsage::required_if_present(&[0x2b, 6, 1, 5, 5, 7, 3, 3]);
    let time = rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(at));
    match end.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &roots,
        &intermediates,
        time,
        usage,
        None,
        None,
    ) {
        Ok(_) => Ok(TrustTier::Private),
        Err(webpki::Error::UnknownIssuer) => Ok(TrustTier::Untrusted),
        Err(_) => Err(Error::Certificate),
    }
}
pub fn release_allowed(tier: TrustTier) -> bool {
    matches!(tier, TrustTier::Private | TrustTier::ExternalCa)
}

/// Public certificate metadata parsed from DER for UI display and expiry monitoring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub sha256_hex: String,
    pub not_before: i64,
    pub not_after: i64,
    pub ekus: Vec<String>,
    pub is_ca: bool,
}

fn colon_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(3));
    for (idx, b) in bytes.iter().enumerate() {
        use std::fmt::Write as _;
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn eku_label(oid: &str) -> String {
    match oid {
        "1.3.6.1.5.5.7.3.3" => "Code signing (1.3.6.1.5.5.7.3.3)".into(),
        "1.3.6.1.5.5.7.3.8" => "Timestamping (1.3.6.1.5.5.7.3.8)".into(),
        "1.3.6.1.4.1.311.10.3.13" => "Lifetime signing (1.3.6.1.4.1.311.10.3.13)".into(),
        other => other.into(),
    }
}

/// Parse public display details for each DER certificate in a chain (leaf first).
pub fn inspect_chain(chain: &[Vec<u8>]) -> Vec<CertInfo> {
    use sha2::Digest;
    chain
        .iter()
        .take(10)
        .filter_map(|der| {
            let cert = Certificate::from_der(der).ok()?;
            let tbs = &cert.tbs_certificate;
            let not_before =
                i64::try_from(tbs.validity.not_before.to_unix_duration().as_secs()).unwrap_or(0);
            let not_after =
                i64::try_from(tbs.validity.not_after.to_unix_duration().as_secs()).unwrap_or(0);
            let is_ca = tbs
                .get::<x509_cert::ext::pkix::BasicConstraints>()
                .ok()
                .flatten()
                .is_some_and(|(_, bc)| bc.ca);
            let ekus = tbs
                .get::<x509_cert::ext::pkix::ExtendedKeyUsage>()
                .ok()
                .flatten()
                .map(|(_, eku)| {
                    eku.0
                        .iter()
                        .map(|oid| eku_label(&oid.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Some(CertInfo {
                subject: tbs.subject.to_string(),
                issuer: tbs.issuer.to_string(),
                serial_hex: colon_hex(tbs.serial_number.as_bytes()),
                sha256_hex: colon_hex(&sha2::Sha256::digest(der)),
                not_before,
                not_after,
                ekus,
                is_ca,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::software::Software;
    use brigalow_core::Purpose;

    #[test]
    fn csr_rejects_empty_or_whitespace_subject() {
        let backend = Software::new(true).unwrap();
        let key = backend.generate(Algorithm::P256, Purpose::Test).unwrap();
        assert!(matches!(csr(&backend, &key, ""), Err(Error::Certificate)));
        assert!(matches!(
            csr(&backend, &key, "   \t\n "),
            Err(Error::Certificate)
        ));
        assert!(csr(&backend, &key, "CN=Valid Signer").is_ok());
        assert!(csr(&backend, &key, "CN=Valid Signer, O=Example Org").is_ok());
        assert!(csr(&backend, &key, "CN=Valid Signer,O=Example Org").is_ok());
    }
}
