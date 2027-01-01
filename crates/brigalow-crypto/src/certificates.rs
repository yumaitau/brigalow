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
    for certificate in chain.iter().skip(1) {
        Certificate::from_der(certificate).map_err(|_| Error::Certificate)?;
    }
    // Without a configured anchor, no path can establish trust. In particular, do
    // not treat a supplied self-signed root as an intermediate in an empty trust store.
    if anchors.is_empty() {
        let leaf = rustls_pki_types::CertificateDer::from(chain[0].as_slice());
        return webpki::EndEntityCert::try_from(&leaf)
            .map(|_| TrustTier::Untrusted)
            .map_err(|_| Error::Certificate);
    }
    match path(chain, anchors, at, None) {
        Ok(()) => Ok(TrustTier::Private),
        Err(webpki::Error::UnknownIssuer) => Ok(TrustTier::Untrusted),
        Err(_) => Err(Error::Certificate),
    }
}
/// Whether a chain leads to one of the anchors at that moment, and what its authorities' lists say about it, if asked.
pub(crate) fn path(
    chain: &[Vec<u8>],
    anchors: &[Vec<u8>],
    at: u64,
    revocation: Option<webpki::RevocationOptions<'_>>,
) -> std::result::Result<(), webpki::Error> {
    let leaf = chain.first().ok_or(webpki::Error::BadDer)?;
    let leaf = rustls_pki_types::CertificateDer::from(leaf.as_slice());
    let end = webpki::EndEntityCert::try_from(&leaf)?;
    let intermediates: Vec<_> = chain
        .iter()
        .skip(1)
        .map(|c| rustls_pki_types::CertificateDer::from(c.as_slice()))
        .collect();
    let anchors: Vec<_> = anchors
        .iter()
        .map(|c| rustls_pki_types::CertificateDer::from(c.as_slice()))
        .collect();
    let roots: Vec<_> = anchors
        .iter()
        .map(webpki::anchor_from_trusted_cert)
        .collect::<std::result::Result<_, _>>()?;
    // The leaf's code-signing EKU is required by whoever calls this. RFC 5280 lets an issuer omit the extension,
    // and Microsoft's do; an issuer that has one must still allow code signing.
    let usage = webpki::KeyUsage::required_if_present(&[0x2b, 6, 1, 5, 5, 7, 3, 3]);
    let time = rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(at));
    let algorithms = webpki::ALL_VERIFICATION_ALGS;
    end.verify_for_usage(
        algorithms,
        &roots,
        &intermediates,
        time,
        usage,
        revocation,
        None,
    )
    .map(|_| ())
}
/// The certificates in a PKCS #7 file (`.p7b`), which is how Microsoft's authority sends a whole chain. `None` if it isn't one.
pub fn bundled(der: &[u8]) -> Option<Vec<Vec<u8>>> {
    use ::cms::{cert::CertificateChoices, content_info::ContentInfo, signed_data::SignedData};
    let info = ContentInfo::from_der(der).ok()?;
    let signed: SignedData = info.content.decode_as().ok()?;
    let all = signed.certificates?.0;
    all.iter()
        .map(|c| match c {
            CertificateChoices::Certificate(c) => c.to_der().ok(),
            _ => None,
        })
        .collect()
}
fn subject(c: &Certificate) -> String {
    c.tbs_certificate
        .subject
        .to_string()
        .chars()
        .take(200)
        .collect()
}
/// Puts what an authority sent in the order signing needs: the certificate for this key, then whoever issued it, and so on
/// up. Of several for this key, it takes one that nothing is wrong with. Of several issuers with one name, it keeps them all,
/// and `validate_chain` finds the right one. A root isn't kept, because every computer has its own copy. If none is for this
/// key, it says so in plain words.
pub fn arrange(
    public_key: &[u8],
    all: &[Vec<u8>],
    at: u64,
) -> std::result::Result<Vec<Vec<u8>>, String> {
    let read: Vec<(&Vec<u8>, Certificate)> = all
        .iter()
        .filter_map(|der| Some((der, Certificate::from_der(der).ok()?)))
        .collect();
    let ours = |c: &Certificate| {
        let key = c.tbs_certificate.subject_public_key_info.to_der();
        key.is_ok_and(|k| k == public_key)
    };
    let mine: Vec<usize> = (0..read.len()).filter(|i| ours(&read[*i].1)).collect();
    let good = |i: &&usize| mistake(std::slice::from_ref(read[**i].0), at).is_none();
    let Some(leaf) = mine.iter().find(good).or(mine.first()) else {
        let names: Vec<_> = read
            .iter()
            .take(3)
            .map(|(_, c)| format!("\u{201c}{}\u{201d}", subject(c)))
            .collect();
        return Err(format!(
            "None of these is for this key: {}. The one you need was issued from the certificate request made on this page. If you only have the issuer\u{2019}s certificates, ask for yours too.",
            names.join(", ")
        ));
    };
    let mut path = vec![*leaf];
    let mut next = 0;
    while next < path.len() {
        let issuer = &read[path[next]].1.tbs_certificate.issuer;
        for (i, (_, c)) in read.iter().enumerate() {
            let c = &c.tbs_certificate;
            if c.subject == *issuer && c.issuer != c.subject && !path.contains(&i) {
                path.push(i);
            }
        }
        next += 1;
    }
    Ok(path.into_iter().map(|i| read[i].0.clone()).collect())
}
/// What's wrong with the certificate itself, for the mistakes authorities and people make most. It only explains a refusal
/// by `validate_chain`, and never makes anything acceptable.
pub fn mistake(chain: &[Vec<u8>], at: u64) -> Option<String> {
    let leaf = Certificate::from_der(chain.first()?).ok()?;
    let tbs = &leaf.tbs_certificate;
    if let Ok(Some((_, c))) = tbs.get::<x509_cert::ext::pkix::BasicConstraints>() {
        if c.ca {
            return Some("This is a certificate for an authority, not for signing files. Ask for a code signing certificate.".into());
        }
    }
    let code: der::asn1::ObjectIdentifier = "1.3.6.1.5.5.7.3.3".parse().ok()?;
    let usage = tbs.get::<x509_cert::ext::pkix::ExtendedKeyUsage>().ok()?;
    if !usage.is_some_and(|(_, eku)| eku.0.contains(&code)) {
        return Some("This certificate isn\u{2019}t for signing code. Your authority probably used the wrong kind, such as one for a website. Ask them to issue it again from the same request, as a code signing certificate.".into());
    }
    if let Ok(Some((_, usage))) = tbs.get::<x509_cert::ext::pkix::KeyUsage>() {
        if !usage.digital_signature() {
            return Some("This certificate doesn\u{2019}t allow digital signatures. Ask your authority to issue it again from the same request, with the key usage Digital Signature.".into());
        }
    }
    let seconds = |t: &x509_cert::time::Time| t.to_unix_duration().as_secs();
    if at > seconds(&tbs.validity.not_after) {
        return Some(
            "This certificate has ended. Ask your authority for a new one, from the same request."
                .into(),
        );
    }
    if at < seconds(&tbs.validity.not_before) {
        return Some("This certificate isn\u{2019}t valid yet. Wait until the time it starts. If it should have started, check the server\u{2019}s clock.".into());
    }
    None
}
/// What makes a whole chain unusable, for authorities that were set up long ago: SHA-1, a short key, or an issuer that has
/// ended. Like `mistake`, it only explains a refusal, and says what to ask for.
pub fn outdated(chain: &[Vec<u8>], anchors: &[Vec<u8>], at: u64) -> Option<String> {
    let read = |der: &Vec<u8>| Certificate::from_der(der).ok();
    let path: Vec<Certificate> = chain.iter().filter_map(read).collect();
    let top = &path.last()?.tbs_certificate.issuer;
    let root = anchors
        .iter()
        .filter_map(read)
        .find(|a| a.tbs_certificate.subject == *top);
    for c in &path {
        // MD5, SHA-1 with RSA in two spellings, DSA and ECDSA. A root's own signature is never checked.
        let old = match c.signature_algorithm.oid.to_string().as_str() {
            "1.2.840.113549.1.1.4" => "MD5",
            "1.2.840.113549.1.1.5"
            | "1.3.14.3.2.29"
            | "1.2.840.10040.4.3"
            | "1.2.840.10045.4.1" => "SHA-1",
            _ => continue,
        };
        return Some(format!(
            "The certificate \u{201c}{}\u{201d} is signed with {old}, which can be forged, so Brigalow can\u{2019}t use it. Ask your certificate authority to issue it again with SHA-256. If their server can only do {old}, they have to change that first.",
            subject(c)
        ));
    }
    for c in path.iter().skip(1).chain(&root) {
        let info = c.tbs_certificate.subject_public_key_info.to_der().ok()?;
        let bits = <rsa::PublicKey as rsa::pkcs8::DecodePublicKey>::from_public_key_der(&info)
            .map(|k| rsa::traits::PublicKeyParts::n(&k).bit_width());
        if let Ok(bits) = bits.map(|b| b as usize) {
            if bits < 2048 {
                return Some(format!(
                    "Your authority\u{2019}s own certificate \u{201c}{}\u{201d} has a key of only {bits} bits, which can be broken. Brigalow needs 2,048 or more. Ask your certificate authority for one from an issuer with a longer key.",
                    subject(c)
                ));
            }
        }
        if at
            > c.tbs_certificate
                .validity
                .not_after
                .to_unix_duration()
                .as_secs()
        {
            return Some(format!(
                "Your authority\u{2019}s own certificate \u{201c}{}\u{201d} has ended, so nothing it issued counts any more. Ask your certificate authority for one from an issuer that\u{2019}s still valid.",
                subject(c)
            ));
        }
    }
    None
}
/// Only the certificates that lead from this one to a root the server knows. Somebody can add others with the right names,
/// and what's kept goes into every signature and to every computer.
pub fn leading_to_a_root(chain: &[Vec<u8>], anchors: &[Vec<u8>], at: u64) -> Option<Vec<Vec<u8>>> {
    let der = |c: &Vec<u8>| rustls_pki_types::CertificateDer::from(c.clone());
    let (leaf, all) = (
        der(chain.first()?),
        anchors.iter().map(der).collect::<Vec<_>>(),
    );
    let end = webpki::EndEntityCert::try_from(&leaf).ok()?;
    let between: Vec<_> = chain.iter().skip(1).map(der).collect();
    let roots: Vec<_> = all
        .iter()
        .filter_map(|c| webpki::anchor_from_trusted_cert(c).ok())
        .collect();
    let time = rustls_pki_types::UnixTime::since_unix_epoch(std::time::Duration::from_secs(at));
    let usage = webpki::KeyUsage::required_if_present(&[0x2b, 6, 1, 5, 5, 7, 3, 3]);
    let path = end
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &roots,
            &between,
            time,
            usage,
            None,
            None,
        )
        .ok()?;
    let mut kept = vec![chain[0].clone()];
    kept.extend(path.intermediate_certificates().map(|c| c.der().to_vec()));
    Some(kept)
}
/// The part of a certificate's name that Windows shows as the publisher.
pub fn publisher(name: &str) -> Option<String> {
    let name = parse_subject(name).ok()?;
    let cn: der::asn1::ObjectIdentifier = "2.5.4.3".parse().ok()?;
    let parts = name.0.iter().flat_map(|r| r.0.iter());
    let mut all = parts.filter(|a| a.oid == cn).map(|a| a.to_string());
    let one = all.next_back()?;
    Some(one.split_once('=').map_or(one.clone(), |(_, v)| v.into()))
}
/// Whoever issued the last certificate in an ordered chain. That's what's missing if the server doesn't know who issued it.
pub fn unknown_issuer(chain: &[Vec<u8>]) -> Option<String> {
    let last = Certificate::from_der(chain.last()?).ok()?;
    let name = last.tbs_certificate.issuer.to_string();
    Some(name.chars().take(200).collect())
}
pub fn release_allowed(tier: TrustTier) -> bool {
    matches!(tier, TrustTier::Private | TrustTier::ExternalCa)
}

/// The only extensions `validate_chain` can read, and so the only ones that may be marked critical. Any other one that's
/// critical refuses the whole chain: key usage, subject alternative name, basic constraints, name constraints, CRL
/// distribution points and extended key usage.
const READABLE: [&str; 6] = [
    "2.5.29.15",
    "2.5.29.17",
    "2.5.29.19",
    "2.5.29.30",
    "2.5.29.31",
    "2.5.29.37",
];

/// Why `validate_chain` would refuse a chain that may otherwise be right, in words for the person loading it. It only
/// explains a refusal. It never makes anything acceptable.
pub fn unsupported(chain: &[Vec<u8>], anchors: &[Vec<u8>]) -> Option<String> {
    let read = |all: &[Vec<u8>]| -> Vec<Certificate> {
        let all = all.iter().take(10);
        all.filter_map(|der| Certificate::from_der(der).ok())
            .collect()
    };
    let name = |c: &Certificate| -> String {
        let name = c.tbs_certificate.subject.to_string();
        name.chars().take(200).collect()
    };
    let (chain, anchors) = (read(chain), read(anchors));
    // The way from the new certificate up to a root. Anything else in the file makes no difference, and neither does a
    // root, which may mark what it likes.
    let mut path = vec![chain.first()?];
    while path.len() < chain.len() {
        let issuer = &path[path.len() - 1].tbs_certificate.issuer;
        if anchors.iter().any(|a| a.tbs_certificate.subject == *issuer) {
            break;
        }
        let next = chain.iter().find(|c| {
            c.tbs_certificate.subject == *issuer
                && c.tbs_certificate.issuer != c.tbs_certificate.subject
                && !path.contains(c)
        });
        match next {
            Some(next) => path.push(next),
            None => break,
        }
    }
    for certificate in &path {
        let extensions = certificate.tbs_certificate.extensions.iter().flatten();
        for extension in extensions.filter(|e| e.critical) {
            let id = extension.extn_id.to_string();
            if READABLE.contains(&id.as_str()) {
                continue;
            }
            let what = match id.as_str() {
                "2.5.29.32" => "certificate policies".to_string(),
                "2.5.29.33" => "policy mappings".to_string(),
                "2.5.29.36" => "policy constraints".to_string(),
                "2.5.29.54" => "\u{201c}inhibit any policy\u{201d}".to_string(),
                "1.3.6.1.4.1.311.21.10" => "application policies".to_string(),
                _ => format!("the extension {id}"),
            };
            return Some(format!(
                "The certificate \u{201c}{}\u{201d} marks {what} as critical. Brigalow can\u{2019}t check that, so it can\u{2019}t use this chain. Your certificate authority would need to issue one without it.",
                name(certificate)
            ));
        }
    }
    // The root this leads to, if the server has it. Its name constraints and its key count too.
    let top = &path[path.len() - 1].tbs_certificate.issuer;
    let all: Vec<&Certificate> = path
        .iter()
        .copied()
        .chain(anchors.iter().filter(|a| a.tbs_certificate.subject == *top))
        .collect();
    // Only on the certificates above the new one: its own would limit nothing.
    if let Some(c) = all.iter().skip(1).find(|c| limits_directory_names(c)) {
        return Some(format!(
            "The certificate \u{201c}{}\u{201d} limits which directory names may appear below it (a name constraint). Brigalow can\u{2019}t check that, so it can\u{2019}t use this chain.",
            name(c)
        ));
    }
    let p521: der::asn1::ObjectIdentifier = "1.3.132.0.35".parse().ok()?;
    all.iter()
        .find(|c| {
            let key = &c.tbs_certificate.subject_public_key_info.algorithm;
            key.parameters
                .as_ref()
                .and_then(|p| p.decode_as::<der::asn1::ObjectIdentifier>().ok())
                == Some(p521)
        })
        .map(|c| {
            format!(
                "The certificate \u{201c}{}\u{201d} has a P-521 key, which Brigalow can\u{2019}t check. It can use an authority with an RSA, P-256 or P-384 key.",
                name(c)
            )
        })
}

/// `validate_chain` refuses every chain under a name constraint about directory names, which certificate subjects are.
fn limits_directory_names(certificate: &Certificate) -> bool {
    use x509_cert::ext::pkix::{name::GeneralName, NameConstraints};
    let Ok(Some((_, limits))) = certificate.tbs_certificate.get::<NameConstraints>() else {
        return false;
    };
    let mut subtrees = limits
        .permitted_subtrees
        .iter()
        .chain(limits.excluded_subtrees.iter())
        .flatten();
    subtrees.any(|s| matches!(s.base, GeneralName::DirectoryName(_)))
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

    /// A certificate for reading, not for trusting: its signature is nonsense.
    fn made(subject: &str, issuer: &str, curve: &str, extensions: &[(&str, bool)]) -> Vec<u8> {
        let empty: Vec<_> = extensions
            .iter()
            .map(|(id, critical)| (*id, *critical, vec![5, 0]))
            .collect();
        made_with(subject, issuer, curve, &empty)
    }
    fn made_with(
        subject: &str,
        issuer: &str,
        curve: &str,
        extensions: &[(&str, bool, Vec<u8>)],
    ) -> Vec<u8> {
        use x509_cert::{
            ext::Extension,
            serial_number::SerialNumber,
            spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
            time::Validity,
            TbsCertificate,
        };
        let algorithm = AlgorithmIdentifierOwned {
            oid: "1.2.840.10045.2.1".parse().unwrap(),
            parameters: Some(
                der::Any::encode_from(&curve.parse::<der::asn1::ObjectIdentifier>().unwrap())
                    .unwrap(),
            ),
        };
        let extensions = extensions
            .iter()
            .map(|(id, critical, value)| Extension {
                extn_id: id.parse().unwrap(),
                critical: *critical,
                extn_value: der::asn1::OctetString::new(value.clone()).unwrap(),
            })
            .collect();
        Certificate {
            tbs_certificate: TbsCertificate {
                version: x509_cert::Version::V3,
                serial_number: SerialNumber::new(&[1]).unwrap(),
                signature: algorithm.clone(),
                issuer: Name::from_str(issuer).unwrap(),
                validity: Validity::from_now(std::time::Duration::from_secs(60)).unwrap(),
                subject: Name::from_str(subject).unwrap(),
                subject_public_key_info: SubjectPublicKeyInfoOwned {
                    algorithm: algorithm.clone(),
                    subject_public_key: BitString::from_bytes(&[0]).unwrap(),
                },
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: Some(extensions),
            },
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(&[0]).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn a_refused_chain_is_explained_only_when_this_is_why() {
        const P256: &str = "1.2.840.10045.3.1.7";
        const P521: &str = "1.3.132.0.35";
        let leaf = |extensions: &[(&str, bool)]| made("CN=Signer", "CN=Issuing", P256, extensions);
        let issuing = |extensions: &[(&str, bool)]| made("CN=Issuing", "CN=Root", P256, extensions);
        let root = |curve: &str, extensions: &[(&str, bool)]| {
            made("CN=Root", "CN=Root", curve, extensions)
        };
        let ordinary = [
            ("2.5.29.19", true),
            ("2.5.29.15", true),
            ("2.5.29.32", false),
        ];
        let anchors = [root(P256, &[("2.5.29.32", true)])];
        let chain = [leaf(&ordinary), issuing(&ordinary), anchors[0].clone()];
        // Nothing to say about an ordinary chain, or about what the root marks.
        assert_eq!(unsupported(&chain, &anchors), None);
        for (id, words) in [
            ("2.5.29.32", "certificate policies"),
            ("2.5.29.36", "policy constraints"),
            ("2.5.29.54", "inhibit any policy"),
            ("1.3.6.1.4.1.311.21.10", "application policies"),
            ("1.2.36.1.333.9", "the extension 1.2.36.1.333.9"),
        ] {
            let marked = [(id, true)];
            for chain in [
                [leaf(&ordinary), issuing(&marked)],
                [leaf(&marked), issuing(&ordinary)],
            ] {
                let why = unsupported(&chain, &anchors).unwrap();
                assert!(why.contains(words) && why.contains("critical"), "{why}");
            }
        }
        let chain = [leaf(&ordinary), issuing(&ordinary)];
        let why = unsupported(&chain, &[root(P521, &[])]).unwrap();
        assert!(why.contains("CN=Root") && why.contains("P-521"), "{why}");
        // Another authority's key has nothing to do with this chain.
        let other = made("CN=Other", "CN=Other", P521, &[]);
        assert_eq!(unsupported(&chain, &[anchors[0].clone(), other]), None);
        assert_eq!(unsupported(&[b"nonsense".to_vec()], &anchors), None);
        // Only the way up from the new certificate counts, not whatever else is in the file.
        let marked = [("2.5.29.32", true)];
        let extra = made("CN=Root", "CN=Older Root", P256, &marked);
        let chain = [leaf(&ordinary), issuing(&ordinary), extra];
        assert_eq!(unsupported(&chain, &anchors), None);
        // With the wrong root on the server, the real one in the file isn't blamed.
        let wrong = [made("CN=Wrong", "CN=Wrong", P256, &[])];
        let chain = [leaf(&ordinary), issuing(&ordinary), anchors[0].clone()];
        assert_eq!(unsupported(&chain, &wrong), None);
        // A name constraint on directory names, on the issuer or on the root.
        let limits = {
            use x509_cert::ext::pkix::{
                constraints::name::GeneralSubtree, name::GeneralName, NameConstraints,
            };
            let permitted = GeneralSubtree {
                base: GeneralName::DirectoryName(Name::from_str("O=Example").unwrap()),
                minimum: 0,
                maximum: None,
            };
            let constraints = NameConstraints {
                permitted_subtrees: Some(vec![permitted]),
                excluded_subtrees: None,
            };
            [("2.5.29.30", true, constraints.to_der().unwrap())]
        };
        let limited = made_with("CN=Issuing", "CN=Root", P256, &limits);
        let why = unsupported(&[leaf(&ordinary), limited], &anchors).unwrap();
        assert!(
            why.contains("CN=Issuing") && why.contains("directory names"),
            "{why}"
        );
        let limited = [made_with("CN=Root", "CN=Root", P256, &limits)];
        let why = unsupported(&[leaf(&ordinary), issuing(&ordinary)], &limited).unwrap();
        assert!(
            why.contains("CN=Root") && why.contains("directory names"),
            "{why}"
        );
    }
}
