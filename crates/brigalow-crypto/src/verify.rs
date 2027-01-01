//! Cross-platform offline cryptographic signature verification for Brigalow artifacts.
//! Supports detached CMS, PowerShell Authenticode, Office Macro V3, PE (.exe/.dll/.ocx) Authenticode,
//! and MSI Authenticode using vetted RustCrypto primitives and RFC 5280 webpki chain validation.
use crate::{
    authenticode::{self, Comments},
    certificates,
    cms::oid,
    office, program, Algorithm, DigestAlgorithm, Error, Result,
};
use ::cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier},
};
use brigalow_core::TrustTier;
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Any, Decode, DecodePem, Encode, Sequence, Tagged,
};
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_RFC3161_TOKEN: &str = "1.2.840.113549.1.9.16.2.14";
const OID_MS_RFC3161_TOKEN: &str = "1.3.6.1.4.1.311.3.3.1";
const OID_PE_IMAGE: &str = "1.3.6.1.4.1.311.2.1.15";
const OID_SIP_INFO: &str = "1.3.6.1.4.1.311.2.1.30";
const OID_OFFICE: &str = "1.3.6.1.4.1.311.2.1.31";
/// Windows never lets a timestamp extend a certificate with this usage.
const OID_LIFETIME_SIGNING: &str = "1.3.6.1.4.1.311.10.3.13";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifiedKind {
    DetachedCms,
    PowerShellAuthenticode,
    OfficeMacroV3,
    PeAuthenticode,
    MsiAuthenticode,
}

impl VerifiedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DetachedCms => "detached_cms",
            Self::PowerShellAuthenticode => "powershell_authenticode",
            Self::OfficeMacroV3 => "office_macro_v3",
            Self::PeAuthenticode => "pe_authenticode",
            Self::MsiAuthenticode => "msi_authenticode",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::DetachedCms => "Detached CMS (PKCS#7)",
            Self::PowerShellAuthenticode => "PowerShell Authenticode",
            Self::OfficeMacroV3 => "Office Macro V3 Authenticode",
            Self::PeAuthenticode => "Windows PE Authenticode",
            Self::MsiAuthenticode => "Windows MSI Authenticode",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions<'a> {
    /// Pinned TSA trust anchors (DER). When set, an RFC 3161 timestamp token (either embedded as a
    /// countersignature or provided via `detached_timestamp`) MUST be cryptographically valid, and
    /// the code-signing certificate chain is evaluated at the verified timestamp `gen_time` (LTV).
    pub tsa_anchors: Option<&'a [Vec<u8>]>,
    /// Optional standalone RFC 3161 `TimeStampToken` DER bytes (e.g., sidecar `.tst` file).
    /// Requires `tsa_anchors` to be provided.
    pub detached_timestamp: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSignature {
    pub kind: VerifiedKind,
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub cert_sha256_hex: String,
    pub not_after: i64,
    pub algorithm: Algorithm,
    pub hash: DigestAlgorithm,
    pub has_timestamp: bool,
    pub timestamp_verified_at: Option<u64>,
    pub tsa_subject: Option<String>,
    pub artifact_sha256: String,
    /// The certificates it was checked with, leaf first, and the moment they had to be valid: now, or the timestamp.
    pub chain: Vec<Vec<u8>>,
    pub valid_at: u64,
}

#[derive(Sequence)]
struct AuthenticodeDigestInfo {
    algorithm: AlgorithmIdentifierOwned,
    digest: OctetString,
}

#[derive(Sequence)]
struct AuthenticodeIndirectData {
    data: AuthenticodeSubject,
    digest: AuthenticodeDigestInfo,
}
/// What kind of file the signature was made for. Windows picks the code that checks the file from this.
#[derive(Sequence)]
struct AuthenticodeSubject {
    kind: ObjectIdentifier,
    value: Option<Any>,
}
/// The first two fields of SpcSipInfo. The rest are always zero, and Windows ignores them.
fn subject_id(value: Option<&Any>) -> Option<Vec<u8>> {
    let any = value?;
    let mut reader = der::SliceReader::new(any.value()).ok()?;
    if any.tag() != der::Tag::Sequence {
        return None;
    }
    u32::decode(&mut reader).ok()?;
    Some(OctetString::decode(&mut reader).ok()?.into_bytes())
}
/// Without this, a signature for one kind of file could be moved to a file of another kind with the same hash.
fn made_for(subject: &AuthenticodeSubject, kind: VerifiedKind) -> bool {
    let named = |id: &[u8]| {
        subject.kind == oid(OID_SIP_INFO)
            && subject_id(subject.value.as_ref()).is_some_and(|found| found == id)
    };
    match kind {
        VerifiedKind::PowerShellAuthenticode => named(&authenticode::POWERSHELL_SIP),
        VerifiedKind::MsiAuthenticode => named(&program::INSTALLER_SIP),
        VerifiedKind::PeAuthenticode => subject.kind == oid(OID_PE_IMAGE),
        VerifiedKind::OfficeMacroV3 => subject.kind == oid(OID_OFFICE),
        VerifiedKind::DetachedCms => false,
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parses one or more X.509 trust-anchor certificates from PEM bundle or single DER bytes.
pub fn parse_anchors(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    if bytes.is_empty() || bytes.len() > 262_144 {
        return Err(Error::Certificate);
    }
    if bytes.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Certificate)?;
        let mut out = Vec::new();
        let mut rest = text;
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        while let Some(start) = rest.find(BEGIN) {
            let after = &rest[start..];
            let end_idx = after.find(END).ok_or(Error::Certificate)?;
            let pem_block = &after[..end_idx + END.len()];
            let cert = Certificate::from_pem(pem_block).map_err(|_| Error::Certificate)?;
            out.push(cert.to_der().map_err(|_| Error::Certificate)?);
            if out.len() > 32 {
                return Err(Error::Certificate);
            }
            rest = &after[end_idx + END.len()..];
        }
        if out.is_empty() {
            return Err(Error::Certificate);
        }
        Ok(out)
    } else {
        let cert = Certificate::from_der(bytes).map_err(|_| Error::Certificate)?;
        Ok(vec![cert.to_der().map_err(|_| Error::Certificate)?])
    }
}

fn parse_signed_data(cms_der: &[u8]) -> Result<SignedData> {
    if cms_der.is_empty() || cms_der.len() > 1_048_576 {
        return Err(Error::Certificate);
    }
    let info = ContentInfo::from_der(cms_der).map_err(|_| Error::Certificate)?;
    if info.content_type != oid(OID_SIGNED_DATA) {
        return Err(Error::Certificate);
    }
    info.content.decode_as().map_err(|_| Error::Certificate)
}

fn extract_embedded_timestamp(signer: &::cms::signed_data::SignerInfo) -> Result<Option<Vec<u8>>> {
    let Some(ua) = signer.unsigned_attrs.as_ref() else {
        return Ok(None);
    };
    let matches: Vec<_> = ua
        .iter()
        .filter(|a| a.oid == oid(OID_RFC3161_TOKEN) || a.oid == oid(OID_MS_RFC3161_TOKEN))
        .collect();
    if matches.is_empty() {
        return Ok(None);
    }
    if matches.len() != 1 || matches[0].values.len() != 1 {
        return Err(Error::Certificate);
    }
    let der = matches[0]
        .values
        .get(0)
        .ok_or(Error::Certificate)?
        .to_der()
        .map_err(|_| Error::Certificate)?;
    Ok(Some(der))
}

#[allow(clippy::too_many_arguments)]
fn verify_cms_core(
    data: &SignedData,
    expected_content_type: &str,
    hash: DigestAlgorithm,
    expected_message_digest: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
    opts: &VerifyOptions<'_>,
    kind: VerifiedKind,
    artifact_sha256: String,
) -> Result<VerifiedSignature> {
    if anchors.is_empty() {
        return Err(Error::Certificate);
    }
    if opts.detached_timestamp.is_some() && opts.tsa_anchors.is_none() {
        return Err(Error::Certificate);
    }
    let signers = data.signer_infos.0.as_slice();
    if signers.len() != 1 {
        return Err(Error::Certificate);
    }
    let signer = &signers[0];
    if crate::hash::named(&signer.digest_alg)? != hash {
        return Err(Error::Algorithm);
    }
    let attrs = signer.signed_attrs.as_ref().ok_or(Error::Certificate)?;
    let mut saw_ct = false;
    let mut saw_md = false;
    for attr in attrs.iter() {
        if attr.oid == oid(OID_CONTENT_TYPE) {
            let values = attr.values.as_slice();
            if values.len() != 1 {
                return Err(Error::Certificate);
            }
            let ct: ObjectIdentifier = values[0].decode_as().map_err(|_| Error::Certificate)?;
            if ct != oid(expected_content_type) {
                return Err(Error::Certificate);
            }
            saw_ct = true;
        } else if attr.oid == oid(OID_MESSAGE_DIGEST) {
            let values = attr.values.as_slice();
            if values.len() != 1 {
                return Err(Error::Certificate);
            }
            let md: OctetString = values[0].decode_as().map_err(|_| Error::Certificate)?;
            if md.as_bytes() != expected_message_digest {
                return Err(Error::Certificate);
            }
            saw_md = true;
        }
    }
    if !saw_ct || !saw_md {
        return Err(Error::Certificate);
    }

    let SignerIdentifier::IssuerAndSerialNumber(ref who) = signer.sid else {
        return Err(Error::Certificate);
    };
    let cert_set = data.certificates.as_ref().ok_or(Error::Certificate)?;
    let mut certs: Vec<Certificate> = cert_set
        .0
        .iter()
        .filter_map(|c| match c {
            CertificateChoices::Certificate(cert) => Some(cert.clone()),
            _ => None,
        })
        .collect();
    if certs.is_empty() || certs.len() > 10 {
        return Err(Error::Certificate);
    }
    let leaf_pos = certs
        .iter()
        .position(|c| {
            c.tbs_certificate.serial_number == who.serial_number
                && c.tbs_certificate.issuer == who.issuer
        })
        .ok_or(Error::Certificate)?;
    let leaf = certs.remove(leaf_pos);
    let leaf_spki = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| Error::Certificate)?;

    let sig_oid = &signer.signature_algorithm.oid;
    let with_rsa = match hash {
        DigestAlgorithm::Sha256 => OID_RSA_SHA256,
        DigestAlgorithm::Sha384 => "1.2.840.113549.1.1.12",
        DigestAlgorithm::Sha512 => "1.2.840.113549.1.1.13",
    };
    let algorithm = if *sig_oid == oid(with_rsa) || *sig_oid == oid(OID_RSA_ENCRYPTION) {
        Algorithm::Rsa3072
    } else if hash.is_usual() && *sig_oid == oid(OID_ECDSA_SHA256) {
        Algorithm::P256
    } else {
        return Err(Error::Algorithm);
    };

    // RFC 5652 Section 5.4: DER-encode signedAttrs with EXPLICIT SET OF tag (0x31).
    let attrs_der = attrs.to_der().map_err(|_| Error::Certificate)?;
    crate::audit::verify_digest(
        algorithm,
        hash,
        &leaf_spki,
        &crate::hash::of(hash, &attrs_der),
        signer.signature.as_bytes(),
    )?;

    let embedded_ts = extract_embedded_timestamp(signer)?;
    let has_timestamp = embedded_ts.is_some() || opts.detached_timestamp.is_some();

    let (check_time, timestamp_verified_at, tsa_subject) = if let Some(tsa_roots) = opts.tsa_anchors
    {
        let token_der = opts
            .detached_timestamp
            .or(embedded_ts.as_deref())
            .ok_or(Error::Certificate)?;
        let vt = crate::timestamp::verify_token(token_der, signer.signature.as_bytes(), tsa_roots)?;
        // Refuse future-dated timestamps beyond a small clock-skew allowance.
        if vt.gen_time > at.saturating_add(300) {
            return Err(Error::Certificate);
        }
        let lifetime = leaf
            .tbs_certificate
            .get::<x509_cert::ext::pkix::ExtendedKeyUsage>()
            .map_err(|_| Error::Certificate)?
            .is_some_and(|(_, usage)| usage.0.contains(&oid(OID_LIFETIME_SIGNING)));
        let check_time = if lifetime { at } else { vt.gen_time };
        (check_time, Some(vt.gen_time), Some(vt.tsa_subject))
    } else {
        (at, None, None)
    };

    let mut chain = Vec::with_capacity(certs.len() + 1);
    chain.push(leaf.to_der().map_err(|_| Error::Certificate)?);
    for rest in &certs {
        chain.push(rest.to_der().map_err(|_| Error::Certificate)?);
    }
    let tier = certificates::validate_chain(&leaf_spki, &chain, anchors, check_time)?;
    if tier != TrustTier::Private {
        return Err(Error::Certificate);
    }

    let info = certificates::inspect_chain(&chain)
        .into_iter()
        .next()
        .ok_or(Error::Certificate)?;

    Ok(VerifiedSignature {
        kind,
        subject: info.subject,
        issuer: info.issuer,
        serial_hex: info.serial_hex,
        cert_sha256_hex: info.sha256_hex,
        not_after: info.not_after,
        algorithm,
        hash,
        has_timestamp,
        timestamp_verified_at,
        tsa_subject,
        artifact_sha256,
        chain,
        valid_at: check_time,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_authenticode_cms(
    cms_der: &[u8],
    hash: DigestAlgorithm,
    expected_digest: &[u8],
    is_office_v3: bool,
    anchors: &[Vec<u8>],
    at: u64,
    opts: &VerifyOptions<'_>,
    kind: VerifiedKind,
    artifact_sha256: String,
) -> Result<VerifiedSignature> {
    let data = parse_signed_data(cms_der)?;
    if data.encap_content_info.econtent_type != oid(OID_INDIRECT_DATA) {
        return Err(Error::Certificate);
    }
    let econtent = data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(Error::Certificate)?;
    let indirect: AuthenticodeIndirectData =
        econtent.decode_as().map_err(|_| Error::Certificate)?;
    if crate::hash::named(&indirect.digest.algorithm)? != hash {
        return Err(Error::Algorithm);
    }
    if !made_for(&indirect.data, kind) {
        return Err(Error::Certificate);
    }
    if is_office_v3 {
        // Office V3 IndirectDataV2 packs the SHA-256 OID string + 32-byte source digest at the end.
        let blob = indirect.digest.digest.as_bytes();
        if blob.len() < 32 || &blob[blob.len() - 32..] != expected_digest {
            return Err(Error::Certificate);
        }
    } else if indirect.digest.digest.as_bytes() != expected_digest {
        return Err(Error::Certificate);
    }
    let content_digest = crate::hash::of(hash, econtent.value());
    verify_cms_core(
        &data,
        OID_INDIRECT_DATA,
        hash,
        &content_digest,
        anchors,
        at,
        opts,
        kind,
        artifact_sha256,
    )
}

/// Hashes a file the way its own signature says. An installer can't be read at all with the wrong one.
fn as_signed<T>(
    read: impl Fn(DigestAlgorithm) -> Result<T>,
    cms: impl Fn(&T) -> &Vec<u8>,
) -> Result<(DigestAlgorithm, T)> {
    let mut why = Error::Certificate;
    for hash in [
        DigestAlgorithm::Sha256,
        DigestAlgorithm::Sha384,
        DigestAlgorithm::Sha512,
    ] {
        match read(hash) {
            Ok(found) => {
                let data = parse_signed_data(cms(&found))?;
                let signer = data.signer_infos.0.as_slice().first();
                if crate::hash::named(&signer.ok_or(Error::Certificate)?.digest_alg)? == hash {
                    return Ok((hash, found));
                }
            }
            Err(error) => why = error,
        }
    }
    Err(why)
}
/// Cryptographically verifies a detached CMS signature over `artifact` against pinned `anchors`.
pub fn verify_detached_cms(
    artifact: &[u8],
    cms_der: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
) -> Result<VerifiedSignature> {
    verify_detached_cms_with(artifact, cms_der, anchors, at, &VerifyOptions::default())
}

/// Cryptographically verifies a detached CMS signature with optional RFC 3161 LTV verification.
pub fn verify_detached_cms_with(
    artifact: &[u8],
    cms_der: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedSignature> {
    let data = parse_signed_data(cms_der)?;
    if data.encap_content_info.econtent_type != oid(OID_DATA)
        || data.encap_content_info.econtent.is_some()
    {
        return Err(Error::Certificate);
    }
    let digest: [u8; 32] = Sha256::digest(artifact).into();
    verify_cms_core(
        &data,
        OID_DATA,
        DigestAlgorithm::Sha256,
        &digest,
        anchors,
        at,
        opts,
        VerifiedKind::DetachedCms,
        hex(&digest),
    )
}

/// Cryptographically verifies an embedded PowerShell Authenticode signature against `anchors`.
pub fn verify_powershell(
    comments: Comments,
    script: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
) -> Result<VerifiedSignature> {
    verify_powershell_with(comments, script, anchors, at, &VerifyOptions::default())
}

/// Cryptographically verifies a PowerShell Authenticode signature with optional RFC 3161 LTV.
pub fn verify_powershell_with(
    comments: Comments,
    script: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedSignature> {
    let (hash, (expected_digest, cms_der)) = as_signed(
        |hash| authenticode::extract_signed_script(comments, script, hash),
        |(_, cms)| cms,
    )?;
    let file_hash = hex(&Sha256::digest(script));
    verify_authenticode_cms(
        &cms_der,
        hash,
        &expected_digest,
        false,
        anchors,
        at,
        opts,
        VerifiedKind::PowerShellAuthenticode,
        file_hash,
    )
}

/// Cryptographically verifies an Office Macro V3 Authenticode signature against `anchors`.
/// Unsigned macros and legacy V1/V2-only macros are rejected.
pub fn verify_office_macro(
    name: &str,
    file: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
) -> Result<VerifiedSignature> {
    verify_office_macro_with(name, file, anchors, at, &VerifyOptions::default())
}

/// Cryptographically verifies an Office Macro V3 signature with optional RFC 3161 LTV.
pub fn verify_office_macro_with(
    name: &str,
    file: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedSignature> {
    let (expected_digest, cms_der) = office::extract_v3_signed(name, file)?;
    let file_hash = hex(&Sha256::digest(file));
    verify_authenticode_cms(
        &cms_der,
        DigestAlgorithm::Sha256,
        &expected_digest,
        true,
        anchors,
        at,
        opts,
        VerifiedKind::OfficeMacroV3,
        file_hash,
    )
}

/// Cryptographically verifies an embedded Windows PE (.exe/.dll/.ocx) or MSI Authenticode signature.
pub fn verify_program(
    name: &str,
    file: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
) -> Result<VerifiedSignature> {
    verify_program_with(name, file, anchors, at, &VerifyOptions::default())
}

/// Cryptographically verifies a Windows PE/MSI Authenticode signature with optional RFC 3161 LTV.
pub fn verify_program_with(
    name: &str,
    file: &[u8],
    anchors: &[Vec<u8>],
    at: u64,
    opts: &VerifyOptions<'_>,
) -> Result<VerifiedSignature> {
    let (hash, (is_msi, expected_digest, cms_der)) = as_signed(
        |hash| program::extract_signed(name, file, hash),
        |(_, _, cms)| cms,
    )?;
    let file_hash = hex(&Sha256::digest(file));
    verify_authenticode_cms(
        &cms_der,
        hash,
        &expected_digest,
        false,
        anchors,
        at,
        opts,
        if is_msi {
            VerifiedKind::MsiAuthenticode
        } else {
            VerifiedKind::PeAuthenticode
        },
        file_hash,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cms,
        office::sample::Sample as OfficeSample,
        program::sample::{Installer, Program},
        software::Software,
        Key, KeyBackend,
    };
    use brigalow_core::Purpose;
    use std::{path::Path, process::Command};

    fn run_openssl(dir: &Path, args: &[&str]) {
        let out = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "openssl failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn test_publisher(
        dir: &Path,
        cn: &str,
        alg: Algorithm,
    ) -> (Software, Key, Vec<Vec<u8>>, Vec<u8>) {
        let backend = Software::new(true).unwrap();
        let key = backend.generate(alg, Purpose::Intake).unwrap();
        std::fs::write(
            dir.join("leaf.csr"),
            certificates::csr(&backend, &key, &format!("CN={cn}")).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.join("ext.cnf"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
        )
        .unwrap();
        run_openssl(
            dir,
            &[
                "req",
                "-x509",
                "-newkey",
                "rsa:3072",
                "-nodes",
                "-keyout",
                "ca.key",
                "-out",
                "ca.pem",
                "-days",
                "5",
                "-subj",
                "/CN=Brigalow Verify Test CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
        );
        run_openssl(
            dir,
            &[
                "x509",
                "-req",
                "-in",
                "leaf.csr",
                "-CA",
                "ca.pem",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-outform",
                "DER",
                "-out",
                "leaf.der",
                "-days",
                "5",
                "-extfile",
                "ext.cnf",
            ],
        );
        run_openssl(
            dir,
            &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
        );
        let leaf = std::fs::read(dir.join("leaf.der")).unwrap();
        let ca = std::fs::read(dir.join("ca.der")).unwrap();
        let ca_pem = std::fs::read(dir.join("ca.pem")).unwrap();
        (backend, key, vec![leaf, ca], ca_pem)
    }

    #[test]
    fn verifies_all_five_formats_and_rejects_tampering_wrong_ca_expiry_and_legacy_v1_v2() {
        let dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let (backend, key, chain, ca_pem) =
            test_publisher(dir.path(), "Brigalow Test Signer", Algorithm::Rsa3072);
        let (_, _, _, wrong_ca_pem) =
            test_publisher(other_dir.path(), "Wrong Signer", Algorithm::Rsa3072);

        let anchors = parse_anchors(&ca_pem).unwrap();
        let wrong_anchors = parse_anchors(&wrong_ca_pem).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // 1. Detached CMS
        let payload = b"brigalow-release-binary-payload";
        let digest = Sha256::digest(payload);
        let detached = cms::detached(&backend, &key, &digest, &chain).unwrap();
        let v = verify_detached_cms(payload, &detached.der, &anchors, now).unwrap();
        assert_eq!(v.kind, VerifiedKind::DetachedCms);
        assert!(v.subject.contains("Brigalow Test Signer"));
        assert!(verify_detached_cms(b"tampered", &detached.der, &anchors, now).is_err());
        assert!(verify_detached_cms(payload, &detached.der, &wrong_anchors, now).is_err());
        assert!(verify_detached_cms(payload, &detached.der, &anchors, now + 10 * 86_400).is_err());

        // 2. PowerShell Authenticode
        let ps = b"Get-Service | Select-Object Name\r\n";
        let ps_digest = authenticode::digest(Comments::Hash, ps, DigestAlgorithm::Sha256).unwrap();
        let ps_sig = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &ps_digest)
            .unwrap();
        let signed_ps = authenticode::embed(
            Comments::Hash,
            ps,
            &chain,
            &ps_sig,
            None,
            DigestAlgorithm::Sha256,
        )
        .unwrap();
        let v = verify_powershell(Comments::Hash, &signed_ps, &anchors, now).unwrap();
        assert_eq!(v.kind, VerifiedKind::PowerShellAuthenticode);
        assert!(v.subject.contains("Brigalow Test Signer"));
        for more in ["Invoke-Evil", "\r\nInvoke-Evil\r\n", "\r\n", " "] {
            let longer = [signed_ps.as_slice(), more.as_bytes()].concat();
            assert!(
                verify_powershell(Comments::Hash, &longer, &anchors, now).is_err(),
                "accepted {more:?} after the signature"
            );
        }
        // A signature says what kind of file it was made for, and can't be moved to another kind.
        let (ps_hash, ps_cms) = authenticode::extract_signed_script(
            Comments::Hash,
            &signed_ps,
            DigestAlgorithm::Sha256,
        )
        .unwrap();
        let as_kind = |kind| {
            let options = VerifyOptions::default();
            let hash = String::new();
            verify_authenticode_cms(
                &ps_cms,
                DigestAlgorithm::Sha256,
                &ps_hash,
                false,
                &anchors,
                now,
                &options,
                kind,
                hash,
            )
        };
        assert!(as_kind(VerifiedKind::PowerShellAuthenticode).is_ok());
        assert!(as_kind(VerifiedKind::MsiAuthenticode).is_err());
        assert!(as_kind(VerifiedKind::PeAuthenticode).is_err());
        let mut tampered_ps = signed_ps.clone();
        tampered_ps[0] ^= 0x20;
        assert!(verify_powershell(Comments::Hash, &tampered_ps, &anchors, now).is_err());
        assert!(verify_powershell(Comments::Hash, &signed_ps, &wrong_anchors, now).is_err());

        // 3. Office Macro V3 (and reject legacy V1/V2!)
        let xl_raw = OfficeSample::new("xlsm", "Sub Calc()\r\n    MsgBox 1\r\nEnd Sub\r\n").build();
        let xl_digest = office::digest("calc.xlsm", &xl_raw).unwrap();
        let xl_sig = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &xl_digest)
            .unwrap();
        let signed_xl = office::embed("calc.xlsm", &xl_raw, &chain, &xl_sig, None).unwrap();
        let v = verify_office_macro("calc.xlsm", &signed_xl, &anchors, now).unwrap();
        assert_eq!(v.kind, VerifiedKind::OfficeMacroV3);
        assert!(verify_office_macro("calc.xlsm", &signed_xl, &wrong_anchors, now).is_err());
        let mut legacy = OfficeSample::new("xlsm", "Sub Calc()\r\n    MsgBox 1\r\nEnd Sub\r\n");
        legacy.signed_before = true;
        assert!(verify_office_macro("calc.xlsm", &legacy.build(), &anchors, now).is_err());

        // 4. Windows PE (.exe) Authenticode
        let pe_raw = Program::default().build();
        let pe_digest = program::digest("tool.exe", &pe_raw, DigestAlgorithm::Sha256).unwrap();
        let pe_sig = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &pe_digest)
            .unwrap();
        let signed_pe = program::embed(
            "tool.exe",
            &pe_raw,
            &chain,
            &pe_sig,
            None,
            DigestAlgorithm::Sha256,
        )
        .unwrap();
        let v = verify_program("tool.exe", &signed_pe, &anchors, now).unwrap();
        assert_eq!(v.kind, VerifiedKind::PeAuthenticode);
        let mut tampered_pe = signed_pe.clone();
        tampered_pe.push(0x41);
        assert!(verify_program("tool.exe", &tampered_pe, &anchors, now).is_err());
        // Windows doesn't hash the signature area or its size, so something could be hidden there.
        let start = u32::from_le_bytes(signed_pe[0x3c..0x40].try_into().unwrap()) as usize + 24;
        let wide = signed_pe[start + 1] == 2;
        let directory = start + if wide { 112 } else { 96 } + 4 * 8;
        let area = u32::from_le_bytes(signed_pe[directory..directory + 4].try_into().unwrap());
        for (hidden, header_too) in [
            (&b"payload!"[..], false),
            (b"payload!", true),
            (&[0; 8], true),
        ] {
            let mut stuffed = signed_pe.clone();
            stuffed.extend_from_slice(hidden);
            let size = (stuffed.len() as u32 - area).to_le_bytes();
            stuffed[directory + 4..directory + 8].copy_from_slice(&size);
            if header_too {
                stuffed[area as usize..area as usize + 4].copy_from_slice(&size);
            }
            assert!(verify_program("tool.exe", &stuffed, &anchors, now).is_err());
        }
        assert!(verify_program("tool.exe", &signed_pe, &wrong_anchors, now).is_err());

        // 4b. Windows ActiveX control (.ocx) Authenticode (PE DLL; rejects .exe mismatch)
        let ocx_raw = Program {
            library: true,
            ..Default::default()
        }
        .build();
        let ocx_digest = program::digest("control.ocx", &ocx_raw, DigestAlgorithm::Sha256).unwrap();
        let ocx_sig = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &ocx_digest)
            .unwrap();
        let signed_ocx = program::embed(
            "control.ocx",
            &ocx_raw,
            &chain,
            &ocx_sig,
            None,
            DigestAlgorithm::Sha256,
        )
        .unwrap();
        let v = verify_program("control.ocx", &signed_ocx, &anchors, now).unwrap();
        assert_eq!(v.kind, VerifiedKind::PeAuthenticode);
        assert!(verify_program("control.exe", &signed_ocx, &anchors, now).is_err());
        assert!(verify_program("tool.ocx", &signed_pe, &anchors, now).is_err());

        // 5. Windows MSI Authenticode
        let msi_raw = Installer::default().build();
        let msi_digest = program::digest("setup.msi", &msi_raw, DigestAlgorithm::Sha256).unwrap();
        let msi_sig = backend
            .sign_digest(&key, DigestAlgorithm::Sha256, &msi_digest)
            .unwrap();
        let signed_msi = program::embed(
            "setup.msi",
            &msi_raw,
            &chain,
            &msi_sig,
            None,
            DigestAlgorithm::Sha256,
        )
        .unwrap();
        let v = verify_program("setup.msi", &signed_msi, &anchors, now).unwrap();
        assert_eq!(v.kind, VerifiedKind::MsiAuthenticode);
        assert!(verify_program("setup.msi", &signed_msi, &wrong_anchors, now).is_err());
        // Something added to the end, such as a .jar, which reads its contents from there.
        for extra in [&[7; 512][..], &[7; 4096], &[7; 100], &[0; 512]] {
            let longer = [signed_msi.as_slice(), extra].concat();
            assert!(verify_program("setup.msi", &longer, &anchors, now).is_err());
        }
        // Without its second stream, the signature doesn't cover the other streams' names or where each one ends.
        let mut file = cfb::CompoundFile::open(std::io::Cursor::new(signed_msi.clone())).unwrap();
        file.remove_stream("/\u{5}MsiDigitalSignatureEx").unwrap();
        let partly = file.into_inner().into_inner();
        assert!(verify_program("setup.msi", &partly, &anchors, now).is_err());
    }
    #[test]
    fn each_hash_is_checked_as_the_one_it_says_it_is() {
        let temp = tempfile::tempdir().unwrap();
        let (backend, key, chain, ca) =
            test_publisher(temp.path(), "Brigalow Test Signer", Algorithm::Rsa3072);
        let anchors = parse_anchors(&ca).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let files: [(&str, Vec<u8>); 3] = [
            ("a.ps1", b"Write-Output 'hello'\r\n".to_vec()),
            ("tool.exe", Program::default().build()),
            (
                "setup.msi",
                Installer {
                    actions: vec![("Hello", 38, "", "MsgBox 1")],
                    ..Default::default()
                }
                .build(),
            ),
        ];
        for (name, file) in &files {
            let check = |signed: &[u8]| match *name {
                "a.ps1" => verify_powershell(Comments::Hash, signed, &anchors, now),
                _ => verify_program(name, signed, &anchors, now),
            };
            for hash in [
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
            ] {
                let digest = crate::artifact::digest(name, file, hash).unwrap();
                let signature = backend.sign_digest(&key, hash, &digest).unwrap();
                let signed =
                    crate::artifact::embed(name, file, &chain, &signature, None, hash).unwrap();
                assert_eq!(check(&signed).unwrap().hash, hash, "{name}");
                let mut changed = signed.clone();
                // Something the file holds. An installer also has bytes that mean nothing, and Windows leaves those out too.
                let at = match *name {
                    "a.ps1" => 14,
                    "setup.msi" => signed.windows(6).position(|w| w == b"MsgBox").unwrap(),
                    _ => 0x401,
                };
                changed[at] ^= 1;
                assert!(check(&changed).is_err(), "{name}");
            }
        }
        // A digest of the wrong length never reaches the key, and macros keep the hash that Office is known to read.
        let short = backend.sign_digest(&key, DigestAlgorithm::Sha384, &[7; 32]);
        assert!(short.is_err());
        let macros = OfficeSample::new("xlsm", "Sub A()\r\nEnd Sub\r\n").build();
        assert!(crate::artifact::digest("a.xlsm", &macros, DigestAlgorithm::Sha384).is_err());
        let used = crate::artifact::hash_for("a.xlsm", DigestAlgorithm::Sha384);
        assert_eq!(used, DigestAlgorithm::Sha256);
    }
}
