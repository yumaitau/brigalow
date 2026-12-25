//! Authenticode encoding for PowerShell scripts. ASN.1 and text framing only: hashing is
//! SHA-256 from RustCrypto and the signature always comes from a KeyBackend.
use crate::{
    cms::{attribute, oid, sha256_algorithm},
    Error, Result,
};
use ::cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};
use base64::{engine::general_purpose::STANDARD, Engine};
use der::{
    asn1::{ObjectIdentifier, OctetString, SetOfVec},
    Any, Decode, Encode, Sequence,
};
use rsa::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};
use spki::AlgorithmIdentifierOwned;
use x509_cert::{attr::Attributes, Certificate};

const INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
// Subject Interface Package {603BCC1F-4B59-4E08-B724-D2C6297EF351}, in GUID byte order.
const POWERSHELL_SIP: [u8; 16] = [
    0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08, 0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51,
];
const MARKER: &str = "# SIG # Begin signature block";
const END_MARKER: &str = "# SIG # End signature block";

/// Result of inspecting a PowerShell script for backlog/readiness scanning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptInspection {
    pub signed: bool,
    pub signer: Option<String>,
    pub source: String,
}

fn decode_text(script: &[u8]) -> std::result::Result<Text, ScriptError> {
    let text = if script.starts_with(&[0xef, 0xbb, 0xbf]) {
        Text::Bytes(String::from_utf8(script.to_vec()).map_err(|_| ScriptError::Encoding)?)
    } else if script.starts_with(&[0xff, 0xfe]) {
        if !script.len().is_multiple_of(2) {
            return Err(ScriptError::Encoding);
        }
        let units: Vec<u16> = script
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Text::Utf16(String::from_utf16(&units).map_err(|_| ScriptError::Encoding)?)
    } else if script.is_ascii() {
        Text::Bytes(String::from_utf8(script.to_vec()).map_err(|_| ScriptError::Encoding)?)
    } else {
        return Err(ScriptError::Encoding);
    };
    let (Text::Bytes(body) | Text::Utf16(body)) = &text;
    if body.contains('\0') {
        return Err(ScriptError::Encoding);
    }
    Ok(text)
}

fn extract_script_signer(block: &str) -> Option<String> {
    let mut b64 = String::new();
    let mut ended = false;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed == END_MARKER {
            ended = true;
            break;
        }
        let chunk = trimmed.strip_prefix("# ")?;
        if b64.len().saturating_add(chunk.len()) > 262_144 {
            return None;
        }
        b64.push_str(chunk);
    }
    if !ended || b64.is_empty() {
        return None;
    }
    let der = STANDARD.decode(&b64).ok()?;
    let info = ContentInfo::from_der(&der).ok()?;
    let data: SignedData = info.content.decode_as().ok()?;
    let sid = &data.signer_infos.0.as_slice().first()?.sid;
    let SignerIdentifier::IssuerAndSerialNumber(who) = sid else {
        return None;
    };
    let certs = data.certificates?;
    let leaf = certs
        .0
        .iter()
        .filter_map(|c| match c {
            CertificateChoices::Certificate(cert) => Some(cert),
            _ => None,
        })
        .find(|c| {
            c.tbs_certificate.serial_number == who.serial_number
                && c.tbs_certificate.issuer == who.issuer
        })?;
    let cn_oid = ObjectIdentifier::new_unwrap("2.5.4.3");
    let attr = leaf
        .tbs_certificate
        .subject
        .0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|a| a.oid == cn_oid)?;
    let raw = String::from_utf8_lossy(attr.value.value());
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !brigalow_core::text::disguises(*c))
        .take(100)
        .collect();
    let cleaned = cleaned.trim().to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Extracts the UTF-16LE Authenticode SHA-256 hash over the script body before the signature
/// block, together with the decoded CMS SignedData DER bytes from the signature block.
pub(crate) fn extract_signed_script(script: &[u8]) -> Result<([u8; 32], Vec<u8>)> {
    let (Text::Bytes(body) | Text::Utf16(body)) =
        decode_text(script).map_err(|_| Error::Algorithm)?;
    let (head, tail) = if let Some((h, t)) = body.split_once(&format!("\r\n{MARKER}")) {
        (h, t)
    } else if let Some((h, t)) = body.split_once(&format!("\n{MARKER}")) {
        (h, t)
    } else {
        return Err(Error::Certificate);
    };
    let block = tail.trim_start_matches(['\r', '\n']);
    let mut b64 = String::new();
    let mut ended = false;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed == END_MARKER {
            ended = true;
            break;
        }
        let chunk = trimmed.strip_prefix("# ").ok_or(Error::Certificate)?;
        if b64.len().saturating_add(chunk.len()) > 262_144 {
            return Err(Error::Certificate);
        }
        b64.push_str(chunk);
    }
    if !ended || b64.is_empty() {
        return Err(Error::Certificate);
    }
    let cms_der = STANDARD.decode(&b64).map_err(|_| Error::Certificate)?;
    let mut hash = Sha256::new();
    for unit in head.encode_utf16() {
        hash.update(unit.to_le_bytes());
    }
    Ok((hash.finalize().into(), cms_der))
}

/// Decodes a PowerShell script (whether unsigned or already signed), returning its body
/// without the signature block plus the signer's Common Name if an embedded CMS block is present.
pub fn inspect_script(script: &[u8]) -> std::result::Result<ScriptInspection, ScriptError> {
    let (Text::Bytes(body) | Text::Utf16(body)) = decode_text(script)?;
    let body = body.trim_start_matches('\u{feff}');
    if let Some((head, tail)) = body.split_once(MARKER) {
        let block = tail.trim_start_matches(['\r', '\n']);
        Ok(ScriptInspection {
            signed: true,
            signer: extract_script_signer(block),
            source: head.to_owned(),
        })
    } else {
        Ok(ScriptInspection {
            signed: false,
            signer: None,
            source: body.to_owned(),
        })
    }
}

#[derive(Sequence)]
struct SipInfo {
    version: u32,
    id: OctetString,
    reserved1: u32,
    reserved2: u32,
    reserved3: u32,
    reserved4: u32,
    reserved5: u32,
}
#[derive(Sequence)]
struct SipAttribute {
    kind: ObjectIdentifier,
    value: SipInfo,
}
#[derive(Sequence)]
pub(crate) struct DigestInfo {
    pub algorithm: AlgorithmIdentifierOwned,
    pub digest: OctetString,
}
#[derive(Sequence)]
struct IndirectData {
    data: SipAttribute,
    digest: DigestInfo,
}
#[derive(Sequence)]
struct StatementType {
    kind: ObjectIdentifier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScriptError {
    #[error("The script is already signed. Remove its signature block and upload it again.")]
    AlreadySigned,
    #[error("Save the script as UTF-8 with BOM. Windows PowerShell reads other encodings of non-English characters differently, which breaks signatures.")]
    Encoding,
}
enum Text {
    Bytes(String),
    Utf16(String),
}
// The byte-order mark stays in the text: PowerShell signatures cover it.
fn text(script: &[u8]) -> std::result::Result<Text, ScriptError> {
    let text = decode_text(script)?;
    let (Text::Bytes(body) | Text::Utf16(body)) = &text;
    if body.contains(MARKER) {
        return Err(ScriptError::AlreadySigned);
    }
    Ok(text)
}
/// Decoded text for display, without the byte-order mark.
pub fn source(script: &[u8]) -> Option<String> {
    let (Text::Bytes(body) | Text::Utf16(body)) = text(script).ok()?;
    Some(body.trim_start_matches('\u{feff}').to_owned())
}
pub fn check(script: &[u8]) -> std::result::Result<(), ScriptError> {
    text(script).map(|_| ())
}
fn content_for(parsed: &Text) -> Result<IndirectData> {
    let (Text::Bytes(body) | Text::Utf16(body)) = parsed;
    let mut hash = Sha256::new();
    for unit in body.encode_utf16() {
        hash.update(unit.to_le_bytes());
    }
    Ok(IndirectData {
        data: SipAttribute {
            kind: oid("1.3.6.1.4.1.311.2.1.30"),
            value: SipInfo {
                version: 0x10000,
                id: OctetString::new(POWERSHELL_SIP).map_err(|_| Error::Certificate)?,
                reserved1: 0,
                reserved2: 0,
                reserved3: 0,
                reserved4: 0,
                reserved5: 0,
            },
        },
        digest: DigestInfo {
            algorithm: sha256_algorithm(),
            digest: OctetString::new(hash.finalize().to_vec()).map_err(|_| Error::Certificate)?,
        },
    })
}
fn content(script: &[u8]) -> Result<IndirectData> {
    content_for(&text(script).map_err(|_| Error::Algorithm)?)
}
/// SpcSpOpusInfo: the name Windows shows when it asks an administrator to allow the file, if there is one.
fn described(name: Option<&str>) -> der::Result<Any> {
    let Some(name) = name else {
        return Any::new(der::Tag::Sequence, []);
    };
    let tag = |constructed| der::Tag::ContextSpecific {
        constructed,
        number: der::TagNumber::N0,
    };
    let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let text = Any::new(tag(false), units)?.to_der()?;
    Any::new(der::Tag::Sequence, Any::new(tag(true), text)?.to_der()?)
}
fn attributes(content: &Any, name: Option<&str>) -> Result<Attributes> {
    let any = |v: std::result::Result<Any, der::Error>| v.map_err(|_| Error::Certificate);
    SetOfVec::try_from(vec![
        attribute(
            "1.2.840.113549.1.9.3",
            any(Any::encode_from(&oid(INDIRECT_DATA)))?,
        )?,
        attribute(
            "1.3.6.1.4.1.311.2.1.11",
            any(Any::encode_from(&StatementType {
                kind: oid("1.3.6.1.4.1.311.2.1.21"),
            }))?,
        )?,
        attribute("1.3.6.1.4.1.311.2.1.12", any(described(name))?)?,
        attribute(
            "1.2.840.113549.1.9.4",
            // PKCS#7 hashes the content value without its outer tag and length.
            any(Any::encode_from(
                &OctetString::new(Sha256::digest(content.value()).to_vec())
                    .map_err(|_| Error::Certificate)?,
            ))?,
        )?,
    ])
    .map_err(|_| Error::Certificate)
}
/// SHA-256 of the DER signed attributes: the only value the signing key ever sees.
pub(crate) fn to_sign(content: &Any, name: Option<&str>) -> Result<[u8; 32]> {
    let attributes = attributes(content, name)?
        .to_der()
        .map_err(|_| Error::Certificate)?;
    Ok(Sha256::digest(attributes).into())
}
pub fn digest(script: &[u8]) -> Result<[u8; 32]> {
    to_sign(
        &Any::encode_from(&content(script)?).map_err(|_| Error::Certificate)?,
        None,
    )
}
/// A complete signature over `content`, refusing any that doesn't verify.
pub(crate) fn signed_data(
    content: Any,
    name: Option<&str>,
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let error = |_| Error::Certificate;
    let leaf = Certificate::from_der(chain.first().ok_or(Error::Certificate)?).map_err(error)?;
    let public = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(error)?;
    let attrs = attributes(&content, name)?;
    let digest: [u8; 32] = Sha256::digest(attrs.to_der().map_err(error)?).into();
    rsa::PublicKey::from_public_key_der(&public)
        .map_err(|_| Error::Algorithm)?
        .pkcs1v15_verify_prehash::<rsa::sha2::Sha256>(&digest, signature)
        .map_err(|_| Error::Backend)?;
    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: leaf.tbs_certificate.issuer,
            serial_number: leaf.tbs_certificate.serial_number,
        }),
        digest_alg: sha256_algorithm(),
        signed_attrs: Some(attrs),
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: oid("1.2.840.113549.1.1.1"),
            parameters: Some(Any::null()),
        },
        signature: OctetString::new(signature).map_err(error)?,
        unsigned_attrs: None,
    };
    let certificates = chain
        .iter()
        .map(|c| {
            Certificate::from_der(c)
                .map(CertificateChoices::Certificate)
                .map_err(error)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![sha256_algorithm()]).map_err(error)?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: oid(INDIRECT_DATA),
            econtent: Some(content),
        },
        certificates: Some(CertificateSet(
            SetOfVec::try_from(certificates).map_err(error)?,
        )),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::try_from(vec![signer]).map_err(error)?),
    };
    if let Some(token) = timestamp {
        let token = ContentInfo::from_der(token).map_err(error)?;
        if token.content_type != oid("1.2.840.113549.1.7.2") {
            return Err(Error::Certificate);
        }
        let mut signers = data.signer_infos.0.into_vec();
        // Microsoft's RFC 3161 countersignature attribute.
        signers[0].unsigned_attrs = Some(
            SetOfVec::try_from(vec![attribute(
                "1.3.6.1.4.1.311.3.3.1",
                Any::encode_from(&token).map_err(error)?,
            )?])
            .map_err(error)?,
        );
        data.signer_infos = SignerInfos(SetOfVec::try_from(signers).map_err(error)?);
    }
    ContentInfo {
        content_type: oid("1.2.840.113549.1.7.2"),
        content: Any::encode_from(&data).map_err(error)?,
    }
    .to_der()
    .map_err(error)
}
/// Embeds a backend signature, refusing any signature that does not verify for this script.
pub fn embed(
    script: &[u8],
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let parsed = text(script).map_err(|_| Error::Algorithm)?;
    let content = Any::encode_from(&content_for(&parsed)?).map_err(|_| Error::Certificate)?;
    let der = signed_data(content, None, chain, signature, timestamp)?;
    let encoded = STANDARD.encode(der);
    let mut block = format!("\r\n{MARKER}\r\n");
    for line in encoded.as_bytes().chunks(64) {
        block.push_str("# ");
        block.push_str(std::str::from_utf8(line).map_err(|_| Error::Certificate)?);
        block.push_str("\r\n");
    }
    block.push_str("# SIG # End signature block\r\n");
    let mut output = script.to_vec();
    match parsed {
        Text::Bytes(_) => output.extend_from_slice(block.as_bytes()),
        Text::Utf16(_) => output.extend(block.encode_utf16().flat_map(u16::to_le_bytes)),
    }
    Ok(output)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_ambiguous_encodings_and_existing_signatures() {
        assert_eq!(check(b"Write-Output 1"), Ok(()));
        assert_eq!(check("\u{feff}Write-Output 'caf\u{e9}'".as_bytes()), Ok(()));
        assert_eq!(
            check("Write-Output 'caf\u{e9}'".as_bytes()),
            Err(ScriptError::Encoding)
        );
        assert_eq!(check(b"a\0b"), Err(ScriptError::Encoding));
        assert_eq!(
            check(format!("1\r\n{MARKER}\r\n").as_bytes()),
            Err(ScriptError::AlreadySigned)
        );
        let unsigned = inspect_script(b"Write-Output 'hi'\r\n").unwrap();
        assert!(!unsigned.signed);
        assert_eq!(unsigned.signer, None);
        assert_eq!(unsigned.source, "Write-Output 'hi'\r\n");

        let fake_signed = inspect_script(
            format!("Write-Output 'hi'\r\n{MARKER}\r\n# notbase64\r\n{END_MARKER}\r\n").as_bytes(),
        )
        .unwrap();
        assert!(fake_signed.signed);
        assert_eq!(fake_signed.signer, None);
        assert_eq!(fake_signed.source, "Write-Output 'hi'\r\n");
    }
    #[test]
    fn digest_covers_every_byte_including_the_byte_order_mark() {
        assert_ne!(digest(b"a\n").unwrap(), digest(b"a\r\n").unwrap());
        let utf16: Vec<u8> = "\u{feff}a\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let utf8 = "\u{feff}a\n".as_bytes();
        assert_eq!(digest(utf8).unwrap(), digest(&utf16).unwrap());
        assert_ne!(digest(utf8).unwrap(), digest(b"a\n").unwrap());
    }
    #[test]
    fn utf8_bom_and_utf16le_digest_and_tamper_invariants() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (seed >> 32) as usize
        };
        let alphabet = [
            'a', 'Z', '0', ' ', '\r', '\n', '\t', '$', '"', '\'', 'é', '—', '中', '😀',
        ];
        for _ in 0..50 {
            let len = (next() % 80) + 1;
            let body: String = (0..len)
                .map(|_| alphabet[next() % alphabet.len()])
                .collect();
            let with_bom = format!("\u{feff}{body}");
            let utf8 = with_bom.as_bytes();
            let utf16: Vec<u8> = with_bom.encode_utf16().flat_map(u16::to_le_bytes).collect();
            let d8 = digest(utf8).unwrap();
            let d16 = digest(&utf16).unwrap();
            assert_eq!(d8, d16);
            // Appending a single character always changes the Authenticode digest.
            let tampered = format!("{with_bom} ");
            assert_ne!(d8, digest(tampered.as_bytes()).unwrap());
        }
    }
}
