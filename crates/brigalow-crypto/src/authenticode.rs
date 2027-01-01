//! Authenticode encoding for PowerShell's own files. ASN.1 and text framing only: hashing is
//! SHA-256 from RustCrypto and the signature always comes from a KeyBackend.
use crate::{
    cms::{attribute, oid},
    hash::{self, identifier, Hasher},
    DigestAlgorithm, Error, Result,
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
use spki::AlgorithmIdentifierOwned;
use x509_cert::{attr::Attributes, Certificate};

const INDIRECT_DATA: &str = "1.3.6.1.4.1.311.2.1.4";
// Subject Interface Package {603BCC1F-4B59-4E08-B724-D2C6297EF351}, in GUID byte order.
pub(crate) const POWERSHELL_SIP: [u8; 16] = [
    0x1f, 0xcc, 0x3b, 0x60, 0x59, 0x4b, 0x08, 0x4e, 0xb7, 0x24, 0xd2, 0xc6, 0x29, 0x7e, 0xf3, 0x51,
];
const BEGIN: &str = "SIG # Begin signature block";
const END: &str = "SIG # End signature block";

/// How a file writes comments, because its signature is in some. The hash is worked out the same way for both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comments {
    /// Scripts, modules and manifests.
    Hash,
    /// Formatting files (.ps1xml).
    Xml,
}
impl Comments {
    pub fn of(name: &str) -> Self {
        match brigalow_core::intake::is_formatting(name) {
            true => Self::Xml,
            false => Self::Hash,
        }
    }
    fn around(self) -> (&'static str, &'static str) {
        match self {
            Self::Hash => ("# ", ""),
            Self::Xml => ("<!-- ", " -->"),
        }
    }
    fn line(self, text: &str) -> String {
        let (before, after) = self.around();
        format!("{before}{text}{after}")
    }
}

fn decode_text(script: &[u8]) -> std::result::Result<Text, ScriptError> {
    // A renamed .docx or .zip, a program, an old Office file, a PDF or a picture. Advice about its encoding would lead nowhere.
    const OTHERS: [&[u8]; 5] = [
        b"PK\x03\x04",
        b"MZ",
        b"\xd0\xcf\x11\xe0",
        b"%PDF-",
        b"\x89PNG",
    ];
    let binary = !script.is_ascii() || script.contains(&0);
    if binary && OTHERS.iter().any(|o| script.starts_with(o)) {
        return Err(ScriptError::NotText);
    }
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

/// Extracts the UTF-16LE Authenticode hash over the script body before the signature
/// block, together with the decoded CMS SignedData DER bytes from the signature block.
pub(crate) fn extract_signed_script(
    comments: Comments,
    script: &[u8],
    hash: DigestAlgorithm,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let (begin, end) = (comments.line(BEGIN), comments.line(END));
    let (Text::Bytes(body) | Text::Utf16(body)) =
        decode_text(script).map_err(|_| Error::Algorithm)?;
    let (head, tail) = if let Some((h, t)) = body.split_once(&format!("\r\n{begin}")) {
        (h, t)
    } else if let Some((h, t)) = body.split_once(&format!("\n{begin}")) {
        (h, t)
    } else {
        return Err(Error::Certificate);
    };
    // The signature doesn't cover anything after its own block, so nothing may follow it.
    let (block, after) = tail.split_once(&end).ok_or(Error::Certificate)?;
    if !matches!(after, "" | "\n" | "\r\n") {
        return Err(Error::Certificate);
    }
    let (before, after) = comments.around();
    let mut b64 = String::new();
    for line in block.trim_start_matches(['\r', '\n']).lines() {
        let chunk = line.strip_prefix(before);
        let chunk = chunk.and_then(|l| l.strip_suffix(after));
        let chunk = chunk.ok_or(Error::Certificate)?;
        if b64.len().saturating_add(chunk.len()) > 262_144 {
            return Err(Error::Certificate);
        }
        b64.push_str(chunk);
    }
    if b64.is_empty() {
        return Err(Error::Certificate);
    }
    let cms_der = STANDARD.decode(&b64).map_err(|_| Error::Certificate)?;
    let mut hash = Hasher::new(hash);
    for unit in head.encode_utf16() {
        hash.update(unit.to_le_bytes());
    }
    Ok((hash.finish(), cms_der))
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
    #[error("The script is already signed. Upload the original, from before it was signed. If you don\u{2019}t have it, take out everything from the line that says Begin signature block to the end.")]
    AlreadySigned,
    #[error("Save the script as UTF-8 with BOM, then upload it again. In Notepad, that\u{2019}s Encoding under Save as. Windows PowerShell reads other encodings of non-English characters differently, which breaks signatures.")]
    Encoding,
    #[error("This isn\u{2019}t a script, whatever its name says. It\u{2019}s a program, a document or a compressed file. Upload the script itself.")]
    NotText,
    #[error("PowerShell can\u{2019}t read this as a formatting file. It has to be complete XML, with everything inside <Types> or <Configuration>. Fix it, then upload it again.")]
    NotXml,
}
enum Text {
    Bytes(String),
    Utf16(String),
}
// The byte-order mark stays in the text: PowerShell signatures cover it.
fn text(comments: Comments, script: &[u8]) -> std::result::Result<Text, ScriptError> {
    let text = decode_text(script)?;
    let (Text::Bytes(body) | Text::Utf16(body)) = &text;
    if body.contains(&comments.line(BEGIN)) {
        return Err(ScriptError::AlreadySigned);
    }
    if comments == Comments::Xml && !is_xml(body) {
        return Err(ScriptError::NotXml);
    }
    Ok(text)
}
/// Whether this is one whole XML document, of a kind that PowerShell reads for formatting. One that defines entities of its own isn't accepted, because what a reviewer
/// reads wouldn't be what PowerShell sees.
fn is_xml(body: &str) -> bool {
    use quick_xml::events::Event;
    let mut reader = quick_xml::Reader::from_str(body.trim_start_matches('\u{feff}'));
    reader.config_mut().check_end_names = true;
    let (mut depth, mut roots) = (0_usize, 0_usize);
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if depth == 0 {
                    let name = e.local_name();
                    let known = ["Types", "Configuration"].into_iter();
                    if !known
                        .into_iter()
                        .any(|k| name.as_ref().eq_ignore_ascii_case(k))
                    {
                        return false;
                    }
                    roots += 1;
                }
                depth += 1;
            }
            Ok(Event::End(_)) => depth = depth.saturating_sub(1),
            Ok(Event::Empty(_)) if depth == 0 => return false,
            Ok(Event::DocType(_)) | Err(_) => return false,
            // Nothing belongs loose at the top.
            Ok(Event::Text(t)) if depth <= 1 => {
                if !t.trim().is_empty() {
                    return false;
                }
            }
            Ok(Event::CData(_) | Event::GeneralRef(_)) if depth <= 1 => return false,
            Ok(Event::Eof) => return depth == 0 && roots == 1,
            Ok(_) => {}
        }
    }
}
/// Decoded text for display, without the byte-order mark.
pub fn source(comments: Comments, script: &[u8]) -> Option<String> {
    let (Text::Bytes(body) | Text::Utf16(body)) = text(comments, script).ok()?;
    Some(body.trim_start_matches('\u{feff}').to_owned())
}
pub fn check(comments: Comments, script: &[u8]) -> std::result::Result<(), ScriptError> {
    text(comments, script).map(|_| ())
}
/// The script's own hash, as Windows works it out: over its text, without any signature.
fn hash(parsed: &Text, hash: DigestAlgorithm) -> Vec<u8> {
    let (Text::Bytes(body) | Text::Utf16(body)) = parsed;
    let mut hash = Hasher::new(hash);
    for unit in body.encode_utf16() {
        hash.update(unit.to_le_bytes());
    }
    hash.finish()
}
/// Always SHA-256, whatever the signature uses, because App Control's lists do.
pub(crate) fn fingerprint(comments: Comments, script: &[u8]) -> Result<[u8; 32]> {
    let text = text(comments, script).map_err(|_| Error::Algorithm)?;
    let hash = hash(&text, DigestAlgorithm::Sha256);
    hash.try_into().map_err(|_| Error::Algorithm)
}
fn content_for(parsed: &Text, kind: DigestAlgorithm) -> Result<IndirectData> {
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
            algorithm: identifier(kind),
            digest: OctetString::new(hash(parsed, kind)).map_err(|_| Error::Certificate)?,
        },
    })
}
fn content(comments: Comments, script: &[u8], hash: DigestAlgorithm) -> Result<IndirectData> {
    content_for(&text(comments, script).map_err(|_| Error::Algorithm)?, hash)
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
fn attributes(content: &Any, name: Option<&str>, hash: DigestAlgorithm) -> Result<Attributes> {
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
                &OctetString::new(hash::of(hash, content.value()))
                    .map_err(|_| Error::Certificate)?,
            ))?,
        )?,
    ])
    .map_err(|_| Error::Certificate)
}
/// The hash of the DER signed attributes: the only value the signing key ever sees.
pub(crate) fn to_sign(content: &Any, name: Option<&str>, hash: DigestAlgorithm) -> Result<Vec<u8>> {
    let attributes = attributes(content, name, hash)?
        .to_der()
        .map_err(|_| Error::Certificate)?;
    Ok(hash::of(hash, attributes))
}
pub fn digest(comments: Comments, script: &[u8], hash: DigestAlgorithm) -> Result<Vec<u8>> {
    to_sign(
        &Any::encode_from(&content(comments, script, hash)?).map_err(|_| Error::Certificate)?,
        None,
        hash,
    )
}
/// A complete signature over `content`, refusing any that doesn't verify.
pub(crate) fn signed_data(
    content: Any,
    name: Option<&str>,
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
    hash: DigestAlgorithm,
) -> Result<Vec<u8>> {
    let error = |_| Error::Certificate;
    let leaf = Certificate::from_der(chain.first().ok_or(Error::Certificate)?).map_err(error)?;
    let public = leaf
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(error)?;
    let attrs = attributes(&content, name, hash)?;
    let digest = hash::of(hash, attrs.to_der().map_err(error)?);
    let public = rsa::PublicKey::from_public_key_der(&public).map_err(|_| Error::Algorithm)?;
    if !crate::audit::rsa_matches(&public, hash, &digest, signature) {
        return Err(Error::Backend);
    }
    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: leaf.tbs_certificate.issuer,
            serial_number: leaf.tbs_certificate.serial_number,
        }),
        digest_alg: identifier(hash),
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
        digest_algorithms: SetOfVec::try_from(vec![identifier(hash)]).map_err(error)?,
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
    comments: Comments,
    script: &[u8],
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
    hash: DigestAlgorithm,
) -> Result<Vec<u8>> {
    let parsed = text(comments, script).map_err(|_| Error::Algorithm)?;
    let content = content_for(&parsed, hash)?;
    let content = Any::encode_from(&content).map_err(|_| Error::Certificate)?;
    let der = signed_data(content, None, chain, signature, timestamp, hash)?;
    let encoded = STANDARD.encode(der);
    let mut block = format!("\r\n{}\r\n", comments.line(BEGIN));
    for line in encoded.as_bytes().chunks(64) {
        let line = std::str::from_utf8(line).map_err(|_| Error::Certificate)?;
        block.push_str(&comments.line(line));
        block.push_str("\r\n");
    }
    block.push_str(&comments.line(END));
    block.push_str("\r\n");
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
    fn at_scr_27_a_renamed_document_is_not_told_to_change_its_encoding() {
        for other in [
            &b"PK\x03\x04\0\0"[..],
            b"MZ\x90\0",
            b"\xd0\xcf\x11\xe0",
            b"%PDF-1.7\n\xe2\xe3",
            b"\x89PNG\r\n",
        ] {
            assert_eq!(decode_text(other).err(), Some(ScriptError::NotText));
        }
        // Real scripts can begin with those letters.
        assert!(decode_text(b"MZ-Tool.exe /list\r\n").is_ok());
        assert_eq!(
            decode_text("# Gr\u{f6}\u{df}e\r\n".as_bytes()).err(),
            Some(ScriptError::Encoding)
        );
    }
    #[test]
    fn rejects_ambiguous_encodings_and_existing_signatures() {
        assert_eq!(check(Comments::Hash, b"Write-Output 1"), Ok(()));
        assert_eq!(
            check(
                Comments::Hash,
                "\u{feff}Write-Output 'caf\u{e9}'".as_bytes()
            ),
            Ok(())
        );
        assert_eq!(
            check(Comments::Hash, "Write-Output 'caf\u{e9}'".as_bytes()),
            Err(ScriptError::Encoding)
        );
        assert_eq!(check(Comments::Hash, b"a\0b"), Err(ScriptError::Encoding));
        assert_eq!(
            check(Comments::Hash, format!("1\r\n# {BEGIN}\r\n").as_bytes()),
            Err(ScriptError::AlreadySigned)
        );
    }
    #[test]
    fn a_formatting_file_is_one_whole_document() {
        let xml = |text: &str| check(Comments::Xml, text.as_bytes());
        let good = "<?xml version=\"1.0\"?>\r\n<!-- x --><Configuration><A b=\"1\"/><B>&lt;</B></Configuration>\r\n";
        assert_eq!(xml(good), Ok(()));
        assert_eq!(xml(&format!("\u{feff}{good}")), Ok(()));
        for bad in [
            "",
            "Get-Date",
            "<a></a>",
            "<Types>",
            "<Types></b>",
            "<Types></Types><Types></Types>",
            "<Types></Types>Get-Date",
            "Get-Date<Types></Types>",
            "<Types>x\niex 1\n# </Types>",
            "<Types>&#120;</Types>",
            "<Types><![CDATA[x]]></Types>",
            "<PowerShellMetadata><Class></Class></PowerShellMetadata>",
            "<!DOCTYPE a [<!ENTITY x \"y\">]><Types><a>&x;</a></Types>",
        ] {
            assert_eq!(xml(bad), Err(ScriptError::NotXml), "{bad}");
        }
        let signed = format!("{good}\r\n<!-- {BEGIN} -->\r\n");
        assert_eq!(xml(&signed), Err(ScriptError::AlreadySigned));
        // The hash is the same whatever kind of comment the signature goes in.
        assert_eq!(
            digest(Comments::Xml, good.as_bytes(), DigestAlgorithm::Sha256).unwrap(),
            digest(Comments::Hash, good.as_bytes(), DigestAlgorithm::Sha256).unwrap()
        );
        assert_eq!(Comments::of("Report.Format.PS1XML"), Comments::Xml);
        assert_eq!(Comments::of("Report.psm1"), Comments::Hash);
    }
    #[test]
    fn digest_covers_every_byte_including_the_byte_order_mark() {
        assert_ne!(
            digest(Comments::Hash, b"a\n", DigestAlgorithm::Sha256).unwrap(),
            digest(Comments::Hash, b"a\r\n", DigestAlgorithm::Sha256).unwrap()
        );
        let utf16: Vec<u8> = "\u{feff}a\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let utf8 = "\u{feff}a\n".as_bytes();
        assert_eq!(
            digest(Comments::Hash, utf8, DigestAlgorithm::Sha256).unwrap(),
            digest(Comments::Hash, &utf16, DigestAlgorithm::Sha256).unwrap()
        );
        assert_ne!(
            digest(Comments::Hash, utf8, DigestAlgorithm::Sha256).unwrap(),
            digest(Comments::Hash, b"a\n", DigestAlgorithm::Sha256).unwrap()
        );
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
            let d8 = digest(Comments::Hash, utf8, DigestAlgorithm::Sha256).unwrap();
            let d16 = digest(Comments::Hash, &utf16, DigestAlgorithm::Sha256).unwrap();
            assert_eq!(d8, d16);
            // Appending a single character always changes the Authenticode digest.
            let tampered = format!("{with_bom} ");
            assert_ne!(
                d8,
                digest(Comments::Hash, tampered.as_bytes(), DigestAlgorithm::Sha256).unwrap()
            );
        }
    }
}
