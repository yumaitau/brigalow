//! Macros in Word, Excel and PowerPoint files: reads them for a reviewer, and signs them with Office's newest
//! kind of signature (V3). As with PowerShell, the hash is SHA-256 from RustCrypto and the signature always
//! comes from a KeyBackend. See docs/decisions/0006-office-macros.md.
//!
//! What's signed is what was read. The compiled copy of the macros, and any older signature, is taken out.
mod compress;
mod package;
#[cfg(any(test, feature = "samples"))]
pub mod sample;
mod vba;

use crate::{
    authenticode::{signed_data, to_sign, DigestInfo},
    cms::{oid, sha256_algorithm},
    DigestAlgorithm, Error,
};
use brigalow_core::intake::{Finding, Severity};
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Any, Sequence,
};
use package::{write_links, Link, Package, TYPES};
use sha2::{Digest, Sha256};
pub use vba::Kind;
use vba::Project;

const MAX_PROJECT: u64 = 20 * 1_048_576;
const PROJECT_TYPE: &str = "application/vnd.ms-office.vbaProject";
const V3: &str = "vbaProjectSignatureV3";
const V3_TYPE: &str = "application/vnd.ms-office.vbaProjectSignatureV3";
const V3_LINK: &str =
    "http://schemas.microsoft.com/office/2020/07/relationships/vbaProjectSignatureV3";
/// The type each kind of file has to say it is.
const MAIN_TYPES: [(&str, &str); 9] = [
    (
        "docm",
        "application/vnd.ms-word.document.macroEnabled.main+xml",
    ),
    (
        "dotm",
        "application/vnd.ms-word.template.macroEnabledTemplate.main+xml",
    ),
    (
        "xlsm",
        "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
    ),
    (
        "xltm",
        "application/vnd.ms-excel.template.macroEnabled.main+xml",
    ),
    (
        "xlam",
        "application/vnd.ms-excel.addin.macroEnabled.main+xml",
    ),
    (
        "pptm",
        "application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml",
    ),
    (
        "potm",
        "application/vnd.ms-powerpoint.template.macroEnabled.main+xml",
    ),
    (
        "ppam",
        "application/vnd.ms-powerpoint.addin.macroEnabled.main+xml",
    ),
    (
        "ppsm",
        "application/vnd.ms-powerpoint.slideshow.macroEnabled.main+xml",
    ),
];

/// How macros are found and the rules here, so anyone can tell when they've changed.
pub const RULES: [&str; 4] = [
    include_str!("mod.rs"),
    include_str!("package.rs"),
    include_str!("vba.rs"),
    include_str!("compress.rs"),
];
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OfficeError {
    #[error("Brigalow can\u{2019}t read this file. It may be damaged, or changed by something other than Office. Open it in Office, save it again and upload the new copy.")]
    Damaged,
    #[error("This file has a password or is in an older format. Remove the password, save it as .docm, .xlsm or .pptm, and upload it again.")]
    OldOrLocked,
    #[error("This file isn\u{2019}t the type its name says. Use Save As in Office to change the type, instead of renaming it.")]
    WrongName,
    #[error("There are no macros in this file, so there\u{2019}s nothing to sign.")]
    NoMacros,
    #[error("This workbook has Excel 4.0 macros. A signature doesn\u{2019}t cover those, so it can\u{2019}t be signed. Rewrite them in VBA, delete the macro sheets and upload it again.")]
    MacroSheets,
    #[error("The whole document has a digital signature, which signing the macros would break. Remove it in Office under File, Info, then upload it again.")]
    DocumentSigned,
    #[error("This file is too big to check. Remove large pictures or data, or move the macros into a smaller file.")]
    TooBig,
    #[error("These macros were written with a language setting Brigalow can\u{2019}t read yet.")]
    Language,
}

/// One module, and where to find it in the listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub kind: Kind,
    /// Its first line in the listing.
    pub line: usize,
    /// How many lines of code it has.
    pub lines: usize,
    /// For a form with text of its own, the line that introduces it.
    pub form: Option<usize>,
}
/// Everything a reviewer needs to read, as one text with one set of line numbers.
#[derive(Debug)]
pub struct Listing {
    pub text: String,
    pub modules: Vec<Module>,
    /// Libraries the code uses, as Office names them.
    pub libraries: Vec<String>,
    /// What stands out about the file itself. The code is looked at separately.
    pub findings: Vec<Finding>,
}
struct Opened<'a> {
    package: Package<'a>,
    /// The part that holds the macros.
    part: String,
    project: Project,
}
fn old_signature(kind: &str) -> bool {
    kind.to_lowercase()
        .starts_with("application/vnd.ms-office.vbaprojectsignature")
}
fn open<'a>(name: &str, file: &'a [u8]) -> Result<Opened<'a>, OfficeError> {
    use OfficeError::*;
    if file.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]) {
        return Err(OldOrLocked);
    }
    let mut package = Package::open(file)?;
    let main: Vec<String> = package
        .links
        .iter()
        .filter(|l| l.from.is_empty() && l.is("officeDocument") && !l.external)
        .map(Link::part)
        .collect();
    let [main] = main.as_slice() else {
        return Err(Damaged);
    };
    let sheets = |kind: &str| kind.to_lowercase().contains("macrosheet");
    if package.types.all().any(sheets) || package.links.iter().any(|l| sheets(&l.kind)) {
        return Err(MacroSheets);
    }
    if package
        .names()
        .any(|n| n.to_ascii_lowercase().starts_with("_xmlsignatures/"))
        || package.types.all().any(|t| {
            t.to_ascii_lowercase()
                .contains("digital-signature-xmlsignature")
        })
    {
        return Err(DocumentSigned);
    }
    let end = name
        .rsplit_once('.')
        .map_or("", |(_, end)| end)
        .to_lowercase();
    let wanted = MAIN_TYPES.iter().find(|(e, _)| *e == end);
    let holds = |p: &str| package.types.of(p).eq_ignore_ascii_case(PROJECT_TYPE);
    let held: Vec<&str> = package.names().filter(|n| holds(n)).collect();
    let links: Vec<&Link> = package
        .links
        .iter()
        .filter(|l| l.is("vbaProject"))
        .collect();
    if held.is_empty() && links.is_empty() {
        return Err(NoMacros);
    }
    if !wanted.is_some_and(|(_, t)| package.types.of(main).eq_ignore_ascii_case(t)) {
        return Err(WrongName);
    }
    // One project, belonging to the document itself. Office would only ever load that one.
    let ([_], [link]) = (held.as_slice(), links.as_slice()) else {
        return Err(Damaged);
    };
    let part = link.part();
    if link.external
        || !link.from.eq_ignore_ascii_case(main)
        || !package.has(&part)
        || !holds(&part)
    {
        return Err(Damaged);
    }
    let project = Project::read(&package.read(&part, MAX_PROJECT)?)?;
    if project.modules.is_empty() {
        return Err(NoMacros);
    }
    Ok(Opened {
        package,
        part,
        project,
    })
}

/// Lines Office writes at the top of every module and hides in its own editor.
fn boilerplate(line: &str) -> bool {
    let Some((name, value)) = line
        .strip_prefix("Attribute VB_")
        .and_then(|l| l.split_once(" = "))
    else {
        return false;
    };
    let quoted = value
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .is_some_and(|v| !v.contains('"'));
    matches!(
        name,
        "Name"
            | "Base"
            | "GlobalNameSpace"
            | "Creatable"
            | "PredeclaredId"
            | "Exposed"
            | "TemplateDerived"
            | "Customizable"
            | "Control"
    ) && (quoted || matches!(value, "True" | "False"))
}
fn label(kind: Kind, name: &str, file: &str) -> &'static str {
    let app = file.rsplit_once('.').map_or("", |(_, end)| end);
    match (kind, app.to_lowercase().chars().next()) {
        (Kind::Module, _) => "Module",
        (Kind::Class, _) => "Class",
        (Kind::Form, _) => "Form",
        (Kind::Document, Some('x')) if name.eq_ignore_ascii_case("ThisWorkbook") => "Workbook",
        (Kind::Document, Some('x')) => "Sheet",
        (Kind::Document, Some('p')) => "Slide",
        (Kind::Document, _) => "Document",
    }
}
impl Module {
    /// "Workbook", "Sheet", "Form" and so on, in words Office's own users would know.
    pub fn label(&self, file: &str) -> &'static str {
        label(self.kind, &self.name, file)
    }
}
/// A character that would show as nothing, or change how the text around it reads.
fn visible(c: char) -> char {
    match c {
        '\t' => c,
        '\0'..='\u{1f}' => char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}'),
        _ => c,
    }
}
fn listing(project: &Project, file: &str) -> (String, Vec<Module>) {
    let mut out: Vec<String> = vec![];
    let quote = |t: &str| format!("'   {}", t.chars().map(visible).collect::<String>());
    if !project.libraries.is_empty() {
        out.push("' Libraries these macros use:".into());
        out.extend(project.libraries.iter().map(|l| quote(l)));
        out.push(String::new());
    }
    let mut modules = vec![];
    for m in &project.modules {
        let kind = label(m.kind, &m.name, file);
        out.push(format!("' ===== {kind}: {} =====", m.name));
        let line = out.len();
        let code: Vec<String> = m
            .source
            .lines()
            .skip_while(|l| boilerplate(l))
            .map(|l| l.chars().map(visible).collect())
            .collect();
        let lines = code.iter().filter(|l| !l.trim().is_empty()).count();
        if lines == 0 {
            out.push("' No code".into());
        } else {
            out.extend(code);
        }
        let mut form = None;
        if !m.form.is_empty() {
            out.push(String::new());
            out.push("' Text stored in this form:".into());
            form = Some(out.len());
            out.extend(
                m.form
                    .iter()
                    .map(|t| quote(&format!("\"{}\"", t.replace('"', "\"\"")))),
            );
        }
        out.push(String::new());
        modules.push(Module {
            name: m.name.clone(),
            kind: m.kind,
            line,
            lines,
            form,
        });
    }
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    (out.join("\n") + "\n", modules)
}
/// A template or object that isn't in the file and isn't on this computer.
fn remote(target: &str) -> bool {
    let target = target.trim().to_lowercase().replace('\\', "/");
    let target = target.strip_prefix("file:").unwrap_or(&target).trim();
    let web = [
        "http:",
        "https:",
        "ftp:",
        "smb:",
        "dav:",
        "mhtml:",
        "ms-",
        "search-ms:",
    ];
    web.iter().any(|w| target.starts_with(w))
        // "//server/share" or "////server/share", but not "///C:/Users".
        || (target.starts_with("//") && !target.starts_with("///"))
        || target.starts_with("////")
}
fn findings(opened: &Opened) -> Vec<Finding> {
    let mut out: Vec<Finding> = vec![];
    let mut seen: std::collections::HashSet<(String, String)> = std::collections::HashSet::new();
    let mut add = |rule: &str, severity, detail: String| {
        let detail: String = detail.chars().map(visible).take(300).collect();
        let key = (rule.to_owned(), detail.clone());
        if seen.contains(&key) {
            return;
        }
        let finding = Finding {
            rule: rule.into(),
            severity,
            detail,
            line: None,
        };
        if out.len() < 200 {
            seen.insert(key);
            out.push(finding);
        } else if let Some((at, existing)) =
            out.iter().enumerate().rev().min_by_key(|(_, f)| f.severity)
        {
            if severity > existing.severity {
                seen.remove(&(existing.rule.clone(), existing.detail.clone()));
                seen.insert(key);
                out[at] = finding;
            }
        }
    };
    use Severity::{Info, Low, Medium};
    for m in opened.project.modules.iter().filter(|m| m.hidden) {
        add(
            "macro-hidden-module",
            Medium,
            format!(
                "\u{201c}{}\u{201d} is hidden from Office\u{2019}s macro editor",
                m.name
            ),
        );
    }
    // Every Word file refers to the computer's own Normal template, by name alone.
    let others = opened.project.projects.iter().filter(|p| *p != "Normal");
    for path in others {
        add(
            "macro-other-file",
            Medium,
            format!("Uses macros from another file, which Brigalow hasn\u{2019}t checked: {path}"),
        );
    }
    for link in &opened.package.links {
        let target = &link.target;
        if link.external && link.is("attachedTemplate") && remote(target) {
            add(
                "macro-remote-template",
                Medium,
                format!(
                    "Opens a template from somewhere else, which can have its own macros: {target}"
                ),
            );
        } else if link.external
            && (link.is("oleObject") || link.is("frame") || link.is("subDocument"))
        {
            add(
                "macro-linked-file",
                Medium,
                format!("Opens another file that Brigalow hasn\u{2019}t checked: {target}"),
            );
        } else if link.external && link.is("externalLinkPath") {
            add(
                "macro-linked-file",
                Low,
                format!("Reads values from another workbook: {target}"),
            );
        } else if !link.external
            && (link.is("oleObject") || link.is("package") || link.is("aFChunk"))
        {
            add(
                "macro-embedded-file",
                Medium,
                format!(
                    "Has another file inside it, which Brigalow hasn\u{2019}t checked: {}",
                    link.part()
                ),
            );
        } else if link.is("control") {
            add(
                "macro-activex",
                Low,
                "Has ActiveX controls, such as buttons and boxes, which can run macros".into(),
            );
        } else if link.is("extensibility") {
            add(
                "macro-ribbon",
                Info,
                "Adds its own buttons to the ribbon, which run macros".into(),
            );
        }
    }
    if opened
        .package
        .names()
        .any(|n| old_signature(opened.package.types.of(n)))
    {
        add(
            "macro-signed-before",
            Info,
            "Somebody signed these macros before. Brigalow replaces that signature with its own"
                .into(),
        );
    }
    out.sort_by_key(|f| std::cmp::Reverse(f.severity));
    out
}

/// Extracts the Office V3 agile VBA source SHA-256 hash and embedded CMS SignedData DER bytes.
/// Refuses unsigned files and files carrying only legacy V1/V2 signatures.
pub(crate) fn extract_v3_signed(name: &str, file: &[u8]) -> crate::Result<([u8; 32], Vec<u8>)> {
    let mut opened = open(name, file).map_err(|_| Error::Certificate)?;
    let v3_part = opened
        .package
        .names()
        .find(|n| opened.package.types.of(n).eq_ignore_ascii_case(V3_TYPE))
        .map(str::to_owned)
        .ok_or(Error::Certificate)?;
    let blob = opened
        .package
        .read(&v3_part, 1_048_576)
        .map_err(|_| Error::Certificate)?;
    if blob.len() < 36 {
        return Err(Error::Certificate);
    }
    let cb_sig =
        u32::from_le_bytes(blob[0..4].try_into().map_err(|_| Error::Certificate)?) as usize;
    let sig_offset =
        u32::from_le_bytes(blob[4..8].try_into().map_err(|_| Error::Certificate)?) as usize;
    let start = sig_offset.checked_sub(8).ok_or(Error::Certificate)?;
    let end = start.checked_add(cb_sig).ok_or(Error::Certificate)?;
    let cms_der = blob.get(start..end).ok_or(Error::Certificate)?.to_vec();
    let expected_hash: [u8; 32] = Sha256::digest(&opened.project.covers).into();
    Ok((expected_hash, cms_der))
}

/// Whether Brigalow could sign this file, and if not, what the person who uploaded it should do.
pub fn check(name: &str, file: &[u8]) -> Result<(), OfficeError> {
    open(name, file).map(|_| ())
}
pub fn inspect(name: &str, file: &[u8]) -> Result<Listing, OfficeError> {
    let opened = open(name, file)?;
    let (text, modules) = listing(&opened.project, name);
    Ok(Listing {
        text,
        modules,
        findings: findings(&opened),
        libraries: opened.project.libraries,
    })
}

#[derive(Sequence)]
struct SigFormat {
    kind: ObjectIdentifier,
    value: OctetString,
}
#[derive(Sequence)]
struct IndirectDataV2 {
    data: SigFormat,
    digest: DigestInfo,
}
fn integers(values: &[usize]) -> crate::Result<Vec<u8>> {
    let mut out = vec![];
    for v in values {
        let v = u32::try_from(*v).map_err(|_| Error::Algorithm)?;
        out.extend_from_slice(&v.to_le_bytes());
    }
    Ok(out)
}
fn content(project: &Project) -> crate::Result<Any> {
    const SHA256: &[u8] = b"2.16.840.1.101.3.4.2.1\0";
    let error = |_| Error::Certificate;
    let hash = Sha256::digest(&project.covers);
    let end = 24 + SHA256.len();
    // The algorithm's name, an empty compiled hash, then the source hash: each has a size and a place.
    let mut data = integers(&[SHA256.len(), 0, hash.len(), 24, end, end])?;
    data.extend_from_slice(SHA256);
    data.extend_from_slice(&hash);
    Any::encode_from(&IndirectDataV2 {
        data: SigFormat {
            kind: oid("1.3.6.1.4.1.311.2.1.31"),
            value: OctetString::new(integers(&[12, 1, 1])?).map_err(error)?,
        },
        digest: DigestInfo {
            algorithm: sha256_algorithm(),
            digest: OctetString::new(data).map_err(error)?,
        },
    })
    .map_err(error)
}
/// What goes in the signature part: [MS-OSHARED] 2.3.2.1.
fn blob(signature: &[u8], leaf: &[u8]) -> crate::Result<Vec<u8>> {
    let mut store = b"\0\0\0\0CERT".to_vec();
    store.extend(integers(&[0x20, 1, leaf.len()])?);
    store.extend_from_slice(leaf);
    store.extend_from_slice(&[0; 12]);
    // Places are counted from a header of 8 bytes that isn't in the file.
    let first = 44;
    let second = first + signature.len();
    let third = second + store.len();
    let mut out = integers(&[
        signature.len(),
        first,
        store.len(),
        second,
        0,
        third,
        0,
        0,
        third + 2,
    ])?;
    out.extend_from_slice(signature);
    out.extend_from_slice(&store);
    out.extend_from_slice(&[0; 4]);
    Ok(out)
}
/// The only value the signing key ever sees for this file.
pub fn digest(name: &str, file: &[u8]) -> crate::Result<[u8; 32]> {
    let opened = open(name, file).map_err(|_| Error::Algorithm)?;
    let usual = DigestAlgorithm::Sha256;
    let digest = to_sign(&content(&opened.project)?, None, usual)?;
    digest.try_into().map_err(|_| Error::Algorithm)
}
/// The signed file. Refuses any signature that doesn't verify for these macros.
pub fn embed(
    name: &str,
    file: &[u8],
    chain: &[Vec<u8>],
    signature: &[u8],
    timestamp: Option<&[u8]>,
) -> crate::Result<Vec<u8>> {
    let mut opened = open(name, file).map_err(|_| Error::Algorithm)?;
    let signed = signed_data(
        content(&opened.project)?,
        None,
        chain,
        signature,
        timestamp,
        DigestAlgorithm::Sha256,
    )?;
    let blob = blob(&signed, chain.first().ok_or(Error::Certificate)?)?;
    opened.write(blob).map_err(|_| Error::Algorithm)
}
/// The file as it would be signed, with something else in place of the signature.
#[cfg(any(test, feature = "samples"))]
pub fn unsigned(name: &str, file: &[u8]) -> Result<Vec<u8>, OfficeError> {
    open(name, file)?.write(b"signature".to_vec())
}
impl Opened<'_> {
    fn write(&mut self, blob: Vec<u8>) -> Result<Vec<u8>, OfficeError> {
        let package = &mut self.package;
        let (folder, file) = self.part.rsplit_once('/').ok_or(OfficeError::Damaged)?;
        let signature = format!("{folder}/{V3}.bin");
        let links = format!("{folder}/_rels/{file}.rels");
        let old: Vec<String> = package
            .names()
            .filter(|n| old_signature(package.types.of(n)))
            .map(str::to_owned)
            .collect();
        if package.has(&signature) && !old.contains(&signature.to_lowercase()) {
            return Err(OfficeError::Damaged);
        }
        let mut kept: Vec<Link> = package
            .links
            .iter()
            .filter(|l| l.from.eq_ignore_ascii_case(&self.part))
            .filter(|l| l.external || !old.contains(&l.part().to_lowercase()))
            .cloned()
            .collect();
        let id = (1..)
            .map(|n| format!("rId{n}"))
            .find(|id| kept.iter().all(|l| l.id != *id))
            .ok_or(OfficeError::Damaged)?;
        kept.push(Link {
            from: self.part.clone(),
            id,
            kind: V3_LINK.into(),
            target: format!("{V3}.bin"),
            external: false,
        });
        let mut changes: Vec<(String, Option<Vec<u8>>)> = vec![];
        for part in &old {
            package.types.remove(part);
            changes.push((part.clone(), None));
        }
        package.types.set(&signature, V3_TYPE);
        changes.push((TYPES.into(), Some(package.types.write().into_bytes())));
        changes.push((links, Some(write_links(&kept).into_bytes())));
        changes.push((self.part.clone(), Some(self.project.clean.clone())));
        // Last, because it can have the same name as an old one.
        changes.push((signature, Some(blob)));
        package.write(changes)
    }
}

#[cfg(test)]
mod tests {
    use super::{sample::Sample, *};
    use std::{collections::BTreeMap, io::Read};

    const CODE: &str = "Sub Hello()\r\n    MsgBox \"Hello\"\r\nEnd Sub\r\n";
    fn sample() -> Sample {
        Sample::new("xlsm", CODE)
    }
    fn unzip(file: &[u8]) -> BTreeMap<String, Vec<u8>> {
        let mut zip = zip::ZipArchive::new(std::io::Cursor::new(file)).unwrap();
        (0..zip.len())
            .map(|i| {
                let mut entry = zip.by_index(i).unwrap();
                let mut data = vec![];
                entry.read_to_end(&mut data).unwrap();
                (entry.name().unwrap().into_owned(), data)
            })
            .collect()
    }
    fn rezip(parts: BTreeMap<String, Vec<u8>>) -> Vec<u8> {
        sample::zipped(&parts.into_iter().collect::<Vec<_>>())
    }
    fn covers(file: &[u8]) -> Vec<u8> {
        open("a.xlsm", file).unwrap().project.covers
    }
    fn written(file: &[u8]) -> Vec<u8> {
        open("a.xlsm", file)
            .unwrap()
            .write(b"signature".to_vec())
            .unwrap()
    }

    #[test]
    fn a_reviewer_sees_every_module_with_line_numbers_that_match() {
        let file = sample()
            .with("Empty", Kind::Module, "")
            .with("Ask", Kind::Form, "Sub Go()\r\nEnd Sub\r\n")
            .build();
        let l = inspect("Budget.xlsm", &file).unwrap();
        let lines: Vec<&str> = l.text.lines().collect();
        let named: Vec<_> = l
            .modules
            .iter()
            .map(|m| {
                (
                    m.name.as_str(),
                    m.label("Budget.xlsm"),
                    m.lines,
                    lines[m.line - 1],
                )
            })
            .collect();
        assert_eq!(
            named,
            [
                (
                    "ThisWorkbook",
                    "Workbook",
                    3,
                    "' ===== Workbook: ThisWorkbook ====="
                ),
                ("Empty", "Module", 0, "' ===== Module: Empty ====="),
                ("Ask", "Form", 2, "' ===== Form: Ask ====="),
            ]
        );
        assert!(l.text.contains("OLE Automation") && l.text.contains("Sub Hello()"));
        // Text kept in a form can be read by code, so a reviewer has to see it.
        assert!(l.text.contains("Enter your name") && l.text.contains("'   \"A form\""));
        assert!(!l.text.contains("Attribute VB_") && !l.text.contains("compiled"));
        assert_eq!(l.findings, []);
    }
    #[test]
    fn lines_that_office_hides_are_shown_when_they_are_unusual() {
        let odd = "Attribute VB_Description = \"Runs at night\"\r\nSub A()\r\nAttribute A.VB_ProcData.VB_Invoke_Func = \"r\\n14\"\r\nEnd Sub";
        let l = inspect("a.xlsm", &Sample::new("xlsm", odd).build()).unwrap();
        assert!(l.text.contains("Runs at night") && l.text.contains("VB_Invoke_Func"));
        let l = inspect(
            "a.xlsm",
            &Sample::new("xlsm", "x = 1\u{1}\u{8}\r\n").build(),
        )
        .unwrap();
        assert!(l.text.contains("x = 1\u{2401}\u{2408}"));
    }
    #[test]
    fn the_signed_file_has_only_what_was_read() {
        let mut s = sample().with("Ask", Kind::Form, CODE);
        s.signed_before = true;
        let file = s.build();
        let out = written(&file);
        assert_eq!(out, written(&file), "the same every time");
        let (before, after) = (unzip(&file), unzip(&out));
        assert_eq!(before["xl/workbook.xml"], after["xl/workbook.xml"]);
        assert!(!after.contains_key("xl/vbaProjectSignature.bin"));
        assert_eq!(after["xl/vbaProjectSignatureV3.bin"], b"signature");
        let links = String::from_utf8(after["xl/_rels/vbaProject.bin.rels"].clone()).unwrap();
        assert_eq!(links.matches("<Relationship ").count(), 1);
        assert!(links.contains(V3_LINK));
        let types = String::from_utf8(after[TYPES].clone()).unwrap();
        assert!(types.contains(V3_TYPE) && !types.contains("vbaProjectSignature\""));

        let project = after["xl/vbaProject.bin"].clone();
        let mut inside = cfb::CompoundFile::open_strict(std::io::Cursor::new(project)).unwrap();
        let names: Vec<String> = inside
            .walk()
            .map(|e| e.path().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.contains("__SRP")), "{names:?}");
        let mut left = vec![];
        inside
            .open_stream("/VBA/_VBA_PROJECT")
            .unwrap()
            .read_to_end(&mut left)
            .unwrap();
        assert_eq!(left.len(), 7);
        left.clear();
        inside
            .open_stream("/VBA/ThisWorkbook")
            .unwrap()
            .read_to_end(&mut left)
            .unwrap();
        assert_eq!(left[0], 1, "starts with the source");
        // Reading the result gives the same code and the same signature.
        assert_eq!(covers(&file), covers(&out));
        assert_eq!(
            inspect("a.xlsm", &file).unwrap().text,
            inspect("a.xlsm", &out).unwrap().text
        );
    }
    #[test]
    fn the_signature_covers_all_the_code_and_every_form() {
        let base = sample().with("Ask", Kind::Form, CODE);
        let original = covers(&base.build());
        let mut changed = vec![
            Sample::new("xlsm", &CODE.replace("Hello", "Hullo")).with("Ask", Kind::Form, CODE),
            sample().with("Ask", Kind::Form, &format!("{CODE}' more")),
            sample().with("Bsk", Kind::Form, CODE),
            sample().with("Ask", Kind::Class, CODE),
            sample(),
        ];
        let mut form = sample().with("Ask", Kind::Form, CODE);
        form.form_text = "Enter your password";
        changed.push(form);
        for (i, s) in changed.iter().enumerate() {
            assert_ne!(covers(&s.build()), original, "{i}");
        }
        // Office itself ignores text after the last line break. We end the line, so it's covered.
        let without = covers(&Sample::new("xlsm", "Sub A()\r\nEnd Sub").build());
        assert_eq!(
            without,
            covers(&Sample::new("xlsm", "Sub A()\r\nEnd Sub\r\n").build())
        );
        assert_ne!(
            without,
            covers(&Sample::new("xlsm", "Sub A()\r\nEnd Sub: Beep").build())
        );
    }
    #[test]
    fn files_that_cannot_be_signed_say_why() {
        let e = |name: &str, file: &[u8]| check(name, file).unwrap_err();
        use OfficeError::*;
        assert_eq!(e("a.xlsm", &[0xd0, 0xcf, 0x11, 0xe0, 1, 2]), OldOrLocked);
        assert_eq!(e("a.xlsm", b"not a zip"), Damaged);
        assert_eq!(e("a.docm", &sample().build()), WrongName);
        assert_eq!(e("a.xlam", &sample().build()), WrongName);
        let mut s = sample();
        s.parts = vec![(
            "xl/macrosheets/sheet1.xml",
            "application/vnd.ms-excel.macrosheet+xml",
            vec![],
        )];
        assert_eq!(e("a.xlsm", &s.build()), MacroSheets);
        let mut s = sample();
        s.parts = vec![(
            "_xmlsignatures/sig1.xml",
            "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml",
            vec![],
        )];
        assert_eq!(e("a.xlsm", &s.build()), DocumentSigned);
        // No macros.
        let mut parts = unzip(&sample().build());
        parts.remove("xl/vbaProject.bin");
        parts.remove("xl/_rels/workbook.xml.rels");
        assert_eq!(e("a.xlsm", &rezip(parts)), NoMacros);
    }
    #[test]
    fn every_kind_that_can_be_uploaded_can_be_read() {
        assert_eq!(
            MAIN_TYPES.map(|(end, _)| end),
            brigalow_core::intake::MACRO_ENDINGS
        );
    }
    /// A slide show is a presentation that says it's something else. What's read and what's signed are the same.
    #[test]
    fn a_slide_show_is_signed_like_a_presentation() {
        let show = Sample::new("ppsm", CODE)
            .with("Ask", Kind::Form, CODE)
            .build();
        let deck = Sample::new("pptm", CODE)
            .with("Ask", Kind::Form, CODE)
            .build();
        let text = |name, file| inspect(name, file).unwrap().text;
        assert_eq!(text("a.ppsm", &show), text("a.pptm", &deck));
        assert_eq!(
            digest("a.ppsm", &show).unwrap(),
            digest("a.pptm", &deck).unwrap()
        );
        // Renaming one doesn't make it the other.
        assert_eq!(check("a.pptm", &show).unwrap_err(), OfficeError::WrongName);
        assert_eq!(check("a.ppsm", &deck).unwrap_err(), OfficeError::WrongName);

        // One that PowerPoint made, with only its type changed.
        let real = include_bytes!("../../tests/office-signed/plain.pptm");
        let mut parts = unzip(real);
        let types = String::from_utf8(parts[TYPES].clone()).unwrap();
        let [deck, show] = ["presentation", "slideshow"]
            .map(|t| format!("application/vnd.ms-powerpoint.{t}.macroEnabled.main+xml"));
        assert!(types.contains(&deck));
        parts.insert(TYPES.into(), types.replace(&deck, &show).into_bytes());
        let show = rezip(parts);
        assert_eq!(
            digest("a.ppsm", &show).unwrap(),
            digest("a.pptm", real).unwrap()
        );
        let out = unsigned("a.ppsm", &show).unwrap();
        assert_eq!(unzip(&out)["ppt/vbaProjectSignatureV3.bin"], b"signature");
        assert_eq!(text("a.ppsm", &show), text("a.ppsm", &out));
    }
    #[test]
    fn anything_that_could_be_read_two_ways_is_refused() {
        let base = unzip(&sample().build());
        let text = |part: &str| String::from_utf8(base[part].clone()).unwrap();
        let mut cases: Vec<(&str, BTreeMap<String, Vec<u8>>)> = vec![];
        let mut case = |why, part: &str, data: Vec<u8>| {
            let mut parts = base.clone();
            parts.insert(part.into(), data);
            cases.push((why, parts));
        };
        case(
            "two projects",
            "xl/other.bin",
            base["xl/vbaProject.bin"].clone(),
        );
        case(
            "names that differ only in case",
            "XL/vbaproject.BIN",
            b"x".to_vec(),
        );
        case("a path out of the file", "../x", b"x".to_vec());
        let links = "xl/_rels/workbook.xml.rels";
        let link = "<Relationship Id=\"rId1\"";
        case(
            "two links to a project",
            links,
            text(links)
                .replace("</Relationships>", "<Relationship Id=\"z\" Type=\"http://schemas.microsoft.com/office/2006/relationships/vbaProject\" Target=\"b.bin\"/></Relationships>")
                .into(),
        );
        case(
            "a document type",
            links,
            format!("<!DOCTYPE x []>{}", text(links)).into(),
        );
        case(
            "an element we don't know",
            links,
            text(links).replace(link, &format!("<x/>{link}")).into(),
        );
        case(
            "another encoding",
            TYPES,
            text(TYPES).replace("UTF-8", "UTF-16").into(),
        );
        case(
            "a type given twice",
            TYPES,
            text(TYPES)
                .replace(
                    "</Types>",
                    "<Default Extension=\"BIN\" ContentType=\"x\"/></Types>",
                )
                .into(),
        );
        case(
            "a damaged project",
            "xl/vbaProject.bin",
            base["xl/vbaProject.bin"][..700].to_vec(),
        );
        for (why, parts) in cases {
            assert_eq!(
                check("a.xlsm", &rezip(parts)),
                Err(OfficeError::Damaged),
                "{why}"
            );
        }
    }
    #[test]
    fn what_stands_out_about_the_file_is_explained() {
        let mut s = sample().with("Quiet", Kind::Module, CODE);
        s.hidden = vec!["Quiet"];
        s.projects = vec!["Normal", "\\\\server\\share\\Normal.dotm"];
        s.signed_before = true;
        s.links = vec![
            ("attachedTemplate", "https://example.invalid/a.dotm", true),
            (
                "attachedTemplate",
                "file:///C:\\Templates\\Normal.dotm",
                true,
            ),
            ("oleObject", "file:///\\\\server\\share\\a.xlsx", true),
            ("package", "../embeddings/other.xlsm", false),
            ("control", "../activeX/activeX1.xml", false),
            ("hyperlink", "https://example.invalid/", true),
        ];
        let l = inspect("a.xlsm", &s.build()).unwrap();
        let rules: Vec<_> = l
            .findings
            .iter()
            .map(|f| (f.rule.as_str(), f.severity))
            .collect();
        use Severity::*;
        assert_eq!(
            rules,
            [
                ("macro-hidden-module", Medium),
                ("macro-other-file", Medium),
                ("macro-remote-template", Medium),
                ("macro-linked-file", Medium),
                ("macro-embedded-file", Medium),
                ("macro-activex", Low),
                ("macro-signed-before", Info),
            ]
        );
        assert!(l.findings[1]
            .detail
            .ends_with("\\\\server\\share\\Normal.dotm"));
        assert!(l.findings[4].detail.contains("embeddings/other.xlsm"));
    }
    #[test]
    fn medium_package_findings_survive_200_low_links() {
        let bytes = sample().build();
        let mut opened = open("a.xlsm", &bytes).unwrap();
        for i in 0..220 {
            opened.package.links.push(package::Link {
                id: format!("rId{i}"),
                from: "xl/workbook.xml".into(),
                kind: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLinkPath".into(),
                target: format!("https://intranet.example.invalid/book{i}.xlsx"),
                external: true,
            });
        }
        opened.package.links.push(package::Link {
            id: "rId999".into(),
            from: "xl/workbook.xml".into(),
            kind: "http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate".into(),
            target: "https://evil.example/drop.dotm".into(),
            external: true,
        });
        let found = findings(&opened);
        assert_eq!(found.len(), 200);
        assert_eq!(found[0].rule, "macro-remote-template");
        assert_eq!(found[0].severity, Severity::Medium);
    }
    #[test]
    fn uppercase_xml_signature_folder_is_still_refused() {
        let mut s = sample();
        s.parts.push((
            "_XMLSIGNATURES/sig1.xml",
            "application/xml",
            b"<Signature/>".to_vec(),
        ));
        assert_eq!(
            check("a.xlsm", &s.build()),
            Err(OfficeError::DocumentSigned)
        );
    }
    /// Files that Microsoft's own tool signed for this project.
    #[test]
    fn at_mac_04_agrees_with_office() {
        let mut checked = 0;
        for file in std::fs::read_dir("tests/office-signed").unwrap() {
            let path = file.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if name == "README.md" {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            let opened = open(name, &bytes).unwrap();
            let parts = unzip(&bytes);
            let theirs = parts.iter().find(|(n, _)| n.ends_with("SignatureV3.bin"));
            let ours = Sha256::digest(&opened.project.covers);
            let holds = |d: &[u8]| d.windows(32).any(|w| w == ours.as_slice());
            assert!(theirs.is_some_and(|(_, d)| holds(d)), "{name}");
            checked += 1;
        }
        assert_eq!(checked, 4);
    }
    #[test]
    fn remote_templates_catch_whitespace_and_four_slash_unc_and_rels_reject_duplicate_ids() {
        assert!(remote(" https://evil.example/a.dotm "));
        assert!(remote("file:////server/share/a.dotm"));
        assert!(remote("  \\\\server\\share\\a.dotm"));
        assert!(remote("smb://server/share/a.dotm"));
        assert!(!remote("file:///C:/Users/alice/Normal.dotm"));

        let base = sample().build();
        let dup = package::Package::open(&base)
            .unwrap()
            .write(vec![(
                "_rels/.rels".into(),
                Some(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/t.dotm" TargetMode="External"/>
</Relationships>"#
                        .to_vec(),
                ),
            )])
            .unwrap();
        assert!(matches!(
            inspect("dup.docm", &dup),
            Err(OfficeError::Damaged)
        ));

        let empty = package::Package::open(&base)
            .unwrap()
            .write(vec![(
                "_rels/.rels".into(),
                Some(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#
                        .to_vec(),
                ),
            )])
            .unwrap();
        assert!(matches!(
            inspect("empty-id.docm", &empty),
            Err(OfficeError::Damaged)
        ));

        let traversal = package::Package::open(&base)
            .unwrap()
            .write(vec![(
                "xl/_rels/workbook.xml.rels".into(),
                Some(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="../../xl/vbaProject.bin"/>
</Relationships>"#
                        .to_vec(),
                ),
            )])
            .unwrap();
        assert!(matches!(
            inspect("traversal.xlsm", &traversal),
            Err(OfficeError::Damaged)
        ));

        let bad_types = package::Package::open(&base)
            .unwrap()
            .write(vec![(
                TYPES.into(),
                Some(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="" ContentType="application/xml"/>
</Types>"#
                        .to_vec(),
                ),
            )])
            .unwrap();
        assert!(matches!(
            inspect("bad-types.xlsm", &bad_types),
            Err(OfficeError::Damaged)
        ));

        let ctrl_id = package::Package::open(&base)
            .unwrap()
            .write(vec![(
                "_rels/.rels".into(),
                Some(
                    br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1&#10;x" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#
                        .to_vec(),
                ),
            )])
            .unwrap();
        assert!(matches!(
            inspect("ctrl-id.xlsm", &ctrl_id),
            Err(OfficeError::Damaged)
        ));

        assert!(remote("dav://evil.example/t.dotm"));
        assert!(remote("search-ms:query=evil"));
        assert!(remote("file://server/share/t.dotm"));
        assert!(remote("file:////server/share/t.dotm"));
        assert!(!remote("file:///C:/Users/example/template.dotm"));
    }
    /// For other people's files, which can't go in this repository: point this at a folder of them. It also
    /// writes our version of each, for `deploy/dev/office_macros/reference.py` to check separately.
    #[test]
    fn agrees_with_office() {
        let Some(folder) = std::env::var_os("BRIGALOW_OFFICE_SAMPLES") else {
            return;
        };
        for file in std::fs::read_dir(folder).unwrap() {
            let path = file.unwrap().path();
            if path.is_dir() {
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let mut opened = open(name, &bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
            let theirs = unzip(&bytes);
            let theirs = theirs.iter().find(|(n, _)| n.ends_with("SignatureV3.bin"));
            let ours = Sha256::digest(&opened.project.covers);
            let same = theirs.is_some_and(|(_, d)| d.windows(32).any(|w| w == ours.as_slice()));
            println!(
                "{name}: {} modules, Office agrees: {same}",
                opened.project.modules.len()
            );
            let content = content(&opened.project).unwrap();
            let blob = blob(content.value(), b"no certificate").unwrap();
            let out = path.parent().unwrap().join("ours");
            std::fs::create_dir_all(&out).unwrap();
            std::fs::write(out.join(name), opened.write(blob).unwrap()).unwrap();
        }
    }
}
