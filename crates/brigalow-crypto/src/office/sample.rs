//! Small Office files made from nothing, for tests. They have everything Brigalow reads, plus the leftovers it
//! takes out: compiled code, caches and old signatures.
use super::{compress::compress, Kind};
use cfb::{CompoundFile, Version};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

pub struct Sample {
    pub ending: &'static str,
    /// Name, kind and code. Office's own hidden lines are added.
    pub modules: Vec<(&'static str, Kind, String)>,
    /// Other files whose macros it uses.
    pub projects: Vec<&'static str>,
    /// Modules left out of the list that Office's editor shows.
    pub hidden: Vec<&'static str>,
    /// Text in the box on every form.
    pub form_text: &'static str,
    /// Extra relationships of the main part: type, target and whether it's outside the file.
    pub links: Vec<(&'static str, &'static str, bool)>,
    /// Extra parts: name, content type and content.
    pub parts: Vec<(&'static str, &'static str, Vec<u8>)>,
    pub signed_before: bool,
}
impl Sample {
    pub fn new(ending: &'static str, code: &str) -> Self {
        let (document, _) = main(ending);
        Self {
            ending,
            modules: vec![(document, Kind::Document, code.into())],
            projects: vec![],
            hidden: vec![],
            form_text: "Enter your name",
            links: vec![],
            parts: vec![],
            signed_before: false,
        }
    }
    pub fn with(mut self, name: &'static str, kind: Kind, code: &str) -> Self {
        self.modules.push((name, kind, code.into()));
        self
    }
    pub fn build(&self) -> Vec<u8> {
        self.wrap(self.project())
    }
    /// The compound file with the macros in it.
    pub fn project(&self) -> Vec<u8> {
        self.project_with(&self.dir())
    }
    pub fn project_with(&self, dir: &[u8]) -> Vec<u8> {
        let mut file = CompoundFile::create_with_version(Version::V3, Cursor::new(vec![])).unwrap();
        let mut put = |path: &str, data: &[u8]| {
            if let Some((folder, _)) = path.rsplit_once('/') {
                file.create_storage_all(folder).unwrap();
            }
            file.create_stream(path).unwrap().write_all(data).unwrap();
        };
        let mut settings = "ID=\"{00000000-0000-0000-0000-000000000000}\"\r\n".to_string();
        for (name, kind, code) in &self.modules {
            let compiled = b"compiled copy of ".repeat(9);
            let source = compress(source(name, *kind, code).as_bytes()).unwrap();
            put(&format!("/VBA/{name}"), &[compiled, source].concat());
            if *kind == Kind::Form {
                put(&format!("/{name}/f"), b"\0\x04\x20\0\x01");
                put(&format!("/{name}/o"), self.form_text.as_bytes());
                put(&format!("/{name}/\u{1}CompObj"), &[1; 40]);
                let frame = format!("VERSION 5.00\r\nBegin {{C62A69F0-16DC-11CE-9E98-00AA00574A4F}} {name}\r\n   Caption = \"A form\"\r\nEnd\r\n");
                put(&format!("/{name}/\u{3}VBFrame"), frame.as_bytes());
            }
            if !self.hidden.contains(name) {
                settings += &match kind {
                    Kind::Document => format!("Document={name}/&H00000000\r\n"),
                    Kind::Module => format!("Module={name}\r\n"),
                    Kind::Class => format!("Class={name}\r\n"),
                    Kind::Form => format!("BaseClass={name}\r\n"),
                };
            }
        }
        settings += "Name=\"VBAProject\"\r\nHelpContextID=\"0\"\r\nVersionCompatible32=\"393222000\"\r\nCMG=\"00\"\r\nDPB=\"00\"\r\nGC=\"00\"\r\n\r\n[Host Extender Info]\r\n&H00000001={3832D640-CF90-11CF-8E43-00A0C911005A};VBE;&H00000000\r\n\r\n[Workspace]\r\n";
        put("/PROJECT", settings.as_bytes());
        put("/PROJECTwm", b"\0\0");
        put("/VBA/dir", &compress(dir).unwrap_or_default());
        put("/VBA/_VBA_PROJECT", &[0xcc; 400]);
        put("/VBA/__SRP_0", b"cache");
        file.flush().unwrap();
        file.into_inner().into_inner()
    }
    /// The list of modules and libraries, unpacked.
    pub fn dir(&self) -> Vec<u8> {
        let mut out = vec![];
        let wide = |t: &str| -> Vec<u8> { t.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let mut put = |kind: u16, value: &[u8]| {
            out.extend(kind.to_le_bytes());
            out.extend((value.len() as u32).to_le_bytes());
            out.extend(value);
        };
        put(0x01, &3u32.to_le_bytes());
        put(0x02, &0x409u32.to_le_bytes());
        put(0x14, &0x409u32.to_le_bytes());
        put(0x03, &1252u16.to_le_bytes());
        put(0x04, b"VBAProject");
        for kind in [0x05, 0x40, 0x06, 0x3d] {
            put(kind, b"");
        }
        put(0x07, &[0; 4]);
        put(0x08, &[0; 4]);
        // The version's "size" doesn't count its last two bytes.
        put(0x09, &[1, 0, 0, 0]);
        out.extend([2, 0]);
        let mut put = |kind: u16, value: &[u8]| {
            out.extend(kind.to_le_bytes());
            out.extend((value.len() as u32).to_le_bytes());
            out.extend(value);
        };
        put(0x16, b"stdole");
        put(0x3e, &wide("stdole"));
        let library = b"*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\System32\\stdole2.tlb#OLE Automation";
        let mut registered = (library.len() as u32).to_le_bytes().to_vec();
        registered.extend(library);
        registered.extend([0; 6]);
        put(0x0d, &registered);
        for path in &self.projects {
            let path = format!("*\\C{path}").into_bytes();
            let size = (path.len() as u32).to_le_bytes();
            put(0x0e, &[&size[..], &path, &size, &path, &[0; 6]].concat());
        }
        put(0x0f, &(self.modules.len() as u16).to_le_bytes());
        put(0x13, &[0xff, 0xff]);
        for (name, kind, _) in &self.modules {
            put(0x19, name.as_bytes());
            put(0x47, &wide(name));
            put(0x1a, name.as_bytes());
            put(0x32, &wide(name));
            put(0x1c, b"");
            put(0x48, b"");
            put(0x31, &(17 * 9u32).to_le_bytes());
            put(0x1e, &[0; 4]);
            put(0x2c, &[0xff, 0xff]);
            put(if *kind == Kind::Module { 0x21 } else { 0x22 }, b"");
            put(0x2b, b"");
        }
        put(0x10, b"");
        out
    }
    /// A document around a macro project, which doesn't have to be a good one.
    pub fn wrap(&self, project: Vec<u8>) -> Vec<u8> {
        const OFFICE: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
        const MICROSOFT: &str = "http://schemas.microsoft.com/office/2006/relationships";
        let (_, part) = main(self.ending);
        let (folder, file) = part.split_once('/').unwrap();
        let (_, kind) = super::MAIN_TYPES
            .iter()
            .find(|(e, _)| *e == self.ending)
            .unwrap();
        let mut types = format!("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Default Extension=\"bin\" ContentType=\"{}\"/><Override PartName=\"/{part}\" ContentType=\"{kind}\"/>", super::PROJECT_TYPE);
        let list = |links: &[(String, &str, bool)]| {
            let mut out = "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">".to_string();
            for (i, (kind, target, external)) in links.iter().enumerate() {
                let mode = if *external {
                    " TargetMode=\"External\""
                } else {
                    ""
                };
                out += &format!(
                    "<Relationship Id=\"rId{}\" Type=\"{kind}\" Target=\"{target}\"{mode}/>",
                    i + 1
                );
            }
            (out + "</Relationships>").into_bytes()
        };
        let mut links = vec![(format!("{MICROSOFT}/vbaProject"), "vbaProject.bin", false)];
        links.extend(
            self.links
                .iter()
                .map(|(k, t, e)| (format!("{OFFICE}/{k}"), *t, *e)),
        );
        let mut parts = vec![
            (
                "_rels/.rels".to_string(),
                list(&[(format!("{OFFICE}/officeDocument"), part, false)]),
            ),
            (part.to_string(), b"<document/>".to_vec()),
            (format!("{folder}/_rels/{file}.rels"), list(&links)),
            (format!("{folder}/vbaProject.bin"), project),
        ];
        for (name, kind, data) in &self.parts {
            types += &format!("<Override PartName=\"/{name}\" ContentType=\"{kind}\"/>");
            parts.push((name.to_string(), data.clone()));
        }
        if self.signed_before {
            types += &format!("<Override PartName=\"/{folder}/vbaProjectSignature.bin\" ContentType=\"application/vnd.ms-office.vbaProjectSignature\"/>");
            parts.push((format!("{folder}/vbaProjectSignature.bin"), b"old".to_vec()));
            parts.push((
                format!("{folder}/_rels/vbaProject.bin.rels"),
                list(&[(
                    format!("{MICROSOFT}/vbaProjectSignature"),
                    "vbaProjectSignature.bin",
                    false,
                )]),
            ));
        }
        parts.insert(
            0,
            (super::TYPES.to_string(), (types + "</Types>").into_bytes()),
        );
        zipped(&parts)
    }
}
pub fn zipped(parts: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = ZipWriter::new(Cursor::new(vec![]));
    for (name, data) in parts {
        out.start_file(name.as_str(), SimpleFileOptions::default())
            .unwrap();
        out.write_all(data).unwrap();
    }
    out.finish().unwrap().into_inner()
}
fn main(ending: &str) -> (&'static str, &'static str) {
    match ending.chars().next() {
        Some('x') => ("ThisWorkbook", "xl/workbook.xml"),
        Some('p') => ("Slide1", "ppt/presentation.xml"),
        _ => ("ThisDocument", "word/document.xml"),
    }
}
fn source(name: &str, kind: Kind, code: &str) -> String {
    let mut out = format!("Attribute VB_Name = \"{name}\"\r\n");
    if kind != Kind::Module {
        out += "Attribute VB_GlobalNameSpace = False\r\nAttribute VB_Creatable = False\r\nAttribute VB_PredeclaredId = True\r\nAttribute VB_Exposed = True\r\n";
    }
    out + code
}
