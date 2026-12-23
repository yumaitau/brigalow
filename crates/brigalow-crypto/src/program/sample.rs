//! Small programs and installers for tests. The program runs on 64-bit Windows and ends with exit code 42.
//! Installers are written by the separate `msi` crate, so the reader is checked against someone else's work.
use std::io::Cursor;

pub struct Program {
    pub company: &'static str,
    pub library: bool,
    pub imports: Vec<(&'static str, Vec<&'static str>)>,
    /// Text kept in the program, such as a web address.
    pub text: &'static str,
    pub administrator: bool,
    /// Data on the end, as a self-extracting installer has.
    pub extra: usize,
}
impl Default for Program {
    fn default() -> Self {
        Self {
            company: "Example Department",
            library: false,
            imports: vec![("KERNEL32.dll", vec!["ExitProcess", "GetTickCount"])],
            text: "https://intranet.example.gov.au/help",
            administrator: false,
            extra: 0,
        }
    }
}
fn wide(text: &str) -> Vec<u8> {
    let units = text.encode_utf16().chain([0]);
    units.flat_map(u16::to_le_bytes).collect()
}
fn pad(d: &mut Vec<u8>, to: usize) {
    d.resize(d.len().next_multiple_of(to), 0);
}
/// One box of version details.
fn node(name: &str, value: &[u8], text: bool, inside: &[Vec<u8>]) -> Vec<u8> {
    let length = if text { value.len() / 2 } else { value.len() };
    let mut out = vec![0, 0];
    out.extend((length as u16).to_le_bytes());
    out.extend(u16::from(text || value.is_empty()).to_le_bytes());
    out.extend(wide(name));
    pad(&mut out, 4);
    out.extend(value);
    for i in inside {
        pad(&mut out, 4);
        out.extend(i);
    }
    let size = (out.len() as u16).to_le_bytes();
    out[..2].copy_from_slice(&size);
    out
}
impl Program {
    pub fn build(&self) -> Vec<u8> {
        const TEXT: u32 = 0x1000;
        const DATA: u32 = 0x2000;
        const RESOURCES: u32 = 0x3000;
        // mov eax, 42; ret
        let mut code = vec![0xb8, 42, 0, 0, 0, 0xc3];
        pad(&mut code, 0x200);
        // Imports: a table, then the lists and names it points to.
        let mut data = vec![0; (self.imports.len() + 1) * 20];
        for (i, (library, functions)) in self.imports.iter().enumerate() {
            pad(&mut data, 8);
            let names: Vec<u64> = functions
                .iter()
                .map(|f| {
                    pad(&mut data, 2);
                    let at = DATA as u64 + data.len() as u64;
                    data.extend([0, 0]);
                    data.extend(f.as_bytes());
                    data.push(0);
                    at
                })
                .collect();
            let name = DATA + data.len() as u32;
            data.extend(library.as_bytes());
            data.push(0);
            let mut list = || {
                pad(&mut data, 8);
                let at = DATA + data.len() as u32;
                names.iter().for_each(|n| data.extend(n.to_le_bytes()));
                data.extend([0; 8]);
                at
            };
            let (first, second) = (list(), list());
            for (at, value) in [(0, first), (12, name), (16, second)] {
                data[i * 20 + at..][..4].copy_from_slice(&value.to_le_bytes());
            }
        }
        data.extend(self.text.as_bytes());
        data.push(0);
        pad(&mut data, 0x200);
        // Resources: three levels of folder for each of the version details and the manifest.
        let strings: Vec<Vec<u8>> = [
            ("CompanyName", self.company),
            ("ProductName", "Sample"),
            ("FileVersion", "1.2.3.4"),
        ]
        .into_iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(n, v)| node(n, &wide(v), true, &[]))
        .collect();
        let mut fixed = 0xfeef_04bdu32.to_le_bytes().to_vec();
        fixed.resize(52, 0);
        let table = node(
            "StringFileInfo",
            &[],
            true,
            &[node("0c0904b0", &[], true, &strings)],
        );
        let version = node("VS_VERSION_INFO", &fixed, false, &[table]);
        let level = if self.administrator {
            "requireAdministrator"
        } else {
            "asInvoker"
        };
        let manifest = format!("<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\"><security><requestedPrivileges><requestedExecutionLevel level=\"{level}\" uiAccess=\"false\"/></requestedPrivileges></security></trustInfo></assembly>");
        let items = [(16u32, version), (24, manifest.into_bytes())];
        let folder = |entries: &[(u32, u32)]| {
            let mut out = vec![0; 14];
            out.extend((entries.len() as u16).to_le_bytes());
            for (id, to) in entries {
                out.extend(id.to_le_bytes());
                out.extend(to.to_le_bytes());
            }
            out
        };
        // The top folder, then a folder, a folder and a leaf for each item.
        let top = 16 + 8 * items.len() as u32;
        let deeper = |at: u32| at | 0x8000_0000;
        let each = 24 + 24 + 16;
        let entries: Vec<_> = (0..)
            .zip(&items)
            .map(|(i, (id, _))| (*id, deeper(top + i * each)))
            .collect();
        let mut resources = folder(&entries);
        let mut at = top + each * items.len() as u32;
        let mut contents = vec![];
        for (i, (_, d)) in (0..).zip(&items) {
            let start = top + i * each;
            resources.extend(folder(&[(1, deeper(start + 24))]));
            resources.extend(folder(&[(0x0c09, start + 48)]));
            for v in [RESOURCES + at, d.len() as u32, 0, 0] {
                resources.extend(v.to_le_bytes());
            }
            contents.extend(d);
            pad(&mut contents, 8);
            at = top + each * items.len() as u32 + contents.len() as u32;
        }
        resources.extend(contents);
        let used = resources.len() as u32;
        pad(&mut resources, 0x200);

        let mut out = b"MZ".to_vec();
        out.resize(0x3c, 0);
        out.extend(0x80u32.to_le_bytes());
        out.resize(0x80, 0);
        out.extend(b"PE\0\0");
        let about: u16 = if self.library { 0x2022 } else { 0x22 };
        for v in [0x8664u16, 3, 0, 0, 0, 0, 0, 0, 240, about] {
            out.extend(v.to_le_bytes());
        }
        let mut head = vec![];
        head.extend(0x20bu16.to_le_bytes());
        head.extend([14, 0]);
        for v in [code.len() as u32, 0, 0, TEXT, TEXT] {
            head.extend(v.to_le_bytes());
        }
        head.extend(0x1_4000_0000u64.to_le_bytes());
        for v in [0x1000u32, 0x200] {
            head.extend(v.to_le_bytes());
        }
        for v in [6u16, 0, 0, 0, 6, 0] {
            head.extend(v.to_le_bytes());
        }
        for v in [0, 0x4000 + (used & !0xfff), 0x400u32, 0] {
            head.extend(v.to_le_bytes());
        }
        for v in [3u16, 0x8160] {
            head.extend(v.to_le_bytes());
        }
        for v in [0x10_0000u64, 0x1000, 0x10_0000, 0x1000] {
            head.extend(v.to_le_bytes());
        }
        head.extend(0u32.to_le_bytes());
        head.extend(16u32.to_le_bytes());
        let mut directories = [(0u32, 0u32); 16];
        directories[1] = (DATA, 20 * (self.imports.len() as u32 + 1));
        directories[2] = (RESOURCES, used);
        for (at, size) in directories {
            head.extend(at.to_le_bytes());
            head.extend(size.to_le_bytes());
        }
        out.extend(head);
        let mut start = 0x400u32;
        for (name, at, body, flags) in [
            (b".text\0\0\0", TEXT, &code, 0x6000_0020u32),
            (b".rdata\0\0", DATA, &data, 0x4000_0040),
            (b".rsrc\0\0\0", RESOURCES, &resources, 0x4000_0040),
        ] {
            out.extend(name);
            for v in [
                body.len() as u32,
                at,
                body.len() as u32,
                start,
                0,
                0,
                0,
                flags,
            ] {
                out.extend(v.to_le_bytes());
            }
            start += body.len() as u32;
        }
        out.resize(0x400, 0);
        for body in [code, data, resources] {
            out.extend(body);
        }
        out.extend((0..self.extra).map(|i| (i * 31 % 251) as u8));
        out
    }
}

#[derive(Default)]
pub struct Installer {
    pub maker: &'static str,
    /// Name, type, source and target, as Windows Installer has them.
    pub actions: Vec<(&'static str, i32, &'static str, &'static str)>,
    /// Files the actions use: a name and its contents.
    pub binaries: Vec<(&'static str, &'static str)>,
    pub services: Vec<&'static str>,
    /// Root, key, name and value.
    pub registry: Vec<(i32, &'static str, &'static str, &'static str)>,
    pub files: Vec<(&'static str, i32)>,
    pub cabinet: &'static str,
}
impl Installer {
    pub fn build(&self) -> Vec<u8> {
        self.write().expect("a sample installer")
    }
    fn write(&self) -> std::io::Result<Vec<u8>> {
        use msi::{Category, Column, Insert, Package, PackageType, Value};
        let text = |s: &str| {
            if s.is_empty() {
                Value::Null
            } else {
                Value::from(s)
            }
        };
        let mut out = Package::create(PackageType::Installer, Cursor::new(vec![]))?;
        out.set_database_codepage(msi::CodePage::Utf8);
        let mut add = |name: &str, columns: Vec<Column>, rows: Vec<Vec<Value>>| {
            out.create_table(name, columns)?;
            out.insert_rows(Insert::into(name).rows(rows))
        };
        let key = |n: &str| Column::build(n).primary_key().id_string(72);
        let maybe = |n: &str| Column::build(n).nullable().string(255);
        let mut settings = vec![
            ("ProductName", "Sample Tools"),
            ("ProductVersion", "2.1.0"),
            ("ALLUSERS", "1"),
        ];
        if !self.maker.is_empty() {
            settings.push(("Manufacturer", self.maker));
        }
        settings.sort();
        add(
            "Property",
            vec![key("Property"), Column::build("Value").string(0)],
            settings
                .iter()
                .map(|(n, v)| vec![text(n), text(v)])
                .collect(),
        )?;
        add(
            "CustomAction",
            vec![
                key("Action"),
                Column::build("Type").int16(),
                maybe("Source"),
                maybe("Target"),
            ],
            self.actions
                .iter()
                .map(|(n, k, s, t)| vec![text(n), Value::from(*k), text(s), text(t)])
                .collect(),
        )?;
        add(
            "InstallExecuteSequence",
            vec![
                key("Action"),
                maybe("Condition"),
                Column::build("Sequence").nullable().int16(),
            ],
            (0..)
                .zip(&self.actions)
                .map(|(i, a)| vec![text(a.0), Value::Null, Value::from(4000 + i)])
                .collect(),
        )?;
        add(
            "ServiceInstall",
            vec![
                key("ServiceInstall"),
                maybe("Name"),
                maybe("DisplayName"),
                maybe("StartName"),
                maybe("Arguments"),
            ],
            self.services
                .iter()
                .map(|s| {
                    vec![
                        text(s),
                        text(s),
                        text("Sample service"),
                        Value::Null,
                        Value::Null,
                    ]
                })
                .collect(),
        )?;
        add(
            "Registry",
            vec![
                key("Registry"),
                Column::build("Root").int16(),
                maybe("Key"),
                maybe("Name"),
                maybe("Value"),
            ],
            (0..)
                .zip(&self.registry)
                .map(|(i, (r, k, n, v))| {
                    vec![
                        Value::from(format!("r{i:03}")),
                        Value::from(*r),
                        text(k),
                        text(n),
                        text(v),
                    ]
                })
                .collect(),
        )?;
        add(
            "File",
            vec![
                key("File"),
                maybe("FileName"),
                Column::build("FileSize").int32(),
                maybe("Version"),
            ],
            (0..)
                .zip(&self.files)
                .map(|(i, (n, s))| {
                    vec![
                        Value::from(format!("f{i:03}")),
                        text(n),
                        Value::from(*s),
                        Value::Null,
                    ]
                })
                .collect(),
        )?;
        let media = if self.cabinet.is_empty() {
            vec![]
        } else {
            vec![vec![Value::from(1), text(self.cabinet)]]
        };
        add(
            "Media",
            vec![
                Column::build("DiskId").primary_key().int16(),
                maybe("Cabinet"),
            ],
            media,
        )?;
        add(
            "Binary",
            vec![
                key("Name"),
                Column::build("Data").category(Category::Binary).binary(),
            ],
            vec![],
        )?;
        for (name, data) in &self.binaries {
            std::io::Write::write_all(
                &mut out.write_stream(&format!("Binary.{name}"))?,
                data.as_bytes(),
            )?;
        }
        out.flush()?;
        ordinary(out.into_inner()?.into_inner())
    }
}
/// Real installers use the older kind of compound file, with sectors of 512 bytes. The crate writes the newer one.
fn ordinary(file: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut from = cfb::CompoundFile::open(Cursor::new(file))?;
    let mut to = cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(vec![]))?;
    to.set_storage_clsid("/", *from.root_entry().clsid())?;
    let streams: Vec<_> = from
        .walk()
        .filter(|e| e.is_stream())
        .map(|e| e.path().to_path_buf())
        .collect();
    for path in streams {
        std::io::copy(&mut from.open_stream(&path)?, &mut to.create_stream(&path)?)?;
    }
    to.flush()?;
    Ok(to.into_inner().into_inner())
}
