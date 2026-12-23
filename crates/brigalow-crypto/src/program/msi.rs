//! Windows' format for installers: a compound file holding a small database. Only a few of its tables are read,
//! to say what the installer would do.
use super::{signer, tidy, Listing, ProgramError, Read};
use brigalow_core::{
    intake::{Finding, Severity},
    macros, programs,
};
use cfb::CompoundFile;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{Cursor, Read as _, Write as _},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DAMAGED: ProgramError = ProgramError::Damaged;
const SIGNATURE: &str = "\u{5}DigitalSignature";
const SIGNATURE_EX: &str = "\u{5}MsiDigitalSignatureEx";
const MAX_STREAM: u64 = 64 * 1_048_576;
const MAX_ROWS: usize = 100_000;
/// What one part of the listing shows. The rest is counted.
const MAX_LINES: usize = 5000;

pub(super) struct Installer {
    file: CompoundFile<Cursor<Vec<u8>>>,
    strings: Vec<String>,
    /// Text is numbered in two bytes, or in three if there's a lot of it.
    wide: bool,
    /// Each table's columns in order: a name, and what kind of value it holds.
    tables: HashMap<String, Vec<(String, u16)>>,
}
#[derive(Debug, Clone, PartialEq)]
enum Cell {
    Empty,
    Number(i32),
    Text(String),
}
impl Cell {
    fn text(&self) -> &str {
        match self {
            Self::Text(t) => t,
            _ => "",
        }
    }
    fn number(&self) -> i32 {
        match self {
            Self::Number(n) => *n,
            _ => 0,
        }
    }
}
/// Stream names hold two characters in one, so that longer ones fit.
fn plain(name: &str) -> String {
    const SET: &[u8; 64] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let one = |v: u32| SET[(v & 63) as usize] as char;
    let mut out = String::new();
    for c in name.chars() {
        match c as u32 {
            v @ 0x3800..0x4800 => out.extend([one(v - 0x3800), one((v - 0x3800) >> 6)]),
            v @ 0x4800..0x4840 => out.push(one(v - 0x4800)),
            0x4840 => out.push('!'),
            _ => out.push(c),
        }
    }
    out
}
fn encoding(page: u16) -> &'static encoding_rs::Encoding {
    use encoding_rs::*;
    match page {
        874 => WINDOWS_874,
        932 => SHIFT_JIS,
        936 => GBK,
        949 => EUC_KR,
        950 => BIG5,
        1250 => WINDOWS_1250,
        1251 => WINDOWS_1251,
        1253 => WINDOWS_1253,
        1254 => WINDOWS_1254,
        1255 => WINDOWS_1255,
        1256 => WINDOWS_1256,
        1257 => WINDOWS_1257,
        1258 => WINDOWS_1258,
        65001 => UTF_8,
        _ => WINDOWS_1252,
    }
}
/// Every piece of text in the installer, in order. The first is always empty.
fn strings(pool: &[u8], data: &[u8]) -> Read<(Vec<String>, bool)> {
    let pairs = pool.as_chunks::<4>().0;
    let pair = |i: usize| {
        let p = pairs.get(i)?;
        let half = |a, b| usize::from(u16::from_le_bytes([a, b]));
        Some((half(p[0], p[1]), half(p[2], p[3])))
    };
    let (page, flags) = pair(0).ok_or(DAMAGED)?;
    let read = encoding(u16::try_from(page).unwrap_or(0));
    let (mut out, mut i, mut at) = (vec![String::new()], 1, 0usize);
    while let Some((mut length, uses)) = pair(i) {
        if length == 0 && uses != 0 {
            // Longer than 64 KB, so its length takes another pair.
            let (low, high) = pair(i + 1).ok_or(DAMAGED)?;
            length = low | (high << 16);
            i += 1;
        }
        let end = at.checked_add(length).ok_or(DAMAGED)?;
        let text = data.get(at..end).ok_or(DAMAGED)?;
        out.push(read.decode_without_bom_handling(text).0.into_owned());
        at = end;
        i += 1;
    }
    Ok((out, flags & 0x8000 != 0))
}
/// How many bytes a value takes in a table.
fn width(kind: u16, wide: bool) -> usize {
    match kind {
        // A file kept somewhere else in the installer.
        k if k & !0x1000 == 0x0900 => 2,
        k if k & 0x0800 != 0 => 2 + usize::from(wide),
        k if k & 0xff <= 2 => 2,
        _ => 4,
    }
}
impl Installer {
    pub fn open(file: &[u8]) -> Read<Self> {
        let mut file = CompoundFile::open(Cursor::new(file.to_vec())).map_err(|_| DAMAGED)?;
        let class = file.root_entry().clsid().to_string();
        match class.as_str() {
            "000c1084-0000-0000-c000-000000000046" => {}
            "000c1086-0000-0000-c000-000000000046" | "000c1082-0000-0000-c000-000000000046" => {
                return Err(ProgramError::NotAnInstaller)
            }
            _ => return Err(DAMAGED),
        }
        for name in [SIGNATURE, SIGNATURE_EX] {
            if file.exists(root(name)) {
                let der = stream(&mut file, &root(SIGNATURE)).unwrap_or_default();
                return Err(ProgramError::AlreadySigned(signer(&der)));
            }
        }
        let mut out = Self {
            file,
            strings: vec![],
            wide: false,
            tables: HashMap::new(),
        };
        let (pool, data) = (out.named("!_StringPool")?, out.named("!_StringData")?);
        let (pool, data) = (pool.ok_or(DAMAGED)?, data.ok_or(DAMAGED)?);
        (out.strings, out.wide) = strings(&pool, &data)?;
        let columns = ["Table", "Number", "Name", "Type"].map(String::from);
        let kinds = [0x2d00 | 64, 0x2500 | 2, 0x0d00 | 64, 0x0500 | 2];
        out.tables
            .insert("_Columns".into(), columns.into_iter().zip(kinds).collect());
        let mut all = out.table("_Columns", &["Table", "Number", "Name", "Type"])?;
        if all.is_empty() {
            return Err(DAMAGED);
        }
        all.sort_by_key(|r| r[1].number());
        for row in all {
            let kind = row[3].number() as u16;
            let columns = out.tables.entry(row[0].text().into()).or_default();
            columns.push((row[2].text().into(), kind));
        }
        Ok(out)
    }
    /// A stream by its plain name. Tables start with "!".
    fn named(&mut self, name: &str) -> Read<Option<Vec<u8>>> {
        let found = self
            .file
            .read_root_storage()
            .find(|e| e.is_stream() && plain(e.name()) == name)
            .map(|e| e.path().to_path_buf());
        found.map(|path| stream(&mut self.file, &path)).transpose()
    }
    /// The wanted columns of every row. A table that isn't there has none.
    fn table(&mut self, name: &str, wanted: &[&str]) -> Read<Vec<Vec<Cell>>> {
        let Some(columns) = self.tables.get(name).cloned() else {
            return Ok(vec![]);
        };
        let Some(data) = self.named(&format!("!{name}"))? else {
            return Ok(vec![]);
        };
        let widths: Vec<usize> = columns.iter().map(|(_, k)| width(*k, self.wide)).collect();
        let row: usize = widths.iter().sum();
        if row == 0 || !data.len().is_multiple_of(row) || data.len() / row > MAX_ROWS {
            return Err(DAMAGED);
        }
        let rows = data.len() / row;
        let mut out = vec![vec![Cell::Empty; wanted.len()]; rows];
        // Values are kept by column, not by row.
        let mut start = 0;
        for ((name, kind), width) in columns.iter().zip(widths) {
            if let Some(to) = wanted.iter().position(|w| w == name) {
                for (i, cells) in out.iter_mut().enumerate() {
                    let at = start + i * width;
                    let bytes = data.get(at..at + width).ok_or(DAMAGED)?;
                    let value = bytes.iter().rev().fold(0u32, |v, b| v << 8 | u32::from(*b));
                    cells[to] = match value {
                        0 => Cell::Empty,
                        v if kind & 0x0800 != 0 => {
                            let text = self.strings.get(v as usize).ok_or(DAMAGED)?;
                            Cell::Text(text.clone())
                        }
                        v if width == 2 => Cell::Number(v as i32 - 0x8000),
                        v => Cell::Number((v ^ 0x8000_0000) as i32),
                    };
                }
            }
            start += rows * width;
        }
        Ok(out)
    }
    /// Everything in one folder, in the order Windows hashes it.
    fn sorted(&self, folder: &Path) -> Read<Vec<cfb::Entry>> {
        let entries = self.file.read_storage(folder).map_err(|_| DAMAGED)?;
        let mut all: Vec<(Vec<u8>, cfb::Entry)> = entries
            .filter(|e| ![SIGNATURE, SIGNATURE_EX].contains(&e.name()))
            .map(|e| (bytes(&format!("{}\0", e.name())), e))
            .collect();
        all.sort_by(|(a, _), (b, _)| {
            let same = a.len().min(b.len());
            a[..same].cmp(&b[..same]).then(a.len().cmp(&b.len()))
        });
        Ok(all.into_iter().map(|(_, e)| e).collect())
    }
    fn contents(&mut self, folder: &Path, hash: &mut Sha256) -> Read<()> {
        for entry in self.sorted(folder)? {
            if entry.is_stream() {
                let mut from = self.file.open_stream(entry.path()).map_err(|_| DAMAGED)?;
                let mut block = vec![0; 65536];
                loop {
                    match from.read(&mut block).map_err(|_| DAMAGED)? {
                        0 => break,
                        n => hash.update(&block[..n]),
                    }
                }
            } else {
                self.contents(entry.path(), hash)?;
            }
        }
        let class = self
            .file
            .entry(folder)
            .map_err(|_| DAMAGED)?
            .clsid()
            .to_bytes_le();
        hash.update(class);
        Ok(())
    }
    /// Names, sizes and times. Without these, someone could swap two files' names and keep the signature.
    fn details(&self, folder: &cfb::Entry, hash: &mut Sha256) -> Read<()> {
        let one = |e: &cfb::Entry, hash: &mut Sha256| -> Read<()> {
            if !e.is_root() {
                hash.update(bytes(e.name()));
            }
            if e.is_stream() {
                hash.update(u32::try_from(e.len()).map_err(|_| DAMAGED)?.to_le_bytes());
            } else {
                hash.update(e.clsid().to_bytes_le());
            }
            hash.update(e.state_bits().to_le_bytes());
            if !e.is_root() {
                hash.update(ticks(e.created()).to_le_bytes());
                hash.update(ticks(e.modified()).to_le_bytes());
            }
            Ok(())
        };
        one(folder, hash)?;
        for entry in self.sorted(folder.path())? {
            if entry.is_stream() {
                one(&entry, hash)?;
            } else {
                self.details(&entry, hash)?;
            }
        }
        Ok(())
    }
    fn details_hash(&self) -> Read<[u8; 32]> {
        let mut hash = Sha256::new();
        self.details(&self.file.root_entry(), &mut hash)?;
        Ok(hash.finalize().into())
    }
    /// Windows' hash of an installer, including its names, sizes and times.
    pub fn hash(&mut self) -> Read<[u8; 32]> {
        let mut hash = Sha256::new();
        hash.update(self.details_hash()?);
        self.contents(Path::new("/"), &mut hash)?;
        Ok(hash.finalize().into())
    }
    pub fn signed(mut self, signature: &[u8]) -> Read<Vec<u8>> {
        let details = self.details_hash()?;
        for (name, data) in [(SIGNATURE, signature), (SIGNATURE_EX, &details[..])] {
            let mut to = self
                .file
                .create_new_stream(root(name))
                .map_err(|_| DAMAGED)?;
            to.write_all(data).map_err(|_| DAMAGED)?;
            to.flush().map_err(|_| DAMAGED)?;
        }
        self.file.flush().map_err(|_| DAMAGED)?;
        Ok(self.file.into_inner().into_inner())
    }
}
fn root(name: &str) -> PathBuf {
    Path::new("/").join(name)
}
fn bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
/// Windows counts time in tenths of a microsecond since 1601.
fn ticks(at: SystemTime) -> u64 {
    let start = UNIX_EPOCH - Duration::from_secs(11_644_473_600);
    let since = at.duration_since(start).unwrap_or_default();
    since.as_secs() * 10_000_000 + u64::from(since.subsec_nanos()) / 100
}
fn stream(file: &mut CompoundFile<Cursor<Vec<u8>>>, path: &Path) -> Read<Vec<u8>> {
    let from = file.open_stream(path).map_err(|_| DAMAGED)?;
    if from.len() > MAX_STREAM {
        return Err(DAMAGED);
    }
    let mut out = vec![];
    from.take(MAX_STREAM)
        .read_to_end(&mut out)
        .map_err(|_| DAMAGED)?;
    Ok(out)
}
/// Code kept as a file in the installer. Older tools save it in the computer's own language.
fn code(data: &[u8]) -> String {
    let (text, _, _) = match data {
        [0xff, 0xfe, ..] | [0xfe, 0xff, ..] | [0xef, 0xbb, 0xbf, ..] => {
            encoding_rs::UTF_8.decode(data)
        }
        _ => encoding_rs::WINDOWS_1252.decode(data),
    };
    text.into_owned()
}
/// Lines a reader can trust: nothing invisible, and nothing cut off without saying so.
fn readable(text: &str) -> Vec<String> {
    let show = |c: char| match c {
        '\t' => c,
        '\0'..='\u{1f}' => char::from_u32(0x2400 + c as u32).unwrap_or('\u{fffd}'),
        _ => c,
    };
    text.lines()
        .map(|l| l.chars().map(show).collect())
        .collect()
}
/// "SHORT~1.EXE|A longer name.exe" is one file with two names.
fn long(name: &str) -> &str {
    name.rsplit('|').next().unwrap_or(name)
}
fn shown(mut lines: Vec<String>) -> Vec<String> {
    let more = lines.len().saturating_sub(MAX_LINES);
    if more > 0 {
        lines.truncate(MAX_LINES);
        lines.push(format!("\u{2026} and {more} more"));
    }
    lines
}

impl Installer {
    pub fn inspect(&mut self) -> Read<Listing> {
        use Severity::{High, Medium};
        let mut out = Listing::default();
        let mut found: Vec<Finding> = vec![];
        let mut add = |rule: &str, severity, detail: String, line: usize| {
            found.push(Finding {
                rule: rule.into(),
                severity,
                detail: detail.chars().take(300).collect(),
                line: u32::try_from(line).ok().filter(|l| *l > 0),
            });
        };
        let properties = self.table("Property", &["Property", "Value"])?;
        let property = |name: &str| {
            let row = properties.iter().find(|r| r[0].text() == name);
            row.map(|r| tidy(r[1].text(), 200)).unwrap_or_default()
        };
        out.fact("What it is", "Windows installer");
        out.fact("The file says it\u{2019}s from", property("Manufacturer"));
        out.fact("Product", property("ProductName"));
        out.fact("Version", property("ProductVersion"));
        out.fact(
            "Installs for",
            match property("ALLUSERS").as_str() {
                "1" => "Everyone who uses the computer",
                "2" => "Everyone, or only the person installing it",
                _ => "Only the person installing it, unless they choose otherwise",
            },
        );
        match property("Manufacturer") {
            who if who.is_empty() => add(
                "program-unnamed",
                Medium,
                "Doesn\u{2019}t say who made it".into(),
                0,
            ),
            who => programs::impersonates(&who)
                .into_iter()
                .for_each(|f| add(&f.rule, f.severity, f.detail, 0)),
        }

        // What it runs, in the order Windows Installer would, then anything only a button starts.
        let mut order: HashMap<String, i32> = HashMap::new();
        for table in ["InstallUISequence", "InstallExecuteSequence"] {
            for row in self.table(table, &["Action", "Sequence"])? {
                order.insert(row[0].text().into(), row[1].number());
            }
        }
        let mut actions = self.table("CustomAction", &["Action", "Type", "Source", "Target"])?;
        actions.sort_by_key(|r| order.get(r[0].text()).copied().unwrap_or(i32::MAX));
        let (mut lines, mut notes, mut scripts) = (vec![], vec![], vec![]);
        for row in &actions {
            let (name, kind) = (tidy(row[0].text(), 100), row[1].number());
            let (from, to) = (tidy(row[2].text(), 200), row[3].text());
            let short = tidy(to, 2000);
            let system = kind & 0x0c00 == 0x0c00;
            let who = if system {
                " with full control of the computer"
            } else {
                ""
            };
            let who_ = if system {
                format!(",{who}")
            } else {
                String::new()
            };
            let (line, note) = match kind & 0x3f {
                1 | 17 => (format!("Runs code from the library {from}: {short}{who_}"), Some("Runs code from a library inside the installer")),
                2 | 18 | 34 | 50 => (format!("Runs a program: {from} {short}{who_}"), Some("Runs a program")),
                k @ (5 | 6 | 21 | 22 | 37 | 38 | 53 | 54) => {
                    let text = match k {
                        5 | 6 => self.named(&format!("Binary.{}", row[2].text()))?.map(|d| code(&d)),
                        37 | 38 => Some(to.to_owned()),
                        _ => None,
                    };
                    let basic = k & 3 == 2;
                    let line = match &text {
                        Some(_) => format!("Runs a script, shown below: {name}{who_}"),
                        None => format!("Runs a script that isn\u{2019}t shown here: {from} {short}{who_}"),
                    };
                    scripts.extend(text.map(|t| (name.clone(), basic, t)));
                    (line, Some("Runs a script"))
                }
                7 | 23 | 39 => (format!("Runs another installer: {from} {short}{who_}"), Some("Runs another installer")),
                19 => (format!("Stops with the message: {short}"), None),
                35 => (format!("Sets a folder: {from} = {short}"), None),
                51 => (format!("Sets a value: {from} = {short}"), None),
                k => (format!("Does something Brigalow doesn\u{2019}t recognise (type {k}): {from} {short}{who_}"), Some("Runs something Brigalow doesn\u{2019}t recognise")),
            };
            lines.push(format!("{name}: {line}"));
            notes.push((note.map(|n| format!("{n}{who}: {name}")), short));
        }
        let start = out.part("What it runs", "", &lines);
        for (i, (note, command)) in notes.into_iter().enumerate() {
            if let Some(note) = note {
                add("installer-runs", Medium, note, start + i);
            }
            for f in programs::command(&command) {
                add(&f.rule, f.severity, f.detail, start + i);
            }
        }
        for (name, basic, text) in scripts {
            let lines = readable(&text);
            let start = out.part(
                format!("Script {name}"),
                if basic { "VBScript" } else { "JScript" },
                &lines,
            );
            // VBScript is close enough to macro code for the same rules to read it.
            let more = if basic {
                macros::review(&lines.join("\n"))
            } else {
                programs::script(&lines)
            };
            for f in more {
                add(
                    &f.rule,
                    f.severity,
                    f.detail,
                    start + f.line.unwrap_or(1).max(1) as usize - 1,
                );
            }
        }

        let services = self.table(
            "ServiceInstall",
            &["Name", "DisplayName", "StartName", "Arguments"],
        )?;
        let lines: Vec<String> = services
            .iter()
            .map(|r| {
                let account = match r[2].text() {
                    "" | "LocalSystem" => "with full control of the computer".into(),
                    name => format!("as {}", tidy(name, 100)),
                };
                let line = format!(
                    "{} ({}), running {account} {}",
                    tidy(r[0].text(), 100),
                    tidy(r[1].text(), 200),
                    tidy(r[3].text(), 500)
                );
                line.trim_end().to_owned()
            })
            .collect();
        let start = out.part("Services it installs", "", &lines);
        for (i, r) in services.iter().enumerate() {
            add(
                "installer-service",
                Medium,
                format!(
                    "Installs a Windows service, which runs in the background: {}",
                    tidy(r[0].text(), 100)
                ),
                start + i,
            );
        }

        let registry = self.table("Registry", &["Root", "Key", "Name", "Value"])?;
        let root = |n: i32| {
            ["HKCR", "HKCU", "HKLM", "HKU"]
                .get(usize::try_from(n).unwrap_or(9))
                .copied()
                .unwrap_or("HKLM or HKCU")
        };
        // The first root's number is 0, which looks the same as no number.
        let lines: Vec<String> = registry
            .iter()
            .map(|r| {
                format!(
                    "{}\\{} {} = {}",
                    root(r[0].number()),
                    tidy(r[1].text(), 300),
                    tidy(r[2].text(), 200),
                    tidy(r[3].text(), 500)
                )
            })
            .collect();
        let count = lines.len();
        let start = out.part("Windows settings it changes", "", &shown(lines));
        for (i, r) in registry.iter().enumerate() {
            let line = if i < MAX_LINES.min(count) {
                start + i
            } else {
                0
            };
            let (key, value) = (r[1].text(), r[3].text());
            for f in programs::setting(key, r[2].text(), value) {
                add(&f.rule, f.severity, f.detail, line);
            }
        }

        let files = self.table("File", &["FileName", "FileSize", "Version"])?;
        let total: i64 = files.iter().map(|r| i64::from(r[1].number().max(0))).sum();
        if !files.is_empty() {
            let word = if files.len() == 1 { "file" } else { "files" };
            out.fact(
                "Installs",
                format!(
                    "{} {word}, {:.1} MB",
                    files.len(),
                    total as f64 / 1_048_576.0
                ),
            );
        }
        let mut lines: Vec<String> = files
            .iter()
            .map(|r| {
                let version = match r[2].text() {
                    "" => String::new(),
                    v => format!(", version {}", tidy(v, 60)),
                };
                format!(
                    "{}, {}{version}",
                    tidy(long(r[0].text()), 260),
                    super::pe::size(r[1].number().max(0) as usize)
                )
            })
            .collect();
        lines.sort();
        out.part("Files it installs", "", &shown(lines));

        // "#name" is inside this file. Anything else is a separate file beside it.
        for row in self.table("Media", &["Cabinet"])? {
            let cabinet = row[0].text();
            if !cabinet.is_empty() && !cabinet.starts_with('#') {
                add("installer-outside-files", Medium, format!("Installs files from {}, a separate file that Brigalow hasn\u{2019}t checked and the signature doesn\u{2019}t cover", tidy(cabinet, 100)), 0);
            }
        }
        for row in &properties {
            for f in programs::command(&tidy(row[1].text(), 4000))
                .into_iter()
                .filter(|f| f.severity == High)
            {
                add(
                    &f.rule,
                    f.severity,
                    format!("{} (in the setting {})", f.detail, tidy(row[0].text(), 100)),
                    0,
                );
            }
        }
        let texts: Vec<String> = self.strings.iter().map(|s| tidy(s, 4000)).collect();
        out.part(
            "Web addresses in the file",
            "",
            &programs::addresses(&texts),
        );
        out.findings = programs::once(found);
        Ok(out)
    }
}
