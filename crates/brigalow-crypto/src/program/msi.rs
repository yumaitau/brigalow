//! Windows' format for installers: a compound file holding a small database. Only a few of its tables are read,
//! to say what the installer would do.
use super::{signer, tidy, Listing, ProgramError, Read};
use crate::{hash::Hasher, DigestAlgorithm};
use brigalow_core::{
    intake::{Finding, Severity},
    macros, programs,
};
use cfb::CompoundFile;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    io::{Cursor, Read as _, Write as _},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const DAMAGED: ProgramError = ProgramError::Damaged;
const SIGNATURE: &str = "\u{5}DigitalSignature";
const SIGNATURE_EX: &str = "\u{5}MsiDigitalSignatureEx";
const MAX_STREAM: u64 = 64 * 1_048_576;
const MAX_ROWS: usize = 100_000;
const MAX_STRINGS: usize = 1_000_000;
const MAX_DEPTH: usize = 32;
const MAX_ENTRIES: usize = 100_000;
/// Streams and folders in a new upload. Finding one can mean walking past all the others, so this also limits how long
/// reading takes. It isn't checked again later, or a signed copy of an older upload couldn't be put together.
const MAX_PARTS: usize = 10_000;
/// Text in the rows Brigalow reads. An installer keeps each piece of text once, however many rows use it, so a small file
/// could otherwise ask for the same long one to be read 100,000 times.
const MAX_TEXT: usize = 50 * 1_048_576;
const READ: [(&str, &[&str]); 8] = [
    ("Property", &["Property", "Value"]),
    ("InstallUISequence", &["Action"]),
    ("InstallExecuteSequence", &["Action"]),
    ("CustomAction", &["Action", "Source", "Target"]),
    (
        "ServiceInstall",
        &["Name", "DisplayName", "StartName", "Arguments"],
    ),
    ("Registry", &["Key", "Name", "Value"]),
    ("File", &["FileName", "Version"]),
    ("Media", &["Cabinet"]),
];
const MAX_SCRIPT_TOTAL: usize = 20 * 1_048_576;
/// What one part of the listing shows. The rest is counted.
const MAX_LINES: usize = 5000;

pub(super) struct Installer {
    file: CompoundFile<Cursor<Vec<u8>>>,
    file_len: u64,
    read_left: u64,
    strings: Vec<Arc<str>>,
    /// Text is numbered in two bytes, or in three if there's a lot of it.
    wide: bool,
    /// Each table's columns in order: a name, and what kind of value it holds.
    tables: HashMap<String, Vec<(String, u16)>>,
    /// Where each stream is, by its plain name.
    places: HashMap<String, PathBuf>,
}
#[derive(Debug, Clone, PartialEq)]
enum Cell {
    Empty,
    Number(i32),
    Text(Arc<str>),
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
fn strings(pool: &[u8], data: &[u8]) -> Read<(Vec<Arc<str>>, bool)> {
    let pairs = pool.as_chunks::<4>().0;
    let pair = |i: usize| {
        let p = pairs.get(i)?;
        let half = |a, b| usize::from(u16::from_le_bytes([a, b]));
        Some((half(p[0], p[1]), half(p[2], p[3])))
    };
    let (page, flags) = pair(0).ok_or(DAMAGED)?;
    let read = encoding(u16::try_from(page).unwrap_or(0));
    let (mut out, mut i, mut at) = (vec![Arc::<str>::from("")], 1, 0usize);
    while let Some((mut length, uses)) = pair(i) {
        if out.len() >= MAX_STRINGS {
            return Err(DAMAGED);
        }
        if length == 0 && uses != 0 {
            // Longer than 64 KB, so its length takes another pair.
            let (low, high) = pair(i + 1).ok_or(DAMAGED)?;
            length = low | (high << 16);
            i += 1;
        }
        let end = at.checked_add(length).ok_or(DAMAGED)?;
        let text = data.get(at..end).ok_or(DAMAGED)?;
        out.push(Arc::from(read.decode_without_bom_handling(text).0.as_ref()));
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
/// Whether an installer ends in space it says is unused. The signature covers what's in the installer's streams, not
/// the file around them, so something added to the end would go unnoticed. Unused space in the middle isn't covered.
fn loose_end(file: &[u8]) -> bool {
    let number = |at: usize| {
        let bytes = file.get(at..at.checked_add(4)?)?;
        usize::try_from(u32::from_le_bytes(bytes.try_into().ok()?)).ok()
    };
    let check = || {
        let shift = u32::from(u16::from_le_bytes(file.get(30..32)?.try_into().ok()?));
        if !matches!(shift, 9 | 12) || !file.len().is_multiple_of(1 << shift) {
            return None;
        }
        let size = 1usize << shift;
        // The header takes up the first sector, and sectors are numbered from the one after it.
        let last = (file.len() / size).checked_sub(2)?;
        let per_sector = size / 4;
        let mut nth = last / per_sector;
        // The header lists the first 109 sectors of the table. The rest are in a chain of further lists.
        let table = if nth < 109 {
            number(76 + nth * 4)?
        } else {
            nth -= 109;
            let mut list = number(68)?;
            for _ in 0..nth / (per_sector - 1) {
                list = number((list.checked_add(2)?).checked_mul(size)? - 4)?;
            }
            number((list.checked_add(1)?).checked_mul(size)? + nth % (per_sector - 1) * 4)?
        };
        number((table.checked_add(1)?).checked_mul(size)? + last % per_sector * 4)
    };
    const UNUSED: usize = 0xffff_ffff;
    check().is_none_or(|sector| sector == UNUSED)
}
impl Installer {
    /// Extracts the MSI Authenticode SHA-256 hash and embedded DigitalSignature PKCS#7 DER.
    pub fn extract_signed(file: &[u8], hash: DigestAlgorithm) -> Read<(Vec<u8>, Vec<u8>)> {
        if loose_end(file) {
            return Err(DAMAGED);
        }
        let file_len = file.len() as u64;
        let mut cfb = compound(file)?;
        let class = cfb.root_entry().clsid().to_string();
        match class.as_str() {
            "000c1084-0000-0000-c000-000000000046" => {}
            "000c1086-0000-0000-c000-000000000046" | "000c1082-0000-0000-c000-000000000046" => {
                return Err(ProgramError::NotAnInstaller)
            }
            _ => return Err(DAMAGED),
        }
        // Without the second stream, the signature doesn't cover the streams' names or where each one ends,
        // so what's inside could be moved around. Brigalow and Windows' own signtool both write it.
        if !cfb.exists(root(SIGNATURE)) || !cfb.exists(root(SIGNATURE_EX)) {
            return Err(DAMAGED);
        }
        let mut budget = file_len.max(1_048_576);
        let cms_der = stream(&mut cfb, &root(SIGNATURE), &mut budget)?;
        let details = stream(&mut cfb, &root(SIGNATURE_EX), &mut budget)?;
        let mut inst = Self {
            file: cfb,
            file_len,
            read_left: file_len.saturating_mul(2).max(1_048_576),
            strings: vec![],
            wide: false,
            tables: HashMap::new(),
            places: HashMap::new(),
        };
        let expected = inst.details_hash(hash)?;
        let mut hash = Hasher::new(hash);
        if details.as_slice() != expected.as_slice() {
            return Err(DAMAGED);
        }
        hash.update(expected);
        let mut entries_left = MAX_ENTRIES;
        let mut bytes_left = inst.file_len.saturating_add(65_536);
        inst.contents(
            Path::new("/"),
            &mut hash,
            0,
            &mut entries_left,
            &mut bytes_left,
        )?;
        Ok((hash.finish(), cms_der))
    }

    pub fn open(file: &[u8]) -> Read<Self> {
        let file_len = file.len() as u64;
        let mut file = compound(file)?;
        let class = file.root_entry().clsid().to_string();
        match class.as_str() {
            "000c1084-0000-0000-c000-000000000046" => {}
            "000c1086-0000-0000-c000-000000000046" | "000c1082-0000-0000-c000-000000000046" => {
                return Err(ProgramError::NotAnInstaller)
            }
            _ => return Err(DAMAGED),
        }
        let mut sig_budget = file_len.max(1_048_576);
        for name in [SIGNATURE, SIGNATURE_EX] {
            if file.exists(root(name)) {
                let der = stream(&mut file, &root(SIGNATURE), &mut sig_budget).unwrap_or_default();
                return Err(ProgramError::AlreadySigned(signer(&der)));
            }
        }
        let mut places = HashMap::new();
        for e in file.read_root_storage().filter(cfb::Entry::is_stream) {
            places
                .entry(plain(e.name()))
                .or_insert_with(|| e.path().to_path_buf());
        }
        let mut out = Self {
            file,
            file_len,
            // For a new upload, the tables are read once to measure them and once to describe them.
            read_left: file_len.saturating_mul(4).max(1_048_576),
            strings: vec![],
            wide: false,
            tables: HashMap::new(),
            places,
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
    /// Whether there's more in it than Brigalow accepts in a new upload.
    pub fn fits(&mut self) -> Read<()> {
        if crate::artifact::crowded(&self.file, MAX_PARTS) {
            return Err(ProgramError::TooMuch);
        }
        let mut text = 0usize;
        for (table, columns) in READ {
            for row in self.table(table, columns)? {
                text = row
                    .iter()
                    .fold(text, |n, c| n.saturating_add(c.text().len()));
            }
        }
        if text > MAX_TEXT {
            return Err(ProgramError::TooMuch);
        }
        Ok(())
    }
    /// A stream by its plain name. Tables start with "!".
    fn named(&mut self, name: &str) -> Read<Option<Vec<u8>>> {
        self.places
            .get(name)
            .map(|path| stream(&mut self.file, path, &mut self.read_left))
            .transpose()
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
        let at_root = folder == Path::new("/");
        let entries = self.file.read_storage(folder).map_err(|_| DAMAGED)?;
        let mut all: Vec<(Vec<u8>, cfb::Entry)> = entries
            .filter(|e| !(at_root && [SIGNATURE, SIGNATURE_EX].contains(&e.name())))
            .map(|e| (bytes(&format!("{}\0", e.name())), e))
            .collect();
        all.sort_by(|(a, _), (b, _)| {
            let same = a.len().min(b.len());
            a[..same].cmp(&b[..same]).then(a.len().cmp(&b.len()))
        });
        Ok(all.into_iter().map(|(_, e)| e).collect())
    }
    fn contents(
        &mut self,
        folder: &Path,
        hash: &mut Hasher,
        depth: usize,
        entries_left: &mut usize,
        bytes_left: &mut u64,
    ) -> Read<()> {
        if depth > MAX_DEPTH {
            return Err(DAMAGED);
        }
        for entry in self.sorted(folder)? {
            *entries_left = entries_left.checked_sub(1).ok_or(DAMAGED)?;
            if entry.is_stream() {
                if entry.len() > *bytes_left {
                    return Err(DAMAGED);
                }
                let mut from = self.file.open_stream(entry.path()).map_err(|_| DAMAGED)?;
                let mut block = vec![0; 65536];
                loop {
                    match from.read(&mut block).map_err(|_| DAMAGED)? {
                        0 => break,
                        n => {
                            *bytes_left = bytes_left.checked_sub(n as u64).ok_or(DAMAGED)?;
                            hash.update(&block[..n]);
                        }
                    }
                }
            } else {
                self.contents(entry.path(), hash, depth + 1, entries_left, bytes_left)?;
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
    fn details(
        &self,
        folder: &cfb::Entry,
        hash: &mut Hasher,
        depth: usize,
        entries_left: &mut usize,
    ) -> Read<()> {
        if depth > MAX_DEPTH {
            return Err(DAMAGED);
        }
        let one = |e: &cfb::Entry, hash: &mut Hasher| -> Read<()> {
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
            *entries_left = entries_left.checked_sub(1).ok_or(DAMAGED)?;
            if entry.is_stream() {
                one(&entry, hash)?;
            } else {
                self.details(&entry, hash, depth + 1, entries_left)?;
            }
        }
        Ok(())
    }
    fn details_hash(&self, hash: DigestAlgorithm) -> Read<Vec<u8>> {
        let mut hash = Hasher::new(hash);
        let mut entries_left = MAX_ENTRIES;
        self.details(&self.file.root_entry(), &mut hash, 0, &mut entries_left)?;
        Ok(hash.finish())
    }
    /// Windows' hash of an installer, including its names, sizes and times.
    pub fn hash(&mut self, kind: DigestAlgorithm) -> Read<Vec<u8>> {
        let mut hash = Hasher::new(kind);
        hash.update(self.details_hash(kind)?);
        let mut entries_left = MAX_ENTRIES;
        let mut bytes_left = self.file_len.saturating_add(65_536);
        self.contents(
            Path::new("/"),
            &mut hash,
            0,
            &mut entries_left,
            &mut bytes_left,
        )?;
        Ok(hash.finish())
    }
    pub fn signed(mut self, signature: &[u8], hash: DigestAlgorithm) -> Read<Vec<u8>> {
        let details = self.details_hash(hash)?;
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
fn compound(file: &[u8]) -> Read<CompoundFile<Cursor<Vec<u8>>>> {
    CompoundFile::open(Cursor::new(file.to_vec())).map_err(|_| DAMAGED)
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
    since
        .as_secs()
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(since.subsec_nanos()) / 100)
}
fn stream(file: &mut CompoundFile<Cursor<Vec<u8>>>, path: &Path, left: &mut u64) -> Read<Vec<u8>> {
    let from = file.open_stream(path).map_err(|_| DAMAGED)?;
    let limit = MAX_STREAM.min(*left);
    if from.len() > limit {
        return Err(DAMAGED);
    }
    let mut out = vec![];
    from.take(limit.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|_| DAMAGED)?;
    if out.len() as u64 > limit {
        return Err(DAMAGED);
    }
    *left -= out.len() as u64;
    Ok(out)
}
/// Replaces control and disguise characters without cutting the text short, for security scanning.
fn unscathed(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || brigalow_core::text::disguises(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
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
        let mut values: HashMap<&str, &str> = HashMap::new();
        for row in &properties {
            values.entry(row[0].text()).or_insert(row[1].text());
        }
        let raw_property = |name: &str| values.get(name).copied();
        let property = |name: &str| raw_property(name).map(|v| tidy(v, 200)).unwrap_or_default();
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
        let mut binary_cache: HashMap<String, Option<Arc<str>>> = HashMap::new();
        let mut seen_scripts: HashMap<(bool, [u8; 32]), String> = HashMap::new();
        let mut script_bytes = 0usize;
        for row in &actions {
            let (name, kind) = (tidy(row[0].text(), 100), row[1].number());
            let (raw_from, to) = (row[2].text(), row[3].text());
            let (from, short) = (tidy(raw_from, 200), tidy(to, 2000));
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
                    let text: Option<Arc<str>> = match k {
                        5 | 6 => {
                            if let Some(cached) = binary_cache.get(raw_from) {
                                cached.clone()
                            } else {
                                let loaded = self
                                    .named(&format!("Binary.{raw_from}"))?
                                    .map(|d| Arc::<str>::from(code(&d)));
                                binary_cache.insert(raw_from.to_owned(), loaded.clone());
                                loaded
                            }
                        }
                        37 | 38 => Some(match &row[3] {
                            Cell::Text(t) => Arc::clone(t),
                            _ => Arc::from(""),
                        }),
                        53 | 54 => raw_property(raw_from).map(Arc::<str>::from),
                        _ => None,
                    };
                    let basic = k & 3 == 2;
                    let line = match text {
                        Some(text) => {
                            let digest: [u8; 32] = Sha256::digest(text.as_bytes()).into();
                            if let Some(first) = seen_scripts.get(&(basic, digest)) {
                                format!("Runs the same script shown below ({first}): {name}{who_}")
                            } else {
                                script_bytes =
                                    script_bytes.checked_add(text.len()).ok_or(DAMAGED)?;
                                if script_bytes > MAX_SCRIPT_TOTAL {
                                    return Err(DAMAGED);
                                }
                                seen_scripts.insert((basic, digest), name.clone());
                                scripts.push((name.clone(), basic, text));
                                format!("Runs a script, shown below: {name}{who_}")
                            }
                        }
                        None => format!("Runs a script that isn\u{2019}t shown here: {from} {short}{who_}"),
                    };
                    (line, Some("Runs a script"))
                }
                7 | 23 | 39 => (format!("Runs another installer: {from} {short}{who_}"), Some("Runs another installer")),
                19 => (format!("Stops with the message: {short}"), None),
                35 => (format!("Sets a folder: {from} = {short}"), None),
                51 => (format!("Sets a value: {from} = {short}"), None),
                k => (format!("Does something Brigalow doesn\u{2019}t recognise (type {k}): {from} {short}{who_}"), Some("Runs something Brigalow doesn\u{2019}t recognise")),
            };
            lines.push(format!("{name}: {line}"));
            notes.push(note.map(|n| format!("{n}{who}: {name}")));
        }
        let action_count = lines.len();
        let start = out.part("What it runs", "", &shown(lines));
        let mut scanned_commands: HashSet<(i32, *const u8, usize, *const u8, usize)> =
            HashSet::new();
        for (i, (note, row)) in notes.into_iter().zip(&actions).enumerate() {
            let line = if i < MAX_LINES.min(action_count) {
                start + i
            } else {
                0
            };
            if let Some(note) = note {
                add("installer-runs", Medium, note, line);
            }
            let (raw_from, raw_to) = (row[2].text(), row[3].text());
            let key = (
                row[1].number() & 0x3f,
                raw_from.as_ptr(),
                raw_from.len(),
                raw_to.as_ptr(),
                raw_to.len(),
            );
            if !scanned_commands.insert(key) {
                continue;
            }
            // Only these name a program in Source. Elsewhere it's a label, such as "InstallUtil" for a library.
            let combined = match row[1].number() & 0x3f {
                34 | 50 => format!("{} {}", unscathed(raw_from), unscathed(raw_to)),
                _ => unscathed(raw_to).to_string(),
            };
            for f in programs::command(&combined) {
                add(&f.rule, f.severity, f.detail, line);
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
        let count = lines.len();
        let start = out.part("Services it installs", "", &shown(lines));
        for (i, r) in services.iter().enumerate() {
            let line = if i < MAX_LINES.min(count) {
                start + i
            } else {
                0
            };
            add(
                "installer-service",
                Medium,
                format!(
                    "Installs a Windows service, which runs in the background: {}",
                    tidy(r[0].text(), 100)
                ),
                line,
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
            let (key, name, value) = (
                unscathed(r[1].text()),
                unscathed(r[2].text()),
                unscathed(r[3].text()),
            );
            for f in programs::setting(&key, &name, &value) {
                add(&f.rule, f.severity, f.detail, line);
            }
        }

        let files = self.table("File", &["FileName", "FileSize", "Version"])?;
        let total: usize = files
            .iter()
            .map(|r| r[1].number().max(0) as usize)
            .fold(0usize, usize::saturating_add);
        if !files.is_empty() {
            let word = if files.len() == 1 { "file" } else { "files" };
            out.fact(
                "Installs",
                format!("{} {word}, {}", files.len(), super::pe::size(total)),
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
        let mut scanned_props: HashSet<(*const u8, usize)> = HashSet::new();
        for row in &properties {
            let val = row[1].text();
            if !scanned_props.insert((val.as_ptr(), val.len())) {
                continue;
            }
            for f in programs::command(&unscathed(val))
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
        let texts: Vec<String> = self
            .strings
            .iter()
            .filter(|s| s.contains("://"))
            .map(|s| tidy(s, 4000))
            .collect();
        out.part(
            "Web addresses in the file",
            "",
            &programs::addresses(&texts),
        );
        out.findings = programs::once(found);
        Ok(out)
    }
}
