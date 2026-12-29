//! A macro project: reads it, writes a clean copy, and works out what a V3 signature covers.
//! [MS-OVBA] 2.4.2.5 to 2.4.2.7, with the differences listed in ADR 0006.
use super::{
    compress::{compress, decompress},
    OfficeError,
};
use cfb::{CompoundFile, Version};
use encoding_rs::Encoding;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Unpacked source, across every module.
const MAX_SOURCE: usize = 10 * 1_048_576;
const MAX_MODULES: usize = 2000;
const MAX_REFERENCES: usize = 4096;
/// Streams and folders in the project.
const MAX_ENTRIES: usize = 10_000;
/// Tells Office there's no compiled copy, so it has to start from the source.
const NOT_COMPILED: [u8; 7] = [0xcc, 0x61, 0xff, 0xff, 0, 0, 0];
/// Office leaves these out of the signature.
const DEFAULTS: [&[u8]; 7] = [
    b"Attribute VB_Base = \"0{00020820-0000-0000-C000-000000000046}\"",
    b"Attribute VB_GlobalNameSpace = False",
    b"Attribute VB_Creatable = False",
    b"Attribute VB_PredeclaredId = True",
    b"Attribute VB_Exposed = True",
    b"Attribute VB_TemplateDerived = False",
    b"Attribute VB_Customizable = True",
];

type Result<T> = std::result::Result<T, OfficeError>;
const DAMAGED: OfficeError = OfficeError::Damaged;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Code behind a document, workbook, sheet or slide.
    Document,
    Module,
    Class,
    Form,
}
#[derive(Debug)]
pub struct Module {
    pub name: String,
    pub kind: Kind,
    /// Everything in the module, including the `Attribute` lines Office's editor hides.
    pub source: String,
    /// Left out of the list Office's editor shows.
    pub hidden: bool,
    /// Text stored in a form's own data, such as captions, tags and boxes.
    pub form: Vec<String>,
}
#[derive(Debug)]
pub struct Project {
    pub modules: Vec<Module>,
    /// Libraries the code uses, as Office names them.
    pub libraries: Vec<String>,
    /// Other files whose macros this one uses.
    pub projects: Vec<String>,
    /// The project without its compiled copy. This is what gets signed.
    pub clean: Vec<u8>,
    /// What a signature covers, in Office's own fixed form.
    pub covers: Vec<u8>,
}

/// A module as the `dir` stream describes it.
struct Entry {
    name: String,
    stream: String,
    offset: usize,
    /// What the signature covers before and after the module's code.
    before: Vec<u8>,
    raw_name: Vec<u8>,
}
struct Dir {
    page: Page,
    /// Unpacked, with every module's code starting at 0.
    clean: Vec<u8>,
    before: Vec<u8>,
    modules: Vec<Entry>,
    after: Vec<u8>,
    libraries: Vec<String>,
    projects: Vec<String>,
}
struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(DAMAGED)?;
        let out = self.data.get(self.at..end).ok_or(DAMAGED)?;
        self.at = end;
        Ok(out)
    }
    fn peek(&self) -> Option<u16> {
        let end = self.at.checked_add(2)?;
        let next = self.data.get(self.at..end)?;
        Some(u16::from_le_bytes(next.try_into().ok()?))
    }
    fn expect(&mut self, kind: u16) -> Result<&'a [u8]> {
        if self.peek() != Some(kind) {
            return Err(DAMAGED);
        }
        self.take(2)
    }
    /// A size, then that many bytes.
    fn sized(&mut self) -> Result<(&'a [u8], &'a [u8])> {
        let size = self.take(4)?;
        Ok((size, self.take(number(size)? as usize)?))
    }
}
fn number(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| DAMAGED)?))
}
fn wide(bytes: &[u8]) -> Result<String> {
    let (pairs, []) = bytes.as_chunks::<2>() else {
        return Err(DAMAGED);
    };
    String::from_utf16(
        &pairs
            .iter()
            .map(|p| u16::from_le_bytes(*p))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| DAMAGED)
}
/// The language the project was written in. Text in it isn't Unicode.
#[derive(Clone, Copy)]
struct Page {
    encoding: &'static Encoding,
    /// Set to "whatever this computer uses". That's only clear when every character is plain ASCII.
    any: bool,
}
impl Page {
    fn new(number: u16) -> Result<Self> {
        use encoding_rs::*;
        let encoding = match number {
            0 => WINDOWS_1252,
            874 => WINDOWS_874,
            932 => SHIFT_JIS,
            936 => GBK,
            949 => EUC_KR,
            950 => BIG5,
            1250 => WINDOWS_1250,
            1251 => WINDOWS_1251,
            1252 => WINDOWS_1252,
            1253 => WINDOWS_1253,
            1254 => WINDOWS_1254,
            1255 => WINDOWS_1255,
            1256 => WINDOWS_1256,
            1257 => WINDOWS_1257,
            1258 => WINDOWS_1258,
            10000 => MACINTOSH,
            _ => return Err(OfficeError::Language),
        };
        Ok(Self {
            encoding,
            any: number == 0,
        })
    }
    fn decode(self, bytes: &[u8]) -> Result<String> {
        if self.any && !bytes.is_ascii() {
            return Err(OfficeError::Language);
        }
        self.encoding
            .decode_without_bom_handling_and_without_replacement(bytes)
            .map(|text| text.into_owned())
            .ok_or(DAMAGED)
    }
}
impl Dir {
    /// `dir`, unpacked. Every record has to be one we know, in its own place.
    fn read(data: &[u8]) -> Result<Self> {
        let mut r = Reader { data, at: 0 };
        let mut out = vec![];
        let simple = |r: &mut Reader, out: &mut Vec<u8>, kind, keep: bool| {
            let id = r.expect(kind)?;
            let (size, value) = r.sized()?;
            out.extend_from_slice(id);
            out.extend_from_slice(size);
            if keep {
                out.extend_from_slice(value);
            }
            Ok(value.to_vec())
        };
        simple(&mut r, &mut out, 0x01, false)?;
        if r.peek() == Some(0x4a) {
            r.take(2)?;
            r.sized()?;
        }
        simple(&mut r, &mut out, 0x02, true)?;
        simple(&mut r, &mut out, 0x14, true)?;
        let page = simple(&mut r, &mut out, 0x03, false)?;
        let page = page.as_slice().try_into().map_err(|_| DAMAGED)?;
        let page = Page::new(u16::from_le_bytes(page))?;
        simple(&mut r, &mut out, 0x04, true)?;
        for (kind, other) in [(0x05, 0x40), (0x06, 0x3d)] {
            simple(&mut r, &mut out, kind, false)?;
            simple(&mut r, &mut out, other, false)?;
        }
        simple(&mut r, &mut out, 0x07, false)?;
        simple(&mut r, &mut out, 0x08, true)?;
        r.expect(0x09)?;
        r.at -= 2;
        out.extend_from_slice(r.take(12)?);
        if r.peek() == Some(0x0c) {
            simple(&mut r, &mut out, 0x0c, true)?;
            simple(&mut r, &mut out, 0x3c, true)?;
        }
        let (mut libraries, mut projects) = (vec![], vec![]);
        let mut refs = 0usize;
        while r.peek() != Some(0x0f) {
            refs += 1;
            if refs > MAX_REFERENCES {
                return Err(OfficeError::TooBig);
            }
            reference(&mut r, &mut out, page, &mut libraries, &mut projects)?;
        }
        let count = simple(&mut r, &mut out, 0x0f, false)?;
        let count = u16::from_le_bytes(count.as_slice().try_into().map_err(|_| DAMAGED)?);
        simple(&mut r, &mut out, 0x13, false)?;
        if usize::from(count) > MAX_MODULES {
            return Err(OfficeError::TooBig);
        }
        let mut clean = data.to_vec();
        let modules = (0..count)
            .map(|_| module(&mut r, &mut clean, page))
            .collect::<Result<Vec<_>>>()?;
        let mut after = r.expect(0x10)?.to_vec();
        after.extend_from_slice(r.take(4)?);
        // Whatever is left over isn't covered by a signature, so it isn't kept.
        clean.truncate(r.at);
        Ok(Self {
            page,
            clean,
            before: out,
            modules,
            after,
            libraries,
            projects,
        })
    }
}
fn reference(
    r: &mut Reader,
    out: &mut Vec<u8>,
    page: Page,
    libraries: &mut Vec<String>,
    projects: &mut Vec<String>,
) -> Result<()> {
    fn sized(r: &mut Reader, out: &mut Vec<u8>) -> Result<Vec<u8>> {
        let (size, value) = r.sized()?;
        out.extend_from_slice(size);
        out.extend_from_slice(value);
        Ok(value.to_vec())
    }
    fn name(r: &mut Reader, out: &mut Vec<u8>) -> Result<()> {
        for kind in [0x16, 0x3e] {
            if r.peek() == Some(kind) {
                out.extend_from_slice(r.take(2)?);
                sized(r, out)?;
            }
        }
        Ok(())
    }
    name(r, out)?;
    let kind = r.peek().ok_or(DAMAGED)?;
    match kind {
        0x2f | 0x33 => {
            if kind == 0x33 {
                out.extend_from_slice(r.take(2)?);
                let library = sized(r, out)?;
                libraries.push(title(&page.decode(&library)?));
                if r.peek() != Some(0x2f) {
                    return Ok(());
                }
            }
            out.extend_from_slice(r.expect(0x2f)?);
            r.take(4)?;
            let library = sized(r, out)?;
            if kind == 0x2f {
                libraries.push(title(&page.decode(&library)?));
            }
            out.extend_from_slice(r.take(6)?);
            name(r, out)?;
            out.extend_from_slice(r.expect(0x30)?);
            r.take(4)?;
            sized(r, out)?;
            out.extend_from_slice(r.take(26)?);
        }
        0x0d => {
            out.extend_from_slice(r.take(2)?);
            r.take(4)?;
            let (size, library) = r.sized()?;
            let library = page.decode(library)?;
            out.extend_from_slice(size);
            out.extend(library.encode_utf16().flat_map(u16::to_le_bytes));
            out.extend_from_slice(r.take(6)?);
            libraries.push(title(&library));
        }
        0x0e => {
            out.extend_from_slice(r.take(2)?);
            r.take(4)?;
            let absolute = sized(r, out)?;
            sized(r, out)?;
            out.extend_from_slice(r.take(6)?);
            // "*\C" and "*\D" come before the path of a file.
            let path = page.decode(&absolute)?;
            let stripped = if path.starts_with("*\\") {
                path.get(3..).unwrap_or(&path)
            } else {
                &path
            };
            projects.push(stripped.to_owned());
        }
        _ => return Err(DAMAGED),
    }
    Ok(())
}
/// "Microsoft Scripting Runtime" from "*\G{…}#1.0#0#C:\Windows\System32\scrrun.dll#Microsoft Scripting Runtime".
fn title(library: &str) -> String {
    let mut parts = library.rsplit('#');
    let last = parts.next().filter(|t| !t.is_empty());
    last.or_else(|| parts.next()).unwrap_or(library).to_owned()
}
fn module(r: &mut Reader, clean: &mut [u8], page: Page) -> Result<Entry> {
    let mut seen: BTreeMap<u16, (usize, &[u8], &[u8])> = BTreeMap::new();
    let mut last = 0;
    loop {
        let kind = r.peek().ok_or(DAMAGED)?;
        // The order [MS-OVBA] 2.3.4.2.3.2 gives. A record out of place, or there twice, is refused.
        const ORDER: [u16; 14] = [
            0x19, 0x47, 0x1a, 0x32, 0x1c, 0x48, 0x31, 0x1e, 0x2c, 0x21, 0x22, 0x25, 0x28, 0x2b,
        ];
        let place = ORDER.iter().position(|k| *k == kind).ok_or(DAMAGED)? + 1;
        if place <= last {
            return Err(DAMAGED);
        }
        last = place;
        let id = r.take(2)?;
        if kind == 0x2b {
            r.take(4)?;
            break;
        }
        let (size, value) = r.sized()?;
        let start = r.at - size.len() - value.len() - id.len();
        seen.insert(kind, (start, &r.data[start..start + 6], value));
    }
    let value = |kind| seen.get(&kind).map(|(_, _, value)| *value);
    let narrow = value(0x19).ok_or(DAMAGED)?;
    let name = page.decode(narrow)?;
    let stream = wide(value(0x32).ok_or(DAMAGED)?)?;
    // Two different names for one module is a way to show a reader something else.
    if value(0x47)
        .map(wide)
        .transpose()?
        .is_some_and(|n| n != name)
        || page.decode(value(0x1a).ok_or(DAMAGED)?)? != stream
        || !plain(&stream)
        || name.is_empty()
        || name.chars().any(char::is_control)
    {
        return Err(DAMAGED);
    }
    let (at, _, offset) = seen.get(&0x31).ok_or(DAMAGED)?;
    let offset = number(offset)? as usize;
    clean[at + 6..at + 10].fill(0);
    let mut before = vec![];
    for kind in [0x21, 0x25, 0x28] {
        if let Some((_, head, _)) = seen.get(&kind) {
            before.extend_from_slice(head);
        }
    }
    if !seen.contains_key(&0x21) && !seen.contains_key(&0x22) {
        return Err(DAMAGED);
    }
    let mut raw_name = value(0x47).unwrap_or(narrow).to_vec();
    raw_name.push(b'\n');
    Ok(Entry {
        name,
        stream,
        offset,
        before,
        raw_name,
    })
}
/// A name that can only mean one thing in a path.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 64
        && !matches!(name, "." | "..")
        && !name.contains(['/', '\\', ':', '!', '\0'])
}

/// The lines of a module, whichever way each one ends.
fn split(text: &[u8]) -> Vec<&[u8]> {
    let mut lines = vec![];
    let (mut start, mut at) = (0, 0);
    while at < text.len() {
        if matches!(text[at], b'\r' | b'\n') {
            lines.push(&text[start..at]);
            at += usize::from(text[at..].starts_with(b"\r\n"));
            start = at + 1;
        }
        at += 1;
    }
    // Office leaves out whatever follows the last line break. We add one, so nothing is left out.
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}
fn starts(line: &[u8], with: &[u8]) -> bool {
    line.get(..with.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(with))
}
/// What the signature covers of one module.
fn covered(entry: &Entry, lines: &[&[u8]], out: &mut Vec<u8>) {
    out.extend_from_slice(&entry.before);
    let mut any = false;
    for line in lines {
        let skip = starts(line, b"attribute")
            && (starts(line, b"attribute vb_name = ") || DEFAULTS.contains(line));
        if !skip {
            any = true;
            out.extend_from_slice(line);
            out.push(b'\n');
        }
    }
    if any {
        out.extend_from_slice(&entry.raw_name);
    }
}

/// The `PROJECT` stream: a list of settings, and which kind each module is.
struct Settings {
    kinds: BTreeMap<String, Kind>,
    /// Form names, and the text the signature covers around each form's own data.
    pieces: Vec<Piece>,
}
enum Piece {
    Bytes(Vec<u8>),
    Form(String),
}
impl Settings {
    fn read(data: &[u8], page: Page) -> Result<Self> {
        if data
            .iter()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\n' | b'\t'))
        {
            return Err(DAMAGED);
        }
        let (mut kinds, mut pieces, mut bytes) = (BTreeMap::new(), vec![], vec![]);
        let mut section: &[u8] = b"";
        for line in split(data) {
            if line.starts_with(b"[") {
                section = line;
                if line == b"[Host Extender Info]" {
                    bytes.extend_from_slice(b"Host Extender Info");
                }
                continue;
            }
            if section == b"[Host Extender Info]" {
                bytes.extend_from_slice(line);
                continue;
            }
            let Some(equals) = line.iter().position(|b| *b == b'=') else {
                continue;
            };
            if !section.is_empty() {
                continue;
            }
            let (key, value) = (&line[..equals], &line[equals + 1..]);
            let value = trim(value);
            let kind = match key {
                b"Document" => Some(Kind::Document),
                b"Module" => Some(Kind::Module),
                b"Class" => Some(Kind::Class),
                b"BaseClass" => Some(Kind::Form),
                _ => None,
            };
            if let Some(kind) = kind {
                let name = page.decode(value)?;
                // "ThisWorkbook/&H00000000"
                let name = match kind {
                    Kind::Document => name.split('/').next().unwrap_or(&name).to_owned(),
                    _ => name,
                };
                if kind == Kind::Form {
                    pieces.push(Piece::Bytes(std::mem::take(&mut bytes)));
                    pieces.push(Piece::Form(name.clone()));
                }
                if kinds.insert(name.to_lowercase(), kind).is_some() {
                    return Err(DAMAGED);
                }
            }
            if !matches!(key, b"ID" | b"Document" | b"CMG" | b"DPB" | b"GC") {
                bytes.extend_from_slice(key);
                bytes.extend_from_slice(value);
            }
        }
        pieces.push(Piece::Bytes(bytes));
        Ok(Self { kinds, pieces })
    }
}
fn trim(mut value: &[u8]) -> &[u8] {
    while let [b'"', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b'"'] = value {
        value = rest;
    }
    value
}

type Box_<'a> = CompoundFile<Cursor<&'a [u8]>>;
/// Reads one stream. `left` is how much more we're willing to read from this file.
fn stream(file: &mut Box_, path: &Path, left: &mut usize) -> Result<Vec<u8>> {
    let mut out = vec![];
    file.open_stream(path)
        .and_then(|s| s.take(*left as u64 + 1).read_to_end(&mut out))
        .map_err(|_| DAMAGED)?;
    *left = left.checked_sub(out.len()).ok_or(OfficeError::TooBig)?;
    Ok(out)
}
struct Item {
    path: PathBuf,
    /// `None` for a folder.
    data: Option<Vec<u8>>,
    class: uuid::Uuid,
    bits: u32,
}
/// Everything a form stores for itself, in the order it will be written and signed.
fn form(file: &mut Box_, name: &str, left: &mut usize) -> Result<Vec<Item>> {
    let root = Path::new("/").join(name);
    if !plain(name) || !file.is_storage(&root) {
        return Err(DAMAGED);
    }
    let mut items: Vec<Item> = file
        .walk_storage(&root)
        .map_err(|_| DAMAGED)?
        .take(MAX_MODULES)
        .map(|entry| Item {
            path: entry.path().to_owned(),
            data: entry.is_stream().then(Vec::new),
            class: *entry.clsid(),
            bits: entry.state_bits(),
        })
        .collect();
    if items.len() == MAX_MODULES {
        return Err(OfficeError::TooBig);
    }
    for item in &mut items {
        if item.data.is_some() {
            item.data = Some(stream(file, &item.path, left)?);
        }
    }
    Ok(items)
}
/// Text someone could read or use from code, found in a form's data.
fn words(items: &[Item]) -> Vec<String> {
    const LONGEST: usize = 500;
    const LIMIT: usize = 1000;
    let mut out: Vec<String> = vec![];
    let mut seen: HashSet<String> = HashSet::new();
    let mut add = |text: String| -> bool {
        if out.len() >= LIMIT {
            return false;
        }
        if text.trim().len() > 3 && text != "Tahoma" && seen.insert(text.clone()) {
            out.push(text);
        }
        out.len() < LIMIT
    };
    'items: for item in items {
        let Some(data) = &item.data else { continue };
        let name = item.path.file_name().unwrap_or_default().to_string_lossy();
        if name == "\u{3}VBFrame" {
            // This one is already text. The other lines only say where things are.
            for line in String::from_utf8_lossy(data).lines() {
                let text = line.split_once('"').map(|(_, t)| t.trim_end());
                let text = text.map(|t| t.strip_suffix('"').unwrap_or(t));
                if let Some(text) = text.filter(|_| !line.contains("OleObjectBlob")) {
                    if !add(text.chars().take(LONGEST).collect()) {
                        break 'items;
                    }
                }
            }
            continue;
        }
        if name == "\u{1}CompObj" {
            continue;
        }
        let printable = |b: u8| (b' '..=b'~').contains(&b);
        for run in data.split(|b| !printable(*b)) {
            if run.len() <= 3 {
                continue;
            }
            for part in run.chunks(LONGEST) {
                if !add(String::from_utf8_lossy(part).into_owned()) {
                    break 'items;
                }
            }
        }
        for from in 0..2 {
            let pairs = data.get(from..).unwrap_or_default().as_chunks::<2>().0;
            for run in pairs.split(|p| p[1] != 0 || !printable(p[0])) {
                if run.len() <= 3 {
                    continue;
                }
                for part in run.chunks(LONGEST) {
                    if !add(part.iter().map(|p| p[0] as char).collect()) {
                        break 'items;
                    }
                }
            }
        }
    }
    out
}

impl Project {
    pub fn read(data: &[u8]) -> Result<Self> {
        let mut file = CompoundFile::open(Cursor::new(data)).map_err(|_| DAMAGED)?;
        if crate::artifact::crowded(&file, MAX_ENTRIES) {
            return Err(OfficeError::TooBig);
        }
        let mut left = data.len();
        let packed = stream(&mut file, Path::new("/VBA/dir"), &mut left)?;
        let dir = Dir::read(&decompress(&packed, MAX_SOURCE).ok_or(DAMAGED)?)?;
        let settings_text = stream(&mut file, Path::new("/PROJECT"), &mut left)?;
        let settings = Settings::read(&settings_text, dir.page)?;

        let mut covers = dir.before.clone();
        let (mut modules, mut code, mut names) = (vec![], BTreeMap::new(), BTreeSet::new());
        let mut room = MAX_SOURCE;
        for entry in &dir.modules {
            if !names.insert(entry.name.to_lowercase()) {
                return Err(DAMAGED);
            }
            let raw = stream(&mut file, &Path::new("/VBA").join(&entry.stream), &mut left)?;
            let source = raw
                .get(entry.offset..)
                .and_then(|s| decompress(s, room))
                .ok_or(DAMAGED)?;
            room -= source.len();
            if source.contains(&0) {
                return Err(DAMAGED);
            }
            let lines = split(&source);
            covered(entry, &lines, &mut covers);
            // Every line now ends the same way, so Office can't split them differently from us.
            let mut clean = lines.join(&b"\r\n"[..]);
            if !clean.is_empty() {
                clean.extend_from_slice(b"\r\n");
            }
            let key = entry.stream.to_uppercase();
            let reserved =
                matches!(key.as_str(), "DIR" | "_VBA_PROJECT") || key.starts_with("__SRP_");
            if reserved || code.insert(key, compress(&clean).ok_or(DAMAGED)?).is_some() {
                return Err(DAMAGED);
            }
            let kind = settings.kinds.get(&entry.name.to_lowercase());
            modules.push(Module {
                name: entry.name.clone(),
                kind: kind.copied().unwrap_or(Kind::Module),
                source: dir.page.decode(&clean)?,
                hidden: kind.is_none(),
                form: vec![],
            });
        }
        covers.extend_from_slice(&dir.after);

        let mut forms = vec![];
        for piece in &settings.pieces {
            match piece {
                Piece::Bytes(bytes) => covers.extend_from_slice(bytes),
                Piece::Form(name) => {
                    let items = form(&mut file, name, &mut left)?;
                    for part in items.iter().filter_map(|i| i.data.as_ref()) {
                        for block in part.chunks(1023) {
                            covers.extend_from_slice(block);
                            covers.resize(covers.len() + 1023 - block.len(), 0);
                        }
                    }
                    let lower = name.to_lowercase();
                    let owner = modules
                        .iter_mut()
                        .find(|m| m.name.to_lowercase() == lower)
                        .ok_or(DAMAGED)?;
                    owner.form = words(&items);
                    forms.push(items);
                }
            }
        }
        let licences = Path::new("/PROJECTlk");
        let licences = match file.is_stream(licences) {
            true => Some(stream(&mut file, licences, &mut left)?),
            false => None,
        };
        let clean = write(&dir, &settings_text, licences, code, forms).ok_or(DAMAGED)?;
        Ok(Self {
            modules,
            libraries: dir.libraries,
            projects: dir.projects,
            clean,
            covers,
        })
    }
}
/// Writes only what was read and understood. The same input always gives the same bytes.
fn write(
    dir: &Dir,
    settings: &[u8],
    licences: Option<Vec<u8>>,
    code: BTreeMap<String, Vec<u8>>,
    forms: Vec<Vec<Item>>,
) -> Option<Vec<u8>> {
    let mut file = CompoundFile::create_with_version(Version::V3, Cursor::new(vec![])).ok()?;
    fn folder(file: &mut CompoundFile<Cursor<Vec<u8>>>, path: &Path) -> Option<()> {
        file.create_storage(path).ok()?;
        file.set_created_time(path, SystemTime::UNIX_EPOCH).ok()?;
        file.set_modified_time(path, SystemTime::UNIX_EPOCH).ok()
    }
    let put = |file: &mut CompoundFile<Cursor<Vec<u8>>>, path: &Path, data: &[u8]| {
        let mut stream = file.create_new_stream(path).ok()?;
        stream.write_all(data).ok()?;
        stream.flush().ok()
    };
    let vba = Path::new("/VBA");
    folder(&mut file, vba)?;
    put(&mut file, &vba.join("dir"), &compress(&dir.clean)?)?;
    put(&mut file, &vba.join("_VBA_PROJECT"), &NOT_COMPILED)?;
    for entry in &dir.modules {
        put(
            &mut file,
            &vba.join(&entry.stream),
            code.get(&entry.stream.to_uppercase())?,
        )?;
    }
    put(&mut file, Path::new("/PROJECT"), settings)?;
    // Matches each module's name in the project's language with the same name in Unicode.
    let mut names = vec![];
    for entry in &dir.modules {
        names.extend_from_slice(&dir.page.encoding.encode(&entry.name).0);
        names.push(0);
        names.extend(entry.name.encode_utf16().flat_map(u16::to_le_bytes));
        names.extend_from_slice(&[0, 0]);
    }
    names.extend_from_slice(&[0, 0]);
    put(&mut file, Path::new("/PROJECTwm"), &names)?;
    if let Some(data) = licences {
        put(&mut file, Path::new("/PROJECTlk"), &data)?;
    }
    for item in forms.iter().flatten() {
        match &item.data {
            Some(data) => put(&mut file, &item.path, data)?,
            None => {
                folder(&mut file, &item.path)?;
                file.set_storage_clsid(&item.path, item.class).ok()?;
            }
        }
        file.set_state_bits(&item.path, item.bits).ok()?;
    }
    file.flush().ok()?;
    Some(file.into_inner().into_inner())
}
