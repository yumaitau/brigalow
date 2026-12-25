//! The zip file around a Word, Excel or PowerPoint document, and the two kinds of XML that say what's in it.
//! Anything that could mean one thing to us and another to Office is refused.
use super::OfficeError;
use quick_xml::{
    events::{BytesStart, Event},
    name::ResolveResult,
    NsReader, XmlVersion,
};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Seek, Write},
};
use zip::{write::SimpleFileOptions, CompressionMethod, DateTime, ZipArchive, ZipWriter};

const MAX_PARTS: usize = 5000;
/// Everything in the file, unpacked.
const MAX_UNPACKED: u64 = 200 * 1_048_576;
const MAX_XML: u64 = 5 * 1_048_576;
const MAX_LINKS: usize = 50_000;
pub const TYPES: &str = "[Content_Types].xml";
const TYPES_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";
const LINKS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";

type Result<T> = std::result::Result<T, OfficeError>;
const DAMAGED: OfficeError = OfficeError::Damaged;

#[derive(Debug, Clone)]
pub struct Link {
    /// The part it belongs to, or "" for the whole file.
    pub from: String,
    pub id: String,
    pub kind: String,
    pub target: String,
    pub external: bool,
}
impl Link {
    /// The last word of its type: "vbaProject", "image", "attachedTemplate".
    pub fn is(&self, kind: &str) -> bool {
        self.kind
            .rsplit('/')
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case(kind))
    }
    /// The part it points to, written the way `Package::part` expects.
    pub fn part(&self) -> String {
        self.checked_part().unwrap_or_default()
    }
    fn checked_part(&self) -> Result<String> {
        if self.target.is_empty() || self.target.contains(['\\', '\0']) {
            return Err(DAMAGED);
        }
        let base = self.from.rsplit_once('/').map_or("", |(folder, _)| folder);
        let mut path: Vec<&str> = match self.target.strip_prefix('/') {
            Some(_) => vec![],
            None => base.split('/').filter(|p| !p.is_empty()).collect(),
        };
        for step in self.target.split('/') {
            match step {
                "" | "." => {}
                ".." => {
                    if path.pop().is_none() {
                        return Err(DAMAGED);
                    }
                }
                _ => path.push(step),
            }
        }
        if path.is_empty() {
            return Err(DAMAGED);
        }
        Ok(path.join("/"))
    }
}
#[derive(Debug, Default)]
pub struct Types {
    /// By file ending, and by part. All lowercase to compare, with the original kept for writing.
    defaults: BTreeMap<String, String>,
    parts: BTreeMap<String, (String, String)>,
}
impl Types {
    pub fn of(&self, part: &str) -> &str {
        let part = part.to_lowercase();
        if let Some((_, kind)) = self.parts.get(&part) {
            return kind;
        }
        let end = part.rsplit_once('.').map_or("", |(_, end)| end);
        self.defaults.get(end).map_or("", String::as_str)
    }
    pub fn all(&self) -> impl Iterator<Item = &str> {
        let parts = self.parts.values().map(|(_, kind)| kind.as_str());
        self.defaults.values().map(String::as_str).chain(parts)
    }
    pub fn remove(&mut self, part: &str) {
        self.parts.remove(&part.to_lowercase());
    }
    pub fn set(&mut self, part: &str, kind: &str) {
        self.parts
            .insert(part.to_lowercase(), (part.into(), kind.into()));
    }
    fn read(xml: &str) -> Result<Self> {
        let mut out = Self::default();
        elements(xml, TYPES_NS, "Types", |name, values| {
            let kind = values.get("ContentType").ok_or(DAMAGED)?.clone();
            if kind.is_empty() || kind.chars().any(char::is_control) {
                return Err(DAMAGED);
            }
            let twice = match name {
                "Default" => {
                    let end = values.get("Extension").ok_or(DAMAGED)?.to_lowercase();
                    if end.is_empty()
                        || end.contains(['.', '/', '\\'])
                        || end.chars().any(char::is_control)
                    {
                        return Err(DAMAGED);
                    }
                    out.defaults.insert(end, kind).is_some()
                }
                "Override" => {
                    let part = values.get("PartName").ok_or(DAMAGED)?;
                    let part = part.strip_prefix('/').ok_or(DAMAGED)?;
                    if part.is_empty()
                        || part.contains(['\\', '\0'])
                        || part.chars().any(char::is_control)
                        || part.split('/').any(|s| matches!(s, "" | "." | ".."))
                    {
                        return Err(DAMAGED);
                    }
                    let entry = (part.to_owned(), kind);
                    out.parts.insert(part.to_lowercase(), entry).is_some()
                }
                _ => true,
            };
            (!twice).then_some(()).ok_or(DAMAGED)
        })?;
        Ok(out)
    }
    pub fn write(&self) -> String {
        let mut out = head("Types", TYPES_NS);
        for (end, kind) in &self.defaults {
            let (end, kind) = (escape(end), escape(kind));
            out += &format!("<Default Extension=\"{end}\" ContentType=\"{kind}\"/>");
        }
        for (part, kind) in self.parts.values() {
            let (part, kind) = (escape(part), escape(kind));
            out += &format!("<Override PartName=\"/{part}\" ContentType=\"{kind}\"/>");
        }
        out + "</Types>"
    }
}
fn escape(text: &str) -> String {
    quick_xml::escape::escape(text).into_owned()
}
fn head(name: &str, namespace: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<{name} xmlns=\"{namespace}\">")
}
pub fn write_links(links: &[Link]) -> String {
    let mut out = head("Relationships", LINKS_NS);
    for link in links {
        let (id, kind, target) = (escape(&link.id), escape(&link.kind), escape(&link.target));
        let mode = if link.external {
            " TargetMode=\"External\""
        } else {
            ""
        };
        out += &format!("<Relationship Id=\"{id}\" Type=\"{kind}\" Target=\"{target}\"{mode}/>");
    }
    out + "</Relationships>"
}
/// Reads a flat list of elements inside `root`, and accepts nothing else.
fn elements(
    xml: &str,
    namespace: &str,
    root: &str,
    mut each: impl FnMut(&str, BTreeMap<String, String>) -> Result<()>,
) -> Result<()> {
    let mut reader = NsReader::from_str(xml.trim_start_matches('\u{feff}'));
    reader.config_mut().expand_empty_elements = true;
    let mut depth = 0;
    let mut roots = 0;
    loop {
        let (space, event) = reader.read_resolved_event().map_err(|_| DAMAGED)?;
        match event {
            Event::Start(e) => {
                let ours = matches!(space, ResolveResult::Bound(n) if n.as_ref() == namespace);
                let local = e.local_name();
                let name: &str = local.as_ref();
                if !ours || (depth == 0) != (name == root) || depth > 1 {
                    return Err(DAMAGED);
                }
                if depth == 0 {
                    roots += 1;
                } else {
                    each(name, attributes(&e)?)?;
                }
                depth += 1;
            }
            Event::End(_) => depth -= 1,
            Event::Eof if depth == 0 && roots == 1 => return Ok(()),
            Event::Decl(d) => {
                let utf8 = match d.encoding() {
                    None => true,
                    Some(Ok(name)) => name.eq_ignore_ascii_case("utf-8"),
                    Some(Err(_)) => false,
                };
                if !utf8 {
                    return Err(DAMAGED);
                }
            }
            Event::Comment(_) => {}
            Event::Text(t) if t.trim().is_empty() => {}
            // Including document types, which can change what everything after them means.
            _ => return Err(DAMAGED),
        }
    }
}
fn attributes(e: &BytesStart) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for a in e.attributes() {
        let a = a.map_err(|_| DAMAGED)?;
        let value = a
            .normalized_value(XmlVersion::Implicit1_0)
            .map_err(|_| DAMAGED)?;
        let name: &str = a.key.as_ref();
        if out.insert(name.to_owned(), value.into_owned()).is_some() {
            return Err(DAMAGED);
        }
    }
    Ok(out)
}

pub struct Package<'a> {
    zip: ZipArchive<Cursor<&'a [u8]>>,
    /// Every part, by its lowercase name.
    parts: BTreeMap<String, usize>,
    pub types: Types,
    pub links: Vec<Link>,
}
impl<'a> Package<'a> {
    pub fn open(file: &'a [u8]) -> Result<Self> {
        let mut zip = ZipArchive::new(Cursor::new(file)).map_err(|_| DAMAGED)?;
        if zip.len() > MAX_PARTS {
            return Err(OfficeError::TooBig);
        }
        if zip.has_duplicate_names() {
            return Err(DAMAGED);
        }
        let mut parts = BTreeMap::new();
        let mut left = MAX_UNPACKED;
        for i in 0..zip.len() {
            let mut entry = zip.by_index(i).map_err(|_| DAMAGED)?;
            let name = entry.name().map_err(|_| DAMAGED)?.into_owned();
            if entry.is_dir() {
                continue;
            }
            let odd = |step: &str| matches!(step, "" | "." | "..");
            if entry.encrypted()
                || entry.is_symlink()
                || name.contains(['\\', '\0', ':'])
                || name.split('/').any(odd)
                || parts.insert(name.to_lowercase(), i).is_some()
            {
                return Err(DAMAGED);
            }
            // Read it all now, so that nothing can fail after someone has approved it.
            left -= copy(&mut entry, &mut std::io::sink(), left)?;
        }
        let mut out = Self {
            zip,
            parts,
            types: Types::default(),
            links: vec![],
        };
        out.types = Types::read(&out.xml(TYPES)?)?;
        let lists: Vec<String> = out
            .parts
            .keys()
            .filter(|n| n.ends_with(".rels"))
            .cloned()
            .collect();
        for list in lists {
            let (folder, name) = list.rsplit_once('/').ok_or(DAMAGED)?;
            let folder = match folder {
                "_rels" => "",
                _ => folder.strip_suffix("/_rels").ok_or(DAMAGED)?,
            };
            let name = name.strip_suffix(".rels").ok_or(DAMAGED)?;
            let from = match folder {
                "" => name.to_owned(),
                _ => format!("{folder}/{name}"),
            };
            let xml = out.xml(&list)?;
            let links = &mut out.links;
            let mut ids = std::collections::BTreeSet::new();
            elements(&xml, LINKS_NS, "Relationships", |name, values| {
                let get = |key: &str| values.get(key).cloned().ok_or(DAMAGED);
                if name != "Relationship" {
                    return Err(DAMAGED);
                }
                if links.len() == MAX_LINKS {
                    return Err(OfficeError::TooBig);
                }
                let id = get("Id")?;
                let kind = get("Type")?;
                let target = get("Target")?;
                if id.is_empty()
                    || kind.is_empty()
                    // Office can leave a link to somewhere else blank.
                    || (target.is_empty() && values.get("TargetMode").map(String::as_str) != Some("External"))
                    || id.chars().any(char::is_control)
                    || kind.chars().any(char::is_control)
                    || target.contains('\0')
                    || !ids.insert(id.clone())
                {
                    return Err(DAMAGED);
                }
                let external = match values.get("TargetMode").map(String::as_str) {
                    None | Some("Internal") => false,
                    Some("External") => true,
                    _ => return Err(DAMAGED),
                };
                let link = Link {
                    from: from.clone(),
                    id,
                    kind,
                    target,
                    external,
                };
                if !link.external {
                    link.checked_part()?;
                }
                links.push(link);
                Ok(())
            })?;
        }
        Ok(out)
    }
    pub fn has(&self, part: &str) -> bool {
        self.parts.contains_key(&part.to_lowercase())
    }
    /// The names of the parts, in lowercase.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.parts.keys().map(String::as_str)
    }
    pub fn read(&mut self, part: &str, limit: u64) -> Result<Vec<u8>> {
        let at = *self.parts.get(&part.to_lowercase()).ok_or(DAMAGED)?;
        let mut entry = self.zip.by_index(at).map_err(|_| DAMAGED)?;
        let mut out = vec![];
        copy(&mut entry, &mut out, limit)?;
        Ok(out)
    }
    fn xml(&mut self, part: &str) -> Result<String> {
        String::from_utf8(self.read(part, MAX_XML)?).map_err(|_| DAMAGED)
    }
    /// The same file with some parts replaced, taken out (`None`) or added. Nothing in it depends on when
    /// it's written, so the same change to the same file always gives the same bytes.
    pub fn write(&mut self, changes: Vec<(String, Option<Vec<u8>>)>) -> Result<Vec<u8>> {
        let mut changes: BTreeMap<String, (String, Option<Vec<u8>>)> = changes
            .into_iter()
            .map(|(name, data)| (name.to_lowercase(), (name, data)))
            .collect();
        let mut out = ZipWriter::new(Cursor::new(vec![]));
        for i in 0..self.zip.len() {
            let mut entry = self.zip.by_index(i).map_err(|_| DAMAGED)?;
            let name = entry.name().map_err(|_| DAMAGED)?.into_owned();
            if entry.is_dir() {
                continue;
            }
            match changes.remove(&name.to_lowercase()) {
                Some((_, None)) => {}
                Some((_, Some(data))) => add(&mut out, &name, &mut data.as_slice())?,
                None => add(&mut out, &name, &mut entry)?,
            }
        }
        for (name, data) in changes.into_values() {
            if let Some(data) = data {
                add(&mut out, &name, &mut data.as_slice())?;
            }
        }
        Ok(out.finish().map_err(|_| DAMAGED)?.into_inner())
    }
}
fn add<W: Write + Seek>(out: &mut ZipWriter<W>, name: &str, data: &mut impl Read) -> Result<()> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::default());
    out.start_file(name, options).map_err(|_| DAMAGED)?;
    copy(data, out, MAX_UNPACKED).map(|_| ())
}
fn copy(from: &mut impl Read, to: &mut impl Write, limit: u64) -> Result<u64> {
    let n = std::io::copy(&mut from.take(limit + 1), to).map_err(|_| DAMAGED)?;
    if n > limit {
        return Err(OfficeError::TooBig);
    }
    Ok(n)
}
