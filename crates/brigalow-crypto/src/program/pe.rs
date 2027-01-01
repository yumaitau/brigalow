//! Windows' format for programs and libraries. Every number in the file is checked before it's used.
use super::{signer, tidy, Listing, ProgramError, Read};
use crate::{hash::Hasher, DigestAlgorithm};
use brigalow_core::{
    intake::{Finding, Severity},
    programs,
};
use std::collections::BTreeMap;

const DAMAGED: ProgramError = ProgramError::Damaged;
const MAX_SECTIONS: usize = 96;
/// Enough for any real program, and a stop for one built to waste time.
const MAX_ITEMS: usize = 20_000;

struct Section {
    name: String,
    address: usize,
    /// Its size once loaded.
    room: usize,
    start: usize,
    size: usize,
    runs: bool,
}
pub(super) struct Image<'a> {
    file: &'a [u8],
    checksum: usize,
    /// Where the header says where the signature is.
    certificates: usize,
    directories: Vec<(usize, usize)>,
    sections: Vec<Section>,
    pub library: bool,
    machine: u16,
    wide: bool,
    console: bool,
    hardened: bool,
}
fn u16_at(d: &[u8], at: usize) -> Read<u16> {
    let b = d.get(at..).and_then(|d| d.first_chunk()).ok_or(DAMAGED)?;
    Ok(u16::from_le_bytes(*b))
}
fn u32_at(d: &[u8], at: usize) -> Read<usize> {
    let b = d.get(at..).and_then(|d| d.first_chunk()).ok_or(DAMAGED)?;
    Ok(u32::from_le_bytes(*b) as usize)
}
fn text_at(d: &[u8], at: usize, most: usize) -> Option<String> {
    let d = d.get(at..)?;
    let d = &d[..d.len().min(most)];
    let end = d.iter().position(|b| *b == 0)?;
    std::str::from_utf8(&d[..end]).ok().map(str::to_owned)
}

impl<'a> Image<'a> {
    /// Extracts the Authenticode PE SHA-256 digest and embedded PKCS#7 DER from a signed PE image.
    /// Rejects unsigned images, drivers, or trailing unhashed bytes after the certificate table.
    pub fn extract_signed(
        file: &'a [u8],
        expect_library: bool,
        hash: DigestAlgorithm,
    ) -> Read<(Vec<u8>, Vec<u8>)> {
        let pe = u32_at(file, 0x3c)?;
        if pe < 0x40
            || !pe.is_multiple_of(4)
            || file.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0")
        {
            return Err(DAMAGED);
        }
        let (machine, count) = (u16_at(file, pe + 4)?, u16_at(file, pe + 6)? as usize);
        let (size, about) = (u16_at(file, pe + 20)? as usize, u16_at(file, pe + 22)?);
        let start = pe + 24;
        let wide = match u16_at(file, start)? {
            0x10b => false,
            0x20b => true,
            _ => return Err(DAMAGED),
        };
        if about & 2 == 0 || ![0x14c, 0x8664, 0xaa64, 0x1c4].contains(&machine) {
            return Err(DAMAGED);
        }
        let library = about & 0x2000 != 0;
        if library != expect_library {
            return Err(ProgramError::WrongName);
        }
        let first = start + if wide { 112 } else { 96 };
        let known = u32_at(file, first - 4)?;
        if !(5..=16).contains(&known) || size < first - start + known * 8 {
            return Err(DAMAGED);
        }
        let subsystem = u16_at(file, start + 68)?;
        if subsystem == 1 {
            return Err(ProgramError::Driver);
        }
        if ![2, 3].contains(&subsystem) {
            return Err(DAMAGED);
        }
        let cert_dir = first + 4 * 8;
        let (at, length) = (u32_at(file, cert_dir)?, u32_at(file, cert_dir + 4)?);
        if at == 0 || length <= 8 || at < start + size + count.saturating_mul(40) {
            return Err(DAMAGED);
        }
        let end = at.checked_add(length).ok_or(DAMAGED)?;
        if end != file.len() {
            return Err(DAMAGED);
        }
        let win_cert = file.get(at..end).ok_or(DAMAGED)?;
        let declared_len = u32_at(win_cert, 0)?;
        let cert_type = u16_at(win_cert, 6)?;
        if declared_len < 8 || declared_len > length || cert_type != 2 {
            return Err(DAMAGED);
        }
        let cms_der = super::trim(&win_cert[8..declared_len])
            .ok_or(DAMAGED)?
            .to_vec();
        // Windows doesn't hash this area, so the only thing allowed after the signature is its padding.
        let padding = &win_cert[8 + cms_der.len()..];
        if padding.len() >= 8 || padding.iter().any(|b| *b != 0) {
            return Err(DAMAGED);
        }
        let checksum = start + 64;
        let mut hash = Hasher::new(hash);
        hash.update(&file[..checksum]);
        hash.update(&file[checksum + 4..cert_dir]);
        hash.update(&file[cert_dir + 8..at]);
        Ok((hash.finish(), cms_der))
    }

    pub fn open(file: &'a [u8]) -> Read<Self> {
        let pe = u32_at(file, 0x3c)?;
        if pe < 0x40
            || !pe.is_multiple_of(4)
            || file.get(pe..pe.saturating_add(4)) != Some(b"PE\0\0")
        {
            return Err(DAMAGED);
        }
        let (machine, count) = (u16_at(file, pe + 4)?, u16_at(file, pe + 6)? as usize);
        let (size, about) = (u16_at(file, pe + 20)? as usize, u16_at(file, pe + 22)?);
        let start = pe + 24;
        let wide = match u16_at(file, start)? {
            0x10b => false,
            0x20b => true,
            _ => return Err(DAMAGED),
        };
        // 0x0002: it can run. x86, x64 and Arm.
        if about & 2 == 0 || ![0x14c, 0x8664, 0xaa64, 0x1c4].contains(&machine) {
            return Err(DAMAGED);
        }
        let first = start + if wide { 112 } else { 96 };
        let known = u32_at(file, first - 4)?;
        // Without a place for the signature there's nowhere to put one.
        if !(5..=16).contains(&known) || size < first - start + known * 8 {
            return Err(DAMAGED);
        }
        let directories = (0..known)
            .map(|i| {
                Ok((
                    u32_at(file, first + i * 8)?,
                    u32_at(file, first + i * 8 + 4)?,
                ))
            })
            .collect::<Read<Vec<_>>>()?;
        let subsystem = u16_at(file, start + 68)?;
        if subsystem == 1 {
            return Err(ProgramError::Driver);
        }
        if ![2, 3].contains(&subsystem) {
            return Err(DAMAGED);
        }
        let (at, length) = directories[4];
        if (at, length) != (0, 0) {
            let end = at.saturating_add(length);
            let entry = file.get(at.saturating_add(8)..end).unwrap_or_default();
            return Err(ProgramError::AlreadySigned(signer(entry)));
        }
        let table = start.checked_add(size).ok_or(DAMAGED)?;
        let table_end = count
            .checked_mul(40)
            .and_then(|n| table.checked_add(n))
            .ok_or(DAMAGED)?;
        if count == 0 || count > MAX_SECTIONS || file.len() < table_end {
            return Err(DAMAGED);
        }
        let mut sections = vec![];
        for i in 0..count {
            let at = table + i * 40;
            let (start, size) = (u32_at(file, at + 20)?, u32_at(file, at + 16)?);
            if size > 0 && start.checked_add(size).is_none_or(|end| end > file.len()) {
                return Err(DAMAGED);
            }
            let name = &file[at..at + 8];
            let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(8)];
            sections.push(Section {
                name: tidy(&String::from_utf8_lossy(name), 8),
                address: u32_at(file, at + 12)?,
                room: u32_at(file, at + 8)?,
                start,
                size,
                runs: u32_at(file, at + 36)? & 0x2000_0000 != 0,
            });
        }
        // 0x40: loaded somewhere different each time. 0x100: data can't run.
        let hardened = u16_at(file, start + 70)? & 0x140 == 0x140;
        Ok(Self {
            file,
            checksum: start + 64,
            certificates: first + 4 * 8,
            directories,
            sections,
            library: about & 0x2000 != 0,
            machine,
            wide,
            console: subsystem == 3,
            hardened,
        })
    }
    /// Windows' hash of a program: all of it, except the checksum and where the signature goes.
    pub fn hash(&self, hash: DigestAlgorithm) -> Vec<u8> {
        let (file, checksum, certificates) = (self.file, self.checksum, self.certificates);
        let mut hash = Hasher::new(hash);
        hash.update(&file[..checksum]);
        hash.update(&file[checksum + 4..certificates]);
        hash.update(&file[certificates + 8..]);
        hash.update(&[0; 8][..padding(file.len())]);
        hash.finish()
    }
    pub fn signed(&self, signature: &[u8]) -> Read<Vec<u8>> {
        if signature.is_empty() {
            return Err(DAMAGED);
        }
        let mut out = self.file.to_vec();
        out.resize(out.len() + padding(out.len()), 0);
        let length = 8 + signature.len() + padding(signature.len());
        let number = |n: usize| u32::try_from(n).map(u32::to_le_bytes).map_err(|_| DAMAGED);
        let at = out.len();
        out[self.certificates..self.certificates + 4].copy_from_slice(&number(at)?);
        out[self.certificates + 4..self.certificates + 8].copy_from_slice(&number(length)?);
        out.extend(number(length)?);
        // Revision 2.0, holding a PKCS #7 signature.
        out.extend([0, 2, 2, 0]);
        out.extend_from_slice(signature);
        out.resize(at + length, 0);
        let sum = self.sum(&out);
        out[self.checksum..self.checksum + 4].copy_from_slice(&sum.to_le_bytes());
        Ok(out)
    }
    /// The checksum Windows expects in the header.
    fn sum(&self, file: &[u8]) -> u32 {
        let mut sum = 0u32;
        for (i, pair) in file.chunks(2).enumerate() {
            let at = i * 2;
            if (self.checksum..self.checksum + 4).contains(&at) {
                continue;
            }
            sum += u32::from(u16::from_le_bytes([
                pair[0],
                pair.get(1).copied().unwrap_or(0),
            ]));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum = (sum & 0xffff) + (sum >> 16);
        sum.wrapping_add(u32::try_from(file.len()).unwrap_or(u32::MAX))
    }
    /// What's at an address, once the program is loaded.
    fn at(&self, address: usize) -> Option<&'a [u8]> {
        let s = self.sections.iter().find(|s| {
            let span = if s.room == 0 {
                s.size
            } else {
                s.size.min(s.room)
            };
            address >= s.address && address - s.address < span
        })?;
        self.file[s.start..s.start + s.size].get(address - s.address..)
    }
    /// The Windows functions it asks for, by library.
    fn imports(&self) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut seen = 0usize;
        let mut descriptors = 0usize;
        let Some(mut table) = self
            .at(self.directories[1].0)
            .filter(|_| self.directories[1].0 > 0)
        else {
            return out;
        };
        while let (Ok(names), Ok(name), Ok(first)) =
            (u32_at(table, 0), u32_at(table, 12), u32_at(table, 16))
        {
            descriptors += 1;
            if name == 0 || out.len() >= 500 || descriptors > 2048 {
                break;
            }
            let library = self.at(name).and_then(|d| text_at(d, 0, 200));
            let entry = out
                .entry(tidy(&library.unwrap_or_default(), 100).to_lowercase())
                .or_default();
            let mut list = self.at(if names > 0 { names } else { first });
            let step = if self.wide { 8 } else { 4 };
            while let Some(d) = list {
                let (Ok(at), Ok(top)) = (u32_at(d, 0), u32_at(d, step - 4)) else {
                    break;
                };
                let by_number = top & 0x8000_0000 != 0;
                seen += 1;
                if (at == 0 && (!self.wide || top == 0)) || seen > MAX_ITEMS {
                    break;
                }
                if !by_number && (!self.wide || top == 0) {
                    entry.extend(self.at(at).and_then(|d| text_at(d, 2, 200)));
                }
                list = d.get(step..);
            }
            let Some(next) = table.get(20..) else { break };
            table = next;
        }
        out.remove("");
        out
    }
    /// The first resource of one kind.
    fn resource(&self, kind: usize) -> Option<&'a [u8]> {
        let root = self
            .at(self.directories[2].0)
            .filter(|_| self.directories[2].0 > 0)?;
        let entry = |at: usize, wanted: Option<usize>| -> Option<usize> {
            let count = u16_at(root, at.checked_add(12)?).ok()? as usize
                + u16_at(root, at.checked_add(14)?).ok()? as usize;
            (0..count.min(4096)).find_map(|i| {
                let off = at.checked_add(16)?.checked_add(i.checked_mul(8)?)?;
                let id = u32_at(root, off).ok()?;
                let to = u32_at(root, off.checked_add(4)?).ok()?;
                wanted.is_none_or(|w| w == id).then_some(to)
            })
        };
        let deeper = |at: usize| (at & 0x8000_0000 != 0).then_some(at & 0x7fff_ffff);
        let names = deeper(entry(0, Some(kind))?)?;
        let languages = deeper(entry(names, None)?)?;
        let leaf = entry(languages, None).filter(|at| at & 0x8000_0000 == 0)?;
        let (address, size) = (
            u32_at(root, leaf).ok()?,
            u32_at(root, leaf.checked_add(4)?).ok()?,
        );
        self.at(address)?.get(..size)
    }
    /// What it says about itself, such as ("CompanyName", "Example Pty Ltd").
    fn about(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        if let Some(d) = self.resource(16) {
            strings(&d[..d.len().min(256 * 1024)], 0, &mut out);
        }
        out
    }
    pub fn inspect(&self) -> Listing {
        use Severity::{Info, Low, Medium};
        let mut out = Listing::default();
        let (about, imports) = (self.about(), self.imports());
        let bits = match self.machine {
            0x14c => "32-bit",
            0x8664 => "64-bit",
            _ => "Arm",
        };
        let kind = match (self.library, self.console) {
            (true, _) => "library",
            (_, true) => "command-line program",
            _ => "program",
        };
        let net = self.directories.get(14).is_some_and(|d| d.0 > 0);
        out.fact(
            "What it is",
            format!(
                "{bits} {kind}{}",
                if net { ", built with .NET" } else { "" }
            ),
        );
        let says = |name: &str| {
            about
                .get(name)
                .map(|v| tidy(v, 200))
                .filter(|v| !v.is_empty())
        };
        for (label, name) in [
            ("The file says it\u{2019}s from", "CompanyName"),
            ("Product", "ProductName"),
            ("Description", "FileDescription"),
            ("Version", "FileVersion"),
            ("Original name", "OriginalFilename"),
        ] {
            out.fact(label, says(name).unwrap_or_default());
        }
        let mut add = |rule: &str, severity, detail: String| {
            out.findings.push(Finding {
                rule: rule.into(),
                severity,
                detail,
                line: None,
            });
        };
        match says("CompanyName") {
            None => add(
                "program-unnamed",
                Medium,
                "Doesn\u{2019}t say who made it".into(),
            ),
            Some(who) => programs::impersonates(&who)
                .into_iter()
                .for_each(|f| add(&f.rule, f.severity, f.detail)),
        }
        // Packed code is squeezed or scrambled, so it looks random.
        let packed = |s: &&Section| {
            s.name.to_ascii_uppercase().starts_with("UPX")
                || s.runs && s.size > 4096 && entropy(&self.file[s.start..s.start + s.size]) > 7.2
        };
        if self.sections.iter().any(|s| packed(&s)) {
            add(
                "program-packed",
                Medium,
                "Is packed, which hides what\u{2019}s inside from scanners".into(),
            );
        }
        let end = self
            .sections
            .iter()
            .filter(|s| s.size > 0)
            .map(|s| s.start + s.size)
            .max()
            .unwrap_or(0);
        let extra = self.file.len().saturating_sub(end);
        if extra > 1024 {
            add(
                "program-extra-data",
                Medium,
                format!(
                    "Has {} of extra data on the end, as self-extracting installers do",
                    size(extra)
                ),
            );
        }
        let uses = |names: &[&str]| {
            imports.values().flatten().any(|f| {
                let f = f.strip_suffix(['A', 'W']).unwrap_or(f);
                names.contains(&f)
            })
        };
        if uses(&["WriteProcessMemory", "NtWriteVirtualMemory"])
            && uses(&[
                "CreateRemoteThread",
                "CreateRemoteThreadEx",
                "QueueUserAPC",
                "SetThreadContext",
                "NtMapViewOfSection",
                "NtCreateThreadEx",
                "RtlCreateUserThread",
            ])
        {
            add(
                "program-injects",
                Medium,
                "Can put code into other programs".into(),
            );
        }
        if uses(&["SetWindowsHookEx"])
            && uses(&["GetAsyncKeyState", "GetKeyState", "GetKeyboardState"])
        {
            add(
                "program-watches-keys",
                Medium,
                "Can watch what people type".into(),
            );
        }
        if uses(&["CreateService", "ChangeServiceConfig"]) {
            add(
                "program-services",
                Medium,
                "Can add or change Windows services".into(),
            );
        }
        if uses(&[
            "URLDownloadToFile",
            "InternetOpen",
            "InternetOpenUrl",
            "WinHttpOpen",
            "HttpOpenRequest",
        ]) {
            add("network-command", Medium, "Can use the internet".into());
        }
        let manifest = self
            .resource(24)
            .map(|d| String::from_utf8_lossy(&d[..d.len().min(256 * 1024)]).to_lowercase());
        if manifest.is_some_and(|m| m.contains("requireadministrator")) {
            add(
                "program-admin",
                Low,
                "Asks for administrator rights each time it starts".into(),
            );
        }
        if !self.hardened && !self.library {
            add("program-old-build", Info, "Was built without some of Windows\u{2019} usual protections. That\u{2019}s common in older programs".into());
        }
        let mut scanner = programs::Scanner::default();
        for_each_printable(self.file, |run| scanner.feed(run));
        let (addresses, text_findings) = scanner.finish();
        out.findings.extend(text_findings);
        let libraries: Vec<String> = imports.keys().map(|n| tidy(n, 100)).collect();
        out.fact("Libraries it uses", libraries.join(", "));
        out.part("Web addresses in the file", "", &addresses);
        out
    }
}
fn padding(length: usize) -> usize {
    (8 - length % 8) % 8
}
pub(super) fn size(bytes: usize) -> String {
    match bytes {
        ..1_048_576 => format!("{} KB", bytes.div_ceil(1024)),
        _ => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
    }
}
/// 0 for data that's all the same, up to 8 for data that looks random.
fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    data.iter().for_each(|b| counts[*b as usize] += 1);
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| *c as f64 / total)
        .map(|p| -p * p.log2())
        .sum()
}
/// Runs of ordinary characters, in either of the ways Windows programs store text, streamed without
/// materialising every run in memory.
fn for_each_printable(data: &[u8], mut f: impl FnMut(&str)) {
    let ok = |b: u8| (b' '..=b'~').contains(&b);
    for run in data.split(|b| !ok(*b)) {
        if run.len() >= 6 {
            if let Ok(text) = std::str::from_utf8(run) {
                f(text);
            }
        }
    }
    let mut wide = String::new();
    for from in 0..2 {
        let pairs = data.get(from..).unwrap_or_default().as_chunks::<2>().0;
        for run in pairs.split(|p| p[1] != 0 || !ok(p[0])) {
            if run.len() >= 6 {
                wide.clear();
                wide.extend(run.iter().map(|p| p[0] as char));
                f(&wide);
            }
        }
    }
}
/// Version details are boxes inside boxes: a size, a value's size, a name, then a value or more boxes.
fn strings(d: &[u8], depth: usize, out: &mut BTreeMap<String, String>) {
    let mut at = 0;
    while let (Ok(length), Ok(value), Ok(kind)) =
        (u16_at(d, at), u16_at(d, at + 2), u16_at(d, at + 4))
    {
        let Some(all) = d
            .get(at..at + length as usize)
            .filter(|b| b.len() >= 8 && out.len() < 200)
        else {
            return;
        };
        let units = |d: &[u8]| -> Vec<u16> {
            let units = d.as_chunks::<2>().0.iter().map(|p| u16::from_le_bytes(*p));
            units.take_while(|u| *u != 0).collect()
        };
        let name = units(&all[6..]);
        let start = (6 + name.len() * 2 + 2).next_multiple_of(4);
        let name = String::from_utf16_lossy(&name);
        let rest = all.get(start..).unwrap_or_default();
        if depth == 3 && kind == 1 && value > 0 {
            out.insert(name, String::from_utf16_lossy(&units(rest)));
        } else if depth < 3 {
            // At the top there's a fixed block of numbers first.
            let skip = if depth == 0 {
                (value as usize).next_multiple_of(4)
            } else {
                0
            };
            strings(rest.get(skip..).unwrap_or_default(), depth + 1, out);
        }
        at += (length as usize).next_multiple_of(4);
    }
}
