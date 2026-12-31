//! Which signed files of a folder load ones that aren't signed. On a computer that only runs signed scripts, a script like that
//! stops part way, when it gets to the other file. It goes by what the checks found. A name that a script works out as it runs
//! can't be read, so then it says that it can't tell.
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// One file of a folder.
pub(crate) struct File<'a> {
    pub path: &'a str,
    /// Whether people can roll it out. Somebody else's signature counts too.
    pub signed: bool,
    /// Why they can't, such as `isn't signed (rejected)`.
    pub status: &'a str,
    /// What the checks said about it.
    pub found: Vec<&'a str>,
    /// How much the rules behind that could say. 0 if nobody knows which rules they were.
    pub level: u32,
}
/// How much this needs the checks to say. The same number is in `supervisor.py`.
pub(crate) const STARTS: u32 = 2;
/// Why a signed file shouldn't be rolled out yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Need {
    /// The file that can't be rolled out, and why.
    pub path: String,
    pub status: String,
    /// The signed file in between, if it isn't loaded directly.
    pub through: Option<String>,
}
impl Need {
    pub(crate) fn sentence(&self) -> String {
        let through = self.through.as_ref();
        let through = through.map_or(String::new(), |t| format!(" through {t}"));
        format!("Loads {}{through}, which {}", self.path, self.status)
    }
}
/// How the checks begin when a script loads something, in `analyse.ps1`.
const LOADS: [&str; 6] = [
    "Runs another file, ",
    "Loads another module: ",
    "Loads other code: ",
    "Importing this module also loads ",
    "Requires another module: ",
    "Starts another copy of PowerShell: ",
];
/// How a finding ended before 1.95 when a script ran another one: `Runs Mail.ps1, which isn't on the list of commands`.
const BEFORE: &str = ", which isn't on the list";
/// How they begin when it can't be read what a script starts.
const HIDDEN: [&str; 3] = [
    "Starts another copy of PowerShell, with something that's worked out",
    "Starts something whose name is worked out at run time",
    "Runs a command whose name is worked out at run time",
];
const CHILD: &str = "Starts another copy of PowerShell";
fn unread(said: &str) -> bool {
    HIDDEN.iter().any(|h| said.starts_with(h))
}
/// What can start another file. Every version says when a script uses one. Before 1.102, that was all it said, and for a module
/// before 1.95.
const STARTERS: [&str; 5] = [
    "Start-Process",
    "Start-Job",
    "Start-ThreadJob",
    "Invoke-Command",
    "Import-Module",
];
fn vague(said: &str) -> bool {
    let bare = said
        .strip_prefix(CHILD)
        .is_some_and(|r| r.is_empty() || r.starts_with(" ("));
    let runs = said
        .strip_prefix("Runs ")
        .and_then(|s| s.split_once(BEFORE));
    // As its author typed it, and PowerShell doesn't mind capitals.
    let starter = |name: &str| STARTERS.iter().any(|s| s.eq_ignore_ascii_case(name));
    bare || runs.is_some_and(|(name, _)| starter(name))
}
/// Whether an older check noticed that this starts something, and may not have kept what. A few things have only been said since
/// 1.102, so they show which rules it was even where nobody kept that.
pub(crate) fn older(level: u32, found: &[&str]) -> bool {
    let newer = |f: &&str| f.starts_with(CHILD) && !vague(f) || f.starts_with(HIDDEN[1]);
    level < STARTS && found.iter().any(|f| vague(f)) && !found.iter().any(newer)
}
/// What of that is followed by a module, which can be named without its extension.
const MODULES: [&str; 3] = [LOADS[1], LOADS[3], LOADS[4]];
/// What Windows checks for a signature when only signed scripts may run. It doesn't for a program or a `.cmd` file.
const CHECKED: [&str; 4] = [".ps1", ".psm1", ".psd1", ".ps1xml"];
/// More files with one name than this, and nothing that says which, and only the one beside the script is looked at. It keeps a
/// folder that was made to be slow from being slow.
const TWINS: usize = 20;
/// Whether this one could load anything, so that nothing has to be read for a file that doesn't.
pub(crate) fn loads_any<'a>(name: &str, mut found: impl Iterator<Item = &'a str>) -> bool {
    name.to_lowercase().ends_with(".psd1") || found.any(matters)
}
/// Whether a finding says anything about what a script starts.
pub(crate) fn matters(f: &str) -> bool {
    f.contains(BEFORE) || unread(f) || vague(f) || LOADS.iter().any(|l| f.starts_with(l))
}
/// What the checks said that a script loads, in small letters, with the characters that PowerShell reads as the same thing made
/// the same. True if it was too long to keep whole, or a wildcard, so that it could be any file.
fn loaded(said: &str) -> Option<(String, bool)> {
    let now = LOADS.iter().find_map(|l| said.strip_prefix(l));
    // Before 1.95, it only had the name.
    let before = said
        .strip_prefix("Runs ")
        .and_then(|s| s.split_once(BEFORE))
        .map(|(name, _)| name)
        .filter(|name| CHECKED.iter().any(|e| plain(name).ends_with(e)));
    let said = now.or(before)?;
    let said = said.split(". It isn't part of").next().unwrap_or(said);
    let any = said.contains("...") || said.contains(['*', '?']);
    let same = |c: char| match c {
        '\u{2018}'..='\u{201b}' => '\'',
        '\u{201c}'..='\u{201f}' => '"',
        c => c,
    };
    let said = said
        .chars()
        .filter(|c| *c != '`')
        .map(same)
        .collect::<String>();
    Some((plain(&said), any))
}
/// Whether a text has this name by itself, and not only as part of another one.
fn has_name(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let mut after = text[at + name.len()..].chars();
        let next = after.next();
        let dotted = next == Some('.') && after.next().is_some_and(word);
        !before.is_some_and(|c| word(c) || c == '.') && !next.is_some_and(word) && !dotted
    })
}
/// Whether the checks said that a script loads a file with this name. PowerShell finds a file without its ending, and a manifest
/// brings the module beside it. It would rather say yes once too often, because then a person looks.
pub(crate) fn loads_this(found: &[&str], name: &str) -> bool {
    let name = name.to_lowercase();
    let stem = name.rsplit_once('.').map_or(name.as_str(), |(s, _)| s);
    let loads = found.iter().filter_map(|said| loaded(said));
    loads
        .into_iter()
        .any(|(said, any)| any || has_name(&said, &name) || has_name(&said, stem))
}
/// How many names with one ending to take from a text, and how many places to look at. Somebody could fill a script with names, to
/// hide one of them or to keep the server busy.
const MOST_NAMES: usize = 1000;
const MOST_PLACES: usize = 20_000;
/// Names that a text could mean by the files it uses, in small letters and without a folder: everything with an ending that
/// PowerShell loads. A few aren't really there, and then nothing has that name. False if there were too many to take them all.
pub(crate) fn names_in(text: &str) -> (BTreeSet<String>, bool) {
    let text = text.replace('`', "").to_lowercase();
    let part = |c: char| c.is_alphanumeric() || " ._-()".contains(c);
    let (mut out, mut all) = (BTreeSet::new(), true);
    for end in CHECKED {
        let mut mine = BTreeSet::new();
        for (n, (at, _)) in text.match_indices(end).enumerate() {
            if n >= MOST_PLACES || mine.len() >= MOST_NAMES {
                all = false;
                break;
            }
            let next = text[at + end.len()..].chars().next();
            if next.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-') {
                continue;
            }
            let before = text[..at].chars().rev().take_while(|c| part(*c));
            let before: Vec<char> = before.take(200).collect();
            let before: String = before.into_iter().rev().collect();
            // Where the name starts isn't certain if there's a space or a bracket in front of it.
            let starts = before.rmatch_indices([' ', '(']).map(|(i, _)| i + 1);
            for from in std::iter::once(0).chain(starts.take(8)) {
                let name = before[from..].trim_start();
                if !name.is_empty() {
                    mine.insert(format!("{name}{end}"));
                }
            }
        }
        out.extend(mine);
    }
    (out, all)
}
/// The same for what the checks said, where a name may have no ending.
pub(crate) fn names(found: &[&str]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (said, _) in found.iter().filter_map(|said| loaded(said)) {
        out.extend(names_in(&said).0);
        for part in said.split(|c: char| "\\\"'(){}[],;=".contains(c)) {
            for word in part.split(' ').chain([part.trim()]) {
                if !word.is_empty() && !word.starts_with('-') {
                    out.extend([".ps1", ".psm1", ".psd1"].map(|e| format!("{word}{e}")));
                }
            }
        }
    }
    out
}
fn plain(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}
fn leaf(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or(path)
}
fn folder(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(f, _)| f)
}
fn join(folder: &str, name: &str) -> String {
    match folder {
        "" => name.into(),
        _ => format!("{folder}\\{name}"),
    }
}
/// The files of a folder, by name.
#[derive(Default)]
struct Names<'a> {
    paths: &'a [String],
    exact: HashMap<&'a str, usize>,
    files: HashMap<&'a str, Vec<usize>>,
    /// Modules, without their extension.
    modules: HashMap<&'a str, Vec<usize>>,
    /// Both, with the folder just above them.
    placed: HashMap<(&'a str, &'a str), Vec<usize>>,
    /// How long the longest name is.
    longest: usize,
}
impl<'a> Names<'a> {
    fn new(paths: &'a [String]) -> Self {
        let mut names = Self {
            paths,
            ..Self::default()
        };
        for (i, path) in paths.iter().enumerate() {
            let (name, above) = (leaf(path), folder(path));
            names.longest = names.longest.max(name.len());
            names.exact.insert(path, i);
            names.files.entry(name).or_default().push(i);
            let mut place = |above, name| names.placed.entry((above, name)).or_default().push(i);
            place(leaf(above), name);
            let module = [".psm1", ".psd1"].iter().find_map(|e| name.strip_suffix(e));
            if let Some(module) = module {
                place(leaf(above), module);
                // `Modules\Net` can stand for `Modules\Net\Net.psm1`.
                if leaf(above) == module {
                    place(leaf(folder(above)), module);
                }
                names.modules.entry(module).or_default().push(i);
            }
        }
        names
    }
    /// What's in exactly this place.
    fn at(&self, folder: &str, name: &str, module: bool) -> Vec<usize> {
        let whole = join(folder, name);
        let mut all = vec![whole.clone()];
        if module {
            for end in [".psd1", ".psm1"] {
                all.push(format!("{whole}{end}"));
                all.push(format!("{whole}\\{name}{end}"));
            }
        }
        let found = all.iter().filter_map(|p| self.exact.get(p.as_str()));
        found.copied().collect()
    }
    /// The files that a script's own words name, with how sure that is: `usize::MAX` for exactly that place, or how many folders
    /// above the file agree.
    fn named(&self, said: &str, module: bool, from: usize) -> BTreeMap<usize, usize> {
        let mut found = BTreeMap::new();
        let word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
        let home = folder(&self.paths[from]);
        let mut last = None;
        for (start, first) in said.char_indices() {
            let before = last.replace(first);
            if before.is_some_and(|c| word(c) || c == '.') || !word(first) {
                continue;
            }
            let mut dot = false;
            for (at, c) in said[start..].char_indices() {
                dot |= c == '.';
                // Nothing else can be in a file's name.
                if at >= self.longest || matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
                {
                    break;
                }
                let end = start + at + c.len_utf8();
                let next = said[end..].chars().next();
                if next.is_some_and(|c| word(c) || c == '\\') {
                    continue;
                }
                let name = &said[start..end];
                let mut same = dot.then(|| self.files.get(name)).flatten();
                // `Net.Tools` isn't the module `Net`.
                let more = said[end..].strip_prefix('.');
                let short = module && !more.is_some_and(|m| m.starts_with(word));
                if same.is_none() && short {
                    same = self.modules.get(name);
                }
                let Some(same) = same else {
                    continue;
                };
                let (place, folders) = place(&said[..start], home);
                if let Place::Only(at) | Place::Near(at) = &place {
                    let here = at.iter().flat_map(|at| self.at(at, name, short));
                    let before = found.len();
                    found.extend(here.map(|n| (n, usize::MAX)));
                    if found.len() > before || matches!(place, Place::Only(_)) {
                        continue;
                    }
                }
                let same = match folders.first() {
                    Some(above) => self.placed.get(&(*above, name)),
                    None => Some(same),
                };
                let same = same.map_or(&[][..], |s| &s[..]);
                if same.len() > TWINS {
                    let beside = self.at(home, name, short);
                    found.extend(beside.into_iter().map(|n| (n, 0)));
                    continue;
                }
                for n in same.iter().copied() {
                    let agrees = |above: &str| {
                        let mut own = above.rsplit('\\').filter(|p| !p.is_empty());
                        folders.iter().all(|f| own.next() == Some(*f))
                    };
                    let above = folder(&self.paths[n]);
                    if agrees(above) || (short && leaf(above) == name && agrees(folder(above))) {
                        let best = found.entry(n).or_insert(0);
                        *best = folders.len().max(*best);
                    }
                }
            }
        }
        found
    }
    fn beside(&self, a: usize, b: usize) -> bool {
        folder(&self.paths[a]) == folder(&self.paths[b])
    }
}
/// Where a script says that a file is.
enum Place {
    /// From the script's own folder, so nowhere else. `None` is outside the folder that was sent.
    Only(Option<String>),
    /// From wherever it's started, which is usually the script's own folder.
    Near(Option<String>),
    Anywhere,
}
/// Where the name after these words is, and the folders just in front of it, the nearest first. A variable, `.` or `..` can
/// stand for anything there.
fn place<'a>(before: &'a str, home: &str) -> (Place, Vec<&'a str>) {
    // Back to the quote it starts with. Without quotes, a path has no spaces.
    let open = |q: char| before.matches(q).count() % 2 == 1;
    let start = match open('"') || open('\'') {
        true => before.rfind(['"', '\'']),
        false => before.rfind([' ', '(', ',']),
    };
    let path = &before[start.map_or(0, |s| s + 1)..];
    let Some(path) = path.strip_suffix('\\') else {
        return (Place::Anywhere, vec![]);
    };
    let unknown = |p: &str| p.contains(['$', ':', '%']);
    let folders = path
        .rsplit('\\')
        .take_while(|p| !p.is_empty() && !unknown(p) && *p != "." && *p != "..")
        .collect();
    // It can come after other words, in text that's handed to another program.
    let own = |p: &str| p.ends_with("$psscriptroot") || p.ends_with("${psscriptroot}");
    let mut parts = path.split('\\').peekable();
    let only = parts.next_if(|p| own(p)).is_some();
    if !only && !parts.peek().is_some_and(|p| *p == "." || *p == "..") {
        return (Place::Anywhere, folders);
    }
    let mut at: Vec<&str> = home.split('\\').filter(|p| !p.is_empty()).collect();
    let mut inside = true;
    for part in parts {
        match part {
            "" | "." => {}
            ".." => inside &= at.pop().is_some(),
            p if unknown(p) => return (Place::Anywhere, folders),
            p => at.push(p),
        }
    }
    let at = inside.then(|| at.join("\\"));
    match only {
        true => (Place::Only(at), folders),
        false => (Place::Near(at), folders),
    }
}
/// Whether what a script loads, in its own words, has a name that's only worked out as it runs.
fn worked_out(how: &str, said: &str) -> bool {
    // The first is the script itself, which is signed.
    let known = [
        "$pscommandpath",
        "$myinvocation.mycommand.path",
        "$myinvocation.mycommand.definition",
        "$psscriptroot",
        "${psscriptroot}",
        "$true",
        "$false",
        "$null",
    ];
    let said = known.iter().fold(plain(said), |s, k| s.replace(k, ""));
    let words = said.split([' ', '"', '\'', '`', '(', ')', ',', ';', '=']);
    let mut words: Vec<_> = words.filter(|w| !w.is_empty()).collect();
    // Of a module's command, only the module matters.
    if how == LOADS[1] && !words.contains(&"join-path") {
        let named = words.iter().position(|w| *w == "-name").map(|n| n + 1);
        let first = words.iter().skip(1).position(|w| !w.starts_with('-'));
        let which = named.or(first.map(|n| n + 1));
        words = which
            .and_then(|n| words.get(n))
            .into_iter()
            .copied()
            .collect();
    }
    // One that's written out is what it loads, and any others are what it's given.
    let named = |w: &&str| {
        let name = leaf(w);
        name.contains('.') && !name.contains('$') && !name.starts_with('.')
    };
    !words.iter().any(named) && words.iter().any(|w| leaf(w).contains('$'))
}
/// The files that one loads, and whether there's something it loads that can't be read.
fn loads(i: usize, files: &[File], names: &Names) -> (BTreeSet<usize>, bool) {
    let (mut all, mut hidden) = (BTreeSet::new(), false);
    // The checks say nothing about the usual case, a script module beside its manifest.
    let path = &names.paths[i];
    let module = path.strip_suffix(".psd1").map(|p| format!("{p}.psm1"));
    all.extend(module.and_then(|m| names.exact.get(m.as_str())));
    for said in files[i].found.iter().collect::<BTreeSet<_>>() {
        let before = said
            .strip_prefix("Runs ")
            .and_then(|s| s.split_once(BEFORE));
        let before = before.filter(|(name, _)| CHECKED.iter().any(|e| plain(name).ends_with(e)));
        let now = LOADS.iter().find_map(|l| Some((*l, said.strip_prefix(l)?)));
        let Some((how, said)) = now.or(before.map(|(name, _)| (LOADS[0], name))) else {
            hidden |= unread(said);
            continue;
        };
        // The rest is Brigalow's own words.
        let said = said.split(". It isn't part of").next().unwrap_or(said);
        hidden |= worked_out(how, said);
        // The checks keep 300 characters of each finding, so the name may have been cut off.
        let cut = said.ends_with("...") || said.contains("... (");
        let said = plain(said);
        let mut found = names.named(&said, MODULES.contains(&how), i);
        found.remove(&i);
        hidden |= cut && found.is_empty();
        let most = found.values().max().copied();
        found.retain(|_, folders| Some(*folders) == most);
        // Several files can have the same name. The one beside the script is the likely one. Otherwise, only warn if none of
        // them is signed, because a warning that's wrong teaches people to ignore the next one.
        let beside: Vec<usize> = found
            .keys()
            .copied()
            .filter(|n| names.beside(*n, i))
            .collect();
        if most == Some(usize::MAX) {
            all.extend(found.into_keys());
        } else if !beside.is_empty() {
            all.extend(beside);
        } else if found.len() == 1 || !found.keys().any(|n| files[*n].signed) {
            all.extend(found.into_keys());
        }
    }
    (all, hidden)
}
/// What to say about each signed file in a folder where some aren't.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Needs {
    /// It needs one that can't be rolled out.
    pub unmet: BTreeMap<String, Need>,
    /// It starts something, and nobody can tell from the script what that is.
    pub hidden: BTreeSet<String>,
    /// It starts something, and an older check may not have kept what.
    pub older: BTreeSet<String>,
}
impl Needs {
    /// For the report, and for the file's own page.
    pub(crate) fn sentence(&self, path: &str) -> Option<String> {
        let hidden = || self.hidden.contains(path).then(|| CANT_TELL.to_string());
        let older = || self.older.contains(path).then(|| OLDER.to_string());
        let unmet = self.unmet.get(path).map(Need::sentence);
        unmet.or_else(older).or_else(hidden)
    }
}
pub(crate) const CANT_TELL: &str =
    "Starts something whose name isn\u{2019}t written in it, so Brigalow can\u{2019}t tell whether it needs one that isn\u{2019}t signed";
pub(crate) const OLDER: &str =
    "An older version of Brigalow checked this, so it may not know what the script starts with Start-Process, as a job or in another copy of PowerShell";
/// For each signed file that needs one that isn't, which one.
#[cfg(test)]
fn unmet(files: &[File]) -> BTreeMap<String, Need> {
    needs(files).unmet
}
pub(crate) fn needs(files: &[File]) -> Needs {
    let paths: Vec<String> = files.iter().map(|f| plain(f.path)).collect();
    let missing = |i: &usize| !files[*i].signed && CHECKED.iter().any(|e| paths[*i].ends_with(e));
    // When everything can be rolled out, it doesn't matter what loads what.
    if !(0..files.len()).any(|i| missing(&i)) {
        return Needs::default();
    }
    let (mut hidden, mut older_ones) = (BTreeSet::new(), BTreeSet::new());
    let names = Names::new(&paths);
    let mut loaded_by: Vec<Vec<usize>> = vec![vec![]; files.len()];
    for i in (0..files.len()).filter(|i| files[*i].signed) {
        let (all, unread) = loads(i, files, &names);
        all.into_iter().for_each(|n| loaded_by[n].push(i));
        // Once it's been checked again, it may turn out that the name is there to read.
        if older(files[i].level, &files[i].found) {
            older_ones.insert(files[i].path.to_string());
        } else if unread {
            hidden.insert(files[i].path.to_string());
        }
    }
    // Backwards from the ones that aren't signed, so each file gets the nearest, and scripts that load each other don't matter.
    let mut out: BTreeMap<String, Need> = BTreeMap::new();
    let mut next: VecDeque<(usize, usize)> =
        (0..files.len()).filter(missing).map(|i| (i, i)).collect();
    while let Some((n, unsigned)) = next.pop_front() {
        for i in &loaded_by[n] {
            if out.contains_key(files[*i].path) {
                continue;
            }
            let need = Need {
                path: files[unsigned].path.into(),
                status: files[unsigned].status.into(),
                through: (n != unsigned).then(|| files[n].path.into()),
            };
            out.insert(files[*i].path.into(), need);
            next.push_back((*i, unsigned));
        }
    }
    // Whoever has to wait for another file anyway doesn't need to hear this too.
    hidden.retain(|path| !out.contains_key(path));
    older_ones.retain(|path| !out.contains_key(path));
    Needs {
        unmet: out,
        hidden,
        older: older_ones,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn file<'a>(path: &'a str, signed: bool, found: &[&'a str]) -> File<'a> {
        File {
            path,
            signed,
            status: "isn\u{2019}t signed (rejected)",
            found: found.to_vec(),
            level: STARTS,
        }
    }
    const REST: &str = ". It isn't part of this one, so it can change after this is approved";
    #[test]
    fn at_fld_10_a_signed_script_that_needs_an_unsigned_one_is_named() {
        let said = |what: &str| format!("Runs another file, {what}{REST}");
        let (mail, step, tool, twin) = (
            said("\"$here\\lib\\Mail.ps1\""),
            said("\"$PSScriptRoot\\steps\\Step02.ps1\""),
            said("\"$PSScriptRoot\\lib\\Tool.ps1\""),
            said(".\\Same.ps1"),
        );
        let net = format!(
            "Loads another module: Import-Module \"$PSScriptRoot\\..\\lib\\Net.psm1\"{REST}"
        );
        let files = [
            file("Deploy.ps1", true, &[&tool, &mail, &step]),
            file("Only-Step.ps1", true, &[&step]),
            file("lib/Mail.ps1", false, &[]),
            file("lib/Net.psm1", false, &[]),
            file("lib/Tool.ps1", true, &[]),
            file("steps/Step02.ps1", true, &[&net]),
            file("a/Run.ps1", true, &[&twin]),
            file("a/Same.ps1", true, &[]),
            file("b/Same.ps1", false, &[]),
            file(
                "Send-Mail.ps1",
                true,
                &["Uses the network with lib\\Mail.ps1"],
            ),
        ];
        let all = unmet(&files);
        let why = |path: &str| all.get(path).map(Need::sentence);
        assert_eq!(
            why("Deploy.ps1").as_deref(),
            Some("Loads lib/Mail.ps1, which isn\u{2019}t signed (rejected)")
        );
        assert_eq!(
            why("Only-Step.ps1").as_deref(),
            Some(
                "Loads lib/Net.psm1 through steps/Step02.ps1, which isn\u{2019}t signed (rejected)"
            )
        );
        // Not one with the same name elsewhere, nor a finding about something else, nor anything that's fine.
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(why("steps/Step02.ps1").is_some());
    }
    #[test]
    fn at_fld_10_only_a_whole_name_counts_and_a_circle_ends() {
        let mentions = |said: &str, path: &str| {
            let paths = [plain("Start.ps1"), plain(path)];
            let found = Names::new(&paths).named(&plain(said), false, 0);
            found.get(&1).copied()
        };
        assert_eq!(
            mentions("\"$x\\lib\\Mail.ps1\"", "app/lib/Mail.ps1"),
            Some(1)
        );
        assert_eq!(mentions(".\\Send-Mail.ps1", "Mail.ps1"), None);
        assert_eq!(mentions(".\\Mail.ps1x", "Mail.ps1"), None);
        assert_eq!(mentions("\"$x\\other\\Mail.ps1\"", "lib/Mail.ps1"), None);
        assert_eq!(
            mentions("\"C:\\My Tools\\Send it.ps1\"", "My Tools/Send it.ps1"),
            Some(1)
        );
        assert_eq!(
            mentions("lib/Mail.ps1 (NestedModules)", "lib/Mail.ps1"),
            Some(1)
        );
        assert_eq!(mentions("'été.ps1'", "été.ps1"), Some(0));
        // A module can be named without its extension, but not part of another's name, or a word of Brigalow's own.
        let module = |said: &str| {
            let said = format!("Loads another module: Import-Module {said}. It isn't part of this file, so it can change");
            let files = [
                file("Start.ps1", true, &[&said]),
                file("lib/Net.psm1", false, &[]),
                file("lib/Change.psm1", false, &[]),
            ];
            unmet(&files).len()
        };
        assert_eq!(module("\"$PSScriptRoot\\lib\\Net\""), 1);
        assert_eq!(module("Net.Tools") + module("Other") + module("My-Net"), 0);
        // A module can be its folder.
        assert_eq!(module("\"$PSScriptRoot\\lib\""), 0);
        let said =
            format!("Loads another module: Import-Module \"$PSScriptRoot\\Modules\\Net\"{REST}");
        let files = [
            file("Start.ps1", true, &[&said]),
            file("Modules/Net/Net.psd1", true, &[]),
            file("Modules/Net/Net.psm1", false, &[]),
        ];
        // The manifest needs the module beside it, though the checks don't mention that.
        assert_eq!(unmet(&files).len(), 2);
        let (a, b, c) = (
            "Runs another file, .\\B.ps1. It",
            "Runs another file, .\\A.ps1. It",
            "Runs another file, .\\C.ps1. It",
        );
        let circle = [
            file("A.ps1", true, &[a]),
            file("B.ps1", true, &[b]),
            file("C.ps1", false, &[]),
        ];
        assert!(unmet(&circle).is_empty());
        let circle = [
            file("A.ps1", true, &[a]),
            file("B.ps1", true, &[b, c]),
            file("C.ps1", false, &[]),
        ];
        assert_eq!(unmet(&circle).len(), 2);
        assert!(unmet(&[file("A.ps1", true, &[a]), file("B.ps1", true, &[])]).is_empty());
    }
    #[test]
    fn at_fld_10_a_path_from_the_script_means_that_file_and_no_other() {
        let needs = |said: &str, from: &str, unsigned: &[&str], signed: &[&str]| {
            let said = format!("Runs another file, {said}{REST}");
            let mut files = vec![file(from, true, &[&said])];
            files.extend(unsigned.iter().map(|p| file(p, false, &[])));
            files.extend(signed.iter().map(|p| file(p, true, &[])));
            unmet(&files).remove(from).map(|n| n.path)
        };
        let up = "\"$PSScriptRoot\\..\\Common.ps1\"";
        // The one above, not the one beside it.
        assert_eq!(
            needs(up, "steps/A.ps1", &["Common.ps1"], &["steps/Common.ps1"]).as_deref(),
            Some("Common.ps1")
        );
        for unsigned in ["steps/Common.ps1", "other/Common.ps1"] {
            assert_eq!(needs(up, "steps/A.ps1", &[unsigned], &["Common.ps1"]), None);
            assert_eq!(
                needs(up, "A.ps1", &[unsigned], &[]),
                None,
                "outside the folder"
            );
        }
        // Many files with one name don't hide the one that's named.
        let many: Vec<String> = (0..40).map(|n| format!("apps/a{n}/install.ps1")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        for said in [
            "\"$PSScriptRoot\\apps\\x\\install.ps1\"",
            "\"$here\\apps\\x\\install.ps1\"",
        ] {
            let need = needs(said, "All.ps1", &["apps/x/install.ps1"], &many);
            assert_eq!(need.as_deref(), Some("apps/x/install.ps1"));
        }
        // Windows runs these without a signature, so nothing stops.
        for other in ["setup.cmd", "setup.exe", "setup.msi"] {
            let said = format!("\"$PSScriptRoot\\{other}\"");
            assert_eq!(needs(&said, "All.ps1", &[other], &[]), None);
        }
    }
    /// The ordinary ways to start another script, word for word as `analyse.ps1` gives them.
    #[test]
    fn at_fld_10_scripts_started_with_powershell_count_and_hidden_names_say_so() {
        let look = |said: &str| {
            let files = [
                file("Start.ps1", true, &[said]),
                file("lib/Step2.ps1", false, &[]),
            ];
            let all = needs(&files);
            (all.unmet.len(), all.hidden.len())
        };
        for said in [
            r"$PSScriptRoot\lib\Step2.ps1",
            r"$here\lib\Step2.ps1",
            r"$PSScriptRoot + '\lib\Step2.ps1",
            r"(Join-Path $PSScriptRoot 'lib\Step2.ps1",
        ] {
            let said = format!("Starts another copy of PowerShell: {said}");
            assert_eq!(look(&said), (1, 0), "{said}");
        }
        // A project that was open during an upgrade has the words of the old version.
        let old =
            "Runs Step2.ps1, which isn't on the list of commands known to be harmless (2 times)";
        assert_eq!(look(old), (1, 0));
        let job = format!("Runs another file, \"$PSScriptRoot\\lib\\Step2.ps1\"{REST}");
        assert_eq!(look(&job), (1, 0));
        // Nobody can tell what these start, so nothing here may look as if somebody could.
        for said in [
            "Starts another copy of PowerShell: $next",
            "Starts another copy of PowerShell: $PSScriptRoot\\$name.ps1",
            "Starts another copy of PowerShell, with something that's worked out at run time",
            &format!("Loads another module: Import-Module -Force -Name $module{REST}"),
            &format!(
                "Runs another file, \"$PSScriptRoot\\{}...",
                "long\\".repeat(60)
            ),
            "Starts something whose name is worked out at run time: Start-Process $tool",
            "Runs a command whose name is worked out at run time",
            &format!("Runs another file, \"$PSScriptRoot\\steps\\$step.ps1\"{REST}"),
            &format!("Loads another module: Import-Module $module{REST}"),
        ] {
            assert_eq!(look(said), (0, 1), "{said}");
        }
        // These are written out, and are something else.
        for said in [
            "Starts another copy of PowerShell: C:\\Tools\\Other.ps1",
            "Starts another copy of PowerShell to run a command",
            "Starts another copy of PowerShell: $PSCommandPath",
            &format!("Loads another module: Import-Module ActiveDirectory -Verbose:$VerbosePreference{REST}"),
            &format!("Runs another file, $tools\\setup.exe{REST}"),
            &format!("Loads another module: Import-Module ActiveDirectory -Force:$true{REST}"),
        ] {
            assert_eq!(look(said), (0, 0), "{said}");
        }
        // It only matters while something isn't signed.
        let said = "Runs a command whose name is worked out at run time";
        assert_eq!(needs(&[file("Start.ps1", true, &[said])]), Needs::default());
    }
    /// AT-FLD-11. The words are from the checks of 1.81, 1.94, 1.101 and 1.102, which were given the same scripts.
    #[test]
    fn at_fld_11_an_older_check_that_didnt_keep_what_it_starts_says_so() {
        const RUNS: &str = "which isn't on the list of commands known to be harmless";
        let look = |level: u32, said: &[&str], other: bool| {
            let mut start = file("Start.ps1", true, said);
            start.level = level;
            let all = needs(&[start, file("Step2.ps1", other, &[])]);
            (all.unmet.len(), all.older.len(), all.hidden.len())
        };
        let process = format!("Runs Start-Process, {RUNS}");
        for said in [
            process.clone(),
            format!("Runs Start-Process, {RUNS} (3 times)"),
            format!("Runs Start-Job, {RUNS}"),
            format!("Runs start-process, {RUNS}"),
            format!("Runs START-JOB, {RUNS}"),
            format!("Runs Start-ThreadJob, {RUNS}"),
            format!("Runs Invoke-Command, {RUNS}"),
            format!("Runs Import-Module, {RUNS}"),
            CHILD.into(),
            format!("{CHILD} (3 times)"),
        ] {
            assert_eq!(look(0, &[&said], false), (0, 1, 0), "{said}");
            assert_eq!(look(1, &[&said], false), (0, 1, 0), "{said}");
            // It doesn't matter while everything is signed, or once the newer rules have read it.
            assert_eq!(look(0, &[&said], true), (0, 0, 0), "{said}");
            assert_eq!(look(STARTS, &[&said], false).1, 0, "{said}");
        }
        // Nothing else in an old record is a reason to doubt it.
        for said in ["Runs Restart-Service, ", "Runs My-Start-Process, "] {
            assert_eq!(look(0, &[&format!("{said}{RUNS}")], false), (0, 0, 0));
        }
        // 1.102 didn't keep which version it was, but some of what it says shows that.
        let named = format!("{CHILD}: .\\Step2.ps1");
        assert_eq!(look(0, &[&process, &named], false), (1, 0, 0));
        let hidden = "Starts something whose name is worked out at run time: $tool";
        assert_eq!(look(0, &[&process, hidden], false), (0, 0, 1));
        // One that certainly can't go out yet doesn't need the other warning too.
        let loads = format!("Runs another file, .\\Step2.ps1{REST}");
        assert_eq!(look(0, &[&process, &loads], false), (1, 0, 0));
    }
    #[test]
    fn at_scr_29_the_files_a_script_loads_are_known_by_name() {
        let module = |what: &str| format!("Loads another module: Import-Module {what}{REST}");
        let runs = |what: &str| format!("Runs another file, {what}{REST}");
        let old = "which isn't on the list of commands known to be harmless";
        for (said, name) in [
            (module("\"$PSScriptRoot\\lib\\Paths.psm1\""), "Paths.psm1"),
            (module("-Name .\\Paths -Force"), "paths.psm1"),
            (module("\"$PSScriptRoot\\Modules\\Net\""), "Net.psd1"),
            (module(".\\Net.psd1"), "Net.psd1"),
            (module("\u{201c}.\\Paths.psm1\u{201d}"), "Paths.psm1"),
            (module(".\\Pa`ths.psm1"), "Paths.psm1"),
            (module(".\\Path*.psm1"), "Paths.psm1"),
            (module(&format!("a, {}...", "b, ".repeat(90))), "Paths.psm1"),
            (runs(".\\Send it.PS1"), "Send it.ps1"),
            (runs("\"$here/steps/Load.ps1\""), "Load.ps1"),
            (runs("\"$PSScriptRoot\\Paths (v2).ps1\""), "Paths (v2).ps1"),
            (runs("(Join-Path $PSScriptRoot 'a.ps1')"), "a.ps1"),
            (runs(".\\Paths"), "Paths.ps1"),
            (
                "Starts another copy of PowerShell: .\\Other.ps1".into(),
                "Other.ps1",
            ),
            (format!("Runs Step2.ps1, {old}"), "Step2.ps1"),
            ("Loads other code: using module Paths".into(), "Paths.psm1"),
        ] {
            assert!(loads_this(&[&said], name), "{said}");
            let wild = said.contains('*') || said.contains("...");
            assert!(
                wild || names(&[&said]).contains(&name.to_lowercase()),
                "{said}"
            );
        }
        for (said, name) in [
            (module(".\\Net.Tools.psm1"), "Net.psm1"),
            (module(".\\Net.Tools.psm1"), "Tools.psm1"),
            (runs(".\\My-Load.ps1"), "Load.ps1"),
            (format!("Runs Remove-Item, {old}"), "Remove-Item.ps1"),
            (
                "Looks like it has a password in Load.ps1".into(),
                "Load.ps1",
            ),
        ] {
            assert!(!loads_this(&[&said], name), "{said}");
        }
        let code = "$m = \"$PSScriptRoot\\Paths (v2).psm1\"\nImport-Module $m; Import-PowerShellDataFile .\\Set-tings.PSD1 # x.ps1xml.old";
        let (names, all) = names_in(code);
        let both = ["paths (v2).psm1", "set-tings.psd1"];
        assert!(all && both.iter().all(|n| names.contains(*n)), "{names:?}");
        // Padding with names of one kind doesn't hide one of another, and too much of it is said.
        let pad: String = (0..3000)
            .map(|n| format!("# a b c d run{n}.ps1\n"))
            .collect();
        let (names, all) = names_in(&format!("{pad}Get-Content .\\Settings.psd1"));
        assert!(!all && names.contains("settings.psd1"));
        let start = std::time::Instant::now();
        assert!(!names_in(&"a.ps1 ".repeat(3_000_000)).1);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }
    /// All of this goes by the checks' own words, so they can't change without it.
    #[test]
    fn at_fld_10_the_checks_still_say_it_in_these_words() {
        let checks = include_str!("../../../deploy/sandbox/analyse.ps1");
        let checks = checks.replace("${start}", CHILD).replace("$start", CHILD);
        for words in LOADS.iter().chain(&HIDDEN) {
            assert!(
                checks.contains(&format!("\"{words}")) || checks.contains(&format!("'{words}")),
                "{words}"
            );
        }
        assert!(checks.contains(". It isn't part of this"));
        let sandbox = include_str!("../../../deploy/sandbox/supervisor.py");
        assert!(sandbox.contains(&format!("\nSTARTS = {STARTS}\n")));
    }
    #[test]
    fn at_fld_10_a_big_folder_made_to_be_slow_is_quick() {
        let paths: Vec<String> = (0..1000).map(|i| format!("a{i}/Same.ps1")).collect();
        let said: Vec<String> = (0..20)
            .map(|i| {
                format!(
                    "Runs another file, \"$x\\{} b{i} Same.ps1\"",
                    "a b ".repeat(40)
                )
            })
            .collect();
        let said: Vec<&str> = said.iter().map(String::as_str).collect();
        let files: Vec<File> = paths
            .iter()
            .enumerate()
            .map(|(i, p)| file(p, i != 0, &said))
            .collect();
        let start = std::time::Instant::now();
        assert!(unmet(&files).is_empty());
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
    }
}
