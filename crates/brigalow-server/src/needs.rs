//! Which signed files of a folder load ones that aren't signed. On a computer that only runs signed scripts, a script like that
//! stops part way, when it gets to the other file. It goes by what the checks found, so it can miss a file whose name a script
//! works out as it runs.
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
}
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
const LOADS: [&str; 5] = [
    "Runs another file, ",
    "Loads another module: ",
    "Loads other code: ",
    "Importing this module also loads ",
    "Requires another module: ",
];
/// What of that is followed by a module, which can be named without its extension.
const MODULES: [&str; 3] = [LOADS[1], LOADS[3], LOADS[4]];
/// What Windows checks for a signature when only signed scripts may run. It doesn't for a program or a `.cmd` file.
const CHECKED: [&str; 4] = [".ps1", ".psm1", ".psd1", ".ps1xml"];
/// More files with one name than this, and nothing that says which, and only the one beside the script is looked at. It keeps a
/// folder that was made to be slow from being slow.
const TWINS: usize = 20;
/// Whether this one could load anything, so that nothing has to be read for a file that doesn't.
pub(crate) fn loads_any<'a>(name: &str, mut found: impl Iterator<Item = &'a str>) -> bool {
    name.to_lowercase().ends_with(".psd1") || found.any(|f| LOADS.iter().any(|l| f.starts_with(l)))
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
    let own = |p: &str| p == "$psscriptroot" || p == "${psscriptroot}";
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
/// The files that one loads.
fn loads(i: usize, files: &[File], names: &Names) -> BTreeSet<usize> {
    let mut all = BTreeSet::new();
    // The checks say nothing about the usual case, a script module beside its manifest.
    let path = &names.paths[i];
    let module = path.strip_suffix(".psd1").map(|p| format!("{p}.psm1"));
    all.extend(module.and_then(|m| names.exact.get(m.as_str())));
    for said in files[i].found.iter().collect::<BTreeSet<_>>() {
        let Some((how, said)) = LOADS.iter().find_map(|l| Some((*l, said.strip_prefix(l)?))) else {
            continue;
        };
        // The rest is Brigalow's own words.
        let said = plain(said.split(". It isn't part of").next().unwrap_or(said));
        let mut found = names.named(&said, MODULES.contains(&how), i);
        found.remove(&i);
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
    all
}
/// For each signed file that needs one that isn't, which one.
pub(crate) fn unmet(files: &[File]) -> BTreeMap<String, Need> {
    if files.iter().all(|f| f.signed) {
        return BTreeMap::new();
    }
    let paths: Vec<String> = files.iter().map(|f| plain(f.path)).collect();
    let names = Names::new(&paths);
    let mut loaded_by: Vec<Vec<usize>> = vec![vec![]; files.len()];
    for i in (0..files.len()).filter(|i| files[*i].signed) {
        for n in loads(i, files, &names) {
            loaded_by[n].push(i);
        }
    }
    // Backwards from the ones that aren't signed, so each file gets the nearest, and scripts that load each other don't matter.
    let mut out: BTreeMap<String, Need> = BTreeMap::new();
    let mut next: VecDeque<(usize, usize)> = (0..files.len())
        .filter(|i| !files[*i].signed && CHECKED.iter().any(|e| paths[*i].ends_with(e)))
        .map(|i| (i, i))
        .collect();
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
    out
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
