//! Scanned-script intake. The scanner reports evidence; only these rules decide what happens.
use crate::rbac::Principal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The database and the sandbox enforce the same limit.
pub const MAX_SCRIPT_BYTES: usize = 20 * 1_048_576;
/// Programs and installers are bigger than anything people write by hand.
pub const MAX_PROGRAM_BYTES: usize = 50 * 1_048_576;
/// How many GB one person or build can send in 24 hours, unless whoever runs the server chooses another number. Without a
/// limit, a build that sends the same big installer every few minutes could fill the database in a day or two, and then
/// nobody could get anything signed.
pub const GB_A_DAY: u32 = 5;
/// What an administrator can let someone upload. Every Office file with macros is one type, and so is every
/// program or installer.
pub const FILE_TYPES: [&str; 6] = ["ps1", "psm1", "psd1", FORMATTING, MACROS, PROGRAMS];
/// The files PowerShell runs or reads, which it can insist are signed.
pub const SCRIPT_ENDINGS: [&str; 4] = ["ps1", "psm1", "psd1", FORMATTING];
/// How a module's results look, or what they can do. The code inside runs whenever someone uses the module.
const FORMATTING: &str = "ps1xml";
pub const MACROS: &str = "office";
pub const PROGRAMS: &str = "program";
/// Reminders that a person has to decide. The checks didn't find them.
const REMINDERS: [&str; 4] = [
    "macro-review",
    "program-review",
    "script-review",
    "format-review",
];
pub const MACRO_ENDINGS: [&str; 9] = [
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm",
];
pub const PROGRAM_ENDINGS: [&str; 4] = ["exe", "dll", "ocx", "msi"];
/// The type in a file's name: "ps1" for "Get-Thing.PS1", and "office" for "Budget.xlsm".
pub fn file_type(name: &str) -> Option<&'static str> {
    let (_, end) = name.rsplit_once('.')?;
    let is = |t: &&str| end.eq_ignore_ascii_case(t);
    if MACRO_ENDINGS.into_iter().any(|t| is(&t)) {
        return Some(MACROS);
    }
    if PROGRAM_ENDINGS.into_iter().any(|t| is(&t)) {
        return Some(PROGRAMS);
    }
    SCRIPT_ENDINGS.into_iter().find(is)
}
/// Whether PowerShell ever runs this kind of file from start to finish, so the sandbox can too.
pub fn can_run(name: &str) -> bool {
    matches!(file_type(name), Some("ps1" | "psm1"))
}
pub fn is_formatting(name: &str) -> bool {
    file_type(name) == Some(FORMATTING)
}
/// How a file is checked and what a reviewer can see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Read, run in the sandbox, and signed by itself if it's harmless.
    Script,
    /// Read, but can't be run. A person reads the code.
    Macros,
    /// Can't be read or run. A person decides from what the file and its uploader say.
    Program,
}
pub fn kind(name: &str) -> Kind {
    match file_type(name) {
        Some(MACROS) => Kind::Macros,
        Some(PROGRAMS) => Kind::Program,
        _ => Kind::Script,
    }
}
pub fn most_bytes(name: &str) -> usize {
    match kind(name) {
        Kind::Program => MAX_PROGRAM_BYTES,
        _ => MAX_SCRIPT_BYTES,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}
impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "Clean",
            Self::Low => "Low",
            Self::Medium => "Medium",
            Self::High => "High",
        }
    }
}
/// What a file's record says if somebody had stopped the same file before. Everybody who can open this one reads it, so it has
/// nothing from the other one: not why it was stopped, and not whose it was.
pub const STOPPED_BEFORE: &str = "This same file was signed before, and then someone stopped it";
/// A finding as it was written down. Up to version 1.121, one about a stopped file had the words of whoever stopped the other one.
/// They come off here, wherever it's read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    rule: String,
    severity: Severity,
    detail: String,
    #[serde(default)]
    line: Option<u32>,
}
impl From<Written> for Finding {
    fn from(w: Written) -> Self {
        let detail = match w.rule.as_str() {
            "stopped-before" => STOPPED_BEFORE.into(),
            _ => w.detail,
        };
        Self {
            rule: w.rule,
            severity: w.severity,
            detail,
            line: w.line,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "Written")]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub detail: String,
    #[serde(default)]
    pub line: Option<u32>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Process,
    Network,
    FileWrite,
    FileDelete,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub kind: EventKind,
    pub detail: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Antivirus {
    pub engine: String,
    /// False when the engine errored or had no signatures. Never treated as clean.
    pub completed: bool,
    pub infected: Option<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detonation {
    pub completed: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub events: Vec<Event>,
    /// Commands the sandbox does not have, so their behaviour was never observed.
    pub not_exercised: Vec<String>,
    /// Windows commands it doesn't have either, but which only read, and were used in a way that can't do more.
    #[serde(default)]
    pub windows_reads: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub version: u32,
    pub nonce: Uuid,
    pub sha256: String,
    pub antivirus: Antivirus,
    pub findings: Vec<Finding>,
    pub detonation: Detonation,
    /// What it did when it was tried on Windows as well, if it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows: Option<OnWindows>,
}
/// What a script did on Windows, as an ordinary user with no way out to a network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnWindows {
    pub completed: bool,
    pub timed_out: bool,
    pub exit_code: Option<i32>,
    pub events: Vec<Event>,
    /// Each command it ran, with what it was really given and any error.
    pub commands: Vec<String>,
    /// The names of the ones that ran with no error.
    pub tried: Vec<String>,
    /// Which Windows this was.
    pub system: String,
}
/// What the Windows sandbox sends back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsAnswer {
    pub version: u32,
    pub nonce: Uuid,
    pub sha256: String,
    pub windows: OnWindows,
}
impl WindowsAnswer {
    /// Ties an answer to one upload, and refuses one that doesn't fit.
    pub fn check(self, nonce: Uuid, sha256: &str) -> Result<OnWindows, &'static str> {
        let run = self.windows;
        let short = |s: &String| s.chars().count() <= 300;
        if self.version != 1
            || self.nonce != nonce
            || self.sha256 != sha256
            || run.events.len() > 500
            || run.commands.len() > 200
            || run.tried.len() > 200
            || run.system.len() > 100
            || !run.commands.iter().chain(&run.tried).all(short)
            || !run.events.iter().all(|e| short(&e.detail))
        {
            return Err("windows_answer");
        }
        Ok(run)
    }
}
impl OnWindows {
    /// Takes out the commands that ran here from start to finish with no error. What's left still hasn't been tried.
    pub fn untried(tried: &[String], commands: &[String]) -> Vec<String> {
        let ran = |c: &&String| !tried.iter().any(|t| t.eq_ignore_ascii_case(c));
        commands.iter().filter(ran).cloned().collect()
    }
    /// The names of the commands it really tried. None of them count if the run was cut short.
    pub fn tried(&self) -> &[String] {
        match self.completed && !self.timed_out {
            true => &self.tried,
            false => &[],
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Sign,
    Review,
    Block,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub severity: Severity,
    pub route: Route,
    pub reasons: Vec<Finding>,
}
/// Which scripts an organisation lets Brigalow sign with no person reading them, from the fewest to the most.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WithoutReview {
    /// A person reads every script.
    Nothing,
    /// Scripts that only read, calculate or print, with commands the sandbox could try.
    #[default]
    Plain,
    /// Those, and ones that only read Windows details, which the sandbox can't try.
    Reports,
}
impl Report {
    /// Everything it did, wherever it was tried.
    pub fn events(&self) -> impl Iterator<Item = &Event> {
        let windows = self.windows.iter().flat_map(|w| &w.events);
        self.detonation.events.iter().chain(windows)
    }
    /// Whether trying this on Windows could say more. It could clear a command the Linux sandbox doesn't have, or help
    /// whoever has to read it. One that's already blocked isn't worth trying.
    pub fn wants_windows(&self, name: &str) -> bool {
        can_run(name)
            && self.antivirus.completed
            && self.antivirus.infected.is_none()
            && self.findings.iter().all(|f| f.severity < Severity::High)
            && !(self.detonation.not_exercised.is_empty()
                && self.detonation.windows_reads.is_empty()
                && self.findings.iter().all(|f| f.severity < Severity::Medium))
    }
    /// Binds evidence to one upload, bounds it, and fails closed on anything incomplete.
    pub fn verdict(
        &self,
        nonce: Uuid,
        name: &str,
        sha256: &str,
        without_review: WithoutReview,
    ) -> Result<Verdict, &'static str> {
        if self.version != 1 || self.nonce != nonce || self.sha256 != sha256 {
            return Err("scan_report_binding");
        }
        if self.findings.len() > 200
            || self.detonation.events.len() > 500
            || self.detonation.not_exercised.len() > 200
            || self.detonation.windows_reads.len() > 200
        {
            return Err("scan_report_size");
        }
        let mut reasons = self.findings.clone();
        let mut add = |rule: &str, severity, detail: String| {
            reasons.push(Finding {
                rule: rule.into(),
                severity,
                detail,
                line: None,
            })
        };
        if !self.antivirus.completed {
            return Err("antivirus_incomplete");
        }
        if let Some(name) = &self.antivirus.infected {
            let label = if name.trim().is_empty() {
                "unknown signature"
            } else {
                name.as_str()
            };
            add("antivirus", Severity::High, format!("Matched {label}"));
        }
        let run = &self.detonation;
        match kind(name) {
            // Whatever the sandbox says, these never sign without a person.
            Kind::Macros => add(
                REMINDERS[0],
                Severity::Medium,
                "Every macro needs a reviewer, because Brigalow can\u{2019}t safely run one to see what it does".into(),
            ),
            Kind::Program => add(
                REMINDERS[1],
                Severity::Medium,
                "Every program and installer needs a reviewer, because nobody can read what it does".into(),
            ),
            Kind::Script if run.timed_out || !run.completed => add(
                "detonation-incomplete",
                Severity::Medium,
                "The sandbox run did not finish, so behaviour is only partly known".into(),
            ),
            Kind::Script => {}
        }
        if is_formatting(name) {
            add(
                REMINDERS[3],
                Severity::Medium,
                "Every formatting file needs a reviewer, because PowerShell runs the code in it whenever someone uses the module".into(),
            );
        } else if kind(name) == Kind::Script && without_review == WithoutReview::Nothing {
            add(
                REMINDERS[2],
                Severity::Medium,
                "Your organisation has a person read every script".into(),
            );
        }
        // Trying a command on Windows only counts for ones that can't do more than read. The code rules decide which those
        // are, so a script can't clear itself by behaving while it's watched.
        let tried = self.windows.as_ref().map_or(&[][..], OnWindows::tried);
        let untried = OnWindows::untried(tried, &run.windows_reads);
        let quiet = self.windows.as_ref().is_some_and(|w| w.events.is_empty());
        if quiet && untried.len() < run.windows_reads.len() {
            let ran = OnWindows::untried(&untried, &run.windows_reads);
            add(
                "windows-tried",
                Severity::Info,
                format!(
                    "Tried on Windows, where these only read details: {}",
                    ran.join(", ")
                ),
            );
        }
        let mut untested: Vec<&str> = run.not_exercised.iter().map(String::as_str).collect();
        if without_review != WithoutReview::Reports {
            untested.extend(untried.iter().map(String::as_str));
            untested.sort_unstable();
            untested.dedup();
        } else if !untried.is_empty() {
            add(
                "windows-reads",
                Severity::Info,
                format!(
                    "Only reads Windows details with {}. The sandbox can\u{2019}t try that, so only the code review rules checked it",
                    untried.join(", ")
                ),
            );
        }
        if !untested.is_empty() {
            add(
                "not-exercised",
                Severity::Medium,
                match &self.windows {
                    // It may have been refused there, or never got that far.
                    Some(_) => format!(
                        "These commands didn\u{2019}t run properly in either sandbox: {}",
                        untested.join(", ")
                    ),
                    None => format!(
                        "These commands couldn\u{2019}t be tested in the sandbox: {}",
                        untested.join(", ")
                    ),
                },
            );
        }
        if let Some(windows) = &self.windows {
            if windows.timed_out || !windows.completed {
                add(
                    "windows-incomplete",
                    Severity::Medium,
                    "It didn\u{2019}t finish when it was tried on Windows, so behaviour is only partly known".into(),
                );
            }
        }
        let mut alike = std::collections::BTreeMap::new();
        let on_linux = run.events.iter().map(|e| (e, ""));
        let on_windows = self.windows.iter().flat_map(|w| &w.events);
        for (event, place) in on_linux.chain(on_windows.map(|e| (e, " on Windows"))) {
            let (rule, text) = match event.kind {
                EventKind::Process => ("started-process", "Started a process"),
                EventKind::Network => ("network-attempt", "Tried to reach the network"),
                EventKind::FileWrite => ("wrote-file", "Wrote a file"),
                EventKind::FileDelete => ("deleted-file", "Deleted a file"),
            };
            // The sandbox's own count of what it left out.
            if event.detail.ends_with(LEFT_OUT) {
                let text = format!("It did more{place}: {}", event.detail);
                add("more-events", Severity::Medium, text);
                continue;
            }
            // Every program and connection is worth reading. Hundreds of files in one folder aren't, but a file somewhere
            // else always is.
            let folder = match event.kind {
                EventKind::FileWrite | EventKind::FileDelete => event
                    .detail
                    .rfind(['/', '\\'])
                    .map(|end| &event.detail[..=end]),
                EventKind::Process | EventKind::Network => None,
            };
            if let Some(folder) = folder {
                let same = alike.entry((rule, text, place, folder)).or_insert(0usize);
                *same += 1;
                if *same > MOST_ALIKE {
                    continue;
                }
            }
            add(
                rule,
                Severity::Medium,
                format!("{text}{place}: {}", event.detail),
            );
        }
        for ((rule, text, place, folder), times) in alike {
            if let Some(more) = times.checked_sub(MOST_ALIKE).filter(|&n| n > 0) {
                add(
                    rule,
                    Severity::Medium,
                    format!("{text}{place} in {folder} at least {more} more times"),
                );
            }
        }
        Ok(Verdict::from_reasons(reasons))
    }
}
/// How many files to name in one folder. Hundreds of rows would hide everything after them.
const MOST_ALIKE: usize = 20;
/// How the sandbox ends its count of what didn't fit in its report.
const LEFT_OUT: &str = "didn't fit in the report";
fn reminds(finding: &Finding) -> bool {
    REMINDERS.contains(&finding.rule.as_str())
}
impl Verdict {
    /// The most serious reason decides.
    fn from_reasons(mut reasons: Vec<Finding>) -> Self {
        // What was found comes before the reminder that a person has to decide.
        reasons.sort_by_key(|r| (std::cmp::Reverse(r.severity), reminds(r)));
        let severity = reasons.first().map_or(Severity::Info, |r| r.severity);
        if severity == Severity::High {
            // Nobody reviews a blocked file. Never strip a High finding even if its rule name collides.
            reasons.retain(|r| !(reminds(r) && r.severity < Severity::High));
        }
        Self {
            severity,
            route: match severity {
                Severity::Info | Severity::Low => Route::Sign,
                Severity::Medium => Route::Review,
                Severity::High => Route::Block,
            },
            reasons,
        }
    }
    /// What to show a reader. That a person has to decide isn't something the checks found.
    pub fn found(&self) -> impl Iterator<Item = &Finding> {
        self.reasons.iter().filter(|r| !reminds(r))
    }
    /// Whether a person is only reading this because the organisation has them read every script.
    pub fn only_by_choice(&self) -> bool {
        self.reasons.iter().any(|r| r.rule == REMINDERS[2])
            && self.found().all(|r| r.severity < Severity::Medium)
    }
    /// Adds findings from outside the sandbox. They can only make the result stricter.
    pub fn with(mut self, more: Vec<Finding>) -> Self {
        self.reasons.extend(more);
        Self::from_reasons(self.reasons)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Scanning,
    /// Passed the verdict rules; the signing request with the same ID is authoritative from here.
    Submitted,
    Blocked,
    Failed,
}
impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scanning => "scanning",
            Self::Submitted => "submitted",
            Self::Blocked => "blocked",
            Self::Failed => "failed",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Intake {
    pub id: Uuid,
    pub project: Uuid,
    pub name: String,
    pub sha256: String,
    pub size: usize,
    pub principal: Principal,
    pub state: State,
    pub report: Option<Report>,
    pub verdict: Option<Verdict>,
    pub failure: Option<String>,
    /// Ticket or change number the uploader gave, for matching with a service desk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    /// Where the uploader says a program came from. Reviewers can't read one, so this matters most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// Missing on scripts checked before there were threat lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compared: Option<crate::intel::Compared>,
    /// Which version checked it. Missing on files checked before 1.103, because Brigalow didn't keep that yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_by: Option<CheckedBy>,
    /// What a later check said it starts, if the first one couldn't say everything that's needed now. The signature and the
    /// decision never depend on this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts: Option<Starts>,
}
/// Which version of Brigalow checked a file, and with which rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedBy {
    pub brigalow: String,
    /// As the sandbox says itself. Missing if its image is too old to say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<Rules>,
}
/// What the sandbox says about its own rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rules {
    /// Changes whenever the rules do.
    pub id: String,
    /// How much they say about the files that a script starts. It only goes up when they say more.
    pub starts: u32,
}
impl Rules {
    /// This is shown to people and kept, so it can't be just anything.
    pub fn fits(&self) -> bool {
        (1..=40).contains(&self.id.len()) && self.id.chars().all(|c| c.is_ascii_alphanumeric())
    }
}
/// What a later check said about the files that a script starts, in the words of the checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Starts {
    pub by: CheckedBy,
    pub found: Vec<String>,
}
impl Intake {
    /// What's known about the files it starts, and how much the rules behind that could say. 0 if nobody knows which they were.
    pub fn starts(&self) -> (u32, Vec<&str>) {
        let level = |by: &CheckedBy| by.rules.as_ref().map_or(0, |r| r.starts);
        let first = self.checked_by.as_ref().map_or(0, level);
        match &self.starts {
            Some(later) if level(&later.by) > first => (
                level(&later.by),
                later.found.iter().map(String::as_str).collect(),
            ),
            _ => {
                let found = self.verdict.iter().flat_map(|v| v.found());
                (first, found.map(|r| r.detail.as_str()).collect())
            }
        }
    }
}
pub const LONGEST_NAME: usize = 200;
pub fn valid_name(name: &str) -> bool {
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or("");
    (5..=LONGEST_NAME).contains(&name.len())
        && file_type(name).is_some()
        && !name.starts_with('.')
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !stem.trim_matches(|c| matches!(c, ' ' | '.')).is_empty()
        && name.chars().all(|c| {
            (c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | '(' | ')'))
                // Some letters can't be seen.
                && !crate::text::disguises(c)
        })
}
/// The most files one folder can have. A bigger one can be sent a part at a time.
pub const MAX_FOLDER_FILES: usize = 1000;
fn not_in_names(c: char) -> bool {
    let reserved = matches!(c, '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|');
    c.is_control() || reserved || crate::text::disguises(c)
}
/// A path that's safe to show in place of one that isn't. Every part that had to change has an underscore.
pub fn safe_path(path: &str) -> String {
    let part = |part: &str| {
        let clean: String = part
            .chars()
            .map(|c| if not_in_names(c) { '_' } else { c })
            .collect();
        let clean = clean.trim_matches(' ').trim_end_matches(['.', ' ']);
        match clean == part && valid_path(clean) {
            true => clean.to_string(),
            false => format!("_{clean}"),
        }
    };
    let parts: Vec<_> = path
        .split('/')
        .filter(|p| !p.is_empty())
        .map(part)
        .collect();
    let whole = parts.join("/");
    match valid_path(&whole) {
        true => whole,
        false => "_".into(),
    }
}
/// Whether a file's place in a folder is safe to show, and to use again in a .zip file on Windows. The browser
/// sends it, so it could say anything.
pub fn valid_path(path: &str) -> bool {
    let bad = not_in_names;
    // Windows treats these as devices, whatever comes after the dot.
    let device = |part: &str| {
        let name = part.split('.').next().unwrap_or_default().trim_end();
        let name = name.to_ascii_uppercase();
        let numbered = |start| {
            let rest = name.strip_prefix(start);
            rest.is_some_and(|n| {
                n.chars().count() == 1 && n != "0" && n.chars().all(char::is_numeric)
            })
        };
        matches!(name.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered("COM") || numbered("LPT")
    };
    path.chars().count() <= 1000
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.contains(bad)
                && !part.starts_with(' ')
                && !part.ends_with(['.', ' '])
                && !device(part)
        })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_records_lose_what_was_said_about_another_file() {
        let read = |rule: &str| -> Finding {
            let old = serde_json::json!({"rule":rule,"severity":"high","detail":"They said: it wipes the server","line":3});
            serde_json::from_value(old).unwrap()
        };
        let stopped = read("stopped-before");
        assert_eq!(
            (stopped.detail.as_str(), stopped.line),
            (STOPPED_BEFORE, Some(3))
        );
        assert!(read("anything-else").detail.contains("wipes"));
        let odd = serde_json::json!({"rule":"x","severity":"high","detail":"","more":1});
        assert!(serde_json::from_value::<Finding>(odd).is_err());
    }
    fn report() -> Report {
        Report {
            version: 1,
            nonce: Uuid::from_u128(1),
            sha256: "aa".into(),
            antivirus: Antivirus {
                engine: "test".into(),
                completed: true,
                infected: None,
            },
            findings: vec![],
            detonation: Detonation {
                completed: true,
                timed_out: false,
                exit_code: Some(0),
                events: vec![],
                not_exercised: vec![],
                windows_reads: vec![],
            },
            windows: None,
        }
    }
    fn route(r: &Report) -> Route {
        r.verdict(Uuid::from_u128(1), "a.ps1", "aa", WithoutReview::Plain)
            .unwrap()
            .route
    }
    #[test]
    fn windows_details_are_only_read_unseen_by_choice() {
        let mut r = report();
        r.detonation.windows_reads = vec!["Get-Service".into(), "Get-ADUser".into()];
        let of = |r: &Report, trust| {
            let choice = if trust {
                WithoutReview::Reports
            } else {
                WithoutReview::Plain
            };
            r.verdict(Uuid::from_u128(1), "a.ps1", "aa", choice)
                .unwrap()
        };
        // Off unless chosen, and then it looks the same as any other command the sandbox doesn't have.
        let v = of(&r, false);
        assert_eq!((v.route, v.reasons.len()), (Route::Review, 1));
        assert!(v.reasons[0]
            .detail
            .ends_with("in the sandbox: Get-ADUser, Get-Service"));
        let v = of(&r, true);
        assert_eq!((v.route, v.severity), (Route::Sign, Severity::Info));
        assert!(v.reasons[0].detail.contains("Get-Service, Get-ADUser"));
        // The choice only covers those. Anything else still needs a person, or is blocked.
        r.detonation.not_exercised = vec!["Get-Mystery".into()];
        assert_eq!(of(&r, true).route, Route::Review);
        r.antivirus.infected = Some("Eicar".into());
        assert_eq!(of(&r, true).route, Route::Block);
        // It never lets a macro or a program through.
        let mut r = report();
        r.detonation.windows_reads = vec!["Get-Service".into()];
        for name in ["a.docm", "a.exe"] {
            let v = r
                .verdict(Uuid::from_u128(1), name, "aa", WithoutReview::Reports)
                .unwrap();
            assert_eq!(v.route, Route::Review, "{name}");
        }
    }
    fn on_windows(tried: &[&str]) -> OnWindows {
        OnWindows {
            completed: true,
            timed_out: false,
            exit_code: Some(0),
            events: vec![],
            commands: tried.iter().map(|t| format!("{t} -Name x")).collect(),
            tried: tried.iter().map(|t| t.to_string()).collect(),
            system: "Windows Server 10.0.20348.0".into(),
        }
    }
    #[test]
    fn trying_a_script_on_windows_clears_only_commands_that_just_read() {
        let mut r = report();
        assert!(!r.wants_windows("a.ps1"));
        r.detonation.windows_reads = vec!["Get-Service".into(), "Get-ADUser".into()];
        assert!(r.wants_windows("a.ps1") && !r.wants_windows("a.psd1"));
        assert_eq!(route(&r), Route::Review);
        // Each one has to have run. There's no directory in the sandbox, so that part still needs a person.
        r.windows = Some(on_windows(&["get-service"]));
        assert_eq!(route(&r), Route::Review);
        r.detonation.windows_reads.pop();
        assert_eq!(route(&r), Route::Sign);
        let of = |r: &Report, choice| r.verdict(Uuid::from_u128(1), "a.ps1", "aa", choice);
        let v = of(&r, WithoutReview::Plain).unwrap();
        assert!(v.reasons[0]
            .detail
            .ends_with("only read details: Get-Service"));
        assert_eq!(of(&r, WithoutReview::Nothing).unwrap().route, Route::Review);
        // Nothing else is cleared by it: not a command the rules don't know, and not anything they found.
        let mut other = r.clone();
        other.detonation.not_exercised = vec!["Restart-Service".into()];
        other.windows = Some(on_windows(&["Get-Service", "Restart-Service"]));
        assert_eq!(route(&other), Route::Review);
        let mut found = r.clone();
        found.findings = vec![Finding {
            rule: "a-rule".into(),
            severity: Severity::Medium,
            detail: "x".into(),
            line: None,
        }];
        assert_eq!(route(&found), Route::Review);
        // A person has to read that one, so it's tried for them, whether or not it has a Windows command in it.
        found.detonation.windows_reads.clear();
        assert!(found.wants_windows("a.ps1"));
        // It only makes things stricter if it did something, or was cut short.
        for change in [
            |w: &mut OnWindows| {
                w.events.push(Event {
                    kind: EventKind::Process,
                    detail: "cmd.exe".into(),
                })
            },
            |w: &mut OnWindows| w.completed = false,
            |w: &mut OnWindows| w.timed_out = true,
        ] {
            let mut r = r.clone();
            change(r.windows.as_mut().unwrap());
            assert_eq!(route(&r), Route::Review);
            r.detonation.windows_reads.clear();
            assert_eq!(route(&r), Route::Review);
        }
        // Nothing dangerous is worth trying.
        r.antivirus.infected = Some("Eicar".into());
        assert!(!r.wants_windows("a.ps1") && route(&r) == Route::Block);
    }
    #[test]
    fn an_answer_from_windows_has_to_be_about_this_file() {
        let answer = WindowsAnswer {
            version: 1,
            nonce: Uuid::from_u128(1),
            sha256: "aa".into(),
            windows: on_windows(&["Get-Service"]),
        };
        let check = |a: &WindowsAnswer| a.clone().check(Uuid::from_u128(1), "aa").is_ok();
        assert!(check(&answer));
        for change in [
            |a: &mut WindowsAnswer| a.version = 2,
            |a: &mut WindowsAnswer| a.nonce = Uuid::from_u128(2),
            |a: &mut WindowsAnswer| a.sha256 = "bb".into(),
            |a: &mut WindowsAnswer| a.windows.commands = vec!["x".repeat(301)],
            |a: &mut WindowsAnswer| a.windows.tried = vec!["x".into(); 201],
            |a: &mut WindowsAnswer| a.windows.system = "x".repeat(101),
        ] {
            let mut a = answer.clone();
            change(&mut a);
            assert!(!check(&a));
        }
    }
    #[test]
    fn a_person_can_read_every_script() {
        let of = |r: &Report, choice| {
            r.verdict(Uuid::from_u128(1), "a.ps1", "aa", choice)
                .unwrap()
        };
        let v = of(&report(), WithoutReview::Nothing);
        assert_eq!((v.route, v.reasons.len()), (Route::Review, 1));
        // That's a choice, not something the checks found.
        assert_eq!(v.found().count(), 0);
        assert!(v.only_by_choice());
        assert_eq!(of(&report(), WithoutReview::Plain).route, Route::Sign);
        // A dangerous one is still blocked, and nobody is told a person will read it.
        let mut r = report();
        r.antivirus.infected = Some("Eicar".into());
        let v = of(&r, WithoutReview::Nothing);
        assert_eq!((v.route, v.reasons.len()), (Route::Block, 1));
        // The setting's names are what people type.
        for (name, choice) in [
            ("nothing", WithoutReview::Nothing),
            ("plain", WithoutReview::Plain),
            ("reports", WithoutReview::Reports),
        ] {
            assert_eq!(serde_json::to_value(choice).unwrap(), name);
        }
        assert!(
            WithoutReview::Nothing < WithoutReview::Plain
                && WithoutReview::Plain < WithoutReview::Reports
        );
    }
    #[test]
    fn a_macro_always_goes_to_a_person() {
        let of = |r: &Report| {
            let v = r
                .verdict(
                    Uuid::from_u128(1),
                    "Budget.XLSM",
                    "aa",
                    WithoutReview::Plain,
                )
                .unwrap();
            (v.route, v.reasons.len())
        };
        // Even if the sandbox claims it ran perfectly, and with one clear reason when it didn't.
        assert_eq!(of(&report()), (Route::Review, 1));
        let mut r = report();
        r.detonation.completed = false;
        assert_eq!(of(&r), (Route::Review, 1));
        r.antivirus.infected = Some("Eicar".into());
        assert_eq!(of(&r), (Route::Block, 1));
        // The reminder comes after anything that was really found.
        let v = report()
            .verdict(Uuid::from_u128(1), "a.docm", "aa", WithoutReview::Plain)
            .unwrap();
        let more = Finding {
            rule: "macro-email".into(),
            severity: Severity::Medium,
            detail: String::new(),
            line: None,
        };
        let v = v.with(vec![more]);
        assert_eq!(
            (v.route, v.reasons[0].rule.as_str()),
            (Route::Review, "macro-email")
        );
    }
    #[test]
    fn a_program_always_goes_to_a_person() {
        for name in ["Setup.msi", "Tool.EXE", "Helper.dll", "Control.ocx"] {
            let v = report()
                .verdict(Uuid::from_u128(1), name, "aa", WithoutReview::Plain)
                .unwrap();
            assert_eq!((v.route, v.reasons.len()), (Route::Review, 1));
            assert_eq!(v.found().count(), 0);
        }
        let mut r = report();
        r.antivirus.infected = Some("Eicar".into());
        let v = r
            .verdict(Uuid::from_u128(1), "Setup.msi", "aa", WithoutReview::Plain)
            .unwrap();
        assert_eq!((v.route, v.reasons.len()), (Route::Block, 1));
    }
    #[test]
    fn only_complete_clean_evidence_signs_without_review() {
        assert_eq!(route(&report()), Route::Sign);
        let mut r = report();
        r.detonation.timed_out = true;
        assert_eq!(route(&r), Route::Review);
        let mut r = report();
        r.detonation.completed = false;
        assert_eq!(route(&r), Route::Review);
        let mut r = report();
        r.detonation.not_exercised = vec!["Get-WmiObject".into()];
        assert_eq!(route(&r), Route::Review);
        for kind in [
            EventKind::Process,
            EventKind::Network,
            EventKind::FileWrite,
            EventKind::FileDelete,
        ] {
            let mut r = report();
            r.detonation.events = vec![Event {
                kind,
                detail: "x".into(),
            }];
            assert_eq!(route(&r), Route::Review);
        }
    }
    #[test]
    fn doing_one_thing_hundreds_of_times_does_not_bury_the_rest() {
        let event = |kind, detail: String| Event { kind, detail };
        let mut r = report();
        r.detonation.events = (0..300)
            .map(|n| event(EventKind::FileWrite, format!("/tmp/a{n}")))
            .chain((0..60).map(|n| event(EventKind::Network, format!("198.51.100.{n} port 80"))))
            .chain([
                event(EventKind::FileWrite, "/home/sample/startup.sh".into()),
                event(EventKind::Network, "203.0.113.9 port 443".into()),
                event(
                    EventKind::FileWrite,
                    "12 more things, which didn't fit in the report".into(),
                ),
            ])
            .collect();
        let v = r
            .verdict(Uuid::from_u128(1), "a.ps1", "aa", WithoutReview::Plain)
            .unwrap();
        let said: Vec<_> = v.found().map(|f| f.detail.as_str()).collect();
        for one in [
            "Wrote a file in /tmp/ at least 280 more times",
            // One file somewhere else, and one connection after sixty others, are what matter.
            "Wrote a file: /home/sample/startup.sh",
            "Tried to reach the network: 203.0.113.9 port 443",
            "It did more: 12 more things, which didn't fit in the report",
        ] {
            assert!(said.contains(&one), "{one}");
        }
        assert_eq!(said.len(), 20 + 60 + 4);
    }
    #[test]
    fn malware_and_high_findings_block() {
        let mut r = report();
        r.antivirus.infected = Some("Eicar".into());
        assert_eq!(route(&r), Route::Block);
        let mut r = report();
        r.findings = vec![Finding {
            rule: "amsi-bypass".into(),
            severity: Severity::High,
            detail: String::new(),
            line: Some(1),
        }];
        assert_eq!(route(&r), Route::Block);
    }
    #[test]
    fn unbound_or_incomplete_reports_fail_closed() {
        assert!(report()
            .verdict(Uuid::from_u128(2), "a.ps1", "aa", WithoutReview::Plain)
            .is_err());
        assert!(report()
            .verdict(Uuid::from_u128(1), "a.ps1", "bb", WithoutReview::Plain)
            .is_err());
        let mut r = report();
        r.antivirus.completed = false;
        assert!(r
            .verdict(Uuid::from_u128(1), "a.ps1", "aa", WithoutReview::Plain)
            .is_err());
    }
    #[test]
    fn names_cannot_carry_paths_or_markup() {
        assert!(valid_name("Acme Pty. Ltd..xlsm") && valid_name("Deploy..v2.ps1"));
        assert!(valid_name("Get-Report.ps1"));
        assert!(valid_name("Budget (2027).xlsm") && kind("a.DocM") == Kind::Macros);
        assert!(valid_name("Setup 2.1.MSI") && kind("tool.exe") == Kind::Program);
        // Without macros, or in the old formats, there's nothing Brigalow can sign.
        assert!(!valid_name("a.docx") && !valid_name("a.doc") && !valid_name("a.office"));
        for bad in [
            "a.exec",
            ".ps1",
            "   .ps1",
            " a.ps1",
            "a.ps1 ",
            "../x.ps1",
            "a/b.ps1",
            "a\"b.ps1",
            "<b>.ps1",
            "a\r\n.ps1",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
    #[test]
    fn a_path_cannot_leave_its_folder_or_fool_windows() {
        for good in [
            "Get-Report.ps1",
            "Finance scripts/Month end/Get-Report.ps1",
            "Finance scripts/..old/Get-Report.ps1",
            "Bücher/v1.2/Get-Report (copy).ps1",
            "console/com10/Get-Report.ps1",
        ] {
            assert!(valid_path(good), "{good}");
        }
        for bad in [
            "",
            "/Get-Report.ps1",
            "../Get-Report.ps1",
            "a/../../Get-Report.ps1",
            "a/./Get-Report.ps1",
            "a//Get-Report.ps1",
            "a/",
            "a\\Get-Report.ps1",
            "C:/Get-Report.ps1",
            "a/Get-Report.ps1:hidden",
            "a /Get-Report.ps1",
            "a/ Get-Report.ps1",
            "a./Get-Report.ps1",
            "a/Get-\u{202e}1sp.ps1",
            "a/Get\nReport.ps1",
            "nul/Get-Report.ps1",
            "a/COM1.ps1",
            "a/lpt\u{b9}.ps1",
        ] {
            assert!(!valid_path(bad), "{bad:?}");
        }
        assert!(!valid_path(&"a".repeat(1001)));
        for (bad, shown) in [
            ("../Get-Report.ps1", "_/Get-Report.ps1"),
            ("a/What?.ps1", "a/_What_.ps1"),
            ("/a//b.ps1", "a/b.ps1"),
            ("nul/b.ps1", "_nul/b.ps1"),
            ("a /b.ps1", "_a/b.ps1"),
            ("///", "_"),
        ] {
            assert_eq!(safe_path(bad), shown);
        }
        assert_eq!(safe_path(&"a".repeat(1001)), "_");
        assert_eq!(safe_path("Fine/b.ps1"), "Fine/b.ps1");
    }
    #[test]
    fn verdict_with_is_monotone_and_high_collision_never_drops_reason() {
        let base = report()
            .verdict(Uuid::from_u128(1), "a.ps1", "aa", WithoutReview::Plain)
            .unwrap();
        assert_eq!(base.severity, Severity::Info);
        for extra in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
        ] {
            let next = base.clone().with(vec![Finding {
                rule: "macro-review".into(),
                severity: extra,
                detail: "test".into(),
                line: None,
            }]);
            assert!(next.severity >= base.severity);
            assert_eq!(next.severity, extra);
            if extra == Severity::High {
                assert_eq!(next.route, Route::Block);
                assert!(!next.reasons.is_empty());
            }
        }
    }
}
