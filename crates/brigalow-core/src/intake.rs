//! Scanned-script intake. The scanner reports evidence; only these rules decide what happens.
use crate::rbac::Principal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The database and the sandbox enforce the same limit.
pub const MAX_SCRIPT_BYTES: usize = 20 * 1_048_576;
/// Programs and installers are bigger than anything people write by hand.
pub const MAX_PROGRAM_BYTES: usize = 50 * 1_048_576;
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
pub const MACRO_ENDINGS: [&str; 8] = [
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam",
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
        let mut untested: Vec<&str> = run.not_exercised.iter().map(String::as_str).collect();
        if without_review != WithoutReview::Reports {
            untested.extend(run.windows_reads.iter().map(String::as_str));
            untested.sort_unstable();
            untested.dedup();
        } else if !run.windows_reads.is_empty() {
            add(
                "windows-reads",
                Severity::Info,
                format!(
                    "Only reads Windows details with {}. The sandbox can\u{2019}t try that, so only the code review rules checked it",
                    run.windows_reads.join(", ")
                ),
            );
        }
        if !untested.is_empty() {
            add(
                "not-exercised",
                Severity::Medium,
                format!(
                    "These commands couldn\u{2019}t be tested in the sandbox: {}",
                    untested.join(", ")
                ),
            );
        }
        for event in &run.events {
            let (rule, text) = match event.kind {
                EventKind::Process => ("started-process", "Started a process"),
                EventKind::Network => ("network-attempt", "Tried to reach the network"),
                EventKind::FileWrite => ("wrote-file", "Wrote a file"),
                EventKind::FileDelete => ("deleted-file", "Deleted a file"),
            };
            add(rule, Severity::Medium, format!("{text}: {}", event.detail));
        }
        Ok(Verdict::from_reasons(reasons))
    }
}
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
}
pub fn valid_name(name: &str) -> bool {
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or("");
    (5..=200).contains(&name.len())
        && file_type(name).is_some()
        && !name.starts_with('.')
        && !name.starts_with(' ')
        && !name.ends_with(' ')
        && !stem.trim_matches(|c| matches!(c, ' ' | '.')).is_empty()
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | '(' | ')'))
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
