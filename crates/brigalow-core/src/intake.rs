//! Scanned-script intake. The scanner reports evidence; only these rules decide what happens.
use crate::rbac::Principal;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// The database and the sandbox enforce the same limit.
pub const MAX_SCRIPT_BYTES: usize = 20 * 1_048_576;
/// What an administrator can let someone upload. Every Office file with macros is one type.
pub const FILE_TYPES: [&str; 4] = ["ps1", "psm1", "psd1", MACROS];
pub const MACROS: &str = "office";
const MACRO_REVIEW: &str = "macro-review";
pub const MACRO_ENDINGS: [&str; 8] = [
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam",
];
/// The type in a file's name: "ps1" for "Get-Thing.PS1", and "office" for "Budget.xlsm".
pub fn file_type(name: &str) -> Option<&'static str> {
    let (_, end) = name.rsplit_once('.')?;
    if MACRO_ENDINGS.iter().any(|t| end.eq_ignore_ascii_case(t)) {
        return Some(MACROS);
    }
    FILE_TYPES
        .into_iter()
        .find(|t| *t != MACROS && end.eq_ignore_ascii_case(t))
}
pub fn is_macro(name: &str) -> bool {
    file_type(name) == Some(MACROS)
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
impl Report {
    /// Binds evidence to one upload, bounds it, and fails closed on anything incomplete.
    pub fn verdict(&self, nonce: Uuid, name: &str, sha256: &str) -> Result<Verdict, &'static str> {
        if self.version != 1 || self.nonce != nonce || self.sha256 != sha256 {
            return Err("scan_report_binding");
        }
        if self.findings.len() > 200
            || self.detonation.events.len() > 500
            || self.detonation.not_exercised.len() > 200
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
            add("antivirus", Severity::High, format!("Matched {name}"));
        }
        let run = &self.detonation;
        if is_macro(name) {
            // Whatever the sandbox says, a macro never signs without a person.
            add(
                MACRO_REVIEW,
                Severity::Medium,
                "Every macro needs a reviewer, because Brigalow can\u{2019}t safely run one to see what it does".into(),
            );
        } else if run.timed_out || !run.completed {
            add(
                "detonation-incomplete",
                Severity::Medium,
                "The sandbox run did not finish, so behaviour is only partly known".into(),
            );
        }
        if !run.not_exercised.is_empty() {
            add(
                "not-exercised",
                Severity::Medium,
                format!(
                    "These commands couldn\u{2019}t be tested in the sandbox: {}",
                    run.not_exercised.join(", ")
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
impl Verdict {
    /// The most serious reason decides.
    fn from_reasons(mut reasons: Vec<Finding>) -> Self {
        // What was found comes before the reminder that every macro needs a reviewer.
        reasons.sort_by_key(|r| (std::cmp::Reverse(r.severity), r.rule == MACRO_REVIEW));
        let severity = reasons.first().map_or(Severity::Info, |r| r.severity);
        if severity == Severity::High {
            // Nobody reviews a blocked file.
            reasons.retain(|r| r.rule != MACRO_REVIEW);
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
    /// What to show a reader. That a macro needs a reviewer isn't something the checks found.
    pub fn found(&self) -> impl Iterator<Item = &Finding> {
        self.reasons.iter().filter(|r| r.rule != MACRO_REVIEW)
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
    /// Missing on scripts checked before there were threat lists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compared: Option<crate::intel::Compared>,
}
pub fn valid_name(name: &str) -> bool {
    (5..=200).contains(&name.len())
        && file_type(name).is_some()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_' | '(' | ')'))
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
            },
        }
    }
    fn route(r: &Report) -> Route {
        r.verdict(Uuid::from_u128(1), "a.ps1", "aa").unwrap().route
    }
    #[test]
    fn a_macro_always_goes_to_a_person() {
        let of = |r: &Report| {
            let v = r.verdict(Uuid::from_u128(1), "Budget.XLSM", "aa").unwrap();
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
            .verdict(Uuid::from_u128(1), "a.docm", "aa")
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
        assert!(report().verdict(Uuid::from_u128(2), "a.ps1", "aa").is_err());
        assert!(report().verdict(Uuid::from_u128(1), "a.ps1", "bb").is_err());
        let mut r = report();
        r.antivirus.completed = false;
        assert!(r.verdict(Uuid::from_u128(1), "a.ps1", "aa").is_err());
    }
    #[test]
    fn names_cannot_carry_paths_or_markup() {
        assert!(valid_name("Get-Report.ps1"));
        assert!(valid_name("Budget (2027).xlsm") && is_macro("a.DocM"));
        // Without macros, or in the old formats, there's nothing Brigalow can sign.
        assert!(!valid_name("a.docx") && !valid_name("a.doc") && !valid_name("a.office"));
        for bad in [
            "a.exe",
            ".ps1",
            "../x.ps1",
            "a/b.ps1",
            "a\"b.ps1",
            "<b>.ps1",
            "a\r\n.ps1",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
