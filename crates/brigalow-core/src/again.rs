//! Signed files, looked at again with today's rules and list of malware. Nothing here can sign anything. It only says
//! when something already signed wouldn't be today.
use crate::intake::{kind, Finding, Kind, OnWindows, Severity, WithoutReview};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// What the sandbox says about a file it has only read, never run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Again {
    pub id: Uuid,
    pub sha256: String,
    /// False when a check didn't finish. Never treated as clean.
    pub completed: bool,
    pub infected: Option<String>,
    pub findings: Vec<Finding>,
    pub not_exercised: Vec<String>,
    pub windows_reads: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    pub version: u32,
    pub nonce: Uuid,
    /// Which rules and which list of malware these came from. It changes when either does.
    pub kit: String,
    pub files: Vec<Again>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Concern {
    /// It wouldn't be signed at all today.
    Harmful,
    /// Nobody has read it, and today somebody would have to.
    Unread,
    /// Nothing was found. A person stopped it.
    Stopped,
}
/// Something nobody knew when the file was signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Later {
    pub concern: Concern,
    pub reasons: Vec<Finding>,
}
impl Answer {
    /// Ties an answer to the files that were sent, and refuses one that doesn't fit.
    pub fn check(&self, nonce: Uuid, sent: &[(Uuid, String)]) -> Result<(), &'static str> {
        // Some of this is kept for good in the audit log, so it can't be any length.
        let short = |s: &String| s.len() <= 300;
        let fits = |a: &Again| {
            a.infected.iter().all(short)
                && a.not_exercised.iter().chain(&a.windows_reads).all(short)
                && a.findings
                    .iter()
                    .all(|f| short(&f.rule) && f.detail.len() <= 2000)
                && a.findings.len() <= 200
                && a.not_exercised.len() <= 200
                && a.windows_reads.len() <= 200
                && sent
                    .iter()
                    .any(|(id, hash)| *id == a.id && *hash == a.sha256)
        };
        let mut ids: Vec<Uuid> = self.files.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        // Brigalow adds its own rules to this before keeping it.
        let kit = (1..=150).contains(&self.kit.len()) && !self.kit.chars().any(char::is_control);
        if self.version != 1
            || self.nonce != nonce
            || !kit
            || ids.len() != self.files.len()
            || !self.files.iter().all(fits)
        {
            return Err("recheck_answer");
        }
        Ok(())
    }
}
impl Again {
    /// What someone should know now. If a check didn't finish, only something harmful counts, because the rest might be
    /// about the part that was missed. `read` is whether a person approved it, and `choice` is what the organisation lets
    /// through without one. `ours` is what Brigalow's own rules say about an Office file or a program. The sandbox reads
    /// scripts itself. `tried` has the commands that were tried on Windows before it was signed.
    pub fn later(
        &self,
        name: &str,
        read: bool,
        choice: WithoutReview,
        tried: &[String],
        ours: &[Finding],
    ) -> Option<Later> {
        let finding = |rule: &str, severity, detail| Finding {
            rule: rule.into(),
            severity,
            detail,
            line: None,
        };
        let mut reasons = vec![];
        if let Some(found) = &self.infected {
            let named = Some(found.trim()).filter(|n| !n.is_empty());
            let named = named.unwrap_or("unknown signature");
            reasons.push(finding(
                "antivirus",
                Severity::High,
                format!("Matched {named}"),
            ));
        }
        if kind(name) == Kind::Script {
            reasons.extend(self.findings.iter().cloned());
            let mut untested = self.not_exercised.clone();
            if choice != WithoutReview::Reports {
                untested.extend(OnWindows::untried(tried, &self.windows_reads));
            }
            if !untested.is_empty() {
                let detail = format!(
                    "These commands couldn\u{2019}t be tested in the sandbox: {}",
                    untested.join(", ")
                );
                reasons.push(finding("not-exercised", Severity::Medium, detail));
            }
        } else {
            reasons.extend(ours.iter().cloned());
        }
        let worst = reasons.iter().map(|r| r.severity).max()?;
        let (concern, least) = match worst {
            Severity::High => (Concern::Harmful, Severity::High),
            // Whoever approved it was asked about these, or about others like them.
            Severity::Medium if !read && self.completed => (Concern::Unread, Severity::Medium),
            _ => return None,
        };
        reasons.retain(|r| r.severity >= least);
        Some(Later { concern, reasons })
    }
}
impl Later {
    /// Whether this says anything that wasn't already in the last one. More of the same thing is news, and fewer isn't.
    pub fn adds_to(&self, before: &Later) -> bool {
        let known: BTreeMap<_, _> = before.reasons.iter().flat_map(points).collect();
        let mut now = self.reasons.iter().flat_map(points);
        self.concern != before.concern
            || now.any(|(point, times)| known.get(&point).is_none_or(|was| times > *was))
    }
}

const CHILD: &str = "Starts another copy of PowerShell";
/// What a finding is about, and how many times it came up. One about several commands is several points.
fn points(finding: &Finding) -> Vec<((&str, &str), u64)> {
    let (mut detail, mut times) = (finding.detail.as_str(), 1);
    if let Some((start, count)) = detail.rsplit_once(" (") {
        if let Some(Ok(n)) = count.strip_suffix(" times)").map(str::parse) {
            (detail, times) = (start, n);
        }
    }
    let rule = finding.rule.as_str();
    match (rule, detail.split_once(": ")) {
        ("not-exercised", Some((_, commands))) => {
            commands.split(", ").map(|c| ((rule, c), 1)).collect()
        }
        // From 1.102 on, it says which script too. That's no news to whoever has read it.
        ("child-powershell", _) if detail.starts_with(CHILD) => vec![((rule, CHILD), times)],
        _ => vec![((rule, detail), times)],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(findings: &[(Severity, &str)]) -> Again {
        let finding = |(severity, detail): &(Severity, &str)| Finding {
            rule: "a-rule".into(),
            severity: *severity,
            detail: (*detail).into(),
            line: Some(3),
        };
        Again {
            id: Uuid::from_u128(1),
            sha256: "aa".into(),
            completed: true,
            infected: None,
            findings: findings.iter().map(finding).collect(),
            not_exercised: vec![],
            windows_reads: vec![],
        }
    }
    #[test]
    fn at_agn_01_a_finding_that_only_says_more_is_no_news() {
        let later = |detail: &str| Later {
            concern: Concern::Unread,
            reasons: vec![Finding {
                rule: "child-powershell".into(),
                severity: Severity::Medium,
                detail: detail.into(),
                line: None,
            }],
        };
        let before = later("Starts another copy of PowerShell");
        for now in [
            "Starts another copy of PowerShell: $PSScriptRoot\\Two.ps1",
            "Starts another copy of PowerShell to run a command",
        ] {
            assert!(!later(now).adds_to(&before), "{now}");
        }
        assert!(later("Starts another copy of PowerShell: Two.ps1 (3 times)").adds_to(&before));
    }
    #[test]
    fn only_what_nobody_knew_is_news() {
        let plain = WithoutReview::Plain;
        let risky = file(&[
            (Severity::Medium, "Runs Remove-Item"),
            (Severity::Info, "A note"),
        ]);
        assert_eq!(file(&[]).later("a.ps1", false, plain, &[], &[]), None);
        // Nobody read it, so somebody should now. Only the reason for that is shown.
        let later = risky.later("a.ps1", false, plain, &[], &[]).unwrap();
        assert_eq!((later.concern, later.reasons.len()), (Concern::Unread, 1));
        // A person already read it and said yes.
        assert_eq!(risky.later("a.ps1", true, plain, &[], &[]), None);
        // Malware, or something that's always blocked, matters whoever approved it.
        let blocked = file(&[
            (Severity::High, "Downloads and runs"),
            (Severity::Medium, "x"),
        ]);
        for read in [true, false] {
            let later = blocked.later("a.ps1", read, plain, &[], &[]).unwrap();
            assert_eq!((later.concern, later.reasons.len()), (Concern::Harmful, 1));
        }
        let mut infected = file(&[]);
        infected.infected = Some("Win.Trojan.Example".into());
        for name in ["a.ps1", "a.xlsm", "Setup.msi"] {
            let later = infected.later(name, true, plain, &[], &[]).unwrap();
            assert!(
                later.reasons[0].detail.contains("Win.Trojan.Example"),
                "{name}"
            );
        }
        // What the sandbox says about scripts says nothing about other kinds of file. Brigalow's own rules do.
        assert_eq!(risky.later("a.exe", false, plain, &[], &[]), None);
        let ours = &blocked.findings;
        for name in ["a.exe", "a.xlsm", "Setup.msi"] {
            let later = file(&[]).later(name, true, plain, &[], ours).unwrap();
            assert_eq!((later.concern, later.reasons.len()), (Concern::Harmful, 1));
            // Whoever approved it was asked about anything less.
            assert_eq!(
                file(&[]).later(name, true, plain, &[], &risky.findings),
                None
            );
        }
        assert_eq!(file(&[]).later("a.ps1", true, plain, &[], ours), None);
    }
    #[test]
    fn windows_reports_follow_the_organisations_choice() {
        let mut report = file(&[]);
        report.windows_reads = vec!["Get-Service".into()];
        assert_eq!(
            report.later("a.ps1", false, WithoutReview::Reports, &[], &[]),
            None
        );
        for choice in [WithoutReview::Plain, WithoutReview::Nothing] {
            let later = report.later("a.ps1", false, choice, &[], &[]).unwrap();
            assert_eq!(later.concern, Concern::Unread);
            // One that was tried on Windows was signed because of that, so it isn't news the next day.
            let tried = ["Get-Service".to_string()];
            assert_eq!(report.later("a.ps1", false, choice, &tried, &[]), None);
        }
        // Having people read everything from now on doesn't make every old script news.
        assert_eq!(
            file(&[]).later("a.ps1", false, WithoutReview::Nothing, &[], &[]),
            None
        );
    }
    #[test]
    fn the_same_news_isnt_news_twice() {
        let of = |f: &[(Severity, &str)]| {
            file(f)
                .later("a.ps1", false, WithoutReview::Plain, &[], &[])
                .unwrap()
        };
        let (one, two) = (
            of(&[(Severity::Medium, "x")]),
            of(&[(Severity::Medium, "x"), (Severity::Medium, "y")]),
        );
        assert!(!one.adds_to(&one) && !one.adds_to(&two) && two.adds_to(&one));
        assert!(of(&[(Severity::High, "x")]).adds_to(&one));
        let thrice = of(&[(Severity::Medium, "x (3 times)")]);
        assert!(thrice.adds_to(&one) && !one.adds_to(&thrice) && !thrice.adds_to(&thrice));
        assert!(of(&[(Severity::Medium, "x (three times)")]).adds_to(&one));
        let commands = |names: &[&str]| {
            let mut f = file(&[]);
            f.not_exercised = names.iter().map(|n| n.to_string()).collect();
            f.later("a.ps1", false, WithoutReview::Plain, &[], &[])
                .unwrap()
        };
        let (few, many) = (commands(&["Get-A"]), commands(&["Get-A", "Get-B"]));
        assert!(!few.adds_to(&many) && many.adds_to(&few));
        // Nothing is left out, however many there are.
        let every: Vec<String> = (0..40).map(|n| format!("thing {n}")).collect();
        let every: Vec<(Severity, &str)> = every
            .iter()
            .map(|e| (Severity::Medium, e.as_str()))
            .collect();
        assert!(of(&every).adds_to(&of(&every[..39])));
    }
    #[test]
    fn a_check_that_didnt_finish_can_only_find_harm() {
        let mut partly = file(&[(Severity::Medium, "x")]);
        partly.completed = false;
        assert_eq!(
            partly.later("a.ps1", false, WithoutReview::Plain, &[], &[]),
            None
        );
        partly.infected = Some("Win.Trojan.Example".into());
        let later = partly
            .later("a.ps1", true, WithoutReview::Plain, &[], &[])
            .unwrap();
        assert_eq!(later.concern, Concern::Harmful);
        let mut blocked = file(&[(Severity::High, "x")]);
        blocked.completed = false;
        assert!(blocked
            .later("a.ps1", true, WithoutReview::Plain, &[], &[])
            .is_some());
    }
    #[test]
    fn an_answer_has_to_be_about_what_was_sent() {
        let nonce = Uuid::from_u128(9);
        let good = Answer {
            version: 1,
            nonce,
            kit: "rules 1, malware 2".into(),
            files: vec![file(&[])],
        };
        let sent = [(Uuid::from_u128(1), "aa".to_string())];
        assert!(good.check(nonce, &sent).is_ok());
        // A file it says nothing about is just not checked.
        let none = Answer {
            files: vec![],
            ..good.clone()
        };
        assert!(none.check(nonce, &sent).is_ok());
        assert!(good.check(Uuid::from_u128(8), &sent).is_err());
        assert!(good
            .check(nonce, &[(Uuid::from_u128(1), "bb".into())])
            .is_err());
        assert!(good
            .check(nonce, &[(Uuid::from_u128(2), "aa".into())])
            .is_err());
        let wrong = [
            Answer {
                version: 2,
                ..good.clone()
            },
            Answer {
                kit: String::new(),
                ..good.clone()
            },
            Answer {
                kit: "a\nb".into(),
                ..good.clone()
            },
            Answer {
                files: vec![file(&[]), file(&[])],
                ..good.clone()
            },
        ];
        for answer in wrong {
            assert!(answer.check(nonce, &sent).is_err(), "{answer:?}");
        }
        // A long story could fill the audit log.
        let long = "x".repeat(2001);
        let mut told = good.clone();
        told.files = vec![file(&[(Severity::Medium, &long)])];
        assert!(told.check(nonce, &sent).is_err());
        told.files = vec![file(&[(Severity::Medium, &long[..2000])])];
        assert!(told.check(nonce, &sent).is_ok());
        told.files[0].not_exercised = vec![long];
        assert!(told.check(nonce, &sent).is_err());
    }
}
