//! Signed files, looked at again with today's rules and list of malware. Nothing here can sign anything. It only says
//! when something already signed wouldn't be today.
use crate::intake::{kind, Finding, Kind, Severity, WithoutReview};
use serde::{Deserialize, Serialize};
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
}
/// Something nobody knew when the file was signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Later {
    pub concern: Concern,
    pub reasons: Vec<Finding>,
}
/// Enough to say why. The rest are on the file's page after someone uploads it again.
const MOST_REASONS: usize = 20;

impl Answer {
    /// Ties an answer to the files that were sent, and refuses one that doesn't fit.
    pub fn check(&self, nonce: Uuid, sent: &[(Uuid, String)]) -> Result<(), &'static str> {
        let fits = |a: &Again| {
            a.findings.len() <= 200
                && a.not_exercised.len() <= 200
                && a.windows_reads.len() <= 200
                && sent
                    .iter()
                    .any(|(id, hash)| *id == a.id && *hash == a.sha256)
        };
        let mut ids: Vec<Uuid> = self.files.iter().map(|f| f.id).collect();
        ids.sort_unstable();
        ids.dedup();
        let kit = (1..=200).contains(&self.kit.len()) && !self.kit.chars().any(char::is_control);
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
    /// What someone should know now. `read` is whether a person approved it, and `choice` is what the organisation lets
    /// through without one.
    pub fn later(&self, name: &str, read: bool, choice: WithoutReview) -> Option<Later> {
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
                untested.extend(self.windows_reads.iter().cloned());
            }
            if !untested.is_empty() {
                let detail = format!(
                    "These commands couldn\u{2019}t be tested in the sandbox: {}",
                    untested.join(", ")
                );
                reasons.push(finding("not-exercised", Severity::Medium, detail));
            }
        }
        let worst = reasons.iter().map(|r| r.severity).max()?;
        let (concern, least) = match worst {
            Severity::High => (Concern::Harmful, Severity::High),
            // Whoever approved it was asked about these, or about others like them.
            Severity::Medium if !read => (Concern::Unread, Severity::Medium),
            _ => return None,
        };
        reasons.retain(|r| r.severity >= least);
        reasons.truncate(MOST_REASONS);
        Some(Later { concern, reasons })
    }
}
impl Later {
    /// Whether this says anything that wasn't already in the last one.
    pub fn adds_to(&self, before: &Later) -> bool {
        let known = |r: &Finding| {
            let same = |b: &Finding| b.rule == r.rule && b.detail == r.detail;
            before.reasons.iter().any(same)
        };
        self.concern != before.concern || !self.reasons.iter().all(known)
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
    fn only_what_nobody_knew_is_news() {
        let plain = WithoutReview::Plain;
        let risky = file(&[
            (Severity::Medium, "Runs Remove-Item"),
            (Severity::Info, "A note"),
        ]);
        assert_eq!(file(&[]).later("a.ps1", false, plain), None);
        // Nobody read it, so somebody should now. Only the reason for that is shown.
        let later = risky.later("a.ps1", false, plain).unwrap();
        assert_eq!((later.concern, later.reasons.len()), (Concern::Unread, 1));
        // A person already read it and said yes.
        assert_eq!(risky.later("a.ps1", true, plain), None);
        // Malware, or something that's always blocked, matters whoever approved it.
        let blocked = file(&[
            (Severity::High, "Downloads and runs"),
            (Severity::Medium, "x"),
        ]);
        for read in [true, false] {
            let later = blocked.later("a.ps1", read, plain).unwrap();
            assert_eq!((later.concern, later.reasons.len()), (Concern::Harmful, 1));
        }
        let mut infected = file(&[]);
        infected.infected = Some("Win.Trojan.Example".into());
        for name in ["a.ps1", "a.xlsm", "Setup.msi"] {
            let later = infected.later(name, true, plain).unwrap();
            assert!(
                later.reasons[0].detail.contains("Win.Trojan.Example"),
                "{name}"
            );
        }
        // Script rules say nothing about other kinds of file.
        assert_eq!(risky.later("a.exe", false, plain), None);
    }
    #[test]
    fn windows_reports_follow_the_organisations_choice() {
        let mut report = file(&[]);
        report.windows_reads = vec!["Get-Service".into()];
        assert_eq!(report.later("a.ps1", false, WithoutReview::Reports), None);
        for choice in [WithoutReview::Plain, WithoutReview::Nothing] {
            let later = report.later("a.ps1", false, choice).unwrap();
            assert_eq!(later.concern, Concern::Unread);
        }
        // Having people read everything from now on doesn't make every old script news.
        assert_eq!(
            file(&[]).later("a.ps1", false, WithoutReview::Nothing),
            None
        );
    }
    #[test]
    fn the_same_news_isnt_news_twice() {
        let of =
            |f: &[(Severity, &str)]| file(f).later("a.ps1", false, WithoutReview::Plain).unwrap();
        let (one, two) = (
            of(&[(Severity::Medium, "x")]),
            of(&[(Severity::Medium, "x"), (Severity::Medium, "y")]),
        );
        assert!(!one.adds_to(&one) && !one.adds_to(&two) && two.adds_to(&one));
        assert!(of(&[(Severity::High, "x")]).adds_to(&one));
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
    }
}
