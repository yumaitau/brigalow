//! Explains where a script or request is up to: what happened, why, who decided, when, and what
//! to do next. Display only. Nothing here decides anything.
use crate::{
    intake::Reading,
    people::{starting, People},
};
use brigalow_core::{
    approvals::{Approval, Decision, WhyNot},
    intake::{self, kind, Kind, Severity, State},
    policy::MISTAKEN,
    rbac::Principal,
};
use brigalow_store::{
    approvals::{Decided, Progress},
    intake::{display_state, Listed},
};
use std::fmt;
use uuid::Uuid;

/// A moment, written in UTC. `times.js` shows it in the reader's own time zone.
#[derive(Clone, Copy)]
pub(crate) struct When(pub i64);
impl fmt::Display for When {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Ok(t) = time::OffsetDateTime::from_unix_timestamp(self.0) else {
            return Ok(());
        };
        let (year, month, day, hour, minute) = (t.year(), t.month(), t.day(), t.hour(), t.minute());
        write!(
            f,
            "<time datetime=\"{year:04}-{:02}-{day:02}T{hour:02}:{minute:02}:{:02}Z\">{day} {} {year}, {hour:02}:{minute:02} UTC</time>",
            u8::from(month),
            t.second(),
            &month.to_string()[..3],
        )
    }
}
impl When {
    /// For a spreadsheet, which can't use our tag.
    pub(crate) fn plain(&self) -> String {
        let Ok(t) = time::OffsetDateTime::from_unix_timestamp(self.0) else {
            return String::new();
        };
        let (date, time) = (t.date(), t.time());
        format!("{date} {:02}:{:02}", time.hour(), time.minute())
    }
}
// Only digits, month names and our own tag.
impl askama::filters::HtmlSafe for When {}

pub(crate) enum Value {
    Text(String),
    /// Someone's own words.
    Quote(String),
    /// What the checks found, with the line each one is on and how to fix it.
    Findings(Vec<Found>),
    Time(When),
}
pub(crate) struct Found {
    pub detail: String,
    /// Where it is, and a link to there.
    pub line: Option<(String, String)>,
    /// Left out if the same advice is already above.
    pub fix: Option<&'static str>,
}
/// How to fix what blocked a script. The Help page has the same words, and a test holds them together.
pub(crate) fn fix(rule: &str) -> Option<&'static str> {
    Some(match rule {
        "syntax-error" => "There\u{2019}s a typing mistake. Open the script in Visual Studio Code or PowerShell ISE, which underline it in red.",
        "download-and-run" => "Download that code yourself, read it, put it in your script and upload the result.",
        "hidden-code" => "Replace the encoded text with the ordinary commands it stands for.",
        "encoded-command" => "Write the command in plain text instead of using -EncodedCommand.",
        "system-tool-abuse" => "Use a PowerShell command instead of certutil, bitsadmin, mshta and similar tools. For example, use Get-FileHash instead of certutil.",
        "defender-tamper" => "Take it out. Ask your IT team to change those settings centrally.",
        "credential-theft" => "Take the name out, even if it\u{2019}s only in a comment.",
        "amsi-bypass" => "Take it out. If you didn\u{2019}t write that part, don\u{2019}t run the script, and tell your IT security team.",
        "log-tamper" => "Take it out.",
        "threat-list" => "Don\u{2019}t open the address. If you didn\u{2019}t write that part, don\u{2019}t run the script, and tell your IT security team. If you know the address is safe, ask them to have it left out.",
        "reflective-load" | "native-injection" => "Take it out, or ask your IT team for another way to do the job.",
        _ => return None,
    })
}
pub(crate) struct Outcome {
    pub headline: String,
    /// One paragraph, while there's still something to wait for.
    pub intro: String,
    pub rows: Vec<(&'static str, Value)>,
    /// Uploading it again is the way forward.
    pub again: bool,
}
impl Outcome {
    /// It couldn't be signed because of its key, and uploads have a working one again. Nobody has to wait for the
    /// administrator any more.
    pub(crate) fn has_a_new_key(&mut self, uploader: Option<&str>) {
        let next = match uploader {
            None => "There\u{2019}s a working signing key now, so upload it again.".into(),
            Some(name) => {
                format!("There\u{2019}s a working signing key now, so {name} can upload it again.")
            }
        };
        for (label, value) in &mut self.rows {
            if *label == NEXT {
                *value = text(next.clone());
            }
        }
        self.again = true;
    }
    /// The checks have found something since, so this can't sound as sure as it did.
    pub(crate) fn no_longer_sure(&mut self) {
        self.headline = "The signed copy".into();
        for (_, value) in &mut self.rows {
            if let Value::Text(text) = value {
                *text = text.replace(
                    "They found nothing risky.",
                    "They found nothing risky at the time.",
                );
            }
        }
    }
    /// It's waiting for a reviewer, but the key it needs can't sign, so there's nothing to gain by reading it.
    pub(crate) fn cannot_sign(noun: &str, can_decide: bool, why: &'static str) -> Self {
        let next = match can_decide {
            true => "Nothing. It comes off your list by itself soon. It can be sent again when your organisation has a new key.",
            false => "When your organisation has a new key, it can be sent again.",
        };
        Self {
            headline: format!("This {noun} can\u{2019}t be signed"),
            intro: String::new(),
            rows: vec![("Why", text(why)), (NEXT, text(next))],
            again: false,
        }
    }
    /// It's signed, but the key that signed it has been turned off, perhaps because someone stole it.
    pub(crate) fn key_off(&mut self, noun: &str) {
        self.headline = format!("Downloads of this {noun} have stopped");
        self.rows.retain(|(label, _)| *label != NEXT);
        let why = "Your organisation has turned off the key that signed it.";
        self.rows.insert(0, ("Why", text(why)));
        let copy = "Ask your IT security team before you use it.";
        self.rows.push(("If you have a copy", text(copy)));
        let next = "When your organisation has a new key, upload the original again.";
        self.rows.push((NEXT, text(next)));
    }
    /// It couldn't be signed because of the key for its build record, and not the one that signs.
    pub(crate) fn record_key_off(&mut self) {
        for (label, value) in &mut self.rows {
            if *label == "Why" {
                *value = text("Your organisation has turned off the key for its build record.");
            }
        }
    }
    /// The usual checks are done, and this one takes much longer.
    pub fn on_windows(&mut self) {
        self.intro = "The other checks are done, and now it\u{2019}s being tried on Windows. This often takes six minutes, and can take 15 or more if others are ahead of it. You can leave this page.".into();
    }
    /// Whether the signature outlives the certificate that made it. `ends` is when the certificate does, if it has no
    /// timestamp to prove that it was signed before then.
    pub fn works_until(&mut self, ends: Option<i64>, now: i64) {
        let Some(ends) = ends else {
            let lasts = "It has a timestamp, so it keeps working after the certificate expires.";
            self.rows.push(("How long it works", text(lasts)));
            return;
        };
        let (label, advice) = match ends > now {
            true => ("Stops working", "It has no timestamp, so it works only until the certificate expires. Upload the original again before then to get a new copy."),
            false => ("Stopped working", "The certificate has expired, and it has no timestamp to prove it was signed before that. Upload the original again to get a new copy."),
        };
        self.rows.push((label, Value::Time(When(ends))));
        self.rows.push(("Why", text(advice)));
    }
    /// Says how long someone has to download it, and what happens then.
    pub fn kept_until(&mut self, until: i64) {
        self.rows
            .push(("Download it before", Value::Time(When(until))));
        let gone = "Brigalow deletes its copy after that. It can\u{2019}t touch yours.";
        self.rows.push(("Good to know", text(gone)));
    }
}
fn text(value: impl Into<String>) -> Value {
    Value::Text(value.into())
}
fn time(at: Option<i64>) -> Option<(&'static str, Value)> {
    at.map(|at| ("When", Value::Time(When(at))))
}
const NEXT: &str = "What to do next";
// The checks can take an example for a real one, so none of these say for certain that it is.
const STORED_PASSWORD: &str =
    "It looks like it has a password or key written in it. If that\u{2019}s a real one, don\u{2019}t wait for the reviewer.";
const STORED_PASSWORD_FIX: &str = "Change that password or key now, wherever it\u{2019}s used, because Brigalow keeps this file. Then have the script ask for it with Get-Credential, or get it from a vault, and upload the new version.";
const STORED_PASSWORD_REVIEW: &str = "It looks like it has a password or key written in it. If that\u{2019}s a real one, reject this and ask for it to be changed and taken out. Everyone who gets a signed copy could read it.";

/// A script's state, telling a reviewer's "no" apart from a fault that also stopped signing.
pub(crate) fn state(listed: &Listed) -> &str {
    match display_state(listed) {
        "rejected" if listed.request.as_ref().is_some_and(withdrawn) => "withdrawn",
        "rejected" if !listed.request.as_ref().is_some_and(by_a_person) => "failed",
        state => state,
    }
}
pub(crate) fn by_a_person(progress: &Progress) -> bool {
    progress.failure.as_deref() == Some("approval_denied")
}
/// Whether whoever sent it took it back.
pub(crate) fn withdrawn(progress: &Progress) -> bool {
    progress.failure.as_deref() == Some(brigalow_core::policy::WITHDRAWN)
}
pub(crate) fn denial(p: &Progress) -> Option<&Decided> {
    p.decisions.iter().find(|d| d.decision == Decision::Deny)
}
fn approvals(p: &Progress) -> impl Iterator<Item = &Decided> {
    p.decisions
        .iter()
        .filter(|d| d.decision == Decision::Approve && d.counts)
}
pub(crate) fn all_of(names: Vec<String>) -> String {
    match names.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}
/// Who approved something, or `None` if no person had to.
pub(crate) fn approved_by(listed: &Listed, people: &People) -> Option<String> {
    let approved = listed.request.iter().flat_map(approvals);
    let names: Vec<_> = approved.map(|d| people.mention(&d.actor)).collect();
    (!names.is_empty()).then(|| all_of(names))
}
/// What to call an upload. An Office file is more than its macros, so it's never a script.
pub(crate) fn noun(name: &str) -> &'static str {
    let ends = |end: &str| name.to_lowercase().ends_with(end);
    match kind(name) {
        Kind::Script => "script",
        Kind::Macros => "file",
        Kind::Program if ends(".msi") => "installer",
        Kind::Program if ends(".dll") => "library",
        Kind::Program if ends(".ocx") => "ActiveX control",
        Kind::Program => "program",
    }
}
/// Whether this ended because of the key it was to be signed with.
pub(crate) fn lost_its_key(listed: &Listed) -> bool {
    let request = listed.request.as_ref().and_then(|r| r.failure.as_deref());
    let code = request.or(listed.intake.failure.as_deref());
    matches!(
        code,
        Some("key_off" | "certificate_expired" | "certificate_revoked")
    ) && matches!(state(listed), "failed" | "rejected")
}
/// What an approved file has to wait for, if a service it needs is away, in plain words.
pub(crate) fn waiting_for(listed: &Listed) -> Option<&'static str> {
    let signing = listed.request.as_ref().filter(|r| r.state == "signing");
    signing
        .and_then(|r| r.failure.as_deref())
        .map(|f| fault(f).0)
}
/// Whether it's been on its way to a signature for over a minute. That only takes seconds, unless the server stopped.
pub(crate) fn held_up(listed: &Listed, now: i64) -> bool {
    let signing = listed.request.as_ref().filter(|r| r.state == "signing");
    signing.is_some_and(|r| {
        let approved = r.decisions.iter().map(|d| d.at).max();
        let ready = approved.or(listed.checked_at);
        ready.is_some_and(|at| now - at > 60)
    })
}
/// Its state for a build or an editor. They keep asking while a file is being signed, because that only takes seconds. One
/// that has to wait for a service could take hours, so they're told what they'd be told if a person still had to decide:
/// stop here, and collect it next time. Copies of the sending script that are already out there understand that too.
pub(crate) fn state_for_builds(listed: &Listed) -> &str {
    match waiting_for(listed) {
        Some(_) => "awaiting_approval",
        None => state(listed),
    }
}
/// Stored failure codes in plain words, and whether trying again could help.
fn fault(code: &str) -> (&'static str, bool) {
    match code {
        "scan_interrupted" => ("The checks were interrupted.", true),
        "antivirus_incomplete" => ("The malware scan didn\u{2019}t finish.", true),
        "scan_report_binding" | "scan_report_size" | "sandbox_report_invalid" => (
            "The sandbox sent back a result that couldn\u{2019}t be trusted.",
            true,
        ),
        "signing_unavailable"
        | "store_unavailable"
        | "signing_request_failed"
        | "signing_or_timestamp_failed" => ("The signing service didn\u{2019}t respond.", true),
        MISTAKEN => (
            "A reviewer rejected it by mistake, and has said so.",
            true,
        ),
        "signing_interrupted" | "signing_outcome_unknown" | "gate_interrupted" => ("Signing was interrupted.", true),
        "macros_unreadable" => ("The macros couldn\u{2019}t be read.", true),
        "program_unreadable" => ("The file couldn\u{2019}t be read.", true),
        "threat_check_failed" => ("The threat list check didn\u{2019}t finish.", true),
        "stopped_check_failed" => (
            "Brigalow couldn\u{2019}t find out whether this file was stopped before.",
            true,
        ),
        "policy_changed" => ("The signing policy changed while this was waiting.", true),
        "gate_failed" => ("A required automatic check failed.", false),
        "release_window_required_or_exhausted" => ("No release window was open.", false),
        "key_off" => ("Your organisation has turned off the signing key.", false),
        "record_changed" => (
            "What was waiting to be signed no longer matched what was uploaded and approved.",
            false,
        ),
        "approver_blocked" => (
            "Someone who approved this isn\u{2019}t an approver any more, so it needs a new decision.",
            true,
        ),
        "certificate_expired" => ("The signing certificate has expired.", false),
        "certificate_revoked" => (
            "The certificate authority has revoked the signing certificate.",
            false,
        ),
        "revocation_unknown" => (
            "Brigalow can\u{2019}t tell whether the signing certificate was revoked.",
            true,
        ),
        "timestamp_unavailable" => ("The timestamp service isn\u{2019}t available.", true),
        "build_record_key_unavailable" => (
            "The key for build records is off where your organisation keeps it, or can\u{2019}t be reached.",
            true,
        ),
        "timestamp_untrusted" => (
            "The timestamp service sent an answer that couldn\u{2019}t be trusted.",
            true,
        ),
        "intake_policy_invalid" => (
            "Brigalow can\u{2019}t find the signing policy that uploads need. An administrator can see its name on the Policies page.",
            false,
        ),
        "intake_not_configured"
        | "key_binding"
        | "algorithm"
        | "unknown_policy_or_project" => (
            "The signing key or policy isn\u{2019}t set up correctly.",
            false,
        ),
        "role" => (
            "This account isn\u{2019}t allowed to use the signing policy.",
            false,
        ),
        // Only an API token or a trusted pipeline is for one policy. Every one stops at once when the key is replaced.
        "scope" => (
            "The build that sent it is set up for a signing policy that uploads don\u{2019}t use now. That happens when the signing key is replaced. An administrator has to give it a new API token, or put the new policy in pipelines.json.",
            false,
        ),
        "attestation_claims_required" => (
            "Only a build can use this signing policy, and its build system has to send all the details for a signed build record.",
            false,
        ),
        c if c.starts_with("claim:") || c.ends_with("_required") => (
            "This account isn\u{2019}t allowed to use the signing policy.",
            false,
        ),
        c if c.starts_with("sandbox") => {
            ("The sandbox didn\u{2019}t start, or stopped early.", true)
        }
        _ => ("Something went wrong before it could be signed.", true),
    }
}
/// How a request ended. `noun` is what the reader calls it, and `again` how they'd retry.
fn ended(
    state: &str,
    progress: &Progress,
    requester: &str,
    people: &People,
    (noun, again): (&str, &str),
) -> Option<Outcome> {
    let mine = people.viewer() == requester;
    let (mut rows, mut retry) = (vec![], state != "signed");
    let headline = match state {
        "signed" => {
            let approvers: Vec<_> = approvals(progress).map(|d| people.full(&d.actor)).collect();
            rows.push((
                "Approved by",
                text(if approvers.is_empty() {
                    "Brigalow\u{2019}s automatic checks. They found nothing risky.".into()
                } else {
                    all_of(approvers)
                }),
            ));
            rows.extend(time(progress.closed_at));
            format!("This {noun} is signed")
        }
        "rejected" if by_a_person(progress) => {
            let denial = denial(progress);
            let reason = denial.and_then(|d| d.reason.clone());
            let who = denial.map(|d| people.short(&d.actor));
            let by_me = who.as_deref() == Some("You");
            let reviewer = who.as_deref().unwrap_or("your reviewer");
            let next = if by_me {
                format!(
                    "Nothing. {} can see your reason here. If they fix it, they\u{2019}ll need to {again}.",
                    people.short(requester)
                )
            } else if !mine {
                format!(
                    "Nothing. {} can fix it and {again}.",
                    people.short(requester)
                )
            } else if reason
                .as_deref()
                .is_some_and(brigalow_core::approvals::explains)
            {
                format!("Make that change, then {again}. If anything isn\u{2019}t clear, ask {reviewer}.")
            } else {
                format!("Ask {reviewer} what needs to change, then {again}.")
            };
            rows.push((
                "Why",
                reason.map_or_else(|| text("No reason was recorded."), Value::Quote),
            ));
            if let Some(d) = denial {
                rows.push(("Rejected by", text(people.full(&d.actor))));
            }
            rows.extend(time(denial.map(|d| d.at).or(progress.closed_at)));
            rows.push((NEXT, text(next)));
            match who {
                _ if by_me => format!("You rejected this {noun}"),
                Some(who) => format!("{who} rejected this {noun}"),
                None => format!("A reviewer rejected this {noun}"),
            }
        }
        "rejected" | "withdrawn" if withdrawn(progress) => {
            let theirs = denial(progress);
            let who = people.short(requester);
            retry = mine;
            if let Some(d) = theirs {
                rows.push(("Why", Value::Quote(d.reason.clone().unwrap_or_default())));
            }
            rows.extend(time(theirs.map(|d| d.at).or(progress.closed_at)));
            let approved = progress
                .decisions
                .iter()
                .filter(|d| d.decision == Decision::Approve);
            let approved: Vec<_> = approved.map(|d| people.full(&d.actor)).collect();
            if !approved.is_empty() {
                rows.push(("Approved before that by", text(all_of(approved))));
            }
            rows.push((
                NEXT,
                text(match mine {
                    true => format!(
                        "Nothing. It won\u{2019}t be signed. When it\u{2019}s right, {again}."
                    ),
                    false => {
                        "Nothing. It won\u{2019}t be signed, and nobody has to decide on it.".into()
                    }
                }),
            ));
            match mine {
                true => format!("You withdrew this {noun}"),
                false => format!("{who} withdrew this {noun}"),
            }
        }
        "expired" => {
            rows.push(("Why", text("Nobody made a decision in time.")));
            let asked = progress.approval.iter().flat_map(Approval::remaining);
            if let Some(names) = people.any_of(asked) {
                rows.push(("It was waiting for", text(starting(&names))));
            }
            rows.extend(time(progress.closed_at));
            rows.push((
                NEXT,
                text(format!(
                    "To ask again, {again}. Let a reviewer know it\u{2019}s waiting."
                )),
            ));
            format!("This {noun} wasn\u{2019}t reviewed in time")
        }
        "rejected" | "failed" => {
            if let Some(d) =
                denial(progress).filter(|_| progress.failure.as_deref() == Some(MISTAKEN))
            {
                rows.push(("Rejected by", text(people.full(&d.actor))));
                rows.push((
                    "They said then",
                    Value::Quote(d.reason.clone().unwrap_or_default()),
                ));
            }
            retry = failure(
                &mut rows,
                progress.failure.as_deref(),
                progress.closed_at,
                again,
            );
            format!("This {noun} couldn\u{2019}t be signed")
        }
        _ => return None,
    };
    Some(Outcome {
        headline,
        intro: String::new(),
        rows,
        again: retry,
    })
}
/// Returns whether trying again could help.
fn failure(
    rows: &mut Vec<(&'static str, Value)>,
    code: Option<&str>,
    at: Option<i64>,
    again: &str,
) -> bool {
    let (why, retry) = fault(code.unwrap_or_default());
    rows.push(("Why", text(why)));
    rows.extend(time(at));
    rows.push((
        NEXT,
        text(if code == Some(MISTAKEN) {
            format!("Please {again}, unchanged. A reviewer has to decide again. A build sends it again by itself the next time it runs.")
        } else if retry {
            format!("Please {again}. If it happens twice, tell your administrator.")
        } else {
            "Tell your administrator. Trying again won\u{2019}t help until they\u{2019}ve fixed it."
                .into()
        }),
    ));
    retry
}
/// For files signed through the API. `None` while there's nothing to report yet.
pub(crate) fn request(progress: &Progress, requester: &str, people: &People) -> Option<Outcome> {
    let words = ("file", "submit it again");
    ended(&progress.state, progress, requester, people, words)
}
pub(crate) fn script(
    listed: &Listed,
    p: &Principal,
    now: i64,
    (page, reading): (usize, &Reading),
    people: &People,
) -> Outcome {
    let wait = |headline: &str, intro: &str| Outcome {
        headline: headline.into(),
        intro: intro.into(),
        rows: vec![],
        again: false,
    };
    let uploader = &listed.intake.principal.actor;
    let kind = kind(&listed.intake.name);
    let words = (noun(&listed.intake.name), "upload it again");
    match (state(listed), &listed.request) {
        ("scanning", _) => wait(
            &format!("Checking this {}", words.0),
            match kind {
                Kind::Macros => "Scanning it for malware and reading its macros. This usually takes a few minutes. If it isn\u{2019}t blocked, it then goes to a reviewer, which can take longer. You can leave this page.",
                Kind::Program => "Scanning it for malware and reading what it says about itself. This usually takes a few minutes. If it isn\u{2019}t blocked, it then goes to a reviewer, which can take longer. You can leave this page.",
                Kind::Script if intake::is_formatting(&listed.intake.name) => "Scanning it for malware and reading the code in it. This usually takes a few minutes. If it isn\u{2019}t blocked, it then goes to a reviewer, which can take longer. You can leave this page.",
                Kind::Script if !intake::can_run(&listed.intake.name) => "Scanning it for malware and reading it. This usually takes a few minutes. You can leave this page.",
                Kind::Script => "Scanning it for malware, reading the code, then running it in a sealed sandbox. This usually takes a few minutes. You can leave this page.",
            },
        ),
        ("signing", Some(progress)) if progress.failure.is_some() => {
            let approved = progress.approval.is_some();
            wait(
                &format!("Waiting to sign this {}", words.0),
                &format!(
                    "{} {} {}",
                    fault(progress.failure.as_deref().unwrap_or_default()).0,
                    match progress.failure.as_deref() {
                        Some("signing_interrupted") => "Brigalow is trying once more.",
                        _ => "Brigalow keeps trying by itself for 24 hours.",
                    },
                    if approved {
                        "Nobody has to approve it again."
                    } else {
                        "You don\u{2019}t have to do anything."
                    }
                ),
            )
        }
        ("signing", Some(_)) if held_up(listed, crate::auth::now()) => wait(
            &format!("Signing this {}", words.0),
            "This is taking longer than usual. Brigalow may have been restarted while it was signing. It tries again by itself within ten minutes, and you don\u{2019}t have to do anything.",
        ),
        ("signing" | "gating", _) => wait(
            &format!("Signing this {}", words.0),
            "The signature is being created. This takes a few seconds.",
        ),
        (
            "awaiting_approval",
            Some(
                progress @ Progress {
                    approval: Some(approval),
                    ..
                },
            ),
        ) => {
            let project = listed.intake.project;
            let mut outcome = waiting(progress, (approval, project), p, now, people, (kind, words.0));
            let verdict = listed.intake.verdict.as_ref();
            if intake::is_formatting(&listed.intake.name) {
                let why = "A person approves every formatting file, because PowerShell runs the code in it whenever someone uses the module.";
                outcome.rows.insert(0, ("Why", text(why)));
            } else if verdict.is_some_and(|v| v.only_by_choice()) {
                let why = "Your organisation has a person read every script. The checks found nothing risky in this one.";
                outcome.rows.insert(0, ("Why", text(why)));
            }
            if verdict.is_some_and(|v| v.reasons.iter().any(|r| r.rule == "stored-password")) {
                if p.actor == *uploader {
                    outcome.intro = STORED_PASSWORD.into();
                    outcome.rows.insert(0, (NEXT, text(STORED_PASSWORD_FIX)));
                } else if approval.may_decide(p, listed.intake.project, now) {
                    outcome.rows.insert(0, ("Before you decide", text(STORED_PASSWORD_REVIEW)));
                }
            }
            outcome
        }
        ("blocked", _) => blocked(listed, page, reading),
        (state, Some(progress)) => {
            let mut outcome = ended(state, progress, uploader, people, words)
                .unwrap_or_else(|| wait("Waiting for a reviewer", ""));
            if let ("signed", Some(at)) = (state, listed.deleted_at) {
                outcome.headline = format!("This {} was signed. Brigalow has since deleted its copy", words.0);
                outcome.rows.push(("Deleted", Value::Time(When(at))));
                outcome.rows.push((NEXT, text("Nothing, if you have the signed copy. It keeps working. If you don\u{2019}t, upload the original to be checked again.")));
            } else if state == "signed" {
                outcome.headline = "The signed copy is ready".into();
                let changing = match kind {
                    Kind::Macros => "Editing the macros",
                    Kind::Program => "Changing it",
                    Kind::Script => "Editing it",
                };
                // The Signed step under this already says when.
                outcome.rows.retain(|(label, _)| *label != "When");
                outcome.rows.push((NEXT, text(format!("Use this copy, not the original. {changing} breaks the signature."))));
            }
            outcome
        }
        _ => {
            let mut rows = vec![];
            let code = listed.intake.failure.as_deref();
            let again = failure(&mut rows, code, listed.checked_at, words.1);
            Outcome {
                headline: "The checks couldn\u{2019}t finish".into(),
                intro: String::new(),
                rows,
                again,
            }
        }
    }
}
/// Whether they approved it once, and that no longer counts. They can approve it again, but their first decision stays.
pub(crate) fn asked_again(progress: &Progress, p: &Principal) -> bool {
    progress
        .decisions
        .iter()
        .any(|d| !d.counts && d.actor == p.actor)
}
fn waiting(
    progress: &Progress,
    (approval, project): (&Approval, Uuid),
    p: &Principal,
    now: i64,
    people: &People,
    (kind, noun): (Kind, &str),
) -> Outcome {
    let mut rows = vec![];
    let (headline, intro) = if approval.may_decide(p, project, now) {
        let headline = match kind {
            Kind::Macros => "These macros need your decision".into(),
            _ => format!("This {noun} needs your decision"),
        };
        (headline, String::new())
    } else {
        rows.push((
            "Waiting for",
            text(people.whom_to_ask(approval, project).unwrap_or_else(|| {
                "Nobody can approve it yet. Ask your administrator to add a reviewer.".into()
            })),
        ));
        (
            "Waiting for a reviewer".into(),
            match approval.why_not(p, project) {
                Some(WhyNot::OwnRequest) => "This is your own request, so you can\u{2019}t approve it. The decision will show here. If you\u{2019}ve found a mistake, withdraw it below, then upload the corrected one.",
                Some(WhyNot::AlreadyDecided) => "You\u{2019}ve approved it. It needs another reviewer too. If you see a problem before then, you can still reject it.",
                _ => "You aren\u{2019}t one of its reviewers, so you don\u{2019}t need to do anything.",
            }
            .into(),
        )
    };
    if approval.rule.required > 1 {
        let so_far: Vec<_> = approvals(progress)
            .map(|d| people.mention(&d.actor))
            .collect();
        let so_far = match so_far.len() {
            0 => format!("None of the {} it needs", approval.rule.required),
            n => format!("{n} of {}: {}", approval.rule.required, all_of(so_far)),
        };
        rows.push(("Approvals so far", text(so_far)));
    }
    let gone = progress
        .decisions
        .iter()
        .filter(|d| !d.counts && d.actor != p.actor);
    let gone: Vec<_> = gone.map(|d| people.mention(&d.actor)).collect();
    if !gone.is_empty() {
        let why = match approval.rule.has_groups() && !approval.rule.any_reviewer() {
            true => "couldn\u{2019}t tell that they\u{2019}re still an approver in the policy\u{2019}s group",
            false => "couldn\u{2019}t tell that they\u{2019}re still an approver",
        };
        rows.push(("No longer counts", text(format!("The approval from {}. Before signing it, Brigalow checked again, and {why}. The file hasn\u{2019}t changed. They can approve it again if they are, or someone else can.", all_of(gone)))));
    }
    if asked_again(progress, p) && approval.may_decide(p, project, now) {
        let why = match approval.rule.has_groups() && !approval.rule.any_reviewer() {
            true => "You approved this before. When Brigalow checked again, your organisation\u{2019}s sign-in hadn\u{2019}t confirmed you for 12 hours, or you weren\u{2019}t an approver in the policy\u{2019}s group.",
            false => "You approved this before. When Brigalow checked again, your organisation\u{2019}s sign-in hadn\u{2019}t confirmed you for 12 hours, or you weren\u{2019}t an approver.",
        };
        rows.push(("Why you again", text(why)));
    }
    rows.push(("Decide by", Value::Time(When(approval.expires_at))));
    Outcome {
        headline,
        intro,
        rows,
        again: false,
    }
}
/// What blocked it.
pub(crate) fn stops(listed: &Listed) -> Vec<&brigalow_core::intake::Finding> {
    let reasons = listed.intake.verdict.iter().flat_map(|v| &v.reasons);
    reasons.filter(|r| r.severity == Severity::High).collect()
}
/// How to fix each thing that blocked a script, in the same order. The same advice is only given once.
pub(crate) fn fixes(listed: &Listed) -> Vec<Option<&'static str>> {
    let stops = stops(listed);
    let has = |rule: &str| stops.iter().any(|r| r.rule == rule);
    let script = kind(&listed.intake.name) == Kind::Script;
    let mut given = std::collections::HashSet::new();
    let one = |r: &&brigalow_core::intake::Finding| {
        // Nobody should be told to fetch or fix something that's known to be harmful.
        let harmful = has("antivirus") || (has("threat-list") && r.rule == "download-and-run");
        let fix = fix(&r.rule).filter(|_| script && !harmful)?;
        given.insert(fix).then_some(fix)
    };
    stops.iter().map(one).collect()
}
fn blocked(listed: &Listed, page: usize, reading: &Reading) -> Outcome {
    let stops = stops(listed);
    let malware = stops.iter().any(|r| r.rule == "antivirus");
    let kind = kind(&listed.intake.name);
    let (headline, next) = if malware {
        (
            "Blocked: this file matches known malware",
            // Opening an Office file is what runs its macros.
            if kind == Kind::Macros {
                "Don\u{2019}t open it or upload it again. Tell your IT security team now."
            } else {
                "Don\u{2019}t run it or upload it again. Tell your IT security team now."
            },
        )
    } else if stops.iter().any(|r| r.rule == "stopped-before") {
        (
            "Blocked: someone stopped this file",
            "Don\u{2019}t use it. Brigalow won\u{2019}t sign this exact file again. Once what\u{2019}s wrong has been fixed, upload the changed file.",
        )
    } else if stops.iter().all(|r| r.rule == "syntax-error") {
        (
            "Blocked: PowerShell can\u{2019}t read this script",
            "Fix the lines above, then upload it again.",
        )
    } else {
        (
            "Blocked by the automatic checks",
            match kind {
                Kind::Macros => "If you didn\u{2019}t write these macros, don\u{2019}t open the file. Ask the person who did, or tell your IT security team. If you wrote them, change the code named above, then upload it again.",
                Kind::Program => "Don\u{2019}t run it. If a supplier made it, tell your IT security team, then send the supplier the reason above and ask for a new version. If your team built it, take out what\u{2019}s named above and upload the new version.",
                Kind::Script => "Change the lines above, then upload it again. If someone else wrote it, ask them to. If you don\u{2019}t know where it came from, don\u{2019}t run it.",
            },
        )
    };
    let mut rows = vec![
        (
            "Why",
            Value::Findings(
                stops
                    .iter()
                    .zip(fixes(listed))
                    .map(|(r, fix)| Found {
                        detail: crate::intake::visible_line(&r.detail),
                        line: r
                            .line
                            .map(|l| (reading.place(l), crate::intake::line_link(l, page))),
                        fix,
                    })
                    .collect(),
            ),
        ),
        (
            "Blocked by",
            text("Brigalow\u{2019}s automatic checks. Nobody can override them."),
        ),
    ];
    rows.extend(time(listed.checked_at));
    rows.push((NEXT, text(next)));
    Outcome {
        headline: headline.into(),
        intro: String::new(),
        rows,
        again: !malware,
    }
}
/// For a list, when a build's file ended because a key was turned off.
const EITHER_KEY: &str =
    "Your organisation has turned off the signing key, or the key for its build record.";
/// The same story in a few words, for lists.
pub(crate) fn note(listed: &Listed, p: &Principal, now: i64, people: &People) -> String {
    let progress = listed.request.as_ref();
    match state(listed) {
        "scanning" => "Usually takes a few minutes".into(),
        "signing" if progress.is_some_and(|p| p.failure.is_some()) => fault(
            progress
                .and_then(|p| p.failure.as_deref())
                .unwrap_or_default(),
        )
        .0
        .into(),
        "signing" | "gating" => "Creating the signature".into(),
        "awaiting_approval" => {
            let Some(approval) = progress.and_then(|r| r.approval.as_ref()) else {
                return String::new();
            };
            if approval.may_decide(p, listed.intake.project, now) {
                return "Waiting for you".into();
            }
            people.who_can(approval, listed.intake.project).map_or_else(
                || "Nobody can approve it yet".into(),
                |names| format!("Waiting for {names}"),
            )
        }
        "blocked" => listed
            .intake
            .verdict
            .iter()
            .flat_map(|v| &v.reasons)
            .find(|r| r.severity == Severity::High)
            .map(|r| brief(&crate::intake::visible_line(&r.detail)))
            .unwrap_or_default(),
        // A build's file can need two keys. Its own page looks up which one it was.
        "failed"
            if progress.is_some_and(|p| p.failure.as_deref() == Some("key_off"))
                && brigalow_core::build::Build::of(&listed.intake.principal).is_some() =>
        {
            EITHER_KEY.into()
        }
        state => match progress {
            Some(progress) => settled(state, progress, people),
            None => fault(listed.intake.failure.as_deref().unwrap_or_default())
                .0
                .into(),
        },
    }
}
/// Who decided a finished request and why, in a few words.
pub(crate) fn settled(state: &str, progress: &Progress, people: &People) -> String {
    match state {
        "signed" => {
            let names: Vec<_> = approvals(progress)
                .map(|d| people.short(&d.actor))
                .collect();
            match names.as_slice() {
                [] => "Passed every check".into(),
                [one] if one == "You" => "You approved it".into(),
                _ => format!("Approved by {}", all_of(names)),
            }
        }
        "rejected" if by_a_person(progress) => match denial(progress) {
            Some(d) => match &d.reason {
                Some(reason) => format!(
                    "{}: \u{201c}{}\u{201d}",
                    people.short(&d.actor),
                    brief(reason)
                ),
                None if d.actor == people.viewer() => "You rejected it".into(),
                None => format!("Rejected by {}", people.short(&d.actor)),
            },
            None => "Rejected by a reviewer".into(),
        },
        _ if withdrawn(progress) => {
            let theirs = denial(progress);
            let who = theirs.map_or_else(|| "Whoever sent it".into(), |d| people.short(&d.actor));
            let why = theirs.and_then(|d| d.reason.as_deref()).unwrap_or_default();
            format!("{who} withdrew it: \u{201c}{}\u{201d}", brief(why))
        }
        "expired" => "Nobody made a decision in time".into(),
        _ => fault(progress.failure.as_deref().unwrap_or_default())
            .0
            .into(),
    }
}
/// The same, in whole sentences, for someone who decided too late.
pub(crate) fn late(progress: &Progress, people: &People) -> String {
    match denial(progress).filter(|_| progress.state == "rejected" && by_a_person(progress)) {
        Some(d) => {
            let said = format!("{} rejected it.", people.short(&d.actor));
            match &d.reason {
                Some(reason) => format!("{said} They said: \u{201c}{}\u{201d}", brief(reason)),
                None => said,
            }
        }
        None => {
            let said = settled(&progress.state, progress, people);
            // A reason in quotes may have a full stop of its own.
            let ended = said.ends_with(['.', '!', '?']) || said.ends_with(".\u{201d}");
            format!("{said}{}", if ended { "" } else { "." })
        }
    }
}
/// When a script reached the state it's in now, once that's final.
pub(crate) fn settled_at(listed: &Listed) -> Option<When> {
    match &listed.request {
        Some(request) => request.closed_at,
        None => listed
            .checked_at
            .filter(|_| listed.intake.state != State::Submitted),
    }
    .map(When)
}
fn brief(text: &str) -> String {
    const LONGEST: usize = 120;
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if line.chars().count() <= LONGEST {
        return line;
    }
    let cut: String = line.chars().take(LONGEST).collect();
    let whole = cut.rsplit_once(' ').map_or(&*cut, |(words, _)| words);
    format!(
        "{}\u{2026}",
        whole.trim_end_matches([',', '.', ';', ':', ' '])
    )
}

/// One stage of a script's journey.
pub(crate) struct Step {
    pub label: &'static str,
    pub mark: Mark,
    pub note: String,
    pub at: Option<When>,
    /// For the checks on a signed file: when they last ran again, and whether they finished.
    pub again: Option<(When, bool)>,
}
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mark {
    Done,
    Now,
    Stopped,
    Skipped,
    Later,
}
impl Mark {
    pub fn name(self) -> &'static str {
        match self {
            Self::Done => "done",
            Self::Now => "now",
            Self::Stopped => "stopped",
            Self::Skipped => "skipped",
            Self::Later => "later",
        }
    }
    /// For people who can't see the mark.
    pub fn spoken(self) -> &'static str {
        match self {
            Self::Done => "Done",
            Self::Now => "Happening now",
            Self::Stopped => "Stopped here",
            Self::Skipped => "Not needed",
            Self::Later => "Not reached",
        }
    }
}
pub(crate) fn steps(listed: &Listed, people: &People) -> [Step; 4] {
    let step = |label, mark, note: &str, at: Option<i64>| Step {
        label,
        mark,
        note: note.into(),
        at: at.map(When),
        again: None,
    };
    let state = state(listed);
    let kind = kind(&listed.intake.name);
    let to_review = listed
        .intake
        .verdict
        .iter()
        .flat_map(|v| v.found())
        .filter(|r| r.severity == Severity::Medium)
        .count();
    let notes = listed.intake.verdict.iter().flat_map(|v| v.found()).count();
    let things = |n: usize| if n == 1 { "thing" } else { "things" };
    let found = match to_review {
        0 if kind == Kind::Script => "Nothing risky found".to_string(),
        0 if notes == 0 => "Nothing stood out".to_string(),
        0 => format!("{notes} {} to note", things(notes)),
        n if state == "awaiting_approval" => format!("{n} {} to review", things(n)),
        n => format!("{n} {} found", things(n)),
    };
    let checks = |mark, note: &str| step("Checked", mark, note, listed.checked_at);
    let checks = match listed.intake.state {
        State::Scanning => checks(Mark::Now, "Running the checks"),
        State::Blocked => checks(Mark::Stopped, "Blocked"),
        State::Failed if listed.intake.report.is_none() => {
            checks(Mark::Stopped, "Couldn\u{2019}t finish")
        }
        _ => checks(Mark::Done, &found),
    };
    let progress = listed.request.as_ref();
    let asked = progress.is_some_and(|r| r.approval.is_some());
    let last = progress.and_then(|r| r.decisions.last()).map(|d| d.at);
    let closed = progress.and_then(|r| r.closed_at);
    let review = |mark, note: &str, at| step("Reviewed", mark, note, at);
    let review = match state {
        "awaiting_approval" => review(Mark::Now, "Waiting", None),
        "withdrawn" => review(Mark::Skipped, "Withdrawn", closed),
        "rejected" => review(
            Mark::Stopped,
            "Rejected",
            progress.and_then(denial).map(|d| d.at).or(last).or(closed),
        ),
        "expired" => review(Mark::Stopped, "Nobody decided in time", closed),
        _ if asked => {
            let names: Vec<_> = progress
                .iter()
                .flat_map(|r| approvals(r))
                .map(|d| match people.short(&d.actor) {
                    you if you == "You" => "you".into(),
                    name => name,
                })
                .collect();
            let approved = progress
                .and_then(|r| r.approval.as_ref())
                .is_some_and(|a| a.status(i64::MIN) == brigalow_core::approvals::Status::Approved);
            if approved && !names.is_empty() {
                review(Mark::Done, &format!("Approved by {}", all_of(names)), last)
            } else {
                review(Mark::Stopped, "Not completed", closed.or(last))
            }
        }
        "scanning" if kind == Kind::Macros => {
            review(Mark::Later, "A person reads every macro", None)
        }
        "scanning" if kind == Kind::Program => {
            review(Mark::Later, "A person decides on every one", None)
        }
        "scanning" => review(Mark::Later, "Only if the checks find a risk", None),
        "blocked" => review(Mark::Later, "", None),
        _ if checks.mark == Mark::Stopped => review(Mark::Later, "", None),
        _ => review(Mark::Skipped, "Not needed", None),
    };
    let signed = |mark, note: &str, at| step("Signed", mark, note, at);
    let signed = match state {
        "signed" if listed.deleted_at.is_some() => {
            signed(Mark::Done, "No longer kept here", closed)
        }
        "signed" => signed(Mark::Done, "", closed),
        "signing" if listed.request.as_ref().is_some_and(|r| r.failure.is_some()) => {
            signed(Mark::Now, "Waiting for a service", None)
        }
        "signing" | "gating" => signed(Mark::Now, "Creating the signature", None),
        "failed" if checks.mark == Mark::Done && review.mark != Mark::Stopped => signed(
            Mark::Stopped,
            "Couldn\u{2019}t finish",
            closed.or(listed.checked_at),
        ),
        _ => signed(Mark::Later, "", None),
    };
    [
        step(
            "Uploaded",
            Mark::Done,
            &format!("By {}", people.mention(&listed.intake.principal.actor)),
            Some(listed.created_at),
        ),
        checks,
        review,
        signed,
    ]
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_machine_readable_and_never_escaped() {
        assert_eq!(
            When(1_798_000_500).to_string(),
            "<time datetime=\"2026-12-23T04:35:00Z\">23 Dec 2026, 04:35 UTC</time>"
        );
        assert_eq!(When(i64::MAX).to_string(), "");
    }
    #[test]
    fn long_reasons_are_cut_only_in_lists() {
        assert_eq!(brief(" two\n lines "), "two lines");
        let cut = brief(&"\u{e9}".repeat(200));
        assert_eq!(cut.chars().count(), 121);
        assert!(cut.ends_with('\u{2026}'));
    }
    #[test]
    fn every_stored_failure_has_its_own_words() {
        let vague = fault("").0;
        for code in [
            "scan_interrupted",
            "macros_unreadable",
            "program_unreadable",
            "antivirus_incomplete",
            "scan_report_binding",
            "sandbox_unavailable",
            "sandbox_start_timeout",
            "intake_policy_invalid",
            "signing_unavailable",
            "signing_or_timestamp_failed",
            "signing_outcome_unknown",
            "policy_changed",
            "gate_failed",
            "release_window_required_or_exhausted",
            "key_binding",
            "key_off",
            "certificate_expired",
            "certificate_revoked",
            "revocation_unknown",
            "record_changed",
            "approver_blocked",
            "timestamp_unavailable",
            "timestamp_untrusted",
            "build_record_key_unavailable",
            "role",
            "claim:repository",
            "attestation_claims_required",
            "credential_reissuance_required",
        ] {
            assert_ne!(fault(code).0, vague, "{code}");
            // A build or an editor only ever sees what the sending script says about it.
            let sender = include_str!("../../../scripts/windows/Send-ForSigning.ps1");
            let known = sender.contains(&format!("'{code}'"))
                || code.starts_with("sandbox")
                || code.starts_with("claim:")
                || code.ends_with("_required");
            assert!(known, "Send-ForSigning.ps1 has no words for {code}");
        }
    }
    #[test]
    fn failed_request_before_approval_does_not_claim_approved() {
        use brigalow_core::{
            approvals::Rule,
            intake::Intake,
            rbac::{Principal, Role},
        };
        use uuid::Uuid;
        let principal = Principal {
            org_id: Uuid::from_u128(1),
            credential_owner: None,
            actor: "alice".into(),
            roles: vec![Role::Submitter],
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: Default::default(),
        };
        let approval = Approval::new(
            Rule {
                approvers: vec!["bob".into()],
                required: 1,
                ttl_seconds: 3600,
            },
            "alice".into(),
            100,
        )
        .unwrap();
        let listed = Listed {
            intake: Intake {
                id: Uuid::from_u128(2),
                project: Uuid::from_u128(3),
                name: "Deploy.ps1".into(),
                sha256: "0".repeat(64),
                size: 10,
                principal,
                state: State::Submitted,
                report: None,
                verdict: None,
                failure: None,
                reference: None,
                origin: None,
                compared: None,
                checked_by: None,
                starts: None,
            },
            created_at: 100,
            checked_at: Some(110),
            deleted_at: None,
            blocked_since: false,
            request: Some(Progress {
                policy: Some("scripts-review".into()),
                state: "rejected".into(),
                failure: Some("policy_changed".into()),
                approval: Some(approval),
                decisions: vec![],
                closed_at: Some(120),
            }),
        };
        let people = People::sample("alice", &[("bob", "Bob", "bob@x")]);
        let timeline = steps(&listed, &people);
        assert_eq!(timeline[2].label, "Reviewed");
        assert!(timeline[2].mark == Mark::Stopped);
        assert_eq!(timeline[2].note, "Not completed");
        assert!(timeline[3].mark == Mark::Later);
    }

    #[test]
    fn why_you_again_and_expired_waiting_for_match_rule_kind() {
        use brigalow_core::{
            approvals::{group_entry, group_key, Approval, Decision, Rule, ANY_REVIEWER},
            rbac::{Principal, Role},
        };
        use brigalow_store::approvals::{Decided, Progress};
        use uuid::Uuid;

        let project = Uuid::from_u128(1);
        let reviewer = |groups: &[&str]| Principal {
            org_id: project,
            credential_owner: None,
            actor: "bob".into(),
            roles: vec![Role::Approver],
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: groups
                .iter()
                .map(|g| group_key("https://idp.test", g))
                .collect(),
        };
        let people = People::sample("bob", &[("alice", "Alice", "a@x"), ("bob", "Bob", "b@x")]);

        // Non-group policy: "Why you again" must NOT mention "in the policy's group".
        let any_rule = Rule {
            approvers: vec![ANY_REVIEWER.into()],
            required: 2,
            ttl_seconds: 3600,
        };
        let any_approval = Approval::new(any_rule, "alice".into(), 100).unwrap();
        let progress = Progress {
            state: "awaiting_approval".into(),
            failure: None,
            approval: Some(any_approval.clone()),
            closed_at: None,
            decisions: vec![Decided {
                actor: "bob".into(),
                decision: Decision::Approve,
                reason: None,
                at: 110,
                counts: false,
            }],
            policy: Some("review".into()),
        };
        let out = waiting(
            &progress,
            (&any_approval, project),
            &reviewer(&[]),
            200,
            &people,
            (Kind::Script, "script"),
        );
        let Value::Text(why_text) = &out
            .rows
            .iter()
            .find(|(k, _)| *k == "Why you again")
            .unwrap()
            .1
        else {
            panic!("expected text for Why you again");
        };
        assert!(!why_text.contains("policy\u{2019}s group"), "{why_text}");

        // Group policy: "Why you again" DOES mention "in the policy's group".
        let grp_rule = Rule {
            approvers: vec![group_entry("https://idp.test", "sec-approvers")],
            required: 2,
            ttl_seconds: 3600,
        };
        let grp_approval = Approval::new(grp_rule, "alice".into(), 100).unwrap();
        let grp_progress = Progress {
            approval: Some(grp_approval.clone()),
            ..progress.clone()
        };
        let out = waiting(
            &grp_progress,
            (&grp_approval, project),
            &reviewer(&["sec-approvers"]),
            200,
            &people,
            (Kind::Script, "script"),
        );
        let Value::Text(why_text) = &out
            .rows
            .iter()
            .find(|(k, _)| *k == "Why you again")
            .unwrap()
            .1
        else {
            panic!("expected text for Why you again");
        };
        assert!(why_text.contains("policy\u{2019}s group"), "{why_text}");

        // Expired role:approver and group:... requests still show "It was waiting for".
        for (approval, expected) in [
            (any_approval, "Another reviewer"),
            (grp_approval, "group sec-approvers"),
        ] {
            let expired = Progress {
                state: "expired".into(),
                failure: None,
                approval: Some(approval),
                closed_at: Some(5000),
                decisions: vec![],
                policy: Some("review".into()),
            };
            let out = ended(
                "expired",
                &expired,
                "alice",
                &people,
                ("script", "upload it again"),
            )
            .unwrap();
            let Value::Text(waiting_text) = &out
                .rows
                .iter()
                .find(|(k, _)| *k == "It was waiting for")
                .expect("missing It was waiting for row")
                .1
            else {
                panic!("expected text for It was waiting for");
            };
            assert!(
                waiting_text.contains(expected),
                "expected {expected} in {waiting_text}"
            );
        }
    }
}
