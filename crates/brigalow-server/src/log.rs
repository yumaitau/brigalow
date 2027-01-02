//! The audit log, in words people can read. The entries themselves are never changed: the page adds
//! names and sentences around them, and the download has them exactly as stored.
use crate::{
    outcome::When,
    people::People,
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    body::{Body, Bytes},
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
};
use brigalow_core::{
    audit::Entry,
    rbac::{Action, Role},
};
use brigalow_store::activity::Search;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use uuid::Uuid;

const PAGE: i64 = 50;

pub(crate) struct Line {
    pub seq: u64,
    pub at: When,
    pub who: String,
    pub what: String,
    /// The script or request it's about.
    pub file: Option<(String, String)>,
    pub more: String,
    pub raw: String,
}
pub(crate) struct Group {
    pub name: &'static str,
    pub label: &'static str,
    pub current: bool,
}
#[derive(Template)]
#[template(path = "log.html")]
pub(crate) struct LogTemplate {
    pub shell: Shell,
    pub search: String,
    pub show: &'static str,
    pub groups: Vec<Group>,
    pub lines: Vec<Line>,
    pub older: Option<u64>,
    pub first_page: bool,
    pub from: String,
    pub to: String,
    /// The search and dates, to keep in links.
    pub carry: String,
    /// The dates in words, and the search without them.
    pub dates: Option<(String, String)>,
}
impl LogTemplate {
    /// Whether they searched for a fingerprint. Not finding one is easy to read too much into.
    fn fingerprint(&self) -> bool {
        crate::register::is_fingerprint(&self.search)
    }
    /// Whether the spreadsheet has less than the whole log.
    fn narrowed(&self) -> bool {
        self.show != "all" || !self.carry.is_empty() && self.carry != "q="
    }
}
const GROUPS: [(&str, &str, &[&str]); 5] = [
    ("all", "Everything", &[]),
    ("scripts", "Scripts", &["script.", "folder."]),
    (
        "decisions",
        "Decisions",
        &[
            "approval.",
            "request.",
            "script.stopped",
            "script.read_later",
            "script.still_needed",
        ],
    ),
    (
        "access",
        "Sign-ins and access",
        &["credential.", "access.", "person.", "pipeline."],
    ),
    (
        "settings",
        "Keys and settings",
        &[
            "key.",
            "policy.",
            "settings.",
            "database.",
            "project.",
            "window.",
            "organisation.",
            "retention.",
            "review.",
            "ca.",
            "notification.",
        ],
    ),
];
fn strings(value: &Value) -> Vec<&str> {
    let values = value.as_array().into_iter().flatten();
    values.filter_map(Value::as_str).collect()
}
fn roles(names: Vec<&str>) -> String {
    names
        .into_iter()
        .map(|n| Role::parse(n).map_or(n.to_string(), |r| crate::users::role_name(r).into()))
        .collect::<Vec<_>>()
        .join(", ")
}
/// What an administrator changed, compared with what was there before.
fn access_change(d: &Value) -> Vec<String> {
    let (now, was) = (strings(&d["roles"]), strings(&d["was"]["roles"]));
    let only = |a: &[&'_ str], b: &[&'_ str]| -> String {
        roles(a.iter().filter(|r| !b.contains(r)).copied().collect())
    };
    let mut changes = vec![];
    for (verb, names) in [("Added", only(&now, &was)), ("Removed", only(&was, &now))] {
        if !names.is_empty() {
            changes.push(format!("{verb} {names}."));
        }
    }
    if d["file_types"] != d["was"]["file_types"] {
        let types = strings(&d["file_types"]);
        changes.push(if types.is_empty() {
            "Can upload every type of file.".into()
        } else {
            let types: Vec<_> = types.into_iter().map(crate::users::type_name).collect();
            format!("Can upload only {}.", types.join(", "))
        });
    }
    changes
}
/// What to call something a build system says about itself. Anything unusual keeps its own name.
pub(crate) fn claim_name(name: &str) -> &str {
    match name {
        "repository_id" => "repository number",
        "org_id" => "organisation ID",
        "prj_id" => "project ID",
        "def_id" => "pipeline number",
        "rpo_id" => "repository",
        "project_path" => "project",
        "project_id" => "project number",
        "ref" | "rpo_ref" => "branch or tag",
        "ref_type" => "ref type",
        "ref_protected" => "protected branch or tag",
        "pipeline_source" => "pipeline trigger",
        "workflow_ref" | "ci_config_ref_uri" => "workflow file",
        "environment_protected" => "protected environment",
        "sha" => "commit",
        "run_id" => "run number",
        "iss" => "signed in through",
        "sub" => "identity",
        other => other,
    }
}
/// Why a pipeline was turned away, for someone who has to fix it or worry about it.
fn refused(d: &Value) -> String {
    let why = match d["reason"].as_str().unwrap_or_default() {
        "not_trusted" => {
            // Protection is a yes or no, so it gets a sentence of its own.
            let unprotected = match d["claims"]["ref_protected"].as_str() {
                Some("false") => "The build system says that nothing protects its branch or tag",
                Some("") => "The build system doesn\u{2019}t say whether its branch or tag is protected",
                _ => "",
            };
            let claims = d["claims"].as_object().into_iter().flatten();
            let wrong: Vec<_> = claims
                .filter(|(name, _)| unprotected.is_empty() || *name != "ref_protected")
                .map(|(name, sent)| {
                    let name = claim_name(name);
                    let sent = sent.as_str().filter(|s| !s.is_empty());
                    format!("{name} ({})", sent.unwrap_or("none"))
                })
                .collect();
            let wrong = match wrong.split_last() {
                Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
                _ => wrong.concat(),
            };
            match (wrong.is_empty(), unprotected) {
                (_, "") => format!("Brigalow doesn\u{2019}t trust its {wrong}"),
                (true, why) => {
                    format!("{why}, and Brigalow only trusts it on one that\u{2019}s protected")
                }
                (false, why) => format!("Brigalow doesn\u{2019}t trust its {wrong}. {why}"),
            }
        }
        "audience" => {
            "Its identity was made for something else, or for another organisation".into()
        }
        "expired" => "Its identity had expired. It needs a new one for each request".into(),
        "lifetime" => "Its identity isn\u{2019}t valid yet, or lasts more than an hour. If every build gets this, check this server\u{2019}s clock".into(),
        "token_revoked" => "Its API token has been turned off".into(),
        "token_expired" => "Its API token has expired".into(),
        "owner_blocked" => "Whoever made its API token is blocked".into(),
        "owner_not_administrator" => {
            "Whoever made its API token is no longer an administrator".into()
        }
        other => other.to_string(),
    };
    match d["run_id"].as_str() {
        Some(run) => format!("{why}. Run {run}"),
        None => why,
    }
}
/// Why a webhook notification failed, in plain words.
pub(crate) fn notification_reason(reason: &str) -> &str {
    match reason {
        "timeout" => "The receiver didn\u{2019}t answer within 3 seconds",
        "connect_failed" => {
            "Brigalow couldn\u{2019}t connect, or the receiver\u{2019}s certificate isn\u{2019}t trusted"
        }
        "redirect_refused" => "The receiver tried to redirect Brigalow, which isn\u{2019}t allowed",
        "http_401" => "The receiver refused Brigalow\u{2019}s credentials (HTTP 401)",
        "http_403" => "The receiver rejected the signature or refused access (HTTP 403)",
        "http_404" => "The receiver\u{2019}s address wasn\u{2019}t found (HTTP 404)",
        "http_408" => "The receiver gave up waiting for the message (HTTP 408)",
        "http_429" => "The receiver is rate-limiting Brigalow (HTTP 429)",
        "http_5xx" => "The receiver answered with a server error (HTTP 5xx)",
        "http_error" => "The receiver answered with an HTTP error",
        "queue_full" => "Too many messages were already waiting for the receiver",
        "too_old" => "Brigalow couldn\u{2019}t send it within a day",
        "secret_unavailable" => "Brigalow couldn\u{2019}t read the webhook secret",
        "secret_too_short" => "The webhook secret is shorter than 32 bytes",
        other => other,
    }
}
fn notification_details(d: &Value, include_reason: bool) -> String {
    let mut parts = Vec::new();
    if let Some(event) = d["event"].as_str().filter(|s| !s.is_empty()) {
        parts.push(format!("Event: {event}"));
    }
    if include_reason {
        if let Some(reason) = d["reason"].as_str().filter(|s| !s.is_empty()) {
            parts.push(notification_reason(reason).to_string());
        }
    }
    // Entries from before version 1.121 don't say.
    if let Some(tries) = d["tries"].as_i64().filter(|n| *n > 1) {
        parts.push(format!("Tried {tries} times"));
    }
    parts.join(". ")
}
/// Which timestamp service was used, and which one sent a wrong answer. That could be somebody changing its answers, so it's
/// here as well as in the server's own log.
fn timestamps(d: &Value) -> String {
    let wrong = d["timestamp_untrusted"].as_array().into_iter().flatten();
    let wrong = wrong
        .filter_map(Value::as_str)
        .map(|name| format!("{name} sent an answer that couldn\u{2019}t be trusted"));
    let by = d["timestamp_service"].as_str();
    let by = by.map(|name| format!("Timestamp from {name}"));
    let all: Vec<_> = wrong.chain(by).collect();
    all.join(". ")
}
/// What happened, to follow the name of whoever did it, and anything worth adding.
pub(crate) fn describe(entry: &Entry, people: &People) -> (String, String) {
    let d = &entry.details;
    let text = |name: &str| d[name].as_str().unwrap_or_default().to_string();
    let said = |v: &str| (v.to_string(), String::new());
    match entry.action.as_str() {
        "script.uploaded" => {
            let ticket = d["reference"].as_str().map(|r| format!("Ticket {r}"));
            let path = d["path"].as_str().map(|p| format!("From a folder: {p}"));
            let build = crate::builds::logged(&d["build"]);
            let more: Vec<_> = ticket.into_iter().chain(path).chain(build).collect();
            ("uploaded a file".into(), more.join(". "))
        }
        "folder.created" => ("started sending a folder".into(), text("name")),
        "script.scanned" => match d["route"].as_str() {
            Some("block") => said("blocked a file after checking it"),
            Some("review") => said("checked a file and sent it to a reviewer"),
            Some("sign") => said("checked a file and found nothing risky"),
            _ => said("couldn\u{2019}t finish checking a file"),
        },
        "script.failed" => said("couldn\u{2019}t finish checking a file"),
        "script.resumed" => {
            said("started checking a file again, because the checks were interrupted")
        }
        "script.downloaded" => {
            let ticket = d["reference"].as_str().map(|r| format!("Ticket {r}"));
            let run = d["run_id"].as_str().map(|r| format!("Run {r}"));
            let more: Vec<_> = ticket.into_iter().chain(run).collect();
            ("downloaded a signed file".into(), more.join(". "))
        }
        "script.read" => said("downloaded a file\u{2019}s code to read"),
        "script.deleted" => (
            "deleted a file at the end of its retention period".into(),
            format!("Kept for {} days", d["days"]),
        ),
        "script.held" => (
            "put a file on hold".into(),
            format!("Reason: \u{201c}{}\u{201d}", text("reason")),
        ),
        "script.hold_ended" => (
            "ended a file\u{2019}s hold, from a day later".into(),
            format!("Reason: \u{201c}{}\u{201d}", text("reason")),
        ),
        "retention.changed" => (
            "changed how long files are kept".into(),
            format!(
                "Signed: {}. Not signed: {}",
                crate::retention::period(d["signed_days"].as_i64()),
                crate::retention::period(d["other_days"].as_i64())
            ),
        ),
        "review.period_changed" => (
            "changed how often owners are asked about their signed files".into(),
            match d["months"].as_i64() {
                None => "Nobody is asked any more".into(),
                Some(1) => "Every month".into(),
                Some(n) => format!("Every {n} months"),
            },
        ),
        "script.owner_changed" => (
            format!(
                "gave a signed file to {}",
                people.mention(d["owner"].as_str().unwrap_or_default())
            ),
            match d["was"].as_str() {
                Some(was) => format!("Before, {} looked after it", people.mention(was)),
                None => "Before, it had no owner".into(),
            },
        ),
        "script.still_needed" => (
            "said that a signed file is still needed".into(),
            format!("Reason: \u{201c}{}\u{201d}", text("reason")),
        ),
        "request.submitted" => said("asked for a file to be signed"),
        "request.authorised" => said("met the signing policy"),
        "request.awaiting_approval" => said("needs a reviewer\u{2019}s decision"),
        "request.gating" => said("started the required checks"),
        "request.signing" => said("started signing"),
        "request.waiting" => {
            said(match text("reason").as_str() {
                "revocation_unknown" => "has to wait to get a file signed, because nobody can tell whether the signing certificate was revoked",
                "build_record_key_unavailable" => "has to wait to get a file signed, because the key for build records is off where it\u{2019}s kept or can\u{2019}t be reached",
                _ => "has to wait to get a file signed, because a service didn\u{2019}t answer",
            })
        }
        "request.signed" => ("got a file signed".into(), timestamps(d)),
        "request.withdrawn" => {
            let why = match text("reason") {
                why if why.is_empty() => why,
                why => format!("Reason: \u{201c}{why}\u{201d}"),
            };
            ("withdrew a request they\u{2019}d sent".into(), why)
        }
        "request.rejected" if d["reason"] == "withdrawn" => said("closed the request as withdrawn"),
        "request.rejected" if d["reason"] == "approval_denied" => {
            said("closed the request as rejected")
        }
        "request.rejected" => said("was refused a signature"),
        "request.expired" => said("closed a request nobody decided in time"),
        "request.failed" => (
            "couldn\u{2019}t finish signing a file".into(),
            timestamps(d),
        ),
        "approval.lapsed" => (
            "stopped counting an approval".into(),
            format!(
                "{} {}",
                crate::people::starting(&people.mention(&text("approver"))),
                match text("reason").as_str() {
                    "blocked" => "had been blocked",
                    "no_role" => "was no longer an approver",
                    "left_group" => "left the approver group",
                    _ => "hadn\u{2019}t been confirmed by the sign-in service for 12 hours",
                }
            ),
        ),
        "approval.mistaken" => (
            "said that they\u{2019}d rejected a file by mistake".into(),
            match text("reason") {
                // Before 1.98, nobody was asked.
                reason if reason.is_empty() => reason,
                reason => format!("Reason: \u{201c}{reason}\u{201d}"),
            },
        ),
        "approval.decided" => {
            let reason = match text("reason") {
                reason if reason.is_empty() => reason,
                reason => format!("Reason: \u{201c}{reason}\u{201d}"),
            };
            let denied = d["decision"] == "deny";
            let what = if denied && d["was"] == "approve" {
                "rejected a request they\u{2019}d approved earlier"
            } else if denied {
                "rejected a request"
            } else {
                "approved a request"
            };
            (what.into(), reason)
        }
        "credential.issued" if d["kind"] == "api" => said("created an API token"),
        "credential.issued" => said("signed in"),
        "credential.revoked" => said("ended a sign-in or API token"),
        "access.refused" if d["reason"] == "blocked" => said("tried to sign in, but is blocked"),
        "access.refused" => said("signed in but has no access yet"),
        "access.denied" => (
            "tried something and was refused".into(),
            format!("{} {}", text("method"), entry.subject),
        ),
        "access.denials_suppressed" => {
            said("was refused more often this hour than Brigalow writes down")
        }
        "access.sign_in_failed" => (
            "couldn\u{2019}t finish a sign-in".into(),
            format!("Through {}", entry.subject),
        ),
        "access.sign_ins_suppressed" => {
            said("had more failed sign-ins this hour than it writes down")
        }
        "pipeline.refused" => ("tried to use Brigalow, but was refused".into(), refused(d)),
        "pipeline.refusals_suppressed" => (
            "stopped recording refused pipelines for up to an hour".into(),
            format!(
                "There were more than {}. They\u{2019}re still being refused.",
                d["limit"]
            ),
        ),
        "access.signed_out" => (
            format!("signed {} out everywhere", people.mention(&entry.subject)),
            String::new(),
        ),
        "access.changed" => {
            let who = people.mention(&entry.subject);
            let what = match (d["was"]["blocked"] == true, d["blocked"] == true) {
                (false, true) => format!("blocked {who}"),
                (true, false) => format!("unblocked {who}"),
                _ => format!("changed access for {who}"),
            };
            (what, access_change(d).join(" "))
        }
        "access.projects_changed" => {
            let list = |roles: &serde_json::Value| {
                let all = roles.as_array().into_iter().flatten().filter_map(|r| {
                    let role = brigalow_core::rbac::Role::parse(r["role"].as_str()?)?;
                    let project = r["name"].as_str().or(r["project"].as_str())?;
                    Some(format!("{} in {project}", crate::users::role_name(role)))
                });
                match all.collect::<Vec<_>>() {
                    none if none.is_empty() => "none".into(),
                    all => all.join(", "),
                }
            };
            (
                format!("changed roles in projects for {}", people.mention(&entry.subject)),
                format!("Was: {}. Now: {}", list(&d["was"]["roles"]), list(&d["roles"])),
            )
        }
        "project.created" => ("created a project".into(), text("name")),
        "policy.created" if d["proposed_by"].is_string() => (
            "confirmed a signing policy".into(),
            format!(
                "{}Proposed by {}",
                policy(d),
                people.mention(d["proposed_by"].as_str().unwrap_or_default())
            ),
        ),
        "policy.created" => ("created a signing policy".into(), policy(d).trim().into()),
        "policy.proposed" => ("proposed a signing policy".into(), text("name")),
        "policy.proposal_removed" => ("removed a proposed signing policy".into(), text("name")),
        "key.generated" => ("generated a signing key".into(), text("backend")),
        "key.remote_registered" => ("registered a remote signing key".into(), text("backend")),
        "key.csr" => (
            "created a certificate signing request".into(),
            text("subject"),
        ),
        "key.certificate_imported" => ("loaded a certificate".into(), certificate(d)),
        "key.activated" => ("activated a signing key".into(), certificate(d)),
        "key.certificate_revoked" => (
            "found that the authority has revoked a signing certificate".into(),
            certificate(d),
        ),
        "key.disabled" => said("disabled a signing key"),
        "key.retired" => said("retired a signing key"),
        "organisation.created" => said("set up the organisation"),
        "settings.changed" if d["was"].is_null() => {
            said("recorded the rules it runs with, which are set on the server")
        }
        "settings.changed" => (
            "started with different rules, which are set on the server".into(),
            crate::settings::differences(&d["was"], &d["now"]).join(". "),
        ),
        "database.moved" => (
            "moved Brigalow to another copy of the database".into(),
            format!(
                "Entries after {} in the SIEM from before this aren\u{2019}t in this copy",
                d["last_entry"]
            ),
        ),
        "organisation.renamed" => (
            "changed the organisation\u{2019}s name".into(),
            format!(
                "From \u{201c}{}\u{201d} to \u{201c}{}\u{201d}",
                text("before"),
                text("name")
            ),
        ),
        "window.opened" => ("opened a release window".into(), text("name")),
        "window.closed" => said("closed a release window"),
        "window.used" => said("used a release window"),
        "gate.result" => ("recorded a required check".into(), text("gate")),
        "notification.delivered" => (
            "told your systems about a request".into(),
            notification_details(d, false),
        ),
        "notification.failed" => (
            "couldn\u{2019}t tell your systems about a request".into(),
            notification_details(d, true),
        ),
        "audit.exported" if d.is_object() => (
            "downloaded part of the audit log".into(),
            match text("search").as_str() {
                "" => "Not limited to a search".into(),
                search => format!("Entries that match \u{201c}{search}\u{201d}"),
            },
        ),
        "audit.exported" => said("downloaded the audit log"),
        "person.renamed" => {
            let was = |name: &str| d["was"][name].as_str().unwrap_or_default();
            let before = match was("login") {
                "" => was("name").to_string(),
                login => format!("{} ({login})", was("name")),
            };
            (
                "signed in with a new name or address".into(),
                format!("Was {before}"),
            )
        }
        "access.exported" => said("downloaded the list of users"),
        "script.found_later" => (
            match d["concern"] == "harmful" {
                true => "blocked a signed file, because of something found since",
                false => "found that a signed file needs a reviewer",
            }
            .into(),
            strings(&d["reasons"]).join(". "),
        ),
        "script.cleared_later" => said("looked again at a signed file, and found nothing"),
        "script.asked_again" => (
            "asked for signed files to be checked again".into(),
            match d["files"].as_u64() {
                Some(1) => "1 file".into(),
                Some(n) => format!("{n} files"),
                None => String::new(),
            },
        ),
        "script.stopped" => ("stopped a signed file".into(), text("reason")),
        "script.read_later" => {
            said("read a signed file that nobody had read, and said it\u{2019}s fine")
        }
        "script.block_list" => (
            "downloaded the list of blocked files for App Control".into(),
            match (d["files"].as_u64(), d["left_out"].as_u64()) {
                (Some(on), None | Some(0)) => format!("{on} on it"),
                (Some(on), Some(out)) => format!("{on} on it, and {out} that can\u{2019}t be"),
                _ => String::new(),
            },
        ),
        "script.register_exported" => said("downloaded the list of signed files"),
        "siem.tested" => said("sent a test entry to your SIEM"),
        "email.sent" => said("sent an email"),
        "threat.found_later" => (
            "found a signed file on a threat list".into(),
            match (text("found"), text("listed")) {
                (found, listed) if found == listed => {
                    format!("{found}, on the {} list", text("feed"))
                }
                (found, listed) => format!("{found} ({listed}), on the {} list", text("feed")),
            },
        ),
        "export.made" => (
            "made a spreadsheet".into(),
            format!("{}. SHA-256 {}", text("file"), text("sha256")),
        ),
        "threat.cleared" => (
            // Something else may still block it.
            "decided that an entry a threat list withdrew doesn\u{2019}t block a file any more"
                .into(),
            format!(
                "{}, on the {} list. Reason: \u{201c}{}\u{201d}",
                text("listed"),
                text("feed"),
                text("reason")
            ),
        ),
        other => said(&other.replace(['.', '_'], " ")),
    }
}
/// Writes down exactly what a spreadsheet was when it was made, so that somebody who's handed one can check that nobody has
/// changed it since.
pub(crate) async fn made(
    state: &AppState,
    org: Uuid,
    actor: &str,
    name: &str,
    content: &[u8],
) -> std::result::Result<(), brigalow_store::Error> {
    use sha2::{Digest, Sha256};
    let print = format!("{:x}", Sha256::digest(content));
    note(state, org, actor, name, print).await
}
async fn note(
    state: &AppState,
    org: Uuid,
    actor: &str,
    name: &str,
    print: String,
) -> std::result::Result<(), brigalow_store::Error> {
    let details = serde_json::json!({"file":name,"sha256":print});
    let tenant = state.store.whole(org, brigalow_store::Why::AuditLog);
    tenant
        .record(actor, "export.made", &org.to_string(), details)
        .await?;
    Ok(())
}
/// The same for one that's sent as it's made. If it can't be written down, the download fails instead of ending as if it were
/// complete.
pub(crate) fn sealed(
    rest: impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static,
    (state, org): (AppState, Uuid),
    actor: String,
    name: &'static str,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static {
    use sha2::{Digest, Sha256};
    let start = (Box::pin(rest), Sha256::new(), state, actor);
    futures_util::stream::try_unfold(
        start,
        move |(mut rest, mut hash, state, actor)| async move {
            if let Some(part) = futures_util::StreamExt::next(&mut rest).await {
                let part = part?;
                hash.update(&part);
                return Ok(Some((part, (rest, hash, state, actor))));
            }
            let print = format!("{:x}", hash.finalize());
            let done = note(&state, org, &actor, name, print).await;
            done.map_err(|_| std::io::Error::other("the audit log is unavailable"))?;
            Ok(None)
        },
    )
}
/// Which policy, and how many people have to approve. Entries from before 1.119 don't say.
fn policy(d: &serde_json::Value) -> String {
    let Some(name) = d["name"].as_str() else {
        return String::new();
    };
    let who = match d["approvals"].as_u64() {
        None => String::new(),
        Some(0) => "Nobody has to approve. ".into(),
        Some(1) => "1 person has to approve. ".into(),
        Some(n) => format!("{n} people have to approve. "),
    };
    format!("{name}. {who}")
}
/// Which certificate an entry is about. Nothing for one from before 1.100, or for a key without one.
fn certificate(d: &serde_json::Value) -> String {
    let c = &d["certificate"];
    let text = |key: &str| c[key].as_str().unwrap_or_default();
    match c["ends"].as_i64() {
        Some(ends) => format!(
            "Issued to {} by {}. Ends {} UTC. SHA-256 {}",
            text("issued_to"),
            text("issued_by"),
            When(ends).plain(),
            text("sha256")
        ),
        None => String::new(),
    }
}
pub(crate) fn line(
    entry: &Entry,
    org: Uuid,
    people: &People,
    files: &HashMap<Uuid, (String, bool)>,
) -> Line {
    let (what, more) = describe(entry, people);
    let file = entry.subject.parse::<Uuid>().ok().and_then(|id| {
        let (name, script) = files.get(&id)?;
        let page = if *script { "scripts" } else { "requests" };
        Some((name.clone(), format!("/orgs/{org}/{page}/{id}")))
    });
    Line {
        seq: entry.seq,
        at: When(entry.at.div_euclid(1000)),
        who: if entry.actor == "system" {
            "Brigalow".into()
        } else {
            people.short(&entry.actor)
        },
        what: crate::people::sentence(&what),
        file,
        more,
        raw: serde_json::to_string_pretty(&entry).unwrap_or_default(),
    }
}
async fn names(
    state: &AppState,
    org: Uuid,
    viewer: &str,
    entries: &[Entry],
) -> Result<(People, HashMap<Uuid, (String, bool)>)> {
    let tenant = state.store.whole(org, brigalow_store::Why::AuditLog);
    let mut actors: Vec<&str> = vec![];
    for e in entries {
        actors.extend([e.actor.as_str(), e.subject.as_str()]);
        for who in ["approver", "owner", "was"] {
            actors.extend(e.details[who].as_str());
        }
    }
    let people = People::load(&tenant, viewer, actors.into_iter()).await?;
    let ids: Vec<Uuid> = entries
        .iter()
        .filter_map(|e| e.subject.parse().ok())
        .collect();
    Ok((people, tenant.file_names(&ids).await?))
}
#[derive(Default, Deserialize)]
pub struct LogQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    show: String,
    before: Option<i64>,
    #[serde(flatten)]
    period: Period,
}
/// Two dates. A date means midnight where the reader is, which only their browser knows, so it sends
/// the exact moments as well. Without them, dates are in UTC.
#[derive(Clone, Default, Deserialize)]
pub struct Period {
    #[serde(default)]
    pub(crate) from: String,
    #[serde(default)]
    pub(crate) to: String,
    #[serde(default)]
    from_at: String,
    #[serde(default)]
    to_at: String,
}
impl Period {
    fn moment(date: &str, at: &str, days: i64) -> Option<i64> {
        let midnight = || {
            let mut parts = date.split('-').map(|p| p.parse::<i32>().ok());
            let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
            if parts.next().is_some() {
                return None;
            }
            let month = time::Month::try_from(u8::try_from(month).ok()?).ok()?;
            let date = time::Date::from_calendar_date(year, month, u8::try_from(day).ok()?).ok()?;
            date.midnight()
                .assume_utc()
                .unix_timestamp()
                .checked_add(days * 86400)
        };
        let utc = midnight()?;
        // No time zone is more than a day from UTC. Anything else isn't the same date.
        Some(
            at.parse()
                .ok()
                .filter(|at: &i64| at.abs_diff(utc) <= 86400)
                .unwrap_or(utc),
        )
    }
    pub(crate) fn from(&self) -> Option<i64> {
        Self::moment(&self.from, &self.from_at, 0)
    }
    /// The end of the last day.
    pub(crate) fn to(&self) -> Option<i64> {
        Self::moment(&self.to, &self.to_at, 1)
    }
    /// The dates in words, for the label that takes them off again.
    pub(crate) fn says(&self) -> Option<String> {
        let day = |date: &str| {
            let mut parts = date.split('-').map(|p| p.parse::<u16>().ok());
            let (year, month, day) = (parts.next()??, parts.next()??, parts.next()??);
            let month = time::Month::try_from(u8::try_from(month).ok()?).ok()?;
            Some(format!("{day} {month} {year}"))
        };
        let from = self.from().and_then(|_| day(&self.from));
        let to = self.to().and_then(|_| day(&self.to));
        match (from, to) {
            (Some(from), Some(to)) => Some(format!("{from} to {to}")),
            (Some(from), None) => Some(format!("From {from}")),
            (None, Some(to)) => Some(format!("To {to}")),
            (None, None) => None,
        }
    }
    pub(crate) fn query(&self) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        for (name, date, at) in [
            ("from", &self.from, self.from()),
            ("to", &self.to, self.to()),
        ] {
            if let Some(at) = at {
                query.append_pair(name, date);
                query.append_pair(&format!("{name}_at"), &at.to_string());
            }
        }
        query.finish()
    }
}
/// What the page and the spreadsheet both look for, and the name of the group it's in.
fn wanted(show: &str, text: &str, period: &Period) -> Result<(&'static str, Search)> {
    let (show, _, actions) = GROUPS
        .into_iter()
        .find(|(name, ..)| *name == show)
        .unwrap_or(GROUPS[0]);
    let text = crate::register::searched(text);
    if text.chars().count() > 200 {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let search = Search {
        actions: actions.iter().map(|a| a.to_string()).collect(),
        text: (!text.is_empty()).then_some(text),
        from: period.from(),
        to: period.to(),
        ..Default::default()
    };
    Ok((show, search))
}
pub async fn page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<LogQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let (show, search) = wanted(&query.show, &query.q, &query.period)?;
    let search = Search {
        before: query.before,
        ..search
    };
    let text = search.text.clone().unwrap_or_default();
    let tenant = state.store.whole(org, brigalow_store::Why::AuditLog);
    let carry = |dates: String| {
        let mut query = url::form_urlencoded::Serializer::new(dates);
        query.append_pair("q", &text).finish()
    };
    let dates = query.period.says().map(|says| (says, carry(String::new())));
    let carry = carry(query.period.query());
    let mut entries = tenant.activity(&search, PAGE + 1).await?;
    let more = entries.len() as i64 > PAGE;
    entries.truncate(PAGE as usize);
    let (people, files) = names(&state, org, &session.principal.actor, &entries).await?;
    LogTemplate {
        shell: Shell::load(&state, org, &session, "log").await?,
        search: text,
        dates,
        show,
        groups: GROUPS
            .into_iter()
            .map(|(name, label, _)| Group {
                name,
                label,
                current: name == show,
            })
            .collect(),
        older: entries.last().filter(|_| more).map(|e| e.seq),
        first_page: query.before.is_none(),
        lines: entries
            .iter()
            .map(|e| line(e, org, &people, &files))
            .collect(),
        from: search.from.map(|_| query.period.from).unwrap_or_default(),
        to: search.to.map(|_| query.period.to).unwrap_or_default(),
        carry,
    }
    .render()
    .map(Html)
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
/// Quotes a value for CSV. A leading =, +, - or @ would run as a formula in Excel.
pub(crate) fn cell(value: &str) -> String {
    let trimmed = value.trim_start();
    // The wide ones are typed on Chinese and Japanese keyboards, and Excel can treat them the same.
    const STARTS: [char; 8] = [
        '=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}',
    ];
    let guard = if value.starts_with(['\t', '\r', '\n']) || trimmed.starts_with(STARTS) {
        "'"
    } else {
        ""
    };
    format!("\"{guard}{}\"", value.replace('"', "\"\""))
}
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// For spreadsheets.
    Csv,
    /// Exactly as stored, for `brig audit verify`.
    Jsonl,
}
#[derive(Deserialize)]
pub struct ExportQuery {
    format: Format,
    /// For a spreadsheet, the same search as on the page. The evidence is always everything.
    #[serde(default)]
    show: String,
    #[serde(default)]
    q: String,
    #[serde(flatten)]
    period: Period,
}
pub async fn export(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<ExportQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let viewer = &session.principal.actor;
    let tenant = state.store.whole(org, brigalow_store::Why::AuditLog);
    let (show, search) = wanted(&query.show, &query.q, &query.period)?;
    let narrowed = matches!(query.format, Format::Csv)
        && (!search.actions.is_empty()
            || search.text.is_some()
            || search.from.is_some()
            || search.to.is_some());
    // What somebody was given matters as much as that they were given something.
    let details = match narrowed {
        true => {
            serde_json::json!({"search": search.text, "show": show, "from": search.from, "to": search.to})
        }
        false => Value::Null,
    };
    // Written first, so the download includes the fact that it was taken.
    tenant
        .record(viewer, "audit.exported", &org.to_string(), details)
        .await?;
    let last = tenant.last_entry().await?;
    let start = match query.format {
        Format::Csv => "Entry,Time (UTC),Who,Login or ID,What,File,Details,Network address\r\n",
        Format::Jsonl => "",
    };
    // Each line of the other kind is an entry exactly as it was written, and a change would break its proof.
    let marking = state
        .portal
        .marking
        .filter(|_| matches!(query.format, Format::Csv));
    let start = match query.format {
        Format::Csv => crate::marking::headings(start, marking).into_owned(),
        Format::Jsonl => String::new(),
    };
    let first =
        futures_util::stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(start)) });
    let made_by = state.clone();
    let rest = futures_util::stream::try_unfold(0_i64, move |after| {
        let state = state.clone();
        let search = Search {
            after: Some(after),
            ..search.clone()
        };
        async move {
            let failed = || std::io::Error::other("audit log unavailable");
            let tenant = state.store.whole(org, brigalow_store::Why::AuditLog);
            let mut entries = match narrowed {
                true => tenant.activity(&search, 1000).await,
                false => tenant.audit_page(after, 1000).await,
            }
            .map_err(|_| failed())?;
            entries.retain(|e| e.seq as i64 <= last);
            let Some(end) = entries.last().map(|e| e.seq as i64) else {
                return Ok(None);
            };
            let mut out = String::new();
            match query.format {
                Format::Jsonl => {
                    for entry in &entries {
                        out += &serde_json::to_string(entry).map_err(|_| failed())?;
                        out.push('\n');
                    }
                }
                Format::Csv => {
                    let (people, files) = names(&state, org, "", &entries)
                        .await
                        .map_err(|_| failed())?;
                    for entry in &entries {
                        let line = line(entry, org, &people, &files);
                        let cells = [
                            entry.seq.to_string(),
                            cell(&crate::feeds::timestamp(entry.at)),
                            cell(&line.who),
                            cell(&people.login(&entry.actor)),
                            cell(&line.what),
                            cell(&line.file.map(|(name, _)| name).unwrap_or_default()),
                            cell(&line.more),
                            cell(
                                entry.details["network_address"]
                                    .as_str()
                                    .unwrap_or_default(),
                            ),
                        ];
                        out += &cells.join(",");
                        out += "\r\n";
                    }
                }
            }
            let out = crate::marking::rows(out, marking, false);
            Ok(Some((Bytes::from(out), end)))
        }
    });
    let (kind, name) = match query.format {
        Format::Csv => ("text/csv; charset=utf-8", "brigalow-audit.csv"),
        Format::Jsonl => ("application/x-ndjson", "brigalow-audit.jsonl"),
    };
    let all = futures_util::StreamExt::chain(first, rest);
    // The other kind has a proof of its own inside it.
    let body = match query.format {
        Format::Csv => Body::from_stream(sealed(
            all,
            (made_by, org),
            viewer.clone(),
            "brigalow-audit.csv",
        )),
        Format::Jsonl => Body::from_stream(all),
    };
    Ok((
        [
            (header::CONTENT_TYPE, kind.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        body,
    )
        .into_response())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_in_use_are_said_in_words() {
        let says = |from: &str, to: &str| {
            let (from, to) = (from.into(), to.into());
            Period {
                from,
                to,
                ..Default::default()
            }
            .says()
        };
        let some = |text: &str| Some(text.to_string());
        assert_eq!(
            says("2026-12-01", "2026-12-31"),
            some("1 December 2026 to 31 December 2026")
        );
        assert_eq!(says("2026-12-01", ""), some("From 1 December 2026"));
        assert_eq!(says("", "2026-02-28"), some("To 28 February 2026"));
        // Something that isn't a date doesn't filter, so it isn't shown as if it did.
        assert_eq!(says("2026-02-30", "<b>"), None);
        assert_eq!(says("", ""), None);
    }
    #[test]
    fn dates_follow_the_readers_clock_but_never_stray() {
        let period = |to: &str, to_at: &str| Period {
            to: to.into(),
            to_at: to_at.into(),
            ..Default::default()
        };
        // 23 December ends at midnight UTC, or at 13:00 UTC for someone in Sydney.
        let utc = 1_798_070_400;
        assert_eq!(period("2026-12-23", "").to(), Some(utc));
        let sydney = utc - 11 * 3600;
        assert_eq!(period("2026-12-23", &sydney.to_string()).to(), Some(sydney));
        assert_eq!(period("2026-12-23", "0").to(), Some(utc));
        assert_eq!(period("2026-12-23", &i64::MIN.to_string()).to(), Some(utc));
        assert_eq!(period("2026-12-23", &i64::MAX.to_string()).to(), Some(utc));
        for bad in ["", "yesterday", "2026-13-01", "2026-02-30", "2026-12-23-01"] {
            assert_eq!(period(bad, "").to(), None, "{bad}");
        }
    }
    #[test]
    fn a_refused_pipeline_says_what_to_look_at() {
        let said = |details| refused(&details);
        assert_eq!(
            said(serde_json::json!({"reason":"not_trusted","run_id":"42",
                "claims":{"environment":"","ref":"refs/heads/test","repository":"a/b"}})),
            "Brigalow doesn\u{2019}t trust its environment (none), branch or tag (refs/heads/test) or repository (a/b). Run 42"
        );
        let open = "The build system says that nothing protects its branch or tag";
        assert_eq!(
            said(
                serde_json::json!({"reason":"not_trusted","run_id":"42","claims":{"ref_protected":"false"}})
            ),
            format!("{open}, and Brigalow only trusts it on one that\u{2019}s protected. Run 42")
        );
        assert_eq!(
            said(
                serde_json::json!({"reason":"not_trusted","claims":{"ref":"refs/heads/test","ref_protected":"false"}})
            ),
            format!("Brigalow doesn\u{2019}t trust its branch or tag (refs/heads/test). {open}")
        );
        assert!(
            said(serde_json::json!({"reason":"not_trusted","claims":{"ref_protected":""}}))
                .contains("doesn\u{2019}t say whether")
        );
        assert_eq!(
            said(serde_json::json!({"reason":"token_revoked"})),
            "Its API token has been turned off"
        );
        for reason in [
            "audience",
            "expired",
            "lifetime",
            "token_expired",
            "owner_blocked",
            "owner_not_administrator",
        ] {
            assert_ne!(said(serde_json::json!({"reason":reason})), reason);
        }
    }
    #[test]
    fn access_changes_say_what_changed() {
        let change = serde_json::json!({"roles":["approver"],"file_types":["psm1"],"blocked":false,
            "was":{"roles":["submitter"],"file_types":null,"blocked":false}});
        assert_eq!(
            access_change(&change).join(" "),
            "Added Approver. Removed Submitter. Can upload only Modules (.psm1)."
        );
    }
    #[test]
    fn spreadsheet_cells_cannot_run_formulas() {
        assert_eq!(cell(" \u{ff1d}1+1"), "\"' \u{ff1d}1+1\"");
        assert_eq!(cell("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(cell("  =1+1"), "\"'  =1+1\"");
        assert_eq!(cell("\n+1+1"), "\"'\n+1+1\"");
        assert_eq!(cell("say \"hi\", then go"), "\"say \"\"hi\"\", then go\"");
        assert_eq!(cell("Get-Thing.ps1"), "\"Get-Thing.ps1\"");
    }
    #[test]
    fn notifications_are_grouped_under_settings_and_explain_event_and_reason() {
        let (_, _, settings_prefixes) = GROUPS
            .into_iter()
            .find(|(name, ..)| *name == "settings")
            .unwrap();
        assert!(settings_prefixes.contains(&"notification."));

        for reason in crate::notifications::FAILURE_REASONS {
            let text = notification_reason(reason);
            assert!(!text.is_empty(), "{reason}");
            assert_ne!(text, reason, "{reason} has no plain-English message");
        }

        let people = People::sample("", &[]);
        let org = Uuid::from_u128(1);
        let req_id = Uuid::from_u128(2);
        let entry = |action: &str, details: Value| {
            Entry::new(
                1,
                brigalow_core::audit::GENESIS.to_string(),
                brigalow_core::audit::Event {
                    org_id: org,
                    at: 1_766_620_800_000,
                    actor: "system".into(),
                    action: action.into(),
                    subject: req_id.to_string(),
                    details,
                },
            )
            .unwrap()
        };

        let delivered_entry = entry(
            "notification.delivered",
            serde_json::json!({"event": "request.signed"}),
        );
        let delivered = describe(&delivered_entry, &people);
        assert_eq!(delivered.0, "told your systems about a request");
        assert_eq!(delivered.1, "Event: request.signed");

        let failed_entry = entry(
            "notification.failed",
            serde_json::json!({"event": "request.signed", "reason": "http_5xx"}),
        );
        let failed = describe(&failed_entry, &people);
        assert_eq!(
            failed.0,
            "couldn\u{2019}t tell your systems about a request"
        );
        assert_eq!(
            failed.1,
            "Event: request.signed. The receiver answered with a server error (HTTP 5xx)"
        );

        let given_up =
            serde_json::json!({"event": "request.signed", "reason": "timeout", "tries": 29});
        assert_eq!(
            describe(&entry("notification.failed", given_up), &people).1,
            "Event: request.signed. The receiver didn\u{2019}t answer within 3 seconds. Tried 29 times"
        );

        let files = HashMap::from([(req_id, ("Deploy.ps1".into(), true))]);
        let rendered = line(&failed_entry, org, &people, &files);
        assert_eq!(rendered.who, "Brigalow");
        assert_eq!(
            rendered.what,
            "Couldn\u{2019}t tell your systems about a request"
        );
        assert_eq!(
            rendered.more,
            "Event: request.signed. The receiver answered with a server error (HTTP 5xx)"
        );
        assert_eq!(
            rendered.file,
            Some(("Deploy.ps1".into(), format!("/orgs/{org}/scripts/{req_id}")))
        );

        let legacy_failed = describe(
            &entry(
                "notification.failed",
                serde_json::json!({"event": "approval.requested"}),
            ),
            &people,
        );
        assert_eq!(legacy_failed.1, "Event: approval.requested");

        let reason_only = describe(
            &entry(
                "notification.failed",
                serde_json::json!({"reason": "timeout"}),
            ),
            &people,
        );
        assert_eq!(
            reason_only.1,
            "The receiver didn\u{2019}t answer within 3 seconds"
        );

        let unknown = describe(
            &entry(
                "notification.failed",
                serde_json::json!({"event": "request.failed", "reason": "future_code"}),
            ),
            &people,
        );
        assert_eq!(unknown.1, "Event: request.failed. future_code");
    }
}
