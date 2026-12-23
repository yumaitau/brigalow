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
/// A SIEM, and whether it's keeping up.
pub(crate) struct Siem {
    pub name: String,
    pub kind: &'static str,
    pub behind: i64,
    pub sent: Option<When>,
    pub failing: Option<(When, String)>,
    /// It tells us when it has an entry. Syslog doesn't.
    pub confirms: bool,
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
    pub siems: Vec<Siem>,
    pub from: String,
    pub to: String,
    /// The search and dates, to keep in links.
    pub carry: String,
    pub period: String,
}
const GROUPS: [(&str, &str, &[&str]); 5] = [
    ("all", "Everything", &[]),
    ("scripts", "Scripts", &["script."]),
    ("decisions", "Decisions", &["approval.", "request."]),
    ("access", "Sign-ins and access", &["credential.", "access."]),
    (
        "settings",
        "Keys and settings",
        &[
            "key.",
            "policy.",
            "project.",
            "window.",
            "organisation.",
            "ca.",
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
            "Can upload every type of script.".into()
        } else {
            let types: Vec<_> = types.into_iter().map(crate::users::type_name).collect();
            format!("Can upload only {}.", types.join(", "))
        });
    }
    changes
}
/// What happened, to follow the name of whoever did it, and anything worth adding.
pub(crate) fn describe(entry: &Entry, people: &People) -> (String, String) {
    let d = &entry.details;
    let text = |name: &str| d[name].as_str().unwrap_or_default().to_string();
    let said = |v: &str| (v.to_string(), String::new());
    match entry.action.as_str() {
        "script.uploaded" => (
            "uploaded a script".into(),
            d["reference"]
                .as_str()
                .map(|r| format!("Ticket {r}"))
                .unwrap_or_default(),
        ),
        "script.scanned" => match d["route"].as_str() {
            Some("block") => said("blocked a script after checking it"),
            Some("review") => said("checked a script and sent it to a reviewer"),
            Some("sign") => said("checked a script and found nothing risky"),
            _ => said("couldn\u{2019}t finish checking a script"),
        },
        "script.failed" => said("couldn\u{2019}t finish checking a script"),
        "script.downloaded" => said("downloaded a signed script"),
        "script.read" => said("downloaded an original script to read"),
        "request.submitted" => said("asked for a file to be signed"),
        "request.authorised" => said("met the signing policy"),
        "request.awaiting_approval" => said("needs a reviewer\u{2019}s decision"),
        "request.gating" => said("started the required checks"),
        "request.signing" => said("started signing"),
        "request.signed" => said("got a file signed"),
        "request.rejected" if d["reason"] == "approval_denied" => {
            said("closed the request as rejected")
        }
        "request.rejected" => said("was refused a signature"),
        "request.expired" => said("closed a request nobody decided in time"),
        "request.failed" => said("couldn\u{2019}t finish signing a file"),
        "approval.decided" => {
            let reason = match text("reason") {
                reason if reason.is_empty() => reason,
                reason => format!("Reason: \u{201c}{reason}\u{201d}"),
            };
            let denied = d["decision"] == "deny";
            let what = if denied {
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
        "project.created" => ("created a project".into(), text("name")),
        "policy.created" => said("created a signing policy"),
        "organisation.created" => said("set up the organisation"),
        "window.opened" => ("opened a release window".into(), text("name")),
        "window.closed" => said("closed a release window"),
        "window.used" => said("used a release window"),
        "gate.result" => ("recorded a required check".into(), text("gate")),
        "notification.delivered" => said("told your systems about a request"),
        "notification.failed" => said("couldn\u{2019}t tell your systems about a request"),
        "audit.exported" => said("downloaded the audit log"),
        other => said(&other.replace(['.', '_'], " ")),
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
    let tenant = state.store.tenant(org);
    let actors = entries
        .iter()
        .flat_map(|e| [e.actor.as_str(), e.subject.as_str()]);
    let people = People::load(&tenant, viewer, actors).await?;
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
#[derive(Default, Deserialize)]
pub struct Period {
    #[serde(default)]
    from: String,
    #[serde(default)]
    to: String,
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
            let month = time::Month::try_from(u8::try_from(month).ok()?).ok()?;
            let date = time::Date::from_calendar_date(year, month, u8::try_from(day).ok()?).ok()?;
            Some(date.midnight().assume_utc().unix_timestamp() + days * 86400)
        };
        let utc = midnight()?;
        // No time zone is more than a day from UTC. Anything else isn't the same date.
        Some(
            at.parse()
                .ok()
                .filter(|at: &i64| (at - utc).abs() <= 86400)
                .unwrap_or(utc),
        )
    }
    fn from(&self) -> Option<i64> {
        Self::moment(&self.from, &self.from_at, 0)
    }
    /// The end of the last day.
    fn to(&self) -> Option<i64> {
        Self::moment(&self.to, &self.to_at, 1)
    }
    fn query(&self) -> String {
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
    let (show, _, actions) = GROUPS
        .into_iter()
        .find(|(name, ..)| *name == query.show)
        .unwrap_or(GROUPS[0]);
    let text = query.q.trim();
    if text.chars().count() > 200 {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let tenant = state.store.tenant(org);
    let search = Search {
        actions: actions.iter().map(|a| a.to_string()).collect(),
        text: (!text.is_empty()).then(|| text.into()),
        before: query.before,
        from: query.period.from(),
        to: query.period.to(),
    };
    let period = query.period.query();
    let carry = url::form_urlencoded::Serializer::new(period.clone())
        .append_pair("q", text)
        .finish();
    let mut entries = tenant.activity(&search, PAGE + 1).await?;
    let more = entries.len() as i64 > PAGE;
    entries.truncate(PAGE as usize);
    let (people, files) = names(&state, org, &session.principal.actor, &entries).await?;
    let newest = tenant.last_entry().await?;
    let mut siems = vec![];
    for feed in state.portal.feeds.iter().filter(|f| f.org == org) {
        let progress = tenant.feed(&feed.name).await?;
        siems.push(Siem {
            name: feed.name.clone(),
            kind: feed.kind,
            behind: newest - progress.seq,
            sent: progress.sent_at.map(When),
            confirms: feed.confirms(),
            failing: progress.failing_since.map(When).zip(progress.problem),
        });
    }
    LogTemplate {
        shell: Shell::load(&state, org, &session, "log").await?,
        search: text.into(),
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
        siems,
        from: search.from.map(|_| query.period.from).unwrap_or_default(),
        to: search.to.map(|_| query.period.to).unwrap_or_default(),
        carry,
        period,
    }
    .render()
    .map(Html)
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
/// Quotes a value for CSV. A leading =, +, - or @ would run as a formula in Excel.
fn cell(value: &str) -> String {
    let guard = if value.starts_with(['=', '+', '-', '@', '\t', '\r']) {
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
    let tenant = state.store.tenant(org);
    // Written first, so the download includes the fact that it was taken.
    tenant
        .record(viewer, "audit.exported", &org.to_string(), Value::Null)
        .await?;
    let last = tenant.last_entry().await?;
    let (from, to) = (query.period.from(), query.period.to());
    let start = match query.format {
        Format::Csv => "Entry,Time (UTC),Who,Login or ID,What,File,Details\r\n",
        Format::Jsonl => "",
    };
    let first = futures_util::stream::once(async move {
        Ok::<_, std::io::Error>(Bytes::from_static(start.as_bytes()))
    });
    let rest = futures_util::stream::try_unfold(0_i64, move |after| {
        let state = state.clone();
        async move {
            let failed = || std::io::Error::other("audit log unavailable");
            let mut entries = state
                .store
                .tenant(org)
                .audit_page(after, 1000)
                .await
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
                    for entry in entries.iter().filter(|e| {
                        let at = e.at.div_euclid(1000);
                        from.is_none_or(|from| at >= from) && to.is_none_or(|to| at < to)
                    }) {
                        let line = line(entry, org, &people, &files);
                        let cells = [
                            entry.seq.to_string(),
                            cell(&crate::feeds::timestamp(entry.at)),
                            cell(&line.who),
                            cell(&people.login(&entry.actor)),
                            cell(&line.what),
                            cell(&line.file.map(|(name, _)| name).unwrap_or_default()),
                            cell(&line.more),
                        ];
                        out += &cells.join(",");
                        out += "\r\n";
                    }
                }
            }
            Ok(Some((Bytes::from(out), end)))
        }
    });
    let (kind, name) = match query.format {
        Format::Csv => ("text/csv; charset=utf-8", "brigalow-audit.csv"),
        Format::Jsonl => ("application/x-ndjson", "brigalow-audit.jsonl"),
    };
    let body = Body::from_stream(futures_util::StreamExt::chain(first, rest));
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
        for bad in ["", "yesterday", "2026-13-01", "2026-02-30"] {
            assert_eq!(period(bad, "").to(), None, "{bad}");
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
        assert_eq!(cell("=cmd|' /C calc'!A0"), "\"'=cmd|' /C calc'!A0\"");
        assert_eq!(cell("say \"hi\", then go"), "\"say \"\"hi\"\", then go\"");
        assert_eq!(cell("Get-Thing.ps1"), "\"Get-Thing.ps1\"");
    }
}
