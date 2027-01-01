//! Where the audit log is sent, whether it's getting there, and how to find it at the other end.
use crate::{
    outcome::When,
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::rbac::Action;
use serde::Deserialize;
use uuid::Uuid;

pub(crate) struct Connection {
    pub name: String,
    pub kind: &'static str,
    pub destination: String,
    /// Entries it has, entries there are.
    pub sent: i64,
    pub total: i64,
    pub last: Option<When>,
    pub failing: Option<(When, String)>,
    /// It tells us when it has an entry. Syslog doesn't.
    pub confirms: bool,
}
impl Connection {
    pub fn behind(&self) -> i64 {
        self.total.saturating_sub(self.sent)
    }
    /// Searches to paste in, with what each one finds.
    pub fn searches(&self) -> Vec<(&'static str, String)> {
        let table = &self.destination;
        match self.kind {
            "Microsoft Sentinel" => vec![
                ("The latest 50 entries", format!("{table}\n| top 50 by Seq desc\n| project TimeGenerated, ActorName, Action, Subject")),
                ("Scripts a reviewer rejected, and why", format!("{table}\n| where Action == \"approval.decided\" and Details.decision == \"deny\"\n| project TimeGenerated, ActorName, Reason = tostring(Details.reason), Subject")),
                ("Scripts the checks blocked", format!("{table}\n| where Action == \"script.scanned\" and Details.route == \"block\"\n| project TimeGenerated, Subject, Rules = Details.rules")),
                ("Whose access changed", format!("{table}\n| where Action startswith \"access.\"\n| project TimeGenerated, ActorName, Action, Subject, Details")),
                ("Whether any entries are missing", format!("{table}\n| summarize Entries = dcount(Seq), First = min(Seq), Last = max(Seq)\n| extend Missing = Last - First + 1 - Entries")),
            ],
            "Splunk" => vec![
                ("The latest entries", "sourcetype=\"brigalow:audit\" | table _time event.ActorName event.Action event.Subject".into()),
                ("Scripts a reviewer rejected, and why", "sourcetype=\"brigalow:audit\" event.Action=\"approval.decided\" event.Details.decision=\"deny\" | table _time event.ActorName event.Details.reason".into()),
                ("Scripts the checks blocked", "sourcetype=\"brigalow:audit\" event.Action=\"script.scanned\" event.Details.route=\"block\"".into()),
                ("Whose access changed", "sourcetype=\"brigalow:audit\" event.Action=\"access.*\"".into()),
            ],
            _ => vec![],
        }
    }
}
#[derive(Template)]
#[template(path = "siem.html")]
pub(crate) struct SiemTemplate {
    pub shell: Shell,
    pub title: &'static str,
    pub connections: Vec<Connection>,
    pub tested: bool,
}
/// What people here call it: the product's own name when there's only one.
pub(crate) fn label(state: &AppState, org: Uuid) -> &'static str {
    let mut kinds = state
        .portal
        .feeds
        .iter()
        .filter(|f| f.org == org)
        .map(|f| f.kind);
    match (kinds.next(), kinds.next()) {
        (Some("Microsoft Sentinel"), None) => "Sentinel",
        (Some("Splunk"), None) => "Splunk",
        _ => "SIEM",
    }
}
#[derive(Default, Deserialize)]
pub struct SiemQuery {
    #[serde(default)]
    tested: bool,
}
pub async fn page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<SiemQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.whole(org, brigalow_store::Why::Siem);
    let total = tenant.last_entry().await?;
    let mut connections = vec![];
    for feed in state.portal.feeds.iter().filter(|f| f.org == org) {
        let progress = tenant.feed(&feed.name).await?;
        connections.push(Connection {
            name: feed.name.clone(),
            kind: feed.kind,
            destination: feed.destination.clone(),
            sent: progress.seq,
            total,
            last: progress.sent_at.map(When),
            failing: progress.failing_since.map(When).zip(progress.problem),
            confirms: feed.confirms(),
        });
    }
    SiemTemplate {
        shell: Shell::load(&state, org, &session, "siem").await?,
        title: label(&state, org),
        connections,
        tested: query.tested,
    }
    .render()
    .map(Html)
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
#[derive(Deserialize)]
pub struct TestForm {
    csrf: String,
}
/// Adds an ordinary audit entry, so it takes the same path as everything else.
pub async fn test(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<TestForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::ManageIdentity) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    state
        .store
        .acting_for(&session.principal)
        .record(
            &session.principal.actor,
            "siem.tested",
            &org.to_string(),
            serde_json::json!({"note":"Test entry requested in Brigalow"}),
        )
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/siem?tested=true")).into_response())
}
