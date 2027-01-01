//! Who downloaded a signed file, and the fingerprint to look for on computers, for when it turns out to be a bad one.
use crate::{
    intake,
    outcome::{self, When},
    people::People,
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Html,
};
use brigalow_core::{
    audit::Entry,
    intake::{kind, Kind},
    rbac::Action,
};
use uuid::Uuid;

/// The most to list. The page says so if there are more.
const MOST: i64 = 500;
pub(crate) struct Download {
    pub who: String,
    /// The build system's own number for the run, if a pipeline collected it.
    pub run: Option<String>,
    /// What it said it was for.
    pub ticket: Option<String>,
    pub at: When,
}
#[derive(Template)]
#[template(path = "downloads.html")]
pub(crate) struct DownloadsTemplate {
    pub shell: Shell,
    pub id: Uuid,
    pub name: String,
    /// Saving an Office file changes its fingerprint.
    pub office: bool,
    /// Of each signed copy. There's one for every time the same file was uploaded and signed.
    pub fingerprints: Vec<String>,
    pub downloads: Vec<Download>,
    pub cut_short: bool,
}
impl DownloadsTemplate {
    pub(crate) fn new(
        shell: Shell,
        id: Uuid,
        name: String,
        entries: &[Entry],
        people: &People,
    ) -> Self {
        let mut fingerprints: Vec<String> = vec![];
        for entry in entries {
            let found = entry.details["signed_sha256"].as_str().unwrap_or_default();
            if !found.is_empty() && !fingerprints.iter().any(|f| f == found) {
                fingerprints.push(found.into());
            }
        }
        let download = |e: &Entry| Download {
            who: people.full(&e.actor),
            run: e.details["run_id"].as_str().map(String::from),
            ticket: e.details["reference"].as_str().map(String::from),
            at: When(e.at / 1000),
        };
        Self {
            shell,
            id,
            office: kind(&name) == Kind::Macros,
            name,
            fingerprints,
            downloads: entries.iter().map(download).collect(),
            cut_short: i64::try_from(entries.len()).is_ok_and(|n| n >= MOST),
        }
    }
}
/// For administrators and auditors, like the audit log it comes from.
pub async fn page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    if !p.allows_somewhere(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let listed = intake::visible(&state, p, id).await?;
    if !p.allows_in(Action::Audit, listed.intake.project) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if outcome::state(&listed) != "signed" {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    // Other copies of it count where they audit as well, and not where they only see files.
    let tenant = state.store.acting_for(p).only_where(p, Action::Audit);
    let entries = tenant.downloads(id, MOST).await?;
    let who = entries.iter().map(|e| e.actor.as_str());
    let people = People::load(&tenant, &session.principal.actor, who).await?;
    let shell = Shell::load(&state, org, &session, "scripts").await?;
    DownloadsTemplate::new(shell, id, listed.intake.name, &entries, &people)
        .render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
