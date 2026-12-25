//! Looks again at signed files each day, with the newest rules and list of malware.
use crate::{
    intake::{sees_all, takes_in},
    outcome::When,
    people::People,
    web::{self, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::rbac::{Action, Principal};
use brigalow_store::{again::LaterFile, Error};
use serde::Deserialize;
use std::{collections::BTreeSet, time::Duration};
use uuid::Uuid;

type Result<T> = std::result::Result<T, WebError>;
/// How many files go in one sandbox, and how big they can be together. A bigger one goes by itself.
const MOST_FILES: i64 = 100;
const MOST_BYTES: i64 = 8 * 1_048_576;

/// Runs until the server stops.
pub async fn run(state: AppState, org: Uuid) {
    loop {
        // New rules arrive with a new sandbox image, and that restarts the server. So this is soon enough.
        let wait = match look(&state, org).await {
            Ok(true) => Duration::from_secs(5),
            Ok(false) => Duration::from_secs(600),
            Err(why) => {
                tracing::warn!(
                    why,
                    "couldn't look at signed files again; will retry in an hour"
                );
                Duration::from_secs(3600)
            }
        };
        tokio::time::sleep(wait).await;
    }
}
/// Looks at one sandbox's worth of files. Says whether there may be more.
pub async fn look(state: &AppState, org: Uuid) -> std::result::Result<bool, &'static str> {
    let service = state
        .intake
        .as_ref()
        .ok_or("intake_not_configured")?
        .clone();
    let tenant = state.store.tenant(org);
    let due = tenant.due_again(MOST_FILES).await.map_err(|_| "database")?;
    let mut size = 0;
    let due: Vec<_> = due
        .into_iter()
        .enumerate()
        .take_while(|(n, file)| {
            size += file.size;
            *n == 0 || size <= MOST_BYTES
        })
        .map(|(_, file)| file)
        .collect();
    if due.is_empty() {
        return Ok(false);
    }
    // People waiting for an upload come first, so this queues where files from folders do.
    let total: usize = due
        .iter()
        .map(|f| usize::try_from(f.size).unwrap_or(0))
        .sum();
    let _turn = service.turn(total).await.ok_or("stopping")?;
    let mut files = vec![];
    for file in &due {
        let found = tenant.intake(file.id).await.map_err(|_| "database")?;
        // It may have been deleted since.
        if let Some((_, Some(content))) = found {
            files.push((file.id, file.name.clone(), content));
        }
    }
    if files.is_empty() {
        return Ok(true);
    }
    let sent: Vec<(Uuid, String)> = due.iter().map(|f| (f.id, f.sha256.clone())).collect();
    let nonce = Uuid::new_v4();
    let scanner = service.scanner.clone();
    let answer = tokio::task::spawn_blocking(move || scanner.again(nonce, &files))
        .await
        .map_err(|_| "sandbox_failed")??;
    answer.check(nonce, &sent)?;
    let mut new = 0;
    for file in &due {
        let said = answer.files.iter().find(|a| a.id == file.id && a.completed);
        let (kit, later) = match said {
            Some(said) => {
                let project = tenant.intake_only(file.id).await.map_err(|_| "database")?;
                let Some(project) = project.map(|l| l.intake.project) else {
                    continue;
                };
                let choice = takes_in(state, org, project).without_review;
                (
                    Some(answer.kit.as_str()),
                    said.later(&file.name, file.read, choice),
                )
            }
            None => (None, None),
        };
        let saved = tenant.save_again(file.id, kit, later.as_ref()).await;
        new += usize::from(saved.map_err(|_| "database")?);
    }
    if new > 0 {
        tracing::warn!(new, "signed files need another look");
    }
    Ok(true)
}
/// What a file's page says about something found since it was signed.
pub(crate) struct News {
    /// Nobody should use it any more.
    pub blocked: bool,
    /// Each thing that was found, and where.
    pub reasons: Vec<(Option<u32>, String)>,
    pub at: When,
    /// Who has read it since, whether that's the person looking, and when.
    pub read: Option<(String, bool, When)>,
    /// Why they said not to use it.
    pub stopped: Option<String>,
    /// Whether the person looking can say it's fine, or stop it.
    pub can_read: bool,
}
pub(crate) fn news(file: &LaterFile, p: &Principal, people: &People) -> News {
    let reasons = file.later.reasons.iter();
    News {
        blocked: file.blocked(),
        reasons: reasons.map(|r| (r.line, r.detail.clone())).collect(),
        at: When(file.found_at),
        read: file
            .read
            .as_ref()
            .map(|(who, at)| (people.full(who), *who == p.actor, When(*at))),
        stopped: file.stopped.clone(),
        can_read: !file.blocked()
            && file.read.is_none()
            && p.allows(Action::Approve)
            && file.uploader != p.actor,
    }
}
/// Which of these files were blocked after they were signed, by a threat list, a newer check or a reviewer.
pub(crate) async fn blocked(
    state: &AppState,
    org: Uuid,
    files: &[Uuid],
) -> std::result::Result<BTreeSet<Uuid>, Error> {
    let tenant = state.store.tenant(org);
    let mut blocked: BTreeSet<Uuid> = tenant.blocked_since(files).await?.into_iter().collect();
    blocked.extend(listed(state, org).await?);
    Ok(blocked)
}
/// Signed files that a threat list has named since.
pub(crate) async fn listed(state: &AppState, org: Uuid) -> std::result::Result<Vec<Uuid>, Error> {
    let feeds = crate::threats::of(&state.portal.threats, org);
    let late = crate::threats::late(&feeds, &state.store.tenant(org), None).await?;
    Ok(late.into_iter().map(|l| l.intake).collect())
}
/// How many files need a reviewer, and how many were blocked lately, for people who can see everyone's.
pub(crate) async fn counts(
    state: &AppState,
    p: &Principal,
) -> std::result::Result<(i64, i64), Error> {
    if !sees_all(p) {
        return Ok((0, 0));
    }
    let looked = state.store.tenant(p.org_id).looked_again().await?;
    Ok((looked.unread, looked.blocked))
}
#[derive(Deserialize)]
pub struct ReadForm {
    csrf: String,
    #[serde(rename = "do")]
    action: String,
    #[serde(default)]
    reason: String,
}
/// A reviewer has read a file nobody read before it was signed. They say it's fine, or why nobody should use it.
pub async fn read(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<ReadForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::Approve) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let page = format!("/orgs/{org}/scripts/{id}");
    let reason = match form.action.as_str() {
        "fine" => None,
        // Kept for good in the audit log, so nothing that could disguise what it says.
        "stop" => match crate::people::clean(&form.reason, 1000) {
            Some(reason) => Some(reason),
            None => {
                let page = web::ErrorTemplate {
                    heading: "Say why",
                    advice: "Nothing was changed. Whoever uploaded it needs to know what\u{2019}s wrong, and the reason goes in the audit log.".into(),
                    support: None,
                    actions: vec![(page, "Go back to the file")],
                };
                let page = page.render().map(Html);
                let page = page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
                return Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response());
            }
        },
        _ => return Err(WebError(StatusCode::BAD_REQUEST)),
    };
    let tenant = state.store.tenant(org);
    let read = tenant.read_later(&session.principal.actor, id, reason.as_deref());
    match read.await {
        // Someone else may have got there first. Either way, the page shows how it is now.
        Ok(()) | Err(Error::Conflict) => Ok(Redirect::to(&page).into_response()),
        Err(other) => Err(other.into()),
    }
}
