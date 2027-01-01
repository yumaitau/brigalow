//! Who looks after each signed file, handing files to somebody else, and asking an owner whether a file is still needed. It asks and
//! writes down the answer. Nothing is ever stopped because a date has passed.
use crate::{
    auth,
    intake::sees_all,
    outcome::When,
    web::{self, Result, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::rbac::{Action, Principal, Role};
use brigalow_store::{
    access::User,
    owners::{Counts, Keepers, Whose, AHEAD_DAYS},
    within, Error, Tenant,
};
use serde::Deserialize;
use std::time::Duration;
use uuid::Uuid;

/// Whether somebody can look after any file. They have to be able to open it. An auditor can, but changes nothing, and would be
/// checking their own answers.
pub(crate) fn keeps_any(p: &Principal) -> bool {
    let changes = |r: &Role| matches!(r, Role::OrgAdmin | Role::ProjectAdmin | Role::Approver);
    p.human && p.roles.iter().any(changes)
}
/// Whether somebody can look after a file that `sent` uploaded.
pub(crate) fn can_keep(p: &Principal, sent: &str) -> bool {
    keeps_any(p) || (p.human && p.actor == sent && p.roles.iter().any(|r| *r != Role::Auditor))
}
/// How many files are due that this person can answer for. Somebody who has lost a role may still own files that they can't open.
pub(crate) async fn own_due(
    tenant: &Tenant,
    p: &Principal,
    listed: &[Uuid],
) -> std::result::Result<Counts, Error> {
    let whose = match keeps_any(p) {
        true => Whose::All(&p.actor),
        false if can_keep(p, &p.actor) => Whose::Sent(&p.actor),
        false => return Ok(Counts::default()),
    };
    tenant.due_counts(whose, listed).await
}
/// Whether this person may open a file that `sent` uploaded. Nobody else hears about it.
pub(crate) fn may_open(p: &Principal, sent: &str) -> bool {
    sees_all(p) || (p.human && p.actor == sent && p.allows(Action::Read))
}
/// Someone whose sign-in name belongs to somebody else now has most likely left.
fn here(org: Uuid, users: &[User]) -> impl Iterator<Item = (&User, Principal)> {
    let here = users
        .iter()
        .filter(|u| !u.access.blocked && !u.address_moved);
    here.map(move |u| (u, crate::mail::principal(org, u)))
}
pub(crate) fn keepers(org: Uuid, users: &[User]) -> Keepers {
    let mut keepers = Keepers::default();
    for (user, p) in here(org, users) {
        if keeps_any(&p) {
            keepers.any.push(user.actor.clone());
        } else if can_keep(&p, &user.actor) {
            keepers.own.push(user.actor.clone());
        }
    }
    keepers
}
/// Someone to hand files to.
#[derive(Clone)]
pub(crate) struct Heir {
    pub key: String,
    /// Their name and sign-in name.
    pub label: String,
}
/// Everyone who can have these files. Somebody who can only open their own uploads is in it if they sent one of them.
pub(crate) fn heirs(org: Uuid, users: &[User], senders: &[&str]) -> Vec<Heir> {
    let can = |(user, p): &(&User, Principal)| {
        keeps_any(p) || (senders.contains(&user.actor.as_str()) && can_keep(p, &user.actor))
    };
    let heir = |(user, _): (&User, Principal)| Heir {
        key: auth::hash(&user.actor),
        label: match &user.login {
            Some(login) => format!("{} ({login})", user.name),
            None => user.name.clone(),
        },
    };
    here(org, users).filter(can).map(heir).collect()
}
/// Works out which files to ask about now.
pub async fn refresh(state: &AppState, org: Uuid) -> std::result::Result<(), Error> {
    let listed = crate::again::listed(state, org).await?;
    state.store.tenant(org).refresh_due(&listed).await
}
const LONGEST: Duration = Duration::from_secs(1800);
/// Does that once an hour until the server stops, and first when it starts. So it doesn't matter how long it was off.
pub async fn run(state: AppState, org: Uuid) {
    loop {
        let wait = match within(LONGEST, refresh(&state, org)).await {
            Ok(()) => 3600,
            Err(why) => {
                tracing::warn!(%why, "couldn't work out which signed files are due; will retry");
                300
            }
        };
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}
fn refuse(back: String, label: &'static str, heading: &'static str, advice: &str) -> Response {
    let page = web::ErrorTemplate {
        marking: None,
        heading,
        advice: advice.to_string().into(),
        support: None,
        actions: vec![(back, label)],
    };
    match page.render() {
        Ok(page) => (StatusCode::UNPROCESSABLE_ENTITY, Html(page)).into_response(),
        Err(_) => WebError(StatusCode::INTERNAL_SERVER_ERROR).into_response(),
    }
}
/// What a signed file's page says about who looks after it.
pub(crate) struct View {
    /// Nobody, if a build sent it and no administrator has named anyone.
    pub owner: Option<String>,
    /// The owner has left, or can't open it any more. Only for people who can see everybody's files.
    pub gone: bool,
    /// When somebody has to say again that it's needed, and whether that's passed. Left out for a file nobody is asked about, such
    /// as an older version.
    pub due: Option<(When, bool)>,
    /// The person looking is asked about it now.
    pub ask: bool,
    /// How many others they're asked about.
    pub more: i64,
    /// Who last said that it's still needed, when, and why.
    pub answer: Option<(String, When, String)>,
    /// For administrators: who they can hand it to.
    pub heirs: Vec<Heir>,
}
pub(crate) async fn view(
    state: &AppState,
    p: &Principal,
    id: Uuid,
    sent: &str,
    // Whether it can be used, and is the newest with its name.
    current: bool,
) -> Result<Option<View>> {
    let tenant = state.store.tenant(p.org_id);
    let Some(care) = tenant.care(id).await? else {
        return Ok(None);
    };
    let actors = care.owner.iter().chain(care.answer.iter().map(|a| &a.by));
    let people = crate::people::People::load(&tenant, &p.actor, actors.map(String::as_str)).await?;
    let users = match sees_all(p) {
        true => tenant.users().await?,
        false => vec![],
    };
    let keepers = keepers(p.org_id, &users);
    let can = |owner: &String| {
        keepers.any.contains(owner) || (owner == sent && keepers.own.contains(owner))
    };
    // Somebody who only sees their own uploads isn't told about a newer one from somebody else. So once a date is close, it's only
    // shown if it's on the list of files to ask about.
    let ahead = auth::now() + AHEAD_DAYS * 86_400;
    let asked = current
        && care.due.is_some_and(|at| care.asked || at > ahead)
        && tenant.signed_with_a_working_key(id).await?;
    let ask =
        asked && care.asked && care.owner.as_deref() == Some(p.actor.as_str()) && can_keep(p, sent);
    Ok(Some(View {
        gone: sees_all(p) && care.owner.as_ref().is_some_and(|o| !can(o)),
        owner: care.owner.as_deref().map(|o| people.full(o)),
        due: care
            .due
            .filter(|_| asked)
            .map(|at| (When(at), at <= auth::now())),
        more: match ask {
            true => {
                let listed = crate::again::listed(state, p.org_id).await?;
                let counts = own_due(&tenant, p, &listed).await?;
                (counts.soon + counts.overdue - 1).max(0)
            }
            false => 0,
        },
        ask,
        answer: care
            .answer
            .map(|a| (people.full(&a.by), When(a.at), a.reason)),
        heirs: match p.allows(Action::ManageIdentity) {
            true => {
                let now = care.owner.as_deref().map(auth::hash);
                let mut heirs = heirs(p.org_id, &users, &[sent]);
                heirs.retain(|h| Some(&h.key) != now.as_ref());
                heirs
            }
            false => vec![],
        },
    }))
}
#[derive(Deserialize)]
pub struct NeededForm {
    csrf: String,
    #[serde(default)]
    reason: String,
}
/// The owner says that one file is still needed. There's no way to say it for several at once: one click for hundreds of files
/// wouldn't be a review.
pub async fn needed(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(form): Form<NeededForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    let p = &session.principal;
    let listed = crate::intake::visible(&state, p, id).await?;
    if !can_keep(p, &listed.intake.principal.actor) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let page = format!("/orgs/{org}/scripts/{id}");
    const BACK: &str = "Go back to the file";
    // Kept for good in the audit log, so nothing that could disguise what it says.
    let Some(reason) = crate::people::clean(&form.reason, 500) else {
        return Ok(refuse(page, BACK, "Say why it\u{2019}s still needed", "Nothing was saved. A few words are enough, such as who uses it and what for. Auditors read this."));
    };
    let on_lists = crate::again::listed(&state, org).await?;
    let tenant = state.store.tenant(org);
    match tenant.still_needed(&p.actor, id, &reason, &on_lists).await {
        Ok(()) => Ok(Redirect::to(&page).into_response()),
        Err(Error::Conflict) => Ok(refuse(page, BACK, "Your answer wasn\u{2019}t saved", "Somebody may have just answered, stopped the file, or handed it to another owner. Or it isn\u{2019}t due yet. Go back to see how it is now.")),
        Err(other) => Err(other.into()),
    }
}
/// More than a page of files has.
const MOST_FIELDS: usize = 200;
/// An administrator hands over everything one person looks after, or the files they ticked. The form repeats a field for each file,
/// so it's read as pairs.
pub async fn hand_over(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    let one = |name: &str| {
        let found = fields.iter().find(|(n, _)| n == name);
        found.map(|(_, v)| v.as_str()).filter(|v| !v.is_empty())
    };
    web::csrf(&session, one("csrf"))?;
    let p = session.principal.clone();
    if !p.allows(Action::ManageIdentity) || !crate::intake::enabled(&state, org) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if fields.len() > MOST_FIELDS {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let tenant = state.store.tenant(org);
    let users = tenant.users().await?;
    let find = |key: &str| users.iter().find(|u| auth::hash(&u.actor) == key);
    let ticked: Vec<Uuid> = fields
        .iter()
        .filter(|(n, _)| n == "file")
        .map(|(_, v)| v.parse().map_err(|_| WebError(StatusCode::BAD_REQUEST)))
        .collect::<Result<_>>()?;
    let from = match one("from") {
        Some(key) => Some(find(key).ok_or(WebError(StatusCode::NOT_FOUND))?),
        None => None,
    };
    // Where the form was: on somebody's page, on one file's, or in the list.
    let back = match (from, one("page"), ticked.as_slice()) {
        (Some(user), ..) => format!("/orgs/{org}/users/{}", auth::hash(&user.actor)),
        (None, Some("file"), [only]) => format!("/orgs/{org}/scripts/{only}"),
        _ => format!("/orgs/{org}/signed?choose=true"),
    };
    let no = |heading, advice: &str| Ok(refuse(back.clone(), "Go back", heading, advice));
    let Some(to) = one("to") else {
        return no(
            "Choose who gets the files",
            "Nothing was changed. Go back, and choose somebody from the list of new owners.",
        );
    };
    let to = find(to).ok_or(WebError(StatusCode::NOT_FOUND))?;
    let files = match from {
        Some(user) => tenant.owned(std::slice::from_ref(&user.actor)).await?,
        None => ticked,
    };
    if files.is_empty() {
        return no(
            "No files were chosen",
            "Nothing was changed. Go back, and tick the files to hand over.",
        );
    }
    let new = here(org, &users).find(|(u, _)| u.actor == to.actor);
    let can = match new {
        Some((_, p)) if keeps_any(&p) => true,
        Some((_, p)) if can_keep(&p, &to.actor) => tenant.sent_all(&to.actor, &files).await?,
        _ => false,
    };
    if !can {
        let name = &to.name;
        return no("They can\u{2019}t look after these files", &format!("Nothing was changed. An owner has to be able to open every file they\u{2019}re given. {name} is blocked, has no role that lets them, or can only open files that they uploaded themselves. Choose an approver, a project administrator or an administrator."));
    }
    let tell = to.actor != p.actor && crate::mail::of(&state, org).is_some();
    let (by, from) = (p.actor.clone(), from.map(|u| u.actor.clone()));
    let new = to.actor.clone();
    // Thousands can take a few minutes. It goes on if the browser gives up waiting.
    let address = brigalow_store::address();
    let done = tokio::spawn(brigalow_store::coming_from(address, async move {
        let from = from.as_deref();
        tenant.hand_over(&by, from, &new, &files, tell).await
    }));
    let done = done
        .await
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))??;
    let sign = if back.contains('?') { '&' } else { '?' };
    let next = match back.contains("/scripts/") {
        true => back,
        false => format!("{back}{sign}handed={done}"),
    };
    Ok(Redirect::to(&next).into_response())
}
#[cfg(test)]
mod tests {
    use super::*;
    fn person(actor: &str, roles: &[Role]) -> Principal {
        Principal {
            org_id: Uuid::nil(),
            actor: actor.into(),
            credential_owner: None,
            roles: roles.to_vec(),
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
        }
    }
    #[test]
    fn at_own_02_an_owner_can_open_the_file_and_act_on_it() {
        for role in [Role::OrgAdmin, Role::ProjectAdmin, Role::Approver] {
            assert!(can_keep(&person("kim", &[role]), "sam"), "{role:?}");
        }
        // People who only upload can only open their own. An auditor reads everything and changes nothing.
        for role in [Role::Submitter, Role::KeyCustodian, Role::Auditor] {
            assert!(!can_keep(&person("kim", &[role]), "sam"), "{role:?}");
        }
        assert!(can_keep(&person("sam", &[Role::Submitter]), "sam"));
        assert!(!can_keep(&person("sam", &[Role::Auditor]), "sam"));
        assert!(!can_keep(&person("sam", &[]), "sam"));
        // A build isn't a person, whatever it may do.
        let mut build = person("sam", &[Role::Submitter]);
        build.human = false;
        assert!(!can_keep(&build, "sam") && !may_open(&build, "sam"));
        // Hearing about a file only takes being able to open it.
        assert!(may_open(&person("kim", &[Role::Auditor]), "sam"));
        assert!(!may_open(&person("kim", &[Role::Submitter]), "sam"));
    }
}
