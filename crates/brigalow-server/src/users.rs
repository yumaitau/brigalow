//! Who can use Brigalow, for administrators. Roles from the identity provider's groups are shown but
//! can only be changed there. Nobody can change their own access.
use crate::{
    auth,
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
use brigalow_core::{
    intake::FILE_TYPES,
    rbac::{Action, Role},
};
use brigalow_store::{
    access::{Access, User},
    identity::Credential,
};
use serde::Deserialize;
use uuid::Uuid;

pub(crate) struct Row {
    pub key: String,
    pub name: String,
    pub login: String,
    pub roles: String,
    pub status: &'static str,
    pub tone: &'static str,
    pub seen: When,
}
#[derive(Template)]
#[template(path = "users.html")]
pub(crate) struct ListTemplate {
    pub shell: Shell,
    pub search: String,
    pub waiting: Vec<Row>,
    pub people: Vec<Row>,
}
/// A role as a tick box.
pub(crate) struct Choice {
    pub value: &'static str,
    pub label: &'static str,
    pub detail: &'static str,
    pub on: bool,
    /// Set by a sign-in group, so it can't be changed here.
    pub fixed: bool,
}
#[derive(Template)]
#[template(path = "user.html")]
pub(crate) struct UserTemplate {
    pub shell: Shell,
    pub row: Row,
    pub is_self: bool,
    pub roles: Vec<Choice>,
    pub file_types: Vec<Choice>,
    pub blocked: bool,
    pub changed: Option<(String, When)>,
    /// What just happened, as a heading and a sentence.
    pub done: Option<(String, &'static str)>,
    /// The policy for risky scripts names its reviewers, so the Approver role isn't enough.
    pub named_reviewers: bool,
}
pub(crate) fn role_name(role: Role) -> &'static str {
    match role {
        Role::OrgAdmin => "Administrator",
        Role::KeyCustodian => "Key custodian",
        Role::ProjectAdmin => "Project administrator",
        Role::Approver => "Approver",
        Role::Submitter => "Submitter",
        Role::Auditor => "Auditor",
    }
}
pub(crate) fn type_name(kind: &str) -> &'static str {
    match kind {
        "ps1" => "Scripts (.ps1)",
        "psm1" => "Modules (.psm1)",
        _ => "Module manifests (.psd1)",
    }
}
/// ".psm1" or ".psm1 and .psd1", for sentences.
pub(crate) fn endings(types: &[String]) -> String {
    let types: Vec<_> = types.iter().map(|t| format!(".{t}")).collect();
    types.join(" and ")
}
fn role_detail(role: Role) -> &'static str {
    match role {
        Role::Submitter => "Uploads scripts and downloads the signed copies.",
        Role::Approver => "Reads risky scripts and approves or rejects them. Never their own.",
        Role::Auditor => "Reads everything, including the audit log. Changes nothing.",
        Role::ProjectAdmin => "Creates projects and signing policies.",
        Role::OrgAdmin => "Manages users and projects, and reads the audit log.",
        Role::KeyCustodian => "Manages signing keys. Can\u{2019}t upload or approve anything.",
    }
}
pub(crate) fn row(user: &User) -> Row {
    let roles = user.roles();
    let (status, tone) = if user.access.blocked {
        ("Blocked", "bad")
    } else if roles.is_empty() {
        ("Waiting for access", "warn")
    } else {
        ("Has access", "ok")
    };
    Row {
        key: auth::hash(&user.actor),
        name: user.name.clone(),
        login: user.login.clone().unwrap_or_default(),
        roles: if roles.is_empty() {
            "None".into()
        } else {
            roles
                .iter()
                .map(|r| match &user.access.file_types {
                    Some(types) if *r == Role::Submitter => {
                        format!("Submitter ({} only)", endings(types))
                    }
                    _ => role_name(*r).into(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        },
        status,
        tone,
        seen: When(user.seen_at),
    }
}
async fn admin(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<Credential> {
    let session = web::session(state, headers, org).await?;
    if !session.principal.allows(Action::ManageIdentity) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(session)
}
fn html(page: std::result::Result<String, askama::Error>) -> Result<Html<String>> {
    page.map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
#[derive(Default, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    q: String,
}
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = admin(&state, &headers, org).await?;
    let wanted = query.q.trim().to_lowercase();
    let rows = state.store.tenant(org).users().await?;
    let rows = rows.iter().map(row).filter(|r| {
        wanted.is_empty()
            || [&r.name, &r.login, &r.roles]
                .iter()
                .any(|v| v.to_lowercase().contains(&wanted))
    });
    let (waiting, people) = rows.partition(|r| r.tone == "warn");
    html(
        ListTemplate {
            shell: Shell::load(&state, org, &session, "users").await?,
            search: query.q.trim().into(),
            waiting,
            people,
        }
        .render(),
    )
}
async fn find(state: &AppState, org: Uuid, key: &str) -> Result<User> {
    let users = state.store.tenant(org).users().await?;
    users
        .into_iter()
        .find(|u| auth::hash(&u.actor) == key)
        .ok_or(WebError(StatusCode::NOT_FOUND))
}
#[derive(Default, Deserialize)]
pub struct UserQuery {
    #[serde(default)]
    done: String,
}
/// Says what the last action did. Anything unexpected in the address says nothing.
pub(crate) fn done(action: &str, name: &str) -> Option<(String, &'static str)> {
    Some(match action {
        "save" => (
            "Saved".into(),
            "They\u{2019}ve been signed out, so it applies the next time they open Brigalow.",
        ),
        "block" => (
            format!("{name} is blocked"),
            "They\u{2019}ve been signed out and can\u{2019}t get back in. API tokens they made no longer work.",
        ),
        "unblock" => (
            format!("{name} is unblocked"),
            "They can sign in again. API tokens they made before stay off, so they\u{2019}ll need new ones.",
        ),
        "sign_out" => (
            format!("{name} is signed out everywhere"),
            "They can sign in again.",
        ),
        _ => return None,
    })
}
pub async fn page(
    State(state): State<AppState>,
    Path((org, key)): Path<(Uuid, String)>,
    Query(query): Query<UserQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = admin(&state, &headers, org).await?;
    let user = find(&state, org, &key).await?;
    let changed_by = match &user.changed_by {
        Some(by) => {
            let tenant = state.store.tenant(org);
            let actors = std::iter::once(by.as_str());
            let people =
                crate::people::People::load(&tenant, &session.principal.actor, actors).await?;
            Some(people.mention(by))
        }
        None => None,
    };
    let shell = Shell::load(&state, org, &session, "users").await?;
    let is_self = user.actor == session.principal.actor;
    let mut page = view(shell, &user, is_self, changed_by);
    page.done = done(&query.done, &user.name);
    page.named_reviewers = crate::intake::names_reviewers(&state, org).await?;
    html(page.render())
}
pub(crate) fn view(
    shell: Shell,
    user: &User,
    is_self: bool,
    changed_by: Option<String>,
) -> UserTemplate {
    let allowed = |kind: &str| {
        user.access
            .file_types
            .as_ref()
            .is_none_or(|types| types.iter().any(|t| t == kind))
    };
    UserTemplate {
        shell,
        row: row(user),
        is_self,
        roles: [
            Role::Submitter,
            Role::Approver,
            Role::Auditor,
            Role::ProjectAdmin,
            Role::OrgAdmin,
            Role::KeyCustodian,
        ]
        .into_iter()
        .map(|role| {
            let from_group = user.group_roles.contains(&role);
            Choice {
                value: role.as_str(),
                label: role_name(role),
                detail: role_detail(role),
                on: from_group || user.access.roles.contains(&role),
                fixed: from_group || !role.can_be_given(),
            }
        })
        .collect(),
        file_types: FILE_TYPES
            .into_iter()
            .map(|kind| Choice {
                value: kind,
                label: type_name(kind),
                detail: "",
                on: allowed(kind),
                fixed: false,
            })
            .collect(),
        blocked: user.access.blocked,
        changed: changed_by.zip(user.changed_at.map(When)),
        done: None,
        named_reviewers: false,
    }
}
/// The form repeats a field for each ticked box, so it's read as pairs.
pub async fn change(
    State(state): State<AppState>,
    Path((org, key)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = admin(&state, &headers, org).await?;
    let all = |name: &str| {
        fields
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    web::csrf(&session, all("csrf").first().map(String::as_str))?;
    let user = find(&state, org, &key).await?;
    let (tenant, by) = (state.store.tenant(org), &session.principal.actor);
    let access = user.access.clone();
    let action = all("do").first().cloned().unwrap_or_default();
    match action.as_str() {
        "save" => {
            let roles = all("role")
                .iter()
                .map(|r| Role::parse(r).ok_or(WebError(StatusCode::BAD_REQUEST)))
                .collect::<Result<Vec<_>>>()?;
            let types = all("type");
            if types.iter().any(|t| !FILE_TYPES.contains(&t.as_str())) {
                return Err(WebError(StatusCode::BAD_REQUEST));
            }
            let submits = roles
                .iter()
                .chain(&user.group_roles)
                .any(|r| *r == Role::Submitter);
            if submits && types.is_empty() {
                let page = web::ErrorTemplate {
                    heading: "Choose what they can upload",
                    advice: "Nothing was saved. A submitter needs at least one type of file. To stop them uploading, untick Submitter instead.".into(),
                    support: None,
                    actions: vec![(format!("/orgs/{org}/users/{key}"), "Go back")],
                };
                let page = html(page.render())?;
                return Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response());
            }
            let access = Access {
                // Their groups already give these, and only their groups can take them away.
                roles: roles
                    .into_iter()
                    .filter(|r| !user.group_roles.contains(r))
                    .collect(),
                file_types: (types.len() < FILE_TYPES.len()).then_some(types),
                ..access
            };
            tenant.set_access(by, &user.actor, &access).await?;
        }
        change @ ("block" | "unblock") => {
            let access = Access {
                blocked: change == "block",
                ..access
            };
            tenant.set_access(by, &user.actor, &access).await?;
        }
        "sign_out" => tenant.sign_out_everywhere(by, &user.actor).await?,
        _ => return Err(WebError(StatusCode::BAD_REQUEST)),
    }
    Ok(Redirect::to(&format!("/orgs/{org}/users/{key}?done={action}")).into_response())
}
