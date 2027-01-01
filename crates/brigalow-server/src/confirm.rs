//! Asks the organisation's sign-in service who someone is again, just before they use a role that matters.
//!
//! A session lasts up to an hour, and Brigalow has no permission to look anyone up. So without this, someone taken out of
//! the reviewers' group could go on approving until their session ended. It needs no permission that signing in doesn't.
//! What they sent waits here while their browser signs in again, which usually needs nothing from them. If the answer is
//! no, or there's no answer, nothing they sent is used.
use crate::{
    auth::{self, Resume},
    web::{self, ErrorTemplate, WebError},
    AppState,
};
use askama::Template;
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, Method, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Response},
};
use brigalow_core::rbac::{Principal, Role};
use brigalow_store::identity::Credential;
use uuid::Uuid;

/// How long an answer from the sign-in service counts for, in seconds.
pub(crate) const COUNTS_FOR: i64 = 300;
const MOST: usize = 65_536;
/// More than any of these pages has. The most is one person's roles, with a tick for each in every project.
pub(crate) const MOST_FIELDS: usize = 1000;

/// The browser goes to the sign-in service from this page. A form can't be sent on to another site.
#[derive(Template)]
#[template(path = "confirm.html")]
pub(crate) struct ConfirmTemplate {
    pub url: String,
}
/// And this one sends what they'd sent before, now that they've been let in again.
#[derive(Template)]
#[template(path = "resume.html")]
pub(crate) struct ResumeTemplate {
    pub path: String,
    pub fields: Vec<(String, String)>,
}

/// The pages that need a fresh answer: deciding, and anything that gives someone or something more than it had. One
/// that's missing here, or written in some other way, isn't let through. It's refused by the page itself.
fn matters(path: &str) -> Option<Uuid> {
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    match parts.as_slice() {
        ["orgs", org, "requests" | "scripts", _, "decisions"]
        | ["orgs", org, "scripts", _, "read"]
        | ["orgs", org, "users" | "keys", _]
        | ["orgs", org, "keys" | "policies" | "retention" | "windows" | "threats"] => {
            org.parse().ok()
        }
        _ => None,
    }
}
/// What each action asks for itself, whatever way the request came. `first` only saves people from seeing this.
pub(crate) fn needed(session: &Credential) -> Result<(), WebError> {
    match auth::now() - session.confirmed_at <= COUNTS_FOR {
        true => Ok(()),
        false => Err(WebError(StatusCode::PRECONDITION_REQUIRED)),
    }
}
/// Taking something away never waits. In an emergency, the sign-in service may be what's broken.
fn urgent(fields: &[(String, String)]) -> bool {
    let blank = |wanted: &str| {
        fields
            .iter()
            .any(|(name, v)| name == wanted && v.trim().is_empty())
    };
    fields
        .iter()
        .any(|(name, v)| name == "do" && ["block", "sign_out", "stop", "disable"].contains(&&**v))
        // This keeps every file.
        || (blank("signed") && blank("other"))
}
pub async fn first(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    let asked = (request.method() == Method::POST)
        .then(|| matters(&path))
        .flatten();
    let Some(org) = asked else {
        return next.run(request).await;
    };
    // Whoever has no session is refused by the page itself. So are builds and API tokens, which can't do any of this.
    let session = match web::quiet_session(&state, request.headers(), org).await {
        Ok(Some(session)) => session,
        Ok(None) => return next.run(request).await,
        Err(error) => return error.into_response(),
    };
    if needed(&session).is_ok() {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, MOST).await else {
        return WebError(StatusCode::PAYLOAD_TOO_LARGE).into_response();
    };
    let fields: Vec<(String, String)> = url::form_urlencoded::parse(&body)
        .into_owned()
        .take(MOST_FIELDS + 1)
        .collect();
    let token = fields.iter().find(|(name, _)| name == "csrf");
    let ours = web::check_origin(&state, &parts.headers).is_ok()
        && web::csrf(&session, token.map(|(_, v)| v.as_str())).is_ok();
    // The page refuses a request that another site made. It must never be kept and sent again with a good token.
    if urgent(&fields) || !ours || fields.len() > MOST_FIELDS {
        return next.run(Request::from_parts(parts, Body::from(body))).await;
    }
    let turn = web::count(&state, &session).await;
    if let Err(error) = turn {
        return error.into_response();
    }
    let kept = Resume {
        csrf: session.csrf.clone().unwrap_or_default(),
        actor: session.principal.actor.clone(),
        roles: session.principal.roles.clone(),
        in_projects: session.principal.in_projects.clone(),
        path,
        fields: fields.into_iter().filter(|(n, _)| n != "csrf").collect(),
    };
    match ask(&state, org, kept).await {
        Ok(page) => page,
        Err(error) => error.into_response(),
    }
}
async fn ask(state: &AppState, org: Uuid, kept: Resume) -> Result<Response, WebError> {
    let known = state
        .store
        .whole(org, brigalow_store::Why::SigningIn)
        .people(std::slice::from_ref(&kept.actor))
        .await?;
    // So that someone with several accounts in their browser isn't asked which.
    let login = known.get(&kept.actor).and_then(|p| p.login.clone());
    let identity = state
        .identity
        .as_deref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    let login = identity.again(org, login.as_deref(), kept).await?;
    let page = ConfirmTemplate { url: login.url }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    let cookie = web::login_cookie(&login.browser)?;
    Ok(([(header::SET_COOKIE, cookie)], Html(page)).into_response())
}
fn page(
    status: StatusCode,
    heading: &'static str,
    advice: String,
    actions: Vec<(String, &'static str)>,
) -> Response {
    let page = ErrorTemplate {
        marking: None,
        heading,
        advice: advice.into(),
        support: None,
        actions,
    };
    match page.render() {
        Ok(page) => (status, Html(page)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
/// The page they were on, which is where the form was.
fn back(kept: &str) -> String {
    let page = ["/decisions", "/read"]
        .iter()
        .find_map(|end| kept.strip_suffix(end));
    page.unwrap_or(kept).to_owned()
}
pub(crate) fn no_answer(path: &str) -> Response {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Brigalow couldn\u{2019}t check your access",
        "Nothing was saved. Your organisation\u{2019}s sign-in didn\u{2019}t confirm that you still have your role, and Brigalow asks before anything like this. Try again in a few minutes. Tell your administrator if it keeps happening.".into(),
        vec![(back(path), "Go back and try again")],
    )
}
pub(crate) fn lost(org: Uuid) -> Response {
    page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Check whether that was saved",
        "Brigalow couldn\u{2019}t finish checking your access. That can happen if you chose something in another tab at the same time. This one probably wasn\u{2019}t saved, so look before you try again.".into(),
        vec![(format!("/orgs/{org}"), "Back to Brigalow")],
    )
}
pub(crate) fn somebody_else(path: &str) -> Response {
    page(
        StatusCode::FORBIDDEN,
        "You signed in as someone else",
        "Nothing was saved. Go back, and sign in with the account you were using.".into(),
        vec![(back(path), "Go back")],
    )
}
/// What somebody could do when they sent something, and can't any more: roles for everything by themselves, and roles in a project
/// with which one. Having the same role for everything now isn't losing it.
pub(crate) fn lost_since(had: &Resume, now: &Principal) -> Vec<(Role, Option<Uuid>)> {
    let everywhere = had.roles.iter().map(|r| (*r, None));
    let inside = had.in_projects.iter();
    let inside = inside.flat_map(|(project, roles)| roles.iter().map(|r| (*r, Some(*project))));
    let gone = |(role, project): &(Role, Option<Uuid>)| {
        let there = project.is_some_and(|p| now.roles_in(p).contains(role));
        !now.roles.contains(role) && !there
    };
    everywhere.chain(inside).filter(gone).collect()
}
/// They're blocked, or nothing gives them access any more. Which of the two is for an administrator to say.
pub(crate) fn no_access_now(org: Uuid) -> Response {
    page(
        StatusCode::FORBIDDEN,
        "You don\u{2019}t have access any more",
        "Nothing was saved. Your access to Brigalow has been taken away since you opened that page. Ask a Brigalow administrator if you still need it.".into(),
        vec![(format!("/orgs/{org}"), "Back to Brigalow")],
    )
}
/// `lost` has the names of the roles, each with its project if it was only for one.
pub(crate) fn changed(org: Uuid, lost: &[String]) -> Response {
    page(
        StatusCode::FORBIDDEN,
        "Your access has changed",
        format!(
            "Nothing was saved. You no longer have: {}. Ask a Brigalow administrator if you still need it.",
            lost.join(", ")
        ),
        vec![(format!("/orgs/{org}"), "Back to Brigalow")],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_gives_someone_more_needs_a_fresh_answer_and_taking_it_away_never_waits() {
        let org = Uuid::from_u128(1);
        let needs = |rest: &str| matters(&format!("/orgs/{org}/{rest}")).is_some();
        for path in [
            "scripts/2/decisions",
            "requests/2/decisions",
            "scripts/2/read",
            "users/k",
            "keys",
            "keys/2",
            "policies",
            "retention",
            "windows",
        ] {
            assert!(needs(path), "{path}");
        }
        for path in [
            "scripts",
            "scripts/2/stop",
            "scripts/2/hold",
            "logout",
            "folders",
        ] {
            assert!(!needs(path), "{path}");
        }
        let doing = |what: &str| urgent(&[("do".into(), what.into())]);
        assert!(["block", "sign_out", "stop", "disable"]
            .into_iter()
            .all(doing));
        assert!(!["save", "unblock", "fine", "activate"]
            .into_iter()
            .any(doing));
        assert!(!urgent(&[("reason".into(), "block".into())]));
        let keep = |signed: &str| {
            urgent(&[
                ("signed".into(), signed.into()),
                ("other".into(), String::new()),
            ])
        };
        assert!(keep("") && !keep("30"));
    }
    #[test]
    fn a_role_that_was_lost_in_one_project_is_noticed() {
        let (payroll, finance) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let had = Resume {
            actor: "kim".into(),
            roles: vec![Role::Submitter],
            in_projects: [
                (payroll, vec![Role::Approver]),
                (finance, vec![Role::Auditor]),
            ]
            .into(),
            path: String::new(),
            fields: vec![],
            csrf: String::new(),
        };
        let mut now = Principal {
            org_id: Uuid::nil(),
            actor: "kim".into(),
            credential_owner: None,
            roles: had.roles.clone(),
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: had.in_projects.clone(),
            groups: Default::default(),
        };
        assert!(lost_since(&had, &now).is_empty());
        now.in_projects.remove(&payroll);
        assert_eq!(lost_since(&had, &now), [(Role::Approver, Some(payroll))]);
        // They have it for everything now, which is more.
        now.roles = vec![Role::Submitter, Role::Approver];
        assert!(lost_since(&had, &now).is_empty());
        now.roles.clear();
        assert_eq!(lost_since(&had, &now).len(), 2);
    }
    #[test]
    fn going_back_leads_to_the_page_with_the_form() {
        assert_eq!(back("/orgs/1/scripts/2/decisions"), "/orgs/1/scripts/2");
        assert_eq!(back("/orgs/1/users/k"), "/orgs/1/users/k");
    }
}
