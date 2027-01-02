use crate::{
    auth::{self, Identity},
    portal::Support,
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    Form, Json,
};
use brigalow_core::rbac::{Action, Principal, Reach, Role, Scope};
use brigalow_store::{identity::Credential, ObjectKind, Why};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, WebError>;
pub struct WebError(pub StatusCode);
impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        (self.0, Json(refusal(self.0))).into_response()
    }
}
/// What the API says when it refuses. `message` goes by the status alone, so it can't give away anything the status doesn't,
/// such as whether something exists in another project.
pub fn refusal(status: StatusCode) -> serde_json::Value {
    let message = match status {
        StatusCode::BAD_REQUEST => "Brigalow couldn\u{2019}t read this request. Check its address, headers and JSON.",
        StatusCode::UNAUTHORIZED => "Brigalow didn\u{2019}t accept this sign-in. The token may be wrong, expired or revoked. A pipeline that signs in without a token needs a rule that trusts it.",
        StatusCode::FORBIDDEN => "This sign-in isn\u{2019}t allowed to do that. Check its role, the project and policy it\u{2019}s for, and what the policy asks for.",
        StatusCode::NOT_FOUND => "There\u{2019}s nothing here that this sign-in can see. Check the IDs in the address, and which project the token is for.",
        StatusCode::CONFLICT => "This can\u{2019}t be done as things are now. It may not be ready, may have been done already, or may have been stopped. Look at how it is now before you try again.",
        StatusCode::PAYLOAD_TOO_LARGE => "This is too big. A file can be up to 20 MB, or 50 MB for a program or installer.",
        StatusCode::PRECONDITION_REQUIRED => "Your organisation\u{2019}s sign-in hasn\u{2019}t confirmed who you are in the last five minutes, and Brigalow needs that before a decision. Nothing was saved. Decide on the website, or sign in again first.",
        StatusCode::GONE => "This file has been deleted, because it was older than your organisation keeps files.",
        StatusCode::UNPROCESSABLE_ENTITY => "Something in this request isn\u{2019}t allowed, or isn\u{2019}t in the right form.",
        StatusCode::TOO_MANY_REQUESTS => "There have been too many requests. Wait a minute, then try again.",
        StatusCode::INTERNAL_SERVER_ERROR => "Something went wrong in Brigalow. Ask your administrator to look in its log.",
        StatusCode::BAD_GATEWAY => "The signing key or the timestamp service failed. Check the request before you send it again.",
        StatusCode::SERVICE_UNAVAILABLE => "Brigalow can\u{2019}t reach something it needs, such as its database or signing key. Wait, then check whether your request arrived before you send it again.",
        _ => "Brigalow couldn\u{2019}t do that.",
    };
    serde_json::json!({
        "error": status.canonical_reason().unwrap_or("request failed"),
        "message": message,
    })
}
impl From<crate::auth::AuthError> for WebError {
    fn from(_: crate::auth::AuthError) -> Self {
        Self(StatusCode::UNAUTHORIZED)
    }
}
impl From<brigalow_store::Error> for WebError {
    fn from(e: brigalow_store::Error) -> Self {
        Self(match e {
            brigalow_store::Error::Forbidden => StatusCode::FORBIDDEN,
            brigalow_store::Error::Invalid => StatusCode::UNPROCESSABLE_ENTITY,
            brigalow_store::Error::Conflict
            | brigalow_store::Error::Kept
            | brigalow_store::Error::Spent
            | brigalow_store::Error::Twin => StatusCode::CONFLICT,
            brigalow_store::Error::NotFound => StatusCode::NOT_FOUND,
            brigalow_store::Error::Unreachable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
    }
}
#[derive(Clone, Copy, Serialize)]
pub enum RouteKind {
    Project,
    Key,
    Policy,
    Request,
}
impl RouteKind {
    fn object(self) -> ObjectKind {
        match self {
            Self::Project => ObjectKind::Project,
            Self::Key => ObjectKind::Key,
            Self::Policy => ObjectKind::Policy,
            Self::Request => ObjectKind::Request,
        }
    }
}
// Only tests go by these two now. The router has its own list, in `routes.rs`.
pub const OBJECT_ROUTES: [(&str, RouteKind); 4] = [
    ("projects", RouteKind::Project),
    ("keys", RouteKind::Key),
    ("policies", RouteKind::Policy),
    ("requests", RouteKind::Request),
];
pub const TENANT_MUTATIONS: [(&str, &str); 3] = [
    ("POST", "/v1/orgs/{org}/projects"),
    ("POST", "/v1/orgs/{org}/tokens"),
    ("DELETE", "/v1/orgs/{org}/tokens/{id}"),
];

#[derive(Template)]
#[template(path = "error.html")]
pub(crate) struct ErrorTemplate {
    /// Left out where nothing about the organisation or its files is known yet.
    pub marking: Option<crate::marking::Marking>,
    pub heading: &'static str,
    pub advice: std::borrow::Cow<'static, str>,
    /// Where to go next, and what each button says. The first is the main one.
    pub actions: Vec<(String, &'static str)>,
    pub support: Option<Arc<Support>>,
}
/// Brigalow's own session has ended. This goes on to end the one with the sign-in service.
#[derive(Template)]
#[template(path = "logout.html")]
pub(crate) struct LogoutTemplate {
    pub url: String,
}
/// The frame around every signed-in page.
pub(crate) struct Shell {
    /// How many seconds somebody can leave a page before it locks.
    pub lock: Option<i64>,
    pub marking: Option<crate::marking::Marking>,
    pub at: &'static str,
    pub org: Uuid,
    pub org_name: String,
    /// The signed-in person's name, once their identity provider has sent one.
    pub name: Option<String>,
    pub role: String,
    pub lab: bool,
    pub scripts: bool,
    /// What can be uploaded, besides scripts.
    pub takes: crate::intake::Takes,
    pub can_upload: bool,
    /// Whether people can sign in from a command line, and so from Visual Studio Code.
    pub editor: bool,
    /// Requests this person can decide right now.
    pub to_review: usize,
    /// Signed files nobody read that now need a reviewer, and ones blocked lately, for people who see everyone's.
    pub to_read: i64,
    pub now_blocked: i64,
    pub can_manage_users: bool,
    /// Whether anybody here has a role in one project. Sentences about who can see or approve something depend on it.
    pub teams: bool,
    /// Whether this person only reaches some projects.
    pub limited: bool,
    /// People who signed in and are waiting for an administrator.
    pub to_admit: i64,
    /// True for key custodians, project administrators, organisation administrators and auditors.
    pub can_see_keys: bool,
    /// Certificates that have expired or soon will, on keys nobody has replaced.
    pub expiring_keys: usize,
    /// Keys that somebody else got ready and this person can activate, if that takes two people.
    pub to_activate: Vec<Uuid>,
    /// Policies that somebody else proposed and this person can confirm.
    pub to_confirm: i64,
    pub can_audit: bool,
    /// SIEMs that aren't accepting entries, for people who can see the audit log.
    pub failing_feeds: Vec<String>,
    /// Threat lists that can't be updated, plus signed scripts they've named since.
    pub threat_problems: usize,
    pub email_failing: bool,
    /// Messages for the organisation's other system that haven't arrived: how many wait, and why. Only on the Overview.
    pub webhooks_late: Option<(i64, String)>,
    /// What the menu calls the SIEM page.
    pub siem: &'static str,
    pub support: Option<Arc<Support>>,
    pub logo: bool,
    pub csrf: String,
}
impl Shell {
    /// Whether this person reviews files, and some signed ones are waiting.
    pub(crate) fn to_review_signed(&self) -> bool {
        self.to_read > 0
    }
    pub(crate) async fn load(
        state: &AppState,
        org: Uuid,
        session: &Credential,
        at: &'static str,
    ) -> Result<Self> {
        // On the heap, because every page has this inside it, and some are big already.
        Ok(Box::pin(Self::load_with_pending(state, org, session, at))
            .await?
            .0)
    }
    async fn load_with_pending(
        state: &AppState,
        org: Uuid,
        session: &Credential,
        at: &'static str,
    ) -> Result<(Self, usize)> {
        let scripts = crate::intake::enabled(state, org);
        let p = &session.principal;
        let (tenant, actor) = (state.store.acting_for(p), &p.actor);
        let can_audit = session.principal.allows(Action::Audit);
        let can_see_keys = crate::manage::may_see(&session.principal);
        let expiring_keys = if can_see_keys {
            crate::manage::to_replace(state, p).await?
        } else {
            0
        };
        let mut failing_feeds = vec![];
        for feed in state
            .portal
            .feeds
            .iter()
            .filter(|f| can_audit && f.org == org)
        {
            if tenant.feed(&feed.name).await?.failing_since.is_some() {
                failing_feeds.push(feed.name.clone());
            }
        }
        let mut threat_problems = 0;
        if can_audit {
            let threats = crate::threats::of(&state.portal.threats, org);
            for feed in &threats {
                if tenant
                    .threat_feed(&feed.name)
                    .await?
                    .failing_since
                    .is_some()
                {
                    threat_problems += 1;
                }
            }
            threat_problems += crate::threats::late_among(&threats, &tenant, None, 100_000)
                .await?
                .len();
        }
        let (to_review, pending) = if p.allows_somewhere(Action::Approve) || at == "overview" {
            crate::approvals::waiting(state, &session.principal).await?
        } else {
            (0, 0)
        };
        let (to_read, now_blocked) = if scripts {
            crate::again::counts(state, &session.principal).await?
        } else {
            (0, 0)
        };
        let mut role = role_label(&p.roles);
        if !p.in_projects.is_empty() {
            let names = tenant.projects().await?;
            let theirs = names.iter().flat_map(|(project, name)| {
                let roles = p.roles_in(*project).into_iter();
                roles.map(move |r| format!("{} in {name}", crate::users::role_name(r)))
            });
            // Otherwise "Approver, Auditor in Payroll" would read as if both were only there.
            let everywhere = p.roles.iter().map(|r| {
                let role = crate::users::role_name(*r);
                format!("{role} everywhere")
            });
            let all = everywhere.chain(theirs);
            role = all.collect::<Vec<_>>().join(", ");
        }
        let to_review = if p.allows_somewhere(Action::Approve) {
            to_review
        } else {
            0
        };
        Ok((
            Self {
                at,
                lock: state.portal.lock,
                marking: state.portal.marking,
                org,
                org_name: tenant.organisation_name().await?.unwrap_or_default(),
                name: tenant
                    .people(std::slice::from_ref(actor))
                    .await?
                    .remove(actor)
                    .map(|p| p.name),
                role,
                lab: state.mode == crate::config::Mode::Lab,
                scripts,
                takes: crate::intake::takes_for(state, p),
                can_upload: scripts && p.allows_somewhere(Action::Submit),
                editor: crate::help::editor(state, org),
                to_review,
                to_read,
                now_blocked,
                can_manage_users: session.principal.allows(Action::ManageIdentity),
                teams: crate::teams::on(state, &tenant).await?,
                limited: p.is_limited(),
                to_admit: if session.principal.allows(Action::ManageIdentity) {
                    tenant.waiting_for_access().await?
                } else {
                    0
                },
                can_see_keys,
                expiring_keys,
                to_activate: crate::manage::to_activate(state, org, &session.principal).await?,
                to_confirm: match p.allows_somewhere(Action::ManageProject) {
                    true => {
                        let waiting = tenant.proposals_for(actor).await?;
                        let theirs = waiting
                            .into_iter()
                            .filter(|project| p.allows_in(Action::ManageProject, *project));
                        theirs.count() as i64
                    }
                    false => 0,
                },
                can_audit,
                failing_feeds,
                threat_problems,
                email_failing: can_audit
                    && crate::mail::of(state, org).is_some()
                    && state
                        .store
                        .whole(org, Why::Email)
                        .mail_status()
                        .await?
                        .failing_since
                        .is_some(),
                webhooks_late: match can_audit && at == "overview" && state.notifications.has(org) {
                    true => state
                        .store
                        .whole(org, Why::Webhooks)
                        .late_webhooks()
                        .await?
                        .map(|late| {
                            let why = crate::log::notification_reason(&late.problem);
                            (late.waiting, why.to_string())
                        }),
                    false => None,
                },
                siem: crate::siem::label(state, org),
                support: state.portal.support.clone(),
                logo: state.portal.logo.is_some(),
                csrf: session.csrf.clone().unwrap_or_default(),
            },
            pending,
        ))
    }
}
fn role_label(roles: &[Role]) -> String {
    roles
        .iter()
        .map(|r| crate::users::role_name(*r))
        .collect::<Vec<_>>()
        .join(", ")
}
pub async fn logo(State(state): State<AppState>) -> Result<Response> {
    let logo = state
        .portal
        .logo
        .as_ref()
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    Ok(([(header::CONTENT_TYPE, logo.kind)], logo.bytes.clone()).into_response())
}
fn valid_provider(provider: &str) -> bool {
    !provider.is_empty()
        && provider.len() <= 64
        && provider
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
const AWAY: &str = "Brigalow isn\u{2019}t available just now";
const WRONG: &str = "Something went wrong";
/// People get a page they can act on. API clients keep the JSON body and the same status. `changing` is whether they had
/// just sent something, such as a file or a decision.
fn error_page(status: StatusCode, path: &str, changing: bool) -> Option<Response> {
    if let Some(rest) = path.strip_prefix("/auth/") {
        let mut parts = rest.split('/');
        let (org, provider) = (parts.next()?.parse::<Uuid>().ok()?, parts.next()?);
        if (!status.is_client_error() && !status.is_server_error()) || !valid_provider(provider) {
            return None;
        }
        let again = (format!("/auth/{org}/{provider}/login"), "Sign in again");
        if status.is_server_error() {
            let view = ErrorTemplate {
        marking: None,
                support: None,
                heading: if status == StatusCode::SERVICE_UNAVAILABLE { AWAY } else { WRONG },
                advice: "Nothing is wrong with your account. Wait a minute, then sign in again. Tell your administrator if it keeps happening.".into(),
                actions: vec![again],
            };
            return Some((status, Html(view.render().ok()?)).into_response());
        }
        let view = ErrorTemplate {
        marking: None,
            support: None,
            heading: "Sign-in didn\u{2019}t finish",
            advice: "Try again, or use a different account. If it still doesn\u{2019}t work, ask your administrator whether your account has access.".into(),
            actions: vec![
                again,
                (
                    format!("/auth/{org}/{provider}/login?choose=true"),
                    "Use a different account",
                ),
            ],
        };
        return Some((status, Html(view.render().ok()?)).into_response());
    }
    let org = path.strip_prefix("/orgs/")?.split('/').next()?;
    let (heading, advice) = match status {
        StatusCode::UNAUTHORIZED if changing => (
            "You\u{2019}re signed out",
            "Nothing was saved or changed. Sign in, then do it again.",
        ),
        StatusCode::UNAUTHORIZED => (
            "You\u{2019}re signed out",
            "That happens after a while, or sooner when nobody is using the page. Sign in to continue.",
        ),
        StatusCode::FORBIDDEN => (
            "You can\u{2019}t do that",
            "Your account doesn\u{2019}t have permission. Ask your administrator if you think it should.",
        ),
        // It says the same whether or not the file exists, so nobody learns that from it.
        StatusCode::NOT_FOUND if path.contains("/scripts/") || path.contains("/folders/") => (
            "Page not found",
            "It may not exist, or your account may not be allowed to see it. If a build sent the file, only administrators and its project\u{2019}s reviewers and auditors can open it, and the build\u{2019}s log says what to fix. If a colleague sent it, ask them.",
        ),
        StatusCode::NOT_FOUND => (
            "Page not found",
            "It may not exist, or your account may not be allowed to see it.",
        ),
        StatusCode::CONFLICT if path.ends_with("/download") => (
            "There\u{2019}s no signed copy to download",
            "The file isn\u{2019}t signed, it\u{2019}s been blocked since, or its signing key has been turned off. Its page says which.",
        ),
        StatusCode::CONFLICT if path.ends_with("/attestation") => (
            "There\u{2019}s no build record to download",
            "The file isn\u{2019}t signed, it\u{2019}s been blocked since, or a key it needs has been turned off. Its page says which.",
        ),
        StatusCode::GONE => (
            "This file has been deleted",
            "It was older than your organisation keeps files. Its page still says what happened to it. Copies already on computers keep working.",
        ),
        StatusCode::PRECONDITION_REQUIRED => (
            "Brigalow couldn\u{2019}t check your access",
            "Nothing was saved. Go back, refresh the page and try again. Tell your administrator if it keeps happening.",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => (
            "That upload is too big",
            "Each file can be up to 20 MB (50 MB for a program or installer), and one upload up to 100 MB. Upload fewer or smaller files.",
        ),
        StatusCode::TOO_MANY_REQUESTS => ("Too many requests", "Wait a minute, then try again."),
        s if s.is_server_error() && path.ends_with("/logout") => (
            "You may still be signed in",
            "Brigalow couldn\u{2019}t sign you out. Wait a minute, then sign out again. Don\u{2019}t leave a shared computer until that works. Otherwise you\u{2019}re signed out within an hour.",
        ),
        s if s.is_server_error() && changing => (
            if s == StatusCode::SERVICE_UNAVAILABLE { AWAY } else { WRONG },
            "What you just sent may not have been saved, or only some of it. Wait a minute, then look before you send it again. Tell your administrator if it keeps happening.",
        ),
        StatusCode::SERVICE_UNAVAILABLE => (
            AWAY,
            "This is usually over in a minute. Wait, then refresh this page. Tell your administrator if it keeps happening.",
        ),
        s if s.is_client_error() => (
            "That didn\u{2019}t work",
            "Go back, refresh the page and try again.",
        ),
        s if s.is_server_error() => (
            WRONG,
            "Try again shortly. Tell your administrator if it keeps happening.",
        ),
        _ => return None,
    };
    let view = ErrorTemplate {
        marking: None,
        heading,
        advice: advice.into(),
        support: None,
        actions: org
            .parse::<Uuid>()
            .ok()
            .map(|org| match status {
                StatusCode::UNAUTHORIZED => (sign_in_again(org, path), "Sign in"),
                _ => (format!("/orgs/{org}"), "Back to Brigalow"),
            })
            .into_iter()
            .collect(),
    };
    Some((status, Html(view.render().ok()?)).into_response())
}
/// Where someone signs in after their session ended. They come back to the page they were on.
fn sign_in_again(org: Uuid, path: &str) -> String {
    let home = format!("/orgs/{org}");
    let parts: Vec<_> = path
        .strip_prefix(&format!("{home}/"))
        .map(|rest| rest.split('/').collect())
        .unwrap_or_default();
    // A form is on the page it's sent to, or on the one above that, such as a file's `decisions`.
    let page = match parts.as_slice() {
        ["scripts" | "requests" | "folders" | "keys" | "users", _]
        | ["scripts" | "folders" | "keys" | "policies" | "retention" | "threats" | "siem"
        | "email"] => Some(path.to_string()),
        [kind @ ("scripts" | "requests"), id, _] if id.parse::<Uuid>().is_ok() => {
            Some(format!("{home}/{kind}/{id}"))
        }
        [kind @ ("siem" | "email"), "test"] => Some(format!("{home}/{kind}")),
        _ => None,
    };
    match page.and_then(|page| return_path(org, &page)) {
        Some(next) => format!("{home}/sign-in?next={next}"),
        None => format!("{home}/sign-in"),
    }
}
/// Where sign-in may return someone: a page of this organisation, never another site.
fn return_path(org: Uuid, path: &str) -> Option<String> {
    let home = format!("/orgs/{org}");
    let rest = path.strip_prefix(&home)?;
    // Return to the script's page instead of starting a download.
    let rest = rest
        .strip_suffix("/download")
        .or_else(|| rest.strip_suffix("/attestation"))
        .unwrap_or(rest);
    let safe = rest.len() <= 200
        && (rest.is_empty() || rest.starts_with('/'))
        && !rest.contains("//")
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-_".contains(&b))
        && !matches!(rest, "/sign-in" | "/signed-out" | "/logout");
    safe.then(|| format!("{home}{rest}"))
}
/// Someone opening a page in a browser. Crawlers, link previews, prefetches and background
/// requests don't count, so they can't start sign-ins and use up the pending ones.
fn opening_page(headers: &HeaderMap) -> bool {
    let is = |name: &str, value: &str| headers.get(name).is_some_and(|v| v == value);
    is("sec-fetch-mode", "navigate")
        && is("sec-fetch-dest", "document")
        && !headers.contains_key("sec-purpose")
}
/// Takes a signed-out person straight to sign-in, then back to the page they asked for.
fn resume(status: StatusCode, path: &str) -> Option<Response> {
    let org = path.strip_prefix("/orgs/")?.split('/').next()?;
    let next = return_path(org.parse().ok()?, path)?;
    (status == StatusCode::UNAUTHORIZED)
        .then(|| Redirect::to(&format!("/orgs/{org}/sign-in?next={next}")).into_response())
}
pub async fn security(request: Request, next: Next) -> Response {
    let page = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
        .then(|| request.uri().path().to_owned());
    // A browser that already holds a session cookie gets a page with a button instead. Otherwise a
    // session the server keeps refusing would send it round in circles.
    let arriving = request.method() == Method::GET
        && opening_page(request.headers())
        && cookie(request.headers(), "__Host-brigalow").is_none();
    let changing = !request.method().is_safe();
    let font = request.uri().path().starts_with("/static/fonts/");
    let mut response = next.run(request).await;
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    if let Some(replacement) = page.filter(|_| !html).and_then(|path| {
        arriving
            .then(|| resume(response.status(), &path))
            .flatten()
            .or_else(|| error_page(response.status(), &path, changing))
    }) {
        response = replacement;
    }
    let response_ok = response.status().is_success();
    let h = response.headers_mut();
    h.insert("content-security-policy","default-src 'none'; connect-src 'self'; font-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
    // For older browsers and scanners. The policy above says the same.
    h.insert("x-frame-options", "DENY".parse().unwrap());
    // Browsers ignore this one over plain HTTP. It covers this name only, not the names under it, which may not be ours.
    h.insert(
        "strict-transport-security",
        "max-age=31536000".parse().unwrap(),
    );
    // Another site can't keep hold of a window it opened here, or load anything of ours into its own page.
    h.insert("cross-origin-opener-policy", "same-origin".parse().unwrap());
    h.insert(
        "cross-origin-resource-policy",
        "same-origin".parse().unwrap(),
    );
    // Not "no-referrer": browsers then send "Origin: null" with our own forms, and check_origin
    // refuses them. Other sites still learn nothing.
    h.insert("referrer-policy", "same-origin".parse().unwrap());
    // Fonts never change under the same name; reloading them would make text flicker on every page.
    let cache = if font && response_ok {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    h.insert(header::CACHE_CONTROL, cache.parse().unwrap());
    response
}
fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<_> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|v| v.trim().split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| v.to_owned())
        .collect();
    if values.len() == 1 {
        values.into_iter().next()
    } else {
        None
    }
}
fn identity(state: &AppState) -> Result<&Identity> {
    state
        .identity
        .as_deref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))
}
/// Whether they may make, change or turn off a key in this project, or open a window for it. A custodian may everywhere, whatever
/// other roles they have: `reach` is about files, and says nothing about keys. Everybody else is refused, and only hears "not
/// allowed" about a project of their own. Anything else isn't there, or the answer would say that it is.
pub(crate) fn may_manage_key(p: &Principal, project: Uuid) -> Result<()> {
    if p.allows(Action::ManageKey) {
        return Ok(());
    }
    Err(WebError(match p.reach() {
        Reach::Only { projects, .. } if !projects.contains(&project) => StatusCode::NOT_FOUND,
        _ => StatusCode::FORBIDDEN,
    }))
}
pub(crate) fn csrf(credential: &Credential, value: Option<&str>) -> Result<()> {
    let expected = credential
        .csrf
        .as_deref()
        .ok_or(WebError(StatusCode::FORBIDDEN))?;
    if !value.is_some_and(|v| bool::from(v.as_bytes().ct_eq(expected.as_bytes()))) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(())
}
/// Brigalow's own address, for links that leave it.
pub(crate) fn site(state: &AppState) -> Result<&str> {
    Ok(identity(state)?.config.public_url.trim_end_matches('/'))
}
pub(crate) fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<()> {
    let expected = site(state)?;
    if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(expected) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(())
}
/// Counts a request towards someone's limit, for one that its own page won't see.
pub(crate) async fn count(state: &AppState, session: &Credential) -> Result<()> {
    crate::rate_limit::check(state, &session.principal, &session.id.to_string()).await
}
/// The session a browser has, if it has one that works. It doesn't count towards the person's limit, because the page
/// itself does that.
pub(crate) async fn quiet_session(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
) -> Result<Option<Credential>> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Ok(None);
    }
    match find_session(state, headers, org).await {
        Err(e) if e.0.is_client_error() => Ok(None),
        found => found.map(Some),
    }
}
pub(crate) async fn session(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
) -> Result<Credential> {
    let credential = find_session(state, headers, org).await?;
    crate::rate_limit::check(state, &credential.principal, &credential.id.to_string()).await?;
    Ok(credential)
}
/// Who sent a request that was refused, if Brigalow knows. It doesn't count as using a session.
pub(crate) async fn whoever(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
) -> std::result::Result<Option<String>, brigalow_store::Error> {
    let tenant = state.store.whole(org, Why::WhoIsAsking);
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let found = match bearer {
        Some(bearer) => {
            let ours = bearer.strip_prefix("Bearer brg_");
            let Some((_, secret)) = ours.and_then(|t| t.split_once('.')) else {
                return Ok(None);
            };
            tenant.token(&auth::hash(secret)).await?
        }
        None => {
            let held = cookie(headers, "__Host-brigalow");
            let Some((_, secret)) = held.as_deref().and_then(|c| c.split_once('.')) else {
                return Ok(None);
            };
            let hash = auth::hash(secret);
            tenant.session(&hash, state.portal.lock, false).await?
        }
    };
    Ok(found.map(|c| c.principal.actor))
}
/// Whether somebody left this browser alone, and hasn't signed out since. It goes by a cookie of its own, which says only
/// which session that was. The session's cookie is gone after an hour, and isn't sent when a link in an email opens a page.
async fn left_alone(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<bool> {
    let held = cookie(headers, WAS);
    let hash = held
        .as_deref()
        .and_then(|c| c.split_once('.'))
        .filter(|(given, hash)| given.parse::<Uuid>().ok() == Some(org) && hash.len() <= 128);
    Ok(match (state.portal.lock, hash) {
        (Some(idle), Some((_, hash))) => {
            let tenant = state.store.whole(org, Why::WhoIsAsking);
            tenant.left_alone(hash, idle).await?
        }
        _ => false,
    })
}
const WAS: &str = "__Host-brigalow-was";
/// How long a browser remembers that it had a session. After this, it's a new day.
const REMEMBERED: i64 = 12 * 3600;
const FORGET: [&str; 2] = [
    "__Host-brigalow=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    "__Host-brigalow-was=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0",
];
async fn find_session(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<Credential> {
    let value = cookie(headers, "__Host-brigalow").ok_or(WebError(StatusCode::UNAUTHORIZED))?;
    let (given, token) = value
        .split_once('.')
        .ok_or(WebError(StatusCode::UNAUTHORIZED))?;
    if given.parse::<Uuid>().ok() != Some(org) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if token.len() > 128 {
        return Err(WebError(StatusCode::UNAUTHORIZED));
    }
    state
        .store
        .whole(org, Why::WhoIsAsking)
        .session(
            &auth::hash(token),
            state.portal.lock,
            crate::sessions::in_use(headers),
        )
        .await?
        .ok_or(WebError(StatusCode::UNAUTHORIZED))
}
pub async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
    scope: Option<&Scope>,
    mutating: bool,
) -> Result<Principal> {
    let found = identify(state, headers, org, scope, mutating).await;
    if matches!(&found, Err(e) if e.0 == StatusCode::UNAUTHORIZED) {
        crate::refusals::record(state, headers, org).await?;
    }
    found
}
async fn identify(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
    scope: Option<&Scope>,
    mutating: bool,
) -> Result<Principal> {
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let token = value
            .to_str()
            .ok()
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(WebError(StatusCode::UNAUTHORIZED))?;
        if let Some(token) = token.strip_prefix("brg_") {
            let (given, secret) = token
                .split_once('.')
                .ok_or(WebError(StatusCode::UNAUTHORIZED))?;
            if given.parse::<Uuid>().ok() != Some(org) {
                return Err(WebError(StatusCode::NOT_FOUND));
            }
            if secret.len() > 128 {
                return Err(WebError(StatusCode::UNAUTHORIZED));
            }
            let credential = state
                .store
                .whole(org, Why::WhoIsAsking)
                .token(&auth::hash(secret))
                .await?
                .ok_or(WebError(StatusCode::UNAUTHORIZED))?;
            crate::rate_limit::check(state, &credential.principal, &credential.id.to_string())
                .await?;
            return Ok(credential.principal);
        }
        let principal = identity(state)?.verify_workload(org, token, scope).await?;
        // Stable verified workload identity/scope prevents rotating JWTs from resetting the budget.
        let credential = auth::hash(
            &serde_json::to_string(&(&principal.actor, &principal.scope))
                .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
        );
        crate::rate_limit::check(state, &principal, &credential).await?;
        return Ok(principal);
    }
    let credential = session(state, headers, org).await?;
    if mutating {
        check_origin(state, headers)?;
        csrf(
            &credential,
            headers.get("x-csrf-token").and_then(|h| h.to_str().ok()),
        )?;
    }
    Ok(credential.principal)
}
pub async fn object(
    state: AppState,
    headers: HeaderMap,
    org: Uuid,
    id: Uuid,
    kind: RouteKind,
) -> Result<Json<serde_json::Value>> {
    // Determine scope from server-owned rows, never caller-supplied signing claims. Nobody knows yet who's asking, so nothing
    // else is looked up here.
    let unknown = state.store.whole(org, Why::WhoIsAsking);
    let found = unknown.object_scope(kind.object(), id).await?;
    let workload_scope =
        found.and_then(|(project, policy)| policy.map(|policy| Scope { project, policy }));
    let principal = authenticate(&state, &headers, org, workload_scope.as_ref(), false).await?;
    let scope = found.ok_or(WebError(StatusCode::NOT_FOUND))?;
    let tenant = state.store.acting_for(&principal);
    if !principal.permits_scope(scope.0, scope.1) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if matches!(kind, RouteKind::Key) {
        if let Some(bound) = &principal.scope {
            if tenant.policy_key(bound.policy).await? != Some(id) {
                return Err(WebError(StatusCode::NOT_FOUND));
            }
        }
    }
    if !principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    // A policy has repository names in it, and who reviews. Somebody in another team hears the same as about an ID that was
    // never used.
    if !principal.allows_in(Action::Read, scope.0)
        || tenant.find(kind.object(), id).await?.is_none()
    {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if matches!(kind, RouteKind::Key) {
        if let Some(record) = tenant.key(id).await? {
            return Ok(Json(
                serde_json::to_value(record)
                    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
            ));
        }
    }
    if matches!(kind, RouteKind::Policy) {
        if let Some(policy) = tenant.policy(id).await? {
            return Ok(Json(
                serde_json::to_value(policy)
                    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
            ));
        }
    }
    if matches!(kind, RouteKind::Request) {
        if let Some((request, due)) = tenant.request_status(id).await? {
            if !crate::approvals::may_list(&principal, &request) {
                return Err(WebError(StatusCode::NOT_FOUND));
            }
            // Also recover queued work for a still-valid API credential after an authority change.
            if due {
                crate::signing::wake_due_job(&state, org, id);
            }
            // The signature on its own is enough to sign the original again.
            let mut request = request;
            if request.state == brigalow_core::policy::RequestState::Signed {
                let blocked = crate::again::blocked(&state, org, &[id])
                    .await?
                    .contains(&id);
                let intake = request
                    .policy
                    .as_ref()
                    .is_some_and(|p| p.purpose == brigalow_core::Purpose::Intake);
                let sign_key_off =
                    intake && !crate::intake::key_of(&tenant, Some(&request)).await?;
                let file = match intake {
                    true => tenant.intake_only(id).await?,
                    false => None,
                };
                let deleted = file.is_some_and(|f| f.deleted_at.is_some());
                if blocked || sign_key_off {
                    (request.output, request.timestamp, request.attestation) = (None, None, None);
                } else if intake
                    && request.attestation.is_some()
                    && (deleted || !crate::intake::attestation_key_on(&tenant, &request).await?)
                {
                    request.attestation = None;
                }
            }
            return Ok(Json(
                serde_json::to_value(request)
                    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
            ));
        }
    }
    let name = if matches!(kind, RouteKind::Project) {
        tenant.project_name(id).await?
    } else {
        None
    };
    Ok(Json(serde_json::json!({"id":id,"org_id":org,"name":name})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectInput {
    pub name: String,
    pub request_id: Uuid,
}
pub async fn create_project(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<ProjectInput>,
) -> Result<(StatusCode, Json<serde_json::Value>)> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    if !p.allows(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if input.name.trim().is_empty()
        || input.name.chars().count() > 200
        || input.name.chars().any(char::is_control)
    {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let id = state
        .store
        .acting_for(&p)
        .create_project_once(&p.actor, input.name.trim(), input.request_id)
        .await?;
    Ok((StatusCode::CREATED, Json(serde_json::json!({"id":id}))))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenInput {
    pub project: Uuid,
    pub policy: Uuid,
    pub expires_at: i64,
}
pub async fn issue_token(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Json(input): Json<TokenInput>,
) -> Result<(StatusCode, Json<serde_json::Value>)> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    if !p.allows(Action::ManageIdentity)
        || p.roles.contains(&brigalow_core::rbac::Role::KeyCustodian)
    {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let now = auth::now();
    if input.expires_at <= now || input.expires_at > now.saturating_add(86400 * 30) {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let scope = state
        .store
        .whole(org, Why::WhoIsAsking)
        .object_scope(ObjectKind::Policy, input.policy)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    if scope.0 != input.project {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    let secret = auth::random_secret();
    let principal = Principal {
        org_id: org,
        credential_owner: None,
        actor: format!("api:{}", Uuid::new_v4()),
        roles: vec![brigalow_core::rbac::Role::Submitter],
        scope: Some(Scope {
            project: input.project,
            policy: input.policy,
        }),
        human: false,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let id = state
        .store
        .acting_for(&p)
        .issue_credential(
            &auth::hash(&secret),
            &principal,
            None,
            input.expires_at,
            &p.actor,
        )
        .await?;
    let tenant = state.store.acting_for(&p);
    let (project, policy) = (
        tenant.project_name(input.project).await.ok().flatten(),
        tenant.policy(input.policy).await.ok().flatten(),
    );
    let details = serde_json::json!({"by":p.actor,"project":project,"policy":policy.map(|p| p.name),"ends":input.expires_at});
    crate::mail::tell_administrators(
        &state,
        org,
        brigalow_store::mail::Kind::TokenNew,
        &id.to_string(),
        &details,
    )
    .await;
    Ok((
        StatusCode::CREATED,
        Json(
            serde_json::json!({"id":id,"token":format!("brg_{org}.{secret}"),"expires_at":input.expires_at}),
        ),
    ))
}
pub async fn revoke_token(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    if !p.allows(Action::ManageIdentity) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if !state
        .store
        .acting_for(&p)
        .revoke_credential(id, &p.actor)
        .await?
    {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Template)]
#[template(path = "signin.html")]
pub(crate) struct SignInTemplate {
    pub options: Vec<(String, String)>,
}
#[derive(Default, Deserialize)]
pub struct LoginQuery {
    next: Option<String>,
    #[serde(default)]
    choose: bool,
}
/// One link per sign-in service for this organisation, in configured order.
fn sign_in_options(identity: &Identity, org: Uuid, query: &LoginQuery) -> Vec<(String, String)> {
    let providers: Vec<_> = identity
        .config
        .authorities
        .iter()
        .filter(|a| a.org_id == org && a.human.is_some())
        .collect();
    let mut carry = Vec::new();
    if let Some(next) = query.next.as_deref().and_then(|n| return_path(org, n)) {
        carry.push(format!("next={next}"));
    }
    if query.choose {
        carry.push("choose=true".into());
    }
    let carry = if carry.is_empty() {
        String::new()
    } else {
        format!("?{}", carry.join("&"))
    };
    providers
        .iter()
        .map(|a| {
            (
                format!("/auth/{org}/{}/login{carry}", a.name),
                if providers.len() == 1 {
                    "Sign in".into()
                } else {
                    format!("Sign in with {}", a.name)
                },
            )
        })
        .collect()
}
fn sign_in_page(options: Vec<(String, String)>) -> Result<Response> {
    let page = SignInTemplate { options }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Html(page).into_response())
}
/// The address people can remember. It never lists organisations: with more than one, visitors
/// need the link for theirs.
pub async fn root(State(state): State<AppState>, headers: HeaderMap) -> Result<Response> {
    let identity = identity(&state)?;
    let current = cookie(&headers, "__Host-brigalow");
    let org = current
        .as_deref()
        .and_then(|v| v.split_once('.').and_then(|(org, _)| org.parse().ok()));
    if let Some(org) = org {
        if session(&state, &headers, org).await.is_ok() {
            return Ok(Redirect::to(&format!("/orgs/{org}")).into_response());
        }
    }
    let mut orgs = identity
        .config
        .authorities
        .iter()
        .filter(|a| a.human.is_some())
        .map(|a| a.org_id);
    let first = orgs.next();
    let Some(only) = first.filter(|org| orgs.all(|other| other == *org)) else {
        return sign_in_page(vec![]);
    };
    let options = sign_in_options(identity, only, &LoginQuery::default());
    match options.as_slice() {
        [(login, _)] if current.is_none() && opening_page(&headers) => {
            Ok(Redirect::to(login).into_response())
        }
        _ => sign_in_page(options),
    }
}
/// With one sign-in service there is nothing to choose, so browsers go straight to it.
pub async fn sign_in(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<LoginQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let options = sign_in_options(identity(&state)?, org, &query);
    match options.as_slice() {
        [] => Err(WebError(StatusCode::NOT_FOUND)),
        [(login, _)] if opening_page(&headers) => Ok(Redirect::to(login).into_response()),
        _ => sign_in_page(options),
    }
}
/// Whether another site sent this browser here. For the page after signing out, that's the organisation's sign-in service,
/// once it has signed them out as well. From our own page, or with a browser that doesn't say, it isn't.
fn came_back(headers: &HeaderMap) -> bool {
    let from = headers.get("sec-fetch-site");
    from.is_some_and(|v| v == "cross-site" || v == "same-site")
}
/// Brigalow can't see whether the sign-in service really did it, so it never promises that.
pub(crate) fn signed_out_advice(came_back: bool) -> &'static str {
    match came_back {
        true => "Your organisation\u{2019}s sign-in should have signed you out too. On a shared computer, close the browser as well.",
        false => "On a shared computer, sign out of your work account too.",
    }
}
/// Signing out ends here, where nothing signs anyone back in until they ask.
pub async fn signed_out(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    if session(&state, &headers, org).await.is_ok() {
        return Ok(Redirect::to(&format!("/orgs/{org}")).into_response());
    }
    let page = ErrorTemplate {
        marking: state.portal.marking,
        support: None,
        heading: "You\u{2019}re signed out",
        advice: signed_out_advice(came_back(&headers)).into(),
        actions: vec![
            (format!("/orgs/{org}/sign-in"), "Sign in"),
            (
                format!("/orgs/{org}/sign-in?choose=true"),
                "Use a different account",
            ),
        ],
    }
    .render()
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Html(page).into_response())
}
pub async fn login(
    State(state): State<AppState>,
    Path((org, provider)): Path<(Uuid, String)>,
    Query(query): Query<LoginQuery>,
    headers: HeaderMap,
) -> Result<Response> {
    let next = query.next.as_deref().and_then(|n| return_path(org, n));
    // The sign-in service may still know this browser. After a lock, that isn't enough to let somebody in.
    let fresh = left_alone(&state, &headers, org).await?;
    let login = identity(&state)?
        .login(org, &provider, next, query.choose, fresh)
        .await?;
    let mut response = Redirect::to(&login.url).into_response();
    response
        .headers_mut()
        .insert(header::SET_COOKIE, login_cookie(&login.browser)?);
    Ok(response)
}
pub(crate) fn login_cookie(browser: &str) -> Result<header::HeaderValue> {
    format!(
        "__Host-brigalow-login={browser}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900"
    )
    .parse()
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
#[derive(Deserialize)]
pub struct Callback {
    pub state: String,
    pub code: String,
}
#[derive(Template)]
#[template(path = "complete.html")]
pub(crate) struct CompleteTemplate<'a> {
    pub org: Uuid,
    pub provider: &'a str,
    pub state: &'a str,
    pub code: &'a str,
}
pub async fn callback(
    Path((org, provider)): Path<(Uuid, String)>,
    Query(query): Query<Callback>,
) -> Result<Html<String>> {
    if query.state.len() > 256 || query.code.len() > 4096 || !valid_provider(&provider) {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    Ok(Html(
        CompleteTemplate {
            org,
            provider: &provider,
            state: &query.state,
            code: &query.code,
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    ))
}
/// Works out what this person may do: roles from their groups, plus any an administrator gave them, for everything or in one
/// project. Someone with none of them is remembered, so an administrator can let them in, but gets no session.
async fn admit(state: &AppState, org: Uuid, person: &mut auth::SignedIn) -> Result<()> {
    let tenant = state.store.whole(org, Why::SigningIn);
    let actor = person.principal.actor.clone();
    let name = person
        .name
        .clone()
        .or_else(|| person.login.clone())
        .unwrap_or_else(|| crate::people::short_id(&actor));
    let groups = std::mem::take(&mut person.principal.roles);
    let remembered = tenant
        .remember_sign_in(
            &actor,
            &name,
            person.name.is_some(),
            person.login.as_deref(),
            (&groups, &person.group_projects),
            &person.groups,
            person.groups_left_out,
            person.confirmed,
        )
        .await?;
    if remembered.too_many_groups {
        tracing::warn!(%org, actor, most = brigalow_core::approvals::MAX_GROUPS, "somebody is in more groups that policies name than Brigalow keeps, so none of them counts for approving");
    }
    let access = tenant.access(&actor).await?;
    person.principal.roles = brigalow_store::access::combined(&remembered.roles, &access.roles);
    person.principal.in_projects = tenant.in_projects(&actor).await?;
    person.principal.groups = tenant.person_groups(&actor).await?;
    if access.blocked || !person.principal.has_a_role() {
        tenant.refused(&actor, access.blocked).await?;
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(())
}
fn no_access(
    state: &AppState,
    org: Uuid,
    provider: &str,
    person: &auth::SignedIn,
    managed: bool,
) -> Response {
    let who = person
        .login
        .as_deref()
        .map(|l| format!("You signed in as {l}. "))
        .unwrap_or_default();
    let page = ErrorTemplate {
        marking: state.portal.marking,
        heading: "You don\u{2019}t have access yet",
        advice: match person.groups_left_out {
            true if !managed => format!("{who}Nobody is an administrator here yet, and you\u{2019}re in so many groups that your organisation\u{2019}s sign-in didn\u{2019}t list them. If you\u{2019}re setting Brigalow up, put someone who\u{2019}s in fewer groups in the administrators\u{2019} group. They can then give you access. Section 6 of the Azure Deployment Guide says how to fix it for everyone."),
            // Telling the first administrator to ask an administrator would leave them nowhere to go.
            false if !managed => format!("{who}Nobody is an administrator here yet. If you\u{2019}re setting Brigalow up, check that you\u{2019}re in the administrators\u{2019} group, and that its ID is the one in entra.json. Section 15 of the Azure Deployment Guide has the steps. If you aren\u{2019}t, ask whoever is."),
            true => format!("{who}You\u{2019}re in so many groups that your organisation\u{2019}s sign-in didn\u{2019}t list them, so Brigalow can\u{2019}t tell if one of them gives you access. Ask a Brigalow administrator to give it to you directly. They can see your name in their list of users, and the reason."),
            false => format!("{who}Ask a Brigalow administrator to give you access. They can already see your name in their list of users."),
        }
        .into(),
        support: state.portal.support.clone(),
        actions: vec![
            (format!("/auth/{org}/{provider}/login"), "Try again"),
            (
                format!("/auth/{org}/{provider}/login?choose=true"),
                "Use a different account",
            ),
        ],
    };
    match page.render() {
        Ok(page) => (StatusCode::FORBIDDEN, Html(page)).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}
/// Returns the session cookie and its CSRF value.
async fn start_session(
    state: &AppState,
    org: Uuid,
    person: &auth::SignedIn,
    csrf: Option<String>,
) -> Result<(Vec<header::HeaderValue>, String)> {
    let token = auth::random_secret();
    let csrf = csrf
        .filter(|c| !c.is_empty())
        .unwrap_or_else(auth::random_secret);
    let tenant = state.store.whole(org, Why::SigningIn);
    let actor = &person.principal.actor;
    tenant
        .issue_credential_from(
            &auth::hash(&token),
            &person.principal,
            Some(&csrf),
            person.expires,
            actor,
            Some(person.confirmed),
        )
        .await?;
    let mut cookies = vec![format!(
        "__Host-brigalow={org}.{token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        (person.expires - auth::now()).max(0)
    )];
    if state.portal.lock.is_some() {
        let which = auth::hash(&token);
        cookies.push(format!(
            "{WAS}={org}.{which}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={REMEMBERED}"
        ));
    }
    let cookies: std::result::Result<Vec<_>, _> = cookies.iter().map(|c| c.parse()).collect();
    Ok((
        cookies.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
        csrf,
    ))
}
/// Command-line sign-in. The token travels in a header no web page can set across origins, and
/// the result is an ordinary session: same roles, lifetime, Origin and CSRF rules.
pub async fn cli(
    State(state): State<AppState>,
    Path((org, provider)): Path<(Uuid, String)>,
    headers: HeaderMap,
) -> Result<Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(WebError(StatusCode::UNAUTHORIZED))?;
    let mut person = identity(&state)?.cli(org, &provider, token).await?;
    admit(&state, org, &mut person).await?;
    let (cookies, csrf) = start_session(&state, org, &person, None).await?;
    let mut answer = serde_json::json!({
        "csrf": csrf, "expires_at": person.expires, "actor": person.principal.actor, "roles": person.principal.roles
    });
    // In a field of its own, and only for somebody who has one. An older add-on for an editor leaves out what it doesn't know, and
    // would take a role in `roles` to be for everything.
    if !person.principal.in_projects.is_empty() {
        let inside = person.principal.in_projects.iter();
        let inside =
            inside.map(|(project, roles)| serde_json::json!({"project": project, "roles": roles}));
        answer["project_roles"] = inside.collect();
    }
    let mut response = Json(answer).into_response();
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    Ok(response)
}
/// What to call roles that somebody has lost.
async fn lost_roles(
    tenant: &brigalow_store::Tenant,
    lost: &[(Role, Option<Uuid>)],
) -> Result<Vec<String>> {
    let mut names = vec![];
    for (role, project) in lost {
        let role = crate::users::role_name(*role);
        let project = match project {
            Some(project) => tenant.project_name(*project).await?,
            None => None,
        };
        names.push(match project {
            Some(project) => format!("{role} in {project}"),
            None => role.into(),
        });
    }
    Ok(names)
}
pub async fn complete(
    State(state): State<AppState>,
    Path((org, provider)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Form(query): Form<Callback>,
) -> Result<Response> {
    check_origin(&state, &headers)?;
    let home = format!("/orgs/{org}");
    let identity = identity(&state)?;
    let mut waiting = None;
    let again = query.state.starts_with(auth::oidc::AGAIN);
    let attempt = match cookie(&headers, "__Host-brigalow-login") {
        Some(browser) => {
            waiting = identity.waiting(&query.state, &browser).await;
            identity
                .complete(org, &provider, &query.state, &query.code, &browser)
                .await
        }
        None => Err(auth::AuthError),
    };
    let auth::Completed {
        mut person,
        next,
        resume,
    } = match attempt {
        Ok(done) => done,
        // They'd sent something, and it's gone now. Going on as if they'd only signed in would look as if it was saved.
        Err(_) if waiting.is_some() => {
            return Ok(crate::confirm::no_answer(&waiting.unwrap_or_default()))
        }
        // It was already used, it took too long, another tab started one since, or Brigalow restarted.
        Err(_) if again => return Ok(crate::confirm::lost(org)),
        // The form was sent twice, and the first one already signed them in.
        Err(_) if session(&state, &headers, org).await.is_ok() => {
            return Ok(Redirect::to(&home).into_response())
        }
        Err(refused) => {
            crate::sessions::sign_in_failed(&state, org, &provider).await;
            return Err(refused.into());
        }
    };
    if let Some(kept) = resume
        .as_ref()
        .filter(|r| r.actor != person.principal.actor)
    {
        return Ok(crate::confirm::somebody_else(&kept.path));
    }
    let tenant = state.store.whole(org, Why::SigningIn);
    let actor = person.principal.actor.clone();
    let admitted = admit(&state, org, &mut person).await;
    let lost = match &resume {
        Some(had) => {
            let lost = crate::confirm::lost_since(had, &person.principal);
            lost_roles(&tenant, &lost).await?
        }
        None => vec![],
    };
    match admitted {
        Err(WebError(StatusCode::FORBIDDEN)) => {
            // Their other sessions say what they could do before, so those end too.
            tenant.sign_out_everywhere("system", &actor).await?;
            return Ok(match lost.is_empty() {
                // They'd sent something. "No access yet" would leave them wondering whether it was saved.
                true if resume.is_some() => crate::confirm::no_access_now(org),
                true => {
                    let managed = tenant.has_administrator().await?;
                    if !managed {
                        tracing::warn!(%org, "someone signed in and got no role, and nobody is an administrator yet; check the group IDs in entra.json");
                    }
                    no_access(&state, org, &provider, &person, managed)
                }
                false => crate::confirm::changed(org, &lost),
            });
        }
        other => other?,
    }
    if !lost.is_empty() {
        tenant.sign_out_everywhere("system", &actor).await?;
    }
    // The same person in the same browser, so the pages in their other tabs go on working.
    let kept = resume.as_ref().map(|r| r.csrf.clone());
    let (cookies, csrf) = start_session(&state, org, &person, kept).await?;
    let mut response = match resume {
        Some(_) if !lost.is_empty() => crate::confirm::changed(org, &lost),
        Some(kept) => {
            let mut fields = kept.fields;
            fields.push(("csrf".into(), csrf));
            let page = crate::confirm::ResumeTemplate {
                path: kept.path,
                fields,
            };
            let page = page.render();
            Html(page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?).into_response()
        }
        None => Redirect::to(&next.unwrap_or(home)).into_response(),
    };
    for cookie in cookies {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
    response.headers_mut().append(
        header::SET_COOKIE,
        "__Host-brigalow-login=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            .parse()
            .unwrap(),
    );
    Ok(response)
}
#[derive(Template)]
#[template(path = "home.html")]
pub(crate) struct HomeTemplate {
    pub shell: Shell,
    pub request_id: Uuid,
    pub can_manage: bool,
    /// Nothing works until there's a project, so its form is open until there is one.
    pub no_projects: bool,
    /// What's left to do before anything can be signed, for the people who can do it.
    pub setup_next: Option<&'static str>,
    /// Keys that uploads need and that don't sign, for the people who see keys.
    pub halt: Option<crate::intake::Halt>,
    /// Projects that people can upload to, and that can't sign yet because something isn't made.
    pub unready: Vec<crate::manage::MissingIn>,
    /// Certificates that end soon or have ended, leaving out the ones that `halt` has.
    pub ending_keys: usize,
    pub uploads: Option<crate::intake::Summary>,
    /// For administrators, who'd otherwise go looking for these.
    pub daily: brigalow_store::intake::Daily,
    /// How many days old the list of malware is, if it needs refreshing.
    pub old_list: Option<i64>,
    /// API tokens that stop working soon.
    pub ending_tokens: usize,
    /// How far apart the server's clock and the database's are, if one must be wrong.
    pub clocks_apart: Option<String>,
    /// Signed files that this person has to say something about.
    pub own_due: brigalow_store::owners::Counts,
    /// Everybody's that are overdue, for administrators and auditors.
    pub overdue: i64,
}
pub async fn home(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = session(&state, &headers, org).await?;
    if !credential.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let shell = Shell::load(&state, org, &credential, "overview").await?;
    let uploads = if shell.scripts {
        Some(crate::intake::summary(&state, &credential.principal).await?)
    } else {
        None
    };
    let can_manage = credential.principal.allows(Action::ManageProject);
    let tenant = state.store.acting_for(&credential.principal);
    let no_projects = can_manage && tenant.projects().await?.is_empty();
    let now = auth::now();
    let everything = state.store.whole(org, Why::Overview);
    let (mut daily, old_list, ending_tokens) =
        match credential.principal.allows(Action::ManageIdentity) {
            true => (
                everything.daily().await?,
                crate::again::old_list(&everything.scanner_said().await?),
                tenant
                    .tokens()
                    .await?
                    .iter()
                    .filter(|t| t.warning(now).is_some())
                    .count(),
            ),
            false => Default::default(),
        };
    let p = &credential.principal;
    let setup_next = match p.allows(Action::ManageKey) || p.allows(Action::ManageIdentity) {
        true => {
            let steps = crate::manage::setup(&state, org).await?;
            steps.and_then(|s| crate::manage::next_step(&s))
        }
        false => None,
    };
    let halt = match shell.can_see_keys {
        true => crate::intake::halt(&state, p).await?,
        false => None,
    };
    let unready = match shell.can_see_keys && crate::manage::setup(&state, org).await?.is_none() {
        true => {
            let theirs = |project| crate::manage::may_see_in(p, project);
            let found = crate::intake::not_ready(&state, org, theirs).await?;
            crate::manage::missing_in(&found, &tenant.projects().await?)
        }
        false => vec![],
    };
    let said = halt.iter().flat_map(|h| &h.keys);
    let said = said.filter(|k| k.why == crate::intake::Stops::Ended);
    let ending_keys = shell.expiring_keys.saturating_sub(said.count());
    // A key that was turned off says more than what a new site has to do.
    let setup_next = setup_next.filter(|_| halt.as_ref().is_none_or(|h| h.waits));
    let clocks_apart = match credential.principal.allows(Action::ManageIdentity) {
        true => crate::manage::clocks_drift(auth::now(), tenant.clock().await?),
        false => None,
    };
    // Turning it off isn't a fault.
    let intake = state.intake.as_ref();
    daily.windows_down &= intake.is_some_and(|s| s.scanner.has_windows());
    let asks = match shell.scripts {
        true => tenant.review_period().await?,
        false => None,
    };
    let (mut own_due, mut overdue) = Default::default();
    if asks.is_some_and(|r| r.months.is_some()) {
        let listed = crate::again::listed(&state, org).await?;
        own_due = crate::owners::own_due(&tenant, p, &listed).await?;
        if p.allows_somewhere(Action::Audit) {
            let all = brigalow_store::owners::Whose::Everyone;
            let tenant = tenant.clone().only_where(p, Action::Audit);
            overdue = tenant.due_counts(all, &listed).await?.overdue;
        }
    }
    Ok(Html(
        HomeTemplate {
            own_due,
            overdue,
            shell,
            request_id: Uuid::new_v4(),
            can_manage,
            no_projects,
            setup_next,
            halt,
            unready,
            ending_keys,
            uploads,
            daily,
            old_list,
            ending_tokens,
            clocks_apart,
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    ))
}
#[derive(Deserialize)]
pub struct Logout {
    csrf: String,
}
pub async fn logout(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<Logout>,
) -> Result<Response> {
    check_origin(&state, &headers)?;
    // One that has locked or ended has nothing left to end here. The sign-in service may still know this browser.
    let actor = match session(&state, &headers, org).await {
        Ok(credential) => {
            csrf(&credential, Some(&input.csrf))?;
            let tenant = state.store.acting_for(&credential.principal);
            let (id, actor) = (credential.id, credential.principal.actor);
            tenant.revoke_credential(id, &actor).await?;
            Some(actor)
        }
        Err(WebError(StatusCode::UNAUTHORIZED)) => None,
        Err(other) => return Err(other),
    };
    // A form can't be sent on to another site, so this page goes there.
    let mut response = match identity(&state)?.sign_out(org, actor.as_deref()) {
        Some(url) => {
            let page = LogoutTemplate { url }.render();
            Html(page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?).into_response()
        }
        None => Redirect::to(&format!("/orgs/{org}/signed-out")).into_response(),
    };
    for gone in FORGET {
        let gone = header::HeaderValue::from_static(gone);
        response.headers_mut().append(header::SET_COOKIE, gone);
    }
    Ok(response)
}
#[derive(Deserialize)]
pub struct ProjectForm {
    csrf: String,
    name: String,
    request_id: Uuid,
}
pub async fn project_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<ProjectForm>,
) -> Result<Response> {
    check_origin(&state, &headers)?;
    let credential = session(&state, &headers, org).await?;
    csrf(&credential, Some(&input.csrf))?;
    if !credential.principal.allows(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if input.name.trim().is_empty()
        || input.name.chars().count() > 200
        || input.name.chars().any(char::is_control)
    {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let id = state
        .store
        .acting_for(&credential.principal)
        .create_project_once(
            &credential.principal.actor,
            input.name.trim(),
            input.request_id,
        )
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/projects/{id}")).into_response())
}
#[derive(Template)]
#[template(path = "project.html")]
pub(crate) struct ProjectTemplate<'a> {
    pub shell: Shell,
    pub id: Uuid,
    pub name: &'a str,
}
pub async fn project_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = session(&state, &headers, org).await?;
    let p = &credential.principal;
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let name = state.store.acting_for(p).project_name(id).await?;
    let name = name.filter(|_| p.allows_in(Action::Read, id));
    let name = name.ok_or(WebError(StatusCode::NOT_FOUND))?;
    Ok(Html(
        ProjectTemplate {
            shell: Shell::load(&state, org, &credential, "").await?,
            id,
            name: &name,
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_has_its_own_explanation() {
        let message = |code| {
            let body = refusal(StatusCode::from_u16(code).unwrap());
            body["message"].as_str().unwrap().to_string()
        };
        // The one for anything else.
        let mut seen = std::collections::BTreeSet::from([message(418)]);
        for code in [400, 401, 403, 404, 409, 410, 413, 422, 429, 500, 502, 503] {
            assert!(
                seen.insert(message(code)),
                "{code} says the same as another"
            );
        }
    }

    #[tokio::test]
    async fn an_outage_never_promises_that_something_was_saved_or_blames_an_account() {
        use http_body_util::BodyExt;
        let org = Uuid::from_u128(7);
        let page = |status: StatusCode, path: String, changing: bool| async move {
            let page = error_page(status, &path, changing).unwrap();
            assert_eq!(page.status(), status);
            let body = page.into_body().collect().await.unwrap().to_bytes();
            String::from_utf8(body.to_vec()).unwrap()
        };
        let scripts = format!("/orgs/{org}/scripts");
        for status in [StatusCode::SERVICE_UNAVAILABLE, StatusCode::BAD_GATEWAY] {
            let sent = page(status, scripts.clone(), true).await;
            assert!(sent.contains("may not have been saved") && sent.contains("look before"));
            let read = page(status, scripts.clone(), false).await;
            assert!(!read.contains("saved") && !read.contains("safe"), "{read}");
            let sign_in = page(status, format!("/auth/{org}/entra/callback"), false).await;
            assert!(sign_in.contains("Nothing is wrong with your account"));
            assert!(!sign_in.contains("different account"));
            let sign_out = page(status, format!("/orgs/{org}/logout"), true).await;
            assert!(sign_out.contains("You may still be signed in") && !sign_out.contains("sent"));
        }
        let refused = page(
            StatusCode::FORBIDDEN,
            format!("/auth/{org}/entra/callback"),
            false,
        );
        assert!(refused.await.contains("different account"));
        let att_conflict = page(
            StatusCode::CONFLICT,
            format!("/orgs/{org}/scripts/{}/attestation", Uuid::from_u128(9)),
            false,
        )
        .await;
        assert!(att_conflict.contains("no build record to download"));
    }
    #[test]
    fn someone_signed_out_in_the_middle_comes_back_to_the_page() {
        let (org, id) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let from = |path: &str| sign_in_again(org, &format!("/orgs/{org}/{path}"));
        let plain = format!("/orgs/{org}/sign-in");
        for kind in ["requests", "scripts"] {
            let back = format!("/orgs/{org}/{kind}/{id}");
            assert_eq!(
                from(&format!("{kind}/{id}/decisions")),
                format!("{plain}?next={back}")
            );
            assert_eq!(return_path(org, &back), Some(back.clone()));
        }
        // Anybody else comes back to the page they were on, such as a key's.
        let (key, user) = (format!("keys/{id}"), format!("users/{}", "a".repeat(64)));
        for path in ["keys", "policies", "retention", "threats", &key, &user] {
            let back = format!("/orgs/{org}/{path}");
            assert_eq!(from(path), format!("{plain}?next={back}"));
            assert_eq!(return_path(org, &back), Some(back.clone()));
        }
        for path in ["siem/test", "email/test"] {
            let page = path.trim_end_matches("/test");
            assert_eq!(from(path), format!("{plain}?next=/orgs/{org}/{page}"));
        }
        for path in [
            "requests/x/decisions",
            "users/y/block",
            "logout",
            "",
            "scripts/<x>",
        ] {
            assert_eq!(from(path), plain, "{path}");
        }
    }
    #[test]
    fn sign_in_only_returns_to_this_organisations_pages() {
        let org = Uuid::from_u128(7);
        let home = format!("/orgs/{org}");
        for (path, expected) in [
            ("", Some("")),
            ("/requests", Some("/requests")),
            ("/scripts/0a-1b", Some("/scripts/0a-1b")),
            ("/scripts/0a-1b/download", Some("/scripts/0a-1b")),
            ("/scripts/0a-1b/attestation", Some("/scripts/0a-1b")),
            ("/sign-in", None),
            ("/signed-out", None),
            ("/logout", None),
            ("evil", None),
            ("//evil.example", None),
            ("/../../auth", None),
            ("/%2e%2e", None),
            ("/a?next=b", None),
            ("/a#b", None),
            ("/a\\b", None),
            ("/a\r\nset-cookie: x", None),
        ] {
            assert_eq!(
                return_path(org, &format!("{home}{path}")),
                expected.map(|rest| format!("{home}{rest}")),
                "{path}"
            );
        }
        let other = format!("/orgs/{}", Uuid::from_u128(8));
        for path in [
            "",
            "/",
            "//evil.example",
            "https://evil.example",
            other.as_str(),
        ] {
            assert_eq!(return_path(org, path), None, "{path}");
        }
        assert_eq!(
            return_path(org, &format!("{home}/{}", "a".repeat(300))),
            None
        );
    }
}
