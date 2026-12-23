use crate::{
    auth::{self, Identity},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Redirect, Response},
    Form, Json,
};
use brigalow_core::rbac::{Action, Principal, Role, Scope};
use brigalow_store::{identity::Credential, ObjectKind};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, WebError>;
pub struct WebError(pub StatusCode);
impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(
                serde_json::json!({"error":self.0.canonical_reason().unwrap_or("request failed")}),
            ),
        )
            .into_response()
    }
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
            brigalow_store::Error::Conflict => StatusCode::CONFLICT,
            brigalow_store::Error::NotFound => StatusCode::NOT_FOUND,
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
// Router construction and cross-tenant test generation consume the same route registry.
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
    pub heading: &'static str,
    pub advice: &'static str,
    /// Where to go next, and what the button says.
    pub next: Option<(String, &'static str)>,
}
/// The frame around every signed-in page.
pub(crate) struct Shell {
    pub at: &'static str,
    pub org: Uuid,
    pub org_name: String,
    /// The signed-in person's name, once their identity provider has sent one.
    pub name: Option<String>,
    pub role: String,
    pub lab: bool,
    pub scripts: bool,
    pub can_upload: bool,
    /// Requests this person can decide right now.
    pub to_review: usize,
    pub csrf: String,
}
impl Shell {
    pub(crate) async fn load(
        state: &AppState,
        org: Uuid,
        session: &Credential,
        at: &'static str,
    ) -> Result<Self> {
        let scripts = crate::intake::enabled(state, org);
        let (tenant, actor) = (state.store.tenant(org), &session.principal.actor);
        Ok(Self {
            at,
            org,
            org_name: tenant.organisation_name().await?.unwrap_or_default(),
            name: tenant
                .people(std::slice::from_ref(actor))
                .await?
                .remove(actor)
                .map(|p| p.name),
            role: role_label(&session.principal.roles),
            lab: state.mode == crate::config::Mode::Lab,
            scripts,
            can_upload: scripts && session.principal.allows(Action::Submit),
            to_review: if session.principal.allows(Action::Approve) {
                crate::approvals::waiting(state, &session.principal)
                    .await?
                    .0
            } else {
                0
            },
            csrf: session.csrf.clone().unwrap_or_default(),
        })
    }
}
fn role_label(roles: &[Role]) -> String {
    let name = |role: &Role| match role {
        Role::OrgAdmin => "Administrator",
        Role::KeyCustodian => "Key custodian",
        Role::ProjectAdmin => "Project administrator",
        Role::Approver => "Approver",
        Role::Submitter => "Submitter",
        Role::Auditor => "Auditor",
    };
    roles.iter().map(name).collect::<Vec<_>>().join(", ")
}
/// People get a page they can act on. API clients keep the JSON body and the same status.
fn error_page(status: StatusCode, path: &str) -> Option<Response> {
    if let Some(rest) = path.strip_prefix("/auth/") {
        let mut parts = rest.split('/');
        let (org, provider) = (parts.next()?.parse::<Uuid>().ok()?, parts.next()?);
        if !status.is_client_error() && !status.is_server_error() {
            return None;
        }
        let view = ErrorTemplate {
            heading: "Sign-in didn\u{2019}t finish",
            advice: "Start again. If it keeps happening, tell your administrator. Your account may not have access yet.",
            next: Some((format!("/auth/{org}/{provider}/login"), "Sign in again")),
        };
        return Some((status, Html(view.render().ok()?)).into_response());
    }
    let org = path.strip_prefix("/orgs/")?.split('/').next()?;
    let (heading, advice) = match status {
        StatusCode::UNAUTHORIZED => (
            "You\u{2019}re signed out",
            "Sign in to continue.",
        ),
        StatusCode::FORBIDDEN => (
            "You can\u{2019}t do that",
            "Your account doesn\u{2019}t have permission. Ask your administrator if you think it should.",
        ),
        StatusCode::NOT_FOUND => (
            "Page not found",
            "It may not exist, or your account may not be allowed to see it.",
        ),
        StatusCode::CONFLICT if path.ends_with("/download") => (
            "There\u{2019}s no signed copy to download",
            "The script isn\u{2019}t signed, or its signing key has been turned off. Ask your administrator.",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => (
            "That upload is too big",
            "Each script can be up to 1 MB. Upload fewer or smaller files.",
        ),
        StatusCode::TOO_MANY_REQUESTS => ("Too many requests", "Wait a minute, then try again."),
        s if s.is_client_error() => (
            "That didn\u{2019}t work",
            "Go back, refresh the page and try again.",
        ),
        s if s.is_server_error() => (
            "Something went wrong",
            "Try again shortly. Tell your administrator if it keeps happening.",
        ),
        _ => return None,
    };
    let view = ErrorTemplate {
        heading,
        advice,
        next: org.parse::<Uuid>().ok().map(|org| match status {
            StatusCode::UNAUTHORIZED => (format!("/orgs/{org}/sign-in"), "Sign in"),
            _ => (format!("/orgs/{org}"), "Back to Brigalow"),
        }),
    };
    Some((status, Html(view.render().ok()?)).into_response())
}
pub async fn security(request: Request, next: Next) -> Response {
    let page = request
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("text/html"))
        .then(|| request.uri().path().to_owned());
    let font = request.uri().path().starts_with("/static/fonts/");
    let mut response = next.run(request).await;
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    if let Some(replacement) = page
        .filter(|_| !html)
        .and_then(|path| error_page(response.status(), &path))
    {
        response = replacement;
    }
    let response_ok = response.status().is_success();
    let h = response.headers_mut();
    h.insert("content-security-policy","default-src 'none'; connect-src 'self'; font-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'".parse().unwrap());
    h.insert("x-content-type-options", "nosniff".parse().unwrap());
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
pub(crate) fn check_origin(state: &AppState, headers: &HeaderMap) -> Result<()> {
    let expected = identity(state)?.config.public_url.trim_end_matches('/');
    if headers.get(header::ORIGIN).and_then(|h| h.to_str().ok()) != Some(expected) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(())
}
pub(crate) async fn session(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
) -> Result<Credential> {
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
    let credential = state
        .store
        .tenant(org)
        .credential(&auth::hash(token), "session")
        .await?
        .ok_or(WebError(StatusCode::UNAUTHORIZED))?;
    crate::rate_limit::check(state, &credential.principal, &credential.id.to_string()).await?;
    Ok(credential)
}
pub async fn authenticate(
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
                .tenant(org)
                .credential(&auth::hash(secret), "api")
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
    let tenant = state.store.tenant(org);
    // Determine scope from server-owned rows, never caller-supplied signing claims.
    let found = tenant.object_scope(kind.object(), id).await?;
    let workload_scope =
        found.and_then(|(project, policy)| policy.map(|policy| Scope { project, policy }));
    let principal = authenticate(&state, &headers, org, workload_scope.as_ref(), false).await?;
    let scope = found.ok_or(WebError(StatusCode::NOT_FOUND))?;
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
    if !principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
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
            // Also recover queued work for a still-valid API credential after an authority change.
            if due {
                crate::signing::wake_due_job(&state, org, id);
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
    if input.name.is_empty() || input.name.chars().count() > 200 {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let id = state
        .store
        .tenant(org)
        .create_project_once(&p.actor, &input.name, input.request_id)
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
    if input.expires_at <= auth::now() || input.expires_at > auth::now() + 86400 * 30 {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let scope = state
        .store
        .tenant(org)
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
    };
    let id = state
        .store
        .tenant(org)
        .issue_credential(
            &auth::hash(&secret),
            &principal,
            None,
            input.expires_at,
            &p.actor,
        )
        .await?;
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
        .tenant(org)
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
/// One button per sign-in service for this organisation, in configured order.
fn sign_in_page(identity: &Identity, org: Option<Uuid>) -> Result<Html<String>> {
    let providers: Vec<_> = identity
        .config
        .authorities
        .iter()
        .filter(|a| Some(a.org_id) == org && a.human.is_some())
        .collect();
    let options = providers
        .iter()
        .map(|a| {
            (
                format!("/auth/{}/{}/login", a.org_id, a.name),
                if providers.len() == 1 {
                    "Sign in".into()
                } else {
                    format!("Sign in with {}", a.name)
                },
            )
        })
        .collect();
    SignInTemplate { options }
        .render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
/// The address people can remember. It never lists organisations: with more than one, visitors
/// need the link for theirs.
pub async fn root(State(state): State<AppState>, headers: HeaderMap) -> Result<Response> {
    let identity = identity(&state)?;
    let current = cookie(&headers, "__Host-brigalow")
        .and_then(|v| v.split_once('.').and_then(|(org, _)| org.parse().ok()));
    if let Some(org) = current {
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
    let only = first.filter(|org| orgs.all(|other| other == *org));
    Ok(sign_in_page(identity, only)?.into_response())
}
pub async fn sign_in(State(state): State<AppState>, Path(org): Path<Uuid>) -> Result<Html<String>> {
    let identity = identity(&state)?;
    if !identity
        .config
        .authorities
        .iter()
        .any(|a| a.org_id == org && a.human.is_some())
    {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    sign_in_page(identity, Some(org))
}
pub async fn login(
    State(state): State<AppState>,
    Path((org, provider)): Path<(Uuid, String)>,
) -> Result<Response> {
    let login = identity(&state)?.login(org, &provider).await?;
    let mut response = Redirect::to(&login.url).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        format!(
            "__Host-brigalow-login={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=300",
            login.browser
        )
        .parse()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    );
    Ok(response)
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
    if query.state.len() > 256
        || query.code.len() > 4096
        || !provider
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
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
/// Returns the session cookie and its CSRF value.
async fn start_session(
    state: &AppState,
    org: Uuid,
    person: &auth::SignedIn,
) -> Result<(header::HeaderValue, String)> {
    let token = auth::random_secret();
    let csrf = auth::random_secret();
    let (tenant, actor) = (state.store.tenant(org), &person.principal.actor);
    tenant
        .issue_credential(
            &auth::hash(&token),
            &person.principal,
            Some(&csrf),
            person.expires,
            actor,
        )
        .await?;
    if let Some(name) = &person.name {
        tenant
            .remember_person(actor, name, person.login.as_deref())
            .await?;
    }
    let cookie = format!(
        "__Host-brigalow={org}.{token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        (person.expires - auth::now()).max(0)
    )
    .parse()
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((cookie, csrf))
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
    let person = identity(&state)?.cli(org, &provider, token).await?;
    let (cookie, csrf) = start_session(&state, org, &person).await?;
    let mut response = Json(serde_json::json!({
        "csrf": csrf, "expires_at": person.expires, "actor": person.principal.actor, "roles": person.principal.roles
    }))
    .into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
    Ok(response)
}
pub async fn complete(
    State(state): State<AppState>,
    Path((org, provider)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Form(query): Form<Callback>,
) -> Result<Response> {
    check_origin(&state, &headers)?;
    let browser =
        cookie(&headers, "__Host-brigalow-login").ok_or(WebError(StatusCode::UNAUTHORIZED))?;
    let person = identity(&state)?
        .complete(org, &provider, &query.state, &query.code, &browser)
        .await?;
    let (cookie, _) = start_session(&state, org, &person).await?;
    let mut response = Redirect::to(&format!("/orgs/{org}")).into_response();
    response.headers_mut().append(header::SET_COOKIE, cookie);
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
    pub is_approver: bool,
    pub pending: usize,
    pub uploads: Option<crate::intake::Summary>,
}
pub async fn home(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = session(&state, &headers, org).await?;
    if !credential.principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let shell = Shell::load(&state, org, &credential, "overview").await?;
    let uploads = if shell.scripts {
        Some(crate::intake::summary(&state, &credential.principal).await?)
    } else {
        None
    };
    Ok(Html(
        HomeTemplate {
            shell,
            request_id: Uuid::new_v4(),
            can_manage: credential.principal.allows(Action::ManageProject),
            is_approver: credential.principal.allows(Action::Approve),
            pending: crate::approvals::waiting(&state, &credential.principal)
                .await?
                .1,
            uploads,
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
    let credential = session(&state, &headers, org).await?;
    csrf(&credential, Some(&input.csrf))?;
    state
        .store
        .tenant(org)
        .revoke_credential(credential.id, &credential.principal.actor)
        .await?;
    // Land on the signed-out page. An empty answer would leave the old page on screen.
    let mut response = Redirect::to(&format!("/orgs/{org}")).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        "__Host-brigalow=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"
            .parse()
            .unwrap(),
    );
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
    if input.name.is_empty() || input.name.chars().count() > 200 {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let id = state
        .store
        .tenant(org)
        .create_project_once(&credential.principal.actor, &input.name, input.request_id)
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
    if !credential.principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let name = state
        .store
        .tenant(org)
        .project_name(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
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
