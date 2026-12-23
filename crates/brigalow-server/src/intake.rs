//! Opt-in script portal: upload, scan, detonate, decide, sign, download.
//! The browser never supplies a digest here; Brigalow derives it from the scanned bytes.
use crate::{
    outcome::{self, Mark, Outcome, Step, Value, When},
    people::People,
    scanner::Scanner,
    web::{self, Result, WebError},
    AppState,
};
use askama::Template;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use brigalow_core::{
    intake::{self, Intake, Route, Verdict, MAX_SCRIPT_BYTES},
    keys::{DigestAlgorithm, KeyState},
    policy::{Format, Policy, RequestState, Submission},
    rbac::{Action, Principal, Role, Scope},
    Purpose,
};
use brigalow_crypto::{artifact, office};
use brigalow_store::intake::{display_state, Listed};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;

const MAX_FILES: usize = 20;
/// Everything in one upload. It's held in memory while the form is read.
const MAX_UPLOAD_BYTES: usize = 100 * 1_048_576;
/// How much source one page shows. Longer scripts are split into pages, never cut short.
const PAGE_LINES: usize = 5000;
const LONGEST_LINE: usize = 5000;
pub const UPLOAD: &str = "/v1/orgs/{org}/projects/{id}/scripts";
pub const STATUS: &str = "/v1/orgs/{org}/scripts/{id}";
pub const SIGNED: &str = "/v1/orgs/{org}/scripts/{id}/signed";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub org: Uuid,
    pub project: Uuid,
    /// Policy name. Signs scripts with nothing worse than low-severity findings.
    pub auto_policy: String,
    /// Policy name. Must require approval; used when a person needs to look first.
    pub review_policy: String,
    /// Whether Office files with macros can be uploaded here. They always use the review policy.
    #[serde(default)]
    pub macros: bool,
}
#[derive(Clone)]
pub struct Service {
    pub bindings: Arc<Vec<Binding>>,
    pub scanner: Arc<Scanner>,
    pub slots: Arc<Semaphore>,
    /// Uploads being read. Each can hold 100 MB, so the rest wait their turn.
    pub uploads: Arc<Semaphore>,
}
impl Service {
    pub fn new(
        bindings: Vec<Binding>,
        scanner: Scanner,
    ) -> std::result::Result<Self, &'static str> {
        let mut seen = std::collections::BTreeSet::new();
        if bindings.is_empty()
            || bindings
                .iter()
                .any(|b| b.auto_policy == b.review_policy || !seen.insert((b.org, b.project)))
        {
            return Err("invalid script intake bindings");
        }
        Ok(Self {
            bindings: Arc::new(bindings),
            scanner: Arc::new(scanner),
            slots: Arc::new(Semaphore::new(3)),
            uploads: Arc::new(Semaphore::new(2)),
        })
    }
    fn binding(&self, org: Uuid, project: Uuid) -> Option<&Binding> {
        self.bindings
            .iter()
            .find(|b| b.org == org && b.project == project)
    }
}
fn service(state: &AppState) -> Result<&Service> {
    state.intake.as_ref().ok_or(WebError(StatusCode::NOT_FOUND))
}
pub fn enabled(state: &AppState, org: Uuid) -> bool {
    state
        .intake
        .as_ref()
        .is_some_and(|s| s.bindings.iter().any(|b| b.org == org))
}
/// Whether any project here takes Office files with macros.
pub(crate) fn takes_macros(state: &AppState, org: Uuid) -> bool {
    let mut bindings = state.intake.iter().flat_map(|s| s.bindings.iter());
    bindings.any(|b| b.org == org && b.macros)
}
/// Whether risky scripts go to particular people instead of anyone with the Approver role.
pub(crate) async fn names_reviewers(state: &AppState, org: Uuid) -> Result<bool> {
    let tenant = state.store.tenant(org);
    let bindings = state.intake.iter().flat_map(|s| s.bindings.iter());
    for b in bindings.filter(|b| b.org == org) {
        let policy = tenant.policy_named(b.project, &b.review_policy).await?;
        let rule = policy.and_then(|p| p.approval);
        if rule.is_some_and(|r| !r.any_reviewer()) {
            return Ok(true);
        }
    }
    Ok(false)
}
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/orgs/{org}/scripts",
            get(list)
                .post(upload_form)
                .layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES + 65536)),
        )
        .route("/orgs/{org}/scripts/{id}", get(page))
        .route("/orgs/{org}/scripts/{id}/download", get(download_page))
        .route("/orgs/{org}/scripts/{id}/original", get(original_page))
        .route(
            UPLOAD,
            post(upload_api).layer(DefaultBodyLimit::max(MAX_SCRIPT_BYTES)),
        )
        .route(STATUS, get(status_api))
        .route(SIGNED, get(download_api))
}
/// Reviewers and auditors see every upload; everyone else sees only their own.
pub(crate) fn sees_all(p: &Principal) -> bool {
    p.human
        && p.roles.iter().any(|r| {
            matches!(
                r,
                Role::OrgAdmin | Role::ProjectAdmin | Role::Approver | Role::Auditor
            )
        })
}
async fn visible(state: &AppState, p: &Principal, id: Uuid) -> Result<(Listed, Vec<u8>)> {
    let (listed, content) = state
        .store
        .tenant(p.org_id)
        .intake(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !p.permits_scope(listed.intake.project, None)
        || !(sees_all(p) || listed.intake.principal.actor == p.actor)
    {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    Ok((listed, content))
}
/// The page where this person can read a request: the script's own page if it has one.
pub(crate) async fn page_for(state: &AppState, p: &Principal, id: Uuid) -> String {
    let script = enabled(state, p.org_id) && visible(state, p, id).await.is_ok();
    let page = if script { "scripts" } else { "requests" };
    format!("/orgs/{}/{page}/{id}", p.org_id)
}
/// Why a file with this name can't be uploaded, and what to do about it.
fn refusal(name: &str, macros: bool) -> Option<String> {
    let end = name.rsplit_once('.').map_or("", |(_, end)| end);
    let end = end.to_lowercase();
    if intake::is_macro(name) && !macros {
        return Some("Signing Office macros isn\u{2019}t turned on for this project. Ask your administrator if you need it.".into());
    }
    if intake::valid_name(name) {
        return None;
    }
    if intake::file_type(name).is_some() {
        return Some("Rename the file using only letters, numbers, spaces, dots, dashes, underscores and brackets ( ).".into());
    }
    if !macros {
        return Some("Only PowerShell files ending in .ps1, .psm1 or .psd1 can be signed.".into());
    }
    let newer = match end.as_str() {
        "docx" | "dotx" | "xlsx" | "xltx" | "pptx" | "potx" => {
            return Some(format!(
                "Files ending in .{end} can\u{2019}t have macros, so there\u{2019}s nothing to sign."
            ))
        }
        "doc" => "docm",
        "dot" => "dotm",
        "xls" | "xlsb" => "xlsm",
        "xlt" => "xltm",
        "xla" => "xlam",
        "ppt" | "pps" | "ppsm" => "pptm",
        "pot" => "potm",
        "ppa" => "ppam",
        _ => {
            return Some("Only PowerShell files (.ps1, .psm1 or .psd1) and Office files with macros (such as .docm, .xlsm or .pptm) can be signed.".into())
        }
    };
    Some(format!("Brigalow can\u{2019}t sign macros in .{end} files. In Office, use Save As to save it as .{newer}, then upload that."))
}
async fn accept(
    state: &AppState,
    p: &Principal,
    project: Uuid,
    name: &str,
    reference: Option<String>,
    content: Vec<u8>,
) -> std::result::Result<Uuid, String> {
    let macros = state
        .intake
        .as_ref()
        .and_then(|s| s.binding(p.org_id, project))
        .is_some_and(|b| b.macros);
    if let Some(reason) = refusal(name, macros) {
        return Err(reason);
    }
    if content.is_empty() || content.len() > MAX_SCRIPT_BYTES {
        return Err("Files must have something in them and be 20 MB or smaller.".into());
    }
    let access = state
        .store
        .tenant(p.org_id)
        .access(p.credential_owner.as_ref().unwrap_or(&p.actor))
        .await
        .map_err(|_| "The upload could not be saved. Try again.")?;
    if let (Some(allowed), Some(kind)) = (access.file_types, intake::file_type(name)) {
        if !allowed.iter().any(|a| a == kind) {
            let kind = crate::users::endings(&[kind.to_string()]);
            return Err(format!("You aren\u{2019}t allowed to upload {kind} files. Ask your administrator if you need to."));
        }
    }
    // Unpacking a large Office file takes a moment, so it mustn't hold up everyone else.
    let file = name.to_string();
    let (checked, content) = tokio::task::spawn_blocking(move || {
        let checked = artifact::check(&file, &content);
        (checked, content)
    })
    .await
    .map_err(|_| office::OfficeError::Damaged.to_string())?;
    checked?;
    let record = Intake {
        id: Uuid::new_v4(),
        project,
        name: name.into(),
        sha256: format!("{:x}", Sha256::digest(&content)),
        size: content.len(),
        principal: p.clone(),
        state: intake::State::Scanning,
        report: None,
        verdict: None,
        failure: None,
        reference,
        compared: None,
    };
    state
        .store
        .tenant(p.org_id)
        .create_intake(&record, &content)
        .await
        .map_err(|e| match e {
            brigalow_store::Error::Conflict => {
                "You have 50 files waiting. Try again when some have finished.".to_string()
            }
            _ => "The upload could not be saved. Try again.".to_string(),
        })?;
    let id = record.id;
    let state = state.clone();
    tokio::spawn(async move {
        // The database has the content now. Waiting uploads don't hold it in memory as well.
        drop(content);
        if process(&state, record).await.is_err() {
            tracing::warn!(%id, "script intake interrupted");
        }
    });
    Ok(id)
}
async fn process(
    state: &AppState,
    record: Intake,
) -> std::result::Result<(), brigalow_store::Error> {
    use brigalow_store::Error;
    let service = state.intake.as_ref().ok_or(Error::Invalid)?.clone();
    let tenant = state.store.tenant(record.principal.org_id);
    let _slot = service
        .slots
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| Error::Invalid)?;
    let (_, content) = tenant.intake(record.id).await?.ok_or(Error::NotFound)?;
    let nonce = Uuid::new_v4();
    let (scanner, name, bytes) = (
        service.scanner.clone(),
        record.name.clone(),
        content.clone(),
    );
    let outcome = tokio::task::spawn_blocking(move || {
        let report = scanner.scan(nonce, &name, &bytes)?;
        Ok((report, macro_findings(&name, &bytes)?))
    })
    .await
    .unwrap_or(Err("sandbox_failed"))
    .and_then(|(report, more)| {
        let verdict = report.verdict(nonce, &record.name, &record.sha256)?;
        Ok((report, verdict.with(more)))
    });
    let outcome = match outcome {
        Err(reason) => Err(reason),
        Ok((report, verdict)) => {
            let feeds = crate::threats::of(&state.portal.threats, record.principal.org_id);
            // Not being able to check a list isn't the same as not being on it.
            let file = (record.name.clone(), content.clone());
            crate::threats::check(&feeds, &tenant, record.id, file, &report)
                .await
                .map(|(found, compared)| (report, verdict.with(found), compared))
                .map_err(|_| "threat_check_failed")
        }
    };
    let done = tenant.finish_scan(record.id, outcome).await?;
    let Some(verdict) = done.verdict.filter(|v| v.route != Route::Block) else {
        return Ok(());
    };
    if let Err(reason) = submit(state, &service, &record, &verdict, &content).await {
        tenant.fail_intake(record.id, reason).await?;
    }
    Ok(())
}
/// What stands out in an Office file and its macros. Nothing for a script: the sandbox reads those.
fn macro_findings(
    name: &str,
    content: &[u8],
) -> std::result::Result<Vec<intake::Finding>, &'static str> {
    if !intake::is_macro(name) {
        return Ok(vec![]);
    }
    let listing = office::inspect(name, content).map_err(|_| "macros_unreadable")?;
    let mut found = brigalow_core::macros::review(&listing.text);
    found.extend(listing.findings);
    Ok(found)
}
fn usable(policy: &Policy, project: Uuid, route: Route) -> bool {
    policy.purpose == Purpose::Intake
        && policy.project == project
        && (route == Route::Sign || policy.approval.is_some())
}
async fn submit(
    state: &AppState,
    service: &Service,
    record: &Intake,
    verdict: &Verdict,
    content: &[u8],
) -> std::result::Result<(), &'static str> {
    let org = record.principal.org_id;
    let binding = service
        .binding(org, record.project)
        .ok_or("intake_not_configured")?;
    // The verdict already sends every macro to a person. This makes sure of it.
    let route = match intake::is_macro(&record.name) {
        true => Route::Review,
        false => verdict.route,
    };
    let name = match route {
        Route::Sign => &binding.auto_policy,
        _ => &binding.review_policy,
    };
    let tenant = state.store.tenant(org);
    let policy = tenant
        .policy_named(record.project, name)
        .await
        .map_err(|_| "store_unavailable")?
        .filter(|p| usable(p, record.project, route))
        .ok_or("intake_policy_invalid")?;
    let keys = state.keys.as_ref().ok_or("signing_unavailable")?;
    // A pipeline's credential names one of the portal's two policies. The checks choose which one
    // applies, never the caller. A credential for any other policy stays refused.
    let mut principal = record.principal.clone();
    if let Some(scope) = principal.scope.as_mut() {
        for portal in [&binding.auto_policy, &binding.review_policy] {
            let allowed = tenant
                .policy_named(record.project, portal)
                .await
                .map_err(|_| "store_unavailable")?;
            if allowed.is_some_and(|p| p.id == scope.policy && p.project == scope.project) {
                scope.policy = policy.id;
                break;
            }
        }
    }
    let submission = Submission {
        request_id: record.id,
        policy: policy.id,
        digest_alg: DigestAlgorithm::Sha256,
        digest: artifact::digest(&record.name, content).map_err(|_| "script_encoding")?,
        artifact_name: record.name.clone(),
        format: Format::Raw,
        metadata: [
            ("file_sha256".to_string(), record.sha256.clone()),
            ("scan_result".to_string(), verdict.severity.as_str().into()),
        ]
        .into(),
    };
    let request = tenant
        .prepare_sign(
            &principal,
            record.project,
            submission,
            state.mode == crate::config::Mode::Lab || keys.backend.is_lab(),
        )
        .await
        .map_err(|_| "signing_request_failed")?;
    match request.state {
        RequestState::AwaitingApproval => {
            let _ = state.notifications.requested(&tenant, &request).await;
        }
        RequestState::Rejected => {}
        _ => {
            let _ = crate::signing::complete(state, request).await;
        }
    }
    Ok(())
}
/// Rebuilds the signed file from stored bytes and the recorded signature, verifying both.
async fn signed(state: &AppState, p: &Principal, id: Uuid) -> Result<(String, Vec<u8>)> {
    let (listed, content) = visible(state, p, id).await?;
    let tenant = state.store.tenant(p.org_id);
    let request = tenant
        .sign_request(id)
        .await?
        .filter(|r| r.state == RequestState::Signed)
        .ok_or(WebError(StatusCode::CONFLICT))?;
    let key = request
        .key
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    // Stop handing out signatures as soon as a custodian disables the key.
    if tenant
        .key(key.key.id)
        .await?
        .is_none_or(|k| k.state != KeyState::Active)
    {
        return Err(WebError(StatusCode::CONFLICT));
    }
    // Nor once a threat list names it.
    let feeds = crate::threats::of(&state.portal.threats, p.org_id);
    if !crate::threats::late(&feeds, &tenant, Some(id))
        .await?
        .is_empty()
    {
        return Err(WebError(StatusCode::CONFLICT));
    }
    let output = request
        .output
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    let name = listed.intake.name.clone();
    let bytes = tokio::task::spawn_blocking(move || {
        let timestamp = request.timestamp.as_deref();
        artifact::embed(&name, &content, &key.chain, &output, timestamp)
    })
    .await
    .ok()
    .and_then(|signed| signed.ok())
    .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    tenant
        .record(
            &p.actor,
            "script.downloaded",
            &id.to_string(),
            serde_json::json!({"signed_sha256":format!("{:x}", Sha256::digest(&bytes))}),
        )
        .await?;
    Ok((listed.intake.name, bytes))
}
fn attachment((name, bytes): (String, Vec<u8>)) -> Response {
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    (
        [
            (header::CONTENT_TYPE, "application/octet-stream".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename*=UTF-8''{encoded}"),
            ),
        ],
        bytes,
    )
        .into_response()
}

pub(crate) struct Row {
    pub id: Uuid,
    pub name: String,
    pub when: When,
    pub who: String,
    pub status: Status,
    /// Why it has that status, in a few words.
    pub note: String,
    /// When that was settled.
    pub at: Option<When>,
}
impl Row {
    pub(crate) fn new(listed: &Listed, p: &Principal, now: i64, people: &People) -> Self {
        Self {
            id: listed.intake.id,
            name: listed.intake.name.clone(),
            when: When(listed.created_at),
            who: people.short(&listed.intake.principal.actor),
            status: status(listed),
            note: outcome::note(listed, p, now, people),
            at: outcome::settled_at(listed),
        }
    }
}
/// Everyone whose name these scripts may need: uploaders, reviewers and whoever decided.
fn involved(listed: &[Listed]) -> Vec<&str> {
    let mut actors = vec![];
    for l in listed {
        actors.push(l.intake.principal.actor.as_str());
        if let Some(request) = &l.request {
            if let Some(approval) = &request.approval {
                actors.extend(approval.rule.approvers.iter().map(String::as_str));
            }
            actors.extend(request.decisions.iter().map(|d| d.actor.as_str()));
        }
    }
    actors
}
async fn people_in(state: &AppState, p: &Principal, listed: &[Listed]) -> Result<People> {
    let actors = involved(listed);
    Ok(People::load(&state.store.tenant(p.org_id), &p.actor, actors.into_iter()).await?)
}
/// Counts for the overview, over the same uploads the scripts page lists for this person.
pub(crate) struct Summary {
    pub total: usize,
    pub review: usize,
    pub busy: usize,
    pub signed: usize,
    pub stopped: usize,
    pub all: bool,
    pub recent: Vec<Row>,
}
pub(crate) async fn summary(state: &AppState, p: &Principal) -> Result<Summary> {
    let all = sees_all(p);
    let listed = state
        .store
        .tenant(p.org_id)
        .intakes((!all).then_some(p.actor.as_str()), None)
        .await?;
    let people = people_in(state, p, &listed[..listed.len().min(5)]).await?;
    let count = |f: fn(&Status) -> bool| listed.iter().filter(|l| f(&status(l))).count();
    Ok(Summary {
        total: listed.len(),
        review: count(|s| s.tone == "warn"),
        busy: count(|s| s.busy),
        signed: count(|s| s.tone == "ok"),
        stopped: count(|s| s.tone == "bad"),
        all,
        recent: listed
            .iter()
            .take(5)
            .map(|l| Row::new(l, p, crate::auth::now(), &people))
            .collect(),
    })
}
#[derive(Clone, Copy)]
pub(crate) struct Status {
    pub label: &'static str,
    pub tone: &'static str,
    pub busy: bool,
}
fn status(listed: &Listed) -> Status {
    let (label, tone, busy) = match outcome::state(listed) {
        "scanning" => ("Checking", "", true),
        "signing" | "gating" => ("Signing", "", true),
        "awaiting_approval" => ("Needs review", "warn", false),
        "signed" => ("Signed", "ok", false),
        "blocked" => ("Blocked", "bad", false),
        "rejected" => ("Rejected", "bad", false),
        "expired" => ("Not reviewed", "bad", false),
        _ => ("Couldn\u{2019}t finish", "bad", false),
    };
    Status { label, tone, busy }
}
/// Which uploads the list shows.
#[derive(Clone, Copy, Default, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Show {
    #[default]
    All,
    Review,
    Busy,
    Signed,
    Stopped,
}
impl Show {
    pub(crate) const EVERY: [(Self, &'static str, &'static str); 5] = [
        (Self::All, "all", "All"),
        (Self::Review, "review", "Needs review"),
        (Self::Busy, "busy", "In progress"),
        (Self::Signed, "signed", "Signed"),
        (Self::Stopped, "stopped", "Not signed"),
    ];
    pub(crate) fn includes(self, status: &Status) -> bool {
        match self {
            Self::All => true,
            Self::Review => status.tone == "warn",
            Self::Busy => status.busy,
            Self::Signed => status.tone == "ok",
            Self::Stopped => status.tone == "bad",
        }
    }
}
#[derive(Default, Deserialize)]
struct ListQuery {
    #[serde(default)]
    show: Show,
    #[serde(default)]
    q: String,
}
pub(crate) struct Filter {
    pub name: &'static str,
    pub label: &'static str,
    pub count: usize,
    pub current: bool,
}
/// Keeps the rows to show, and counts every group so nobody clicks into an empty one.
pub(crate) fn filter(mut rows: Vec<Row>, show: Show) -> (Vec<Row>, Vec<Filter>) {
    let filters = Show::EVERY
        .into_iter()
        .map(|(group, name, label)| Filter {
            name,
            label,
            count: rows.iter().filter(|r| group.includes(&r.status)).count(),
            current: group == show,
        })
        .collect();
    rows.retain(|r| show.includes(&r.status));
    (rows, filters)
}
#[derive(Template)]
#[template(path = "scripts.html")]
pub(crate) struct ListTemplate {
    pub shell: web::Shell,
    pub can_upload: bool,
    pub all: bool,
    pub projects: Vec<(Uuid, String)>,
    pub filters: Vec<Filter>,
    pub show: &'static str,
    pub search: String,
    /// Whether Office files with macros can be uploaded.
    pub macros: bool,
    /// What the file chooser offers.
    pub accept: String,
    /// File types this person may upload, if an administrator has limited them.
    pub only: Option<Vec<String>>,
    pub rows: Vec<Row>,
    pub errors: Vec<(String, String)>,
    pub accepted: usize,
    pub busy: bool,
    pub max_files: usize,
}
/// Whether to offer Office files, and every file ending to offer.
pub(crate) fn choices(on: bool, only: Option<&[String]>) -> (bool, String) {
    let allowed = |kind: &str| only.is_none_or(|types| types.iter().any(|t| t == kind));
    let macros = on && allowed(intake::MACROS);
    let mut endings: Vec<&str> = intake::FILE_TYPES
        .into_iter()
        .filter(|t| *t != intake::MACROS && allowed(t))
        .collect();
    if macros {
        endings.extend(intake::MACRO_ENDINGS);
    }
    let endings: Vec<_> = endings.into_iter().map(|e| format!(".{e}")).collect();
    (macros, endings.join(","))
}
async fn render_list(
    state: &AppState,
    org: Uuid,
    session: &brigalow_store::identity::Credential,
    (show, search): (Show, &str),
    errors: Vec<(String, String)>,
    accepted: usize,
) -> Result<Html<String>> {
    let p = &session.principal;
    if !p.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let mut projects = vec![];
    for b in service(state)?.bindings.iter().filter(|b| b.org == org) {
        if let Some(name) = tenant.project_name(b.project).await? {
            projects.push((b.project, name));
        }
    }
    let all = sees_all(p);
    let listed = tenant
        .intakes(
            (!all).then_some(p.actor.as_str()),
            (!search.is_empty()).then_some(search),
        )
        .await?;
    let people = people_in(state, p, &listed).await?;
    let now = crate::auth::now();
    let rows: Vec<Row> = listed
        .iter()
        .map(|l| Row::new(l, p, now, &people))
        .collect();
    let busy = rows.iter().any(|r| r.status.busy);
    let (rows, filters) = filter(rows, show);
    let only = tenant.access(&p.actor).await?.file_types;
    let (macros, accept) = choices(takes_macros(state, org), only.as_deref());
    Ok(Html(
        ListTemplate {
            shell: web::Shell::load(state, org, session, "scripts").await?,
            can_upload: p.allows(Action::Submit) && !projects.is_empty(),
            all,
            projects,
            show: filters.iter().find(|f| f.current).map_or("all", |f| f.name),
            filters,
            search: search.into(),
            macros,
            accept,
            only,
            busy,
            rows,
            errors,
            accepted,
            max_files: MAX_FILES,
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    ))
}
async fn list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let search: String = query.q.trim().chars().take(200).collect();
    render_list(&state, org, &session, (query.show, &search), vec![], 0).await
}
async fn upload_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    mut form: Multipart,
) -> Result<Response> {
    let bad = |e: axum::extract::multipart::MultipartError| WebError(e.status());
    service(&state)?;
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows(Action::Submit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let _turn = service(&state)?
        .uploads
        .acquire()
        .await
        .map_err(|_| WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    let (mut csrf, mut project, mut files, mut too_many) = (None, None, vec![], false);
    let mut reference = None;
    while let Some(field) = form.next_field().await.map_err(bad)? {
        match field.name() {
            Some("csrf") => csrf = Some(field.text().await.map_err(bad)?),
            Some("project") => {
                project = field.text().await.map_err(bad)?.parse::<Uuid>().ok();
            }
            Some("reference") => {
                reference = crate::people::clean(&field.text().await.map_err(bad)?, 100);
            }
            Some("file") => {
                // The token precedes the files, so nothing is buffered for a forged request.
                web::csrf(&session, csrf.as_deref())?;
                let name = field.file_name().unwrap_or_default().to_string();
                let content = Vec::from(field.bytes().await.map_err(bad)?);
                if name.is_empty() && content.is_empty() {
                    continue;
                }
                if files.len() >= MAX_FILES {
                    too_many = true;
                    break;
                }
                files.push((name, content));
            }
            _ => return Err(WebError(StatusCode::BAD_REQUEST)),
        }
    }
    web::csrf(&session, csrf.as_deref())?;
    let project = project
        .filter(|p| service(&state).is_ok_and(|s| s.binding(org, *p).is_some()))
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    let mut errors = vec![];
    if too_many {
        files.clear();
        errors.push((
            format!("More than {MAX_FILES} files"),
            "Upload them in smaller groups.".into(),
        ));
    } else if files.is_empty() {
        errors.push(("No file chosen".into(), "Choose at least one file.".into()));
    }
    let (count, mut last, mut accepted) = (files.len(), None, 0);
    for (name, content) in files {
        match accept(
            &state,
            &session.principal,
            project,
            &name,
            reference.clone(),
            content,
        )
        .await
        {
            Ok(id) => {
                last = Some(id);
                accepted += 1;
            }
            Err(message) => errors.push((name, message)),
        }
    }
    if !errors.is_empty() {
        let page = render_list(&state, org, &session, (Show::All, ""), errors, accepted).await?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response());
    }
    let target = match last {
        Some(id) if count == 1 => format!("/orgs/{org}/scripts/{id}"),
        _ => format!("/orgs/{org}/scripts"),
    };
    Ok(Redirect::to(&target).into_response())
}
pub(crate) struct Reason {
    pub level: &'static str,
    pub tone: &'static str,
    pub detail: String,
    /// "Line 6", or "ThisWorkbook, line 2" in an Office file.
    pub place: Option<String>,
    /// Where that is, which can be on another page of a long script.
    pub href: String,
    /// Related ATT&CK techniques: what to call each one, and where to read about it.
    pub techniques: Vec<(String, String)>,
}
#[derive(Template)]
#[template(path = "script.html")]
pub(crate) struct PageTemplate {
    pub shell: web::Shell,
    pub id: Uuid,
    pub name: String,
    pub who: String,
    pub sha256: String,
    pub size: usize,
    pub status: Status,
    pub outcome: Outcome,
    pub steps: [Step; 4],
    /// A threat list has named this script since it was signed.
    pub listed_since: Option<ListedSince>,
    pub indicators: Option<crate::threats::Indicators>,
    /// "script", or "file" for an Office file with macros.
    pub noun: &'static str,
    /// What someone deciding on it is asked about.
    pub what: &'static str,
    /// The macros in an Office file. Empty for a script.
    pub modules: Vec<ModuleRow>,
    /// Parts of an Office file with no code, in a few words.
    pub empty: Option<String>,
    pub libraries: String,
    pub has_techniques: bool,
    pub can_download: bool,
    pub can_decide: bool,
    /// The uploader can fix this by uploading again.
    pub can_retry: bool,
    /// This person has already decided on it.
    pub decided: bool,
    pub reasons: Vec<Reason>,
    pub checked: bool,
    pub engine: String,
    pub reference: Option<String>,
    /// Lines in the whole script.
    pub total: usize,
    /// The lines this page shows. A script is one section, and an Office file has one for each module.
    pub sections: Vec<Section>,
    pub pages: Vec<SourcePage>,
    /// What this page shows, when that isn't the whole script.
    pub part: Option<String>,
}
pub(crate) struct ModuleRow {
    pub name: String,
    pub kind: &'static str,
    pub lines: usize,
    /// Where to read it. `None` if there's nothing to read.
    pub href: Option<String>,
}
#[derive(Default)]
pub(crate) struct Section {
    pub name: Option<String>,
    pub about: String,
    /// The line links to this section use, if the section starts on this page.
    pub anchor: Option<usize>,
    /// The number of its first line.
    pub start: usize,
    pub lines: Vec<CodeLine>,
}
pub(crate) struct CodeLine {
    /// Its place in everything there is to read, which is what links use.
    pub id: usize,
    pub text: String,
    /// Set for a line that Office's editor doesn't count, with the number to carry on from.
    pub unnumbered: Option<usize>,
}
/// Where one line of an Office file's listing belongs.
#[derive(Clone, Copy, PartialEq)]
enum Spot {
    /// Brigalow's own headings and gaps, which aren't part of the code.
    Between,
    Code {
        module: usize,
        number: usize,
    },
    /// A setting Office's editor hides, so its own line numbers skip it.
    Hidden {
        module: usize,
        after: usize,
    },
    Form {
        module: usize,
    },
}
/// What there is to read in an upload.
#[derive(Default)]
pub(crate) struct Reading {
    pub text: String,
    pub modules: Vec<office::Module>,
    libraries: Vec<String>,
    /// One for each line. Empty for a script, where every line is code.
    spots: Vec<Spot>,
}
impl Reading {
    /// Slow for a large Office file, so never call it on an async thread.
    pub(crate) fn of(name: &str, content: &[u8]) -> Self {
        if !intake::is_macro(name) {
            return Self {
                text: artifact::source(name, content).unwrap_or_default(),
                ..Default::default()
            };
        }
        let Ok(listing) = office::inspect(name, content) else {
            return Self::default();
        };
        let mut spots = vec![Spot::Between; listing.text.lines().count()];
        for (at, m) in listing.modules.iter().enumerate() {
            // The line before the next heading is always a gap, and so is the one before a form's text.
            let next = listing.modules.get(at + 1);
            let end = next.map_or(spots.len(), |n| n.line.saturating_sub(2));
            let code = m.form.map_or(end, |f| f.saturating_sub(2));
            let mut number = 0;
            let lines = listing.text.lines().enumerate();
            for (i, line) in lines.take(code).skip(m.line).filter(|_| m.lines > 0) {
                spots[i] = if line.starts_with("Attribute ") {
                    Spot::Hidden {
                        module: at,
                        after: number,
                    }
                } else {
                    number += 1;
                    Spot::Code { module: at, number }
                };
            }
            if let Some(form) = m.form {
                spots[form..end].fill(Spot::Form { module: at });
            }
        }
        Self {
            text: listing.text,
            modules: listing.modules,
            libraries: listing.libraries,
            spots,
        }
    }
    async fn load(name: &str, content: Vec<u8>) -> Self {
        let name = name.to_string();
        tokio::task::spawn_blocking(move || Self::of(&name, &content))
            .await
            .unwrap_or_default()
    }
    /// "line 6", or "ThisWorkbook, line 2" in an Office file, counted the way Office's editor does.
    pub(crate) fn place(&self, line: u32) -> String {
        let name = |module: usize| &self.modules[module].name;
        match self.spots.get(line.max(1) as usize - 1) {
            Some(Spot::Code { module, number }) => format!("{}, line {number}", name(*module)),
            Some(Spot::Hidden { module, .. }) => name(*module).clone(),
            Some(Spot::Form { module }) => format!("text in {}", name(*module)),
            _ => format!("line {line}"),
        }
    }
    /// The lines on one page, split where one module ends and the next begins.
    fn sections(&self, file: &str, skipped: usize) -> Vec<Section> {
        let lines = self.text.lines().enumerate().skip(skipped).take(PAGE_LINES);
        let mut out: Vec<Section> = vec![];
        let mut last = None;
        for (i, line) in lines {
            let spot = self.spots.get(i).copied();
            let (owner, number, unnumbered) = match spot {
                None => (None, i + 1, None),
                Some(Spot::Between) => continue,
                Some(Spot::Code { module, number }) => (Some((module, false)), number, None),
                Some(Spot::Hidden { module, after }) => (Some((module, false)), after, Some(after)),
                Some(Spot::Form { module }) => (Some((module, true)), 0, Some(0)),
            };
            if last != Some(owner) {
                last = Some(owner);
                let mut section = Section {
                    start: number,
                    ..Default::default()
                };
                if let Some((module, form)) = owner {
                    let m = &self.modules[module];
                    let heading = if form { m.form.unwrap_or(1) } else { m.line };
                    // The heading is the line before, unless this page starts part way through.
                    let starts = heading == i;
                    section.anchor = starts.then_some(heading);
                    (section.name, section.about) = if form {
                        (Some(format!("Text in {}", m.name)), String::new())
                    } else {
                        (Some(m.name.clone()), m.label(file).to_string())
                    };
                    if !starts {
                        section.about += " (continued)";
                    }
                }
                out.push(section);
            }
            if let Some(section) = out.last_mut() {
                section.lines.push(CodeLine {
                    id: i + 1,
                    text: visible_line(line),
                    unnumbered,
                });
            }
        }
        out
    }
    /// "Sheet1, Sheet2 and 28 others", for the parts with nothing to read.
    fn empty(&self) -> Option<String> {
        let empty = self
            .modules
            .iter()
            .filter(|m| m.lines == 0 && m.form.is_none());
        let names: Vec<&str> = empty.map(|m| m.name.as_str()).collect();
        let (shown, more) = names.split_at(names.len().min(3));
        match (shown, more.len()) {
            ([], _) => None,
            ([one], 0) => Some(one.to_string()),
            ([first @ .., last], 0) => Some(format!("{} or {last}", first.join(", "))),
            (_, 1) => Some(format!("{} or 1 other part", shown.join(", "))),
            (_, n) => Some(format!("{} or {n} other parts", shown.join(", "))),
        }
    }
}
pub(crate) struct SourcePage {
    pub label: String,
    pub number: usize,
    pub current: bool,
}
#[derive(Default, Deserialize)]
struct PageQuery {
    #[serde(default)]
    page: usize,
}
async fn page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(query): Query<PageQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    if !p.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let (listed, content) = visible(&state, p, id).await?;
    let people = people_in(&state, p, std::slice::from_ref(&listed)).await?;
    let shell = web::Shell::load(&state, org, &session, "scripts").await?;
    let now = crate::auth::now();
    let reading = Reading::load(&listed.intake.name, content).await;
    let mut page = view(shell, p, now, &listed, &reading, query.page, &people);
    let feeds = crate::threats::of(&state.portal.threats, org);
    let tenant = state.store.tenant(org);
    if let Some(verdict) = &listed.intake.verdict {
        let known = crate::threats::explain(&feeds, &tenant, &verdict.reasons).await?;
        page.explain(verdict, &known);
    }
    let late = crate::threats::late(&feeds, &tenant, Some(id)).await?;
    if let Some(l) = late.into_iter().next() {
        page.listed_since = Some(ListedSince {
            why: format!(
                "{}.",
                l.found.finding(brigalow_core::intel::OnMatch::Block).detail
            ),
            at: When(l.found_at),
        });
        page.can_download = false;
        page.steps[3].note = "Downloads stopped".into();
    }
    page.render()
        .map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
impl PageTemplate {
    /// Adds what ATT&CK calls each finding. The findings are in the same order as the verdict's.
    pub(crate) fn explain(
        &mut self,
        findings: &Verdict,
        known: &[brigalow_store::intel::Technique],
    ) {
        for (reason, finding) in self.reasons.iter_mut().zip(findings.found()) {
            for id in brigalow_core::attack::techniques(finding) {
                if let Some(t) = known.iter().find(|t| t.technique == *id) {
                    self.has_techniques = true;
                    reason.techniques.push((
                        format!("{id} {}", t.name),
                        format!(
                            "https://attack.mitre.org/techniques/{}/",
                            id.replace('.', "/")
                        ),
                    ));
                }
            }
        }
    }
}
pub(crate) struct ListedSince {
    pub why: String,
    pub at: When,
}
pub(crate) fn view(
    shell: web::Shell,
    p: &Principal,
    now: i64,
    listed: &Listed,
    reading: &Reading,
    page: usize,
    people: &People,
) -> PageTemplate {
    let shown = outcome::state(listed);
    let source = &reading.text;
    let total = source.lines().count();
    let last_page = total.div_ceil(PAGE_LINES).max(1);
    let page = page.clamp(1, last_page);
    let skipped = (page - 1) * PAGE_LINES;
    let shown_lines = || source.lines().skip(skipped).take(PAGE_LINES);
    let macros = !reading.modules.is_empty();
    let reasons = listed
        .intake
        .verdict
        .iter()
        .flat_map(|v| v.found())
        .map(|r| Reason {
            level: match r.severity {
                intake::Severity::High => "Stops signing",
                intake::Severity::Medium => "Caution",
                _ => "Note",
            },
            tone: match r.severity {
                intake::Severity::High => "bad",
                intake::Severity::Medium => "warn",
                _ => "",
            },
            detail: r.detail.clone(),
            place: r.line.map(|l| {
                let place = reading.place(l);
                match place.strip_prefix("line") {
                    Some(number) => format!("Line{number}"),
                    None => place,
                }
            }),
            href: r.line.map(|l| line_link(l, page)).unwrap_or_default(),
            techniques: vec![],
        })
        .collect();
    let outcome = outcome::script(listed, p, now, (page, reading), people);
    PageTemplate {
        can_retry: outcome.again && shell.can_upload && listed.intake.principal.actor == p.actor,
        decided: listed
            .request
            .as_ref()
            .is_some_and(|r| r.decisions.iter().any(|d| d.actor == p.actor)),
        shell,
        id: listed.intake.id,
        name: listed.intake.name.clone(),
        who: people.full(&listed.intake.principal.actor),
        sha256: listed.intake.sha256.clone(),
        size: listed.intake.size,
        status: status(listed),
        outcome,
        steps: outcome::steps(listed, people),
        listed_since: None,
        indicators: crate::threats::indicators(&listed.intake, reading),
        noun: outcome::noun(&listed.intake.name),
        what: match macros {
            true => "these macros",
            false => "this script",
        },
        modules: reading
            .modules
            .iter()
            .map(|m| ModuleRow {
                name: m.name.clone(),
                kind: m.label(&listed.intake.name),
                lines: m.lines,
                href: (m.lines > 0)
                    .then_some(m.line)
                    .or(m.form)
                    .map(|l| line_link(u32::try_from(l).unwrap_or(u32::MAX), page)),
            })
            .collect(),
        empty: reading.empty(),
        libraries: reading.libraries.join(", "),
        has_techniques: false,
        can_download: shown == "signed",
        can_decide: shown == "awaiting_approval"
            && listed
                .request
                .as_ref()
                .and_then(|r| r.approval.as_ref())
                .is_some_and(|a| a.may_decide(p, now)),
        reasons,
        checked: listed.intake.report.is_some(),
        engine: listed
            .intake
            .report
            .as_ref()
            .map(|r| r.antivirus.engine.clone())
            .unwrap_or_default(),
        reference: listed.intake.reference.clone(),
        total,
        sections: reading.sections(&listed.intake.name, skipped),
        part: if last_page > 1 && macros {
            Some(format!("part {page} of {last_page}"))
        } else if last_page > 1 {
            let end = (page * PAGE_LINES).min(total);
            Some(format!("lines {}\u{2013}{end} of {total}", skipped + 1))
        } else {
            shown_lines()
                .any(|l| l.chars().nth(LONGEST_LINE).is_some())
                .then(|| "part of a very long line".into())
        },
        pages: (1..=last_page)
            .filter(|_| last_page > 1)
            .map(|number| SourcePage {
                label: match macros {
                    true => format!("Part {number}"),
                    false => format!(
                        "Lines {}\u{2013}{}",
                        (number - 1) * PAGE_LINES + 1,
                        (number * PAGE_LINES).min(total)
                    ),
                },
                number,
                current: number == page,
            })
            .collect(),
    }
}
/// A link to one line of the source, on whichever page it's on.
pub(crate) fn line_link(line: u32, showing: usize) -> String {
    let page = (line.max(1) as usize - 1) / PAGE_LINES + 1;
    if page == showing {
        format!("#L{line}")
    } else {
        format!("?page={page}#L{line}")
    }
}
/// Shows bidirectional and invisible characters, which can make code read differently to how it runs.
fn visible_line(line: &str) -> String {
    let hidden = line.chars().skip(LONGEST_LINE).count();
    let end = if hidden > 0 {
        format!("\u{27e8}{hidden} more characters on this line. Download it to read them.\u{27e9}")
    } else {
        String::new()
    };
    let start: String = line
        .chars()
        .take(LONGEST_LINE)
        .map(|c| {
            if brigalow_core::text::disguises(c) {
                format!("\u{27e8}U+{:04X}\u{27e9}", c as u32)
            } else {
                c.to_string()
            }
        })
        .collect();
    start + &end
}
/// The upload itself, for reading a long script in an editor. It's named so it can't be run by
/// accident, and known malware is never handed out. For an Office file it's only the code: opening
/// the file itself could run macros that nobody has approved.
async fn original_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    let (listed, content) = visible(&state, p, id).await?;
    let report = listed
        .intake
        .report
        .as_ref()
        .ok_or(WebError(StatusCode::CONFLICT))?;
    if report.antivirus.infected.is_some() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    state
        .store
        .tenant(org)
        .record(
            &p.actor,
            "script.read",
            &id.to_string(),
            serde_json::json!({"sha256":listed.intake.sha256}),
        )
        .await?;
    let name = &listed.intake.name;
    if intake::is_macro(name) {
        let code = Reading::load(name, content).await.text;
        return Ok(attachment((format!("{name}.vba.txt"), code.into_bytes())));
    }
    Ok(attachment((format!("{name}.txt"), content)))
}
async fn download_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    signed(&state, &session.principal, id).await.map(attachment)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadQuery {
    name: String,
    /// Ticket or change number, if there is one.
    reference: Option<String>,
}
async fn upload_api(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    Query(query): Query<UploadQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    let binding = state
        .intake
        .as_ref()
        .and_then(|s| s.binding(org, project))
        .cloned();
    let scope = scope(&state, org, binding.as_ref()).await?;
    let p = web::authenticate(&state, &headers, org, scope.as_ref(), true).await?;
    if binding.is_none() || !p.permits_scope(project, None) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows(Action::Submit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(
        match accept(
            &state,
            &p,
            project,
            &query.name,
            query
                .reference
                .as_deref()
                .and_then(|r| crate::people::clean(r, 100)),
            body.into(),
        )
        .await
        {
            Ok(id) => (StatusCode::ACCEPTED, Json(serde_json::json!({"id":id}))).into_response(),
            Err(message) => (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(serde_json::json!({"error":message})),
            )
                .into_response(),
        },
    )
}
/// Workload tokens act within the automatic policy, chosen by server configuration.
async fn scope(state: &AppState, org: Uuid, binding: Option<&Binding>) -> Result<Option<Scope>> {
    let Some(b) = binding else { return Ok(None) };
    Ok(state
        .store
        .tenant(org)
        .policy_named(b.project, &b.auto_policy)
        .await?
        .map(|p| Scope {
            project: b.project,
            policy: p.id,
        }))
}
async fn api_principal(
    state: &AppState,
    headers: &HeaderMap,
    org: Uuid,
    id: Uuid,
) -> Result<Principal> {
    // Workload tokens are scoped by server-owned configuration, never by the caller.
    let project = state
        .store
        .tenant(org)
        .intake(id)
        .await?
        .map(|(l, _)| l.intake.project);
    let binding = project.and_then(|p| state.intake.as_ref()?.binding(org, p));
    let scope = scope(state, org, binding).await?;
    let p = web::authenticate(state, headers, org, scope.as_ref(), false).await?;
    service(state)?;
    if !p.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(p)
}
async fn status_api(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let p = api_principal(&state, &headers, org, id).await?;
    let (listed, _) = visible(&state, &p, id).await?;
    Ok(Json(serde_json::json!({
        "id": id,
        "name": listed.intake.name,
        "sha256": listed.intake.sha256,
        "reference": listed.intake.reference,
        "status": display_state(&listed),
        "verdict": listed.intake.verdict,
        "report": listed.intake.report,
        "failure": listed.intake.failure,
        "compared": listed.intake.compared,
        "decisions": listed.request.as_ref().map(|r| &r.decisions),
    })))
}
async fn download_api(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Response> {
    let p = api_principal(&state, &headers, org, id).await?;
    signed(&state, &p, id).await.map(attachment)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_refused_name_says_what_to_do() {
        let of = |name: &str, macros| refusal(name, macros).unwrap_or_default();
        assert_eq!(of("Get-Report.ps1", false), "");
        assert_eq!(of("Budget 2027.XLSM", true), "");
        assert!(of("Budget.xlsm", false).contains("turned on for this project"));
        assert!(of("Budget.xls", true).contains("save it as .xlsm"));
        assert!(of("Letter.dot", true).contains("save it as .dotm"));
        assert!(of("Budget.xlsx", true).contains("can\u{2019}t have macros"));
        assert!(of("Budget#1.xlsm", true).starts_with("Rename"));
        assert!(
            of("setup.exe", true).contains(".docm") && !of("setup.exe", false).contains(".docm")
        );
    }
    #[test]
    fn the_file_chooser_offers_only_what_is_allowed() {
        let only = |types: &[&str]| types.iter().map(|t| t.to_string()).collect::<Vec<_>>();
        assert_eq!(choices(false, None), (false, ".ps1,.psm1,.psd1".into()));
        assert!(choices(true, None).1.contains(".psd1,.docm,"));
        assert_eq!(
            choices(true, Some(&only(&["psm1"]))),
            (false, ".psm1".into())
        );
        assert!(choices(true, Some(&only(&["office"])))
            .1
            .starts_with(".docm"));
        assert_eq!(
            choices(false, Some(&only(&["ps1", "office"]))),
            (false, ".ps1".into())
        );
    }
}
