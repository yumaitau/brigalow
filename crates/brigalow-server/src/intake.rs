//! Opt-in script portal: upload, scan, detonate, decide, sign, download.
//! The browser never supplies a digest here; Brigalow derives it from the scanned bytes.
use crate::{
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
use brigalow_crypto::authenticode;
use brigalow_store::intake::{display_state, Listed};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::Semaphore;
use uuid::Uuid;

const MAX_FILES: usize = 20;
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
}
#[derive(Clone)]
pub struct Service {
    pub bindings: Arc<Vec<Binding>>,
    pub scanner: Arc<Scanner>,
    pub slots: Arc<Semaphore>,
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
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/orgs/{org}/scripts",
            get(list)
                .post(upload_form)
                .layer(DefaultBodyLimit::max(MAX_FILES * MAX_SCRIPT_BYTES + 65536)),
        )
        .route("/orgs/{org}/scripts/{id}", get(page))
        .route("/orgs/{org}/scripts/{id}/download", get(download_page))
        .route(
            UPLOAD,
            post(upload_api).layer(DefaultBodyLimit::max(MAX_SCRIPT_BYTES)),
        )
        .route(STATUS, get(status_api))
        .route(SIGNED, get(download_api))
}
/// Reviewers and auditors see every upload; everyone else sees only their own.
fn sees_all(p: &Principal) -> bool {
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
async fn accept(
    state: &AppState,
    p: &Principal,
    project: Uuid,
    name: &str,
    content: Vec<u8>,
) -> std::result::Result<Uuid, String> {
    if !intake::valid_name(name) {
        let lower = name.to_ascii_lowercase();
        let powershell = [".ps1", ".psm1", ".psd1"]
            .iter()
            .any(|e| lower.ends_with(e));
        return Err(if powershell {
            "Rename the file using only letters, numbers, spaces, dots, dashes, underscores and brackets ( )."
        } else {
            "Only PowerShell files ending in .ps1, .psm1 or .psd1 can be signed."
        }
        .into());
    }
    if content.is_empty() || content.len() > MAX_SCRIPT_BYTES {
        return Err("Scripts must be between 1 byte and 1 MB.".into());
    }
    authenticode::check(&content).map_err(|e| e.to_string())?;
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
    };
    state
        .store
        .tenant(p.org_id)
        .create_intake(&record, &content)
        .await
        .map_err(|e| match e {
            brigalow_store::Error::Conflict => {
                "You have 50 scripts waiting. Try again when some have finished.".to_string()
            }
            _ => "The upload could not be saved. Try again.".to_string(),
        })?;
    let id = record.id;
    let state = state.clone();
    tokio::spawn(async move {
        if process(&state, record, content).await.is_err() {
            tracing::warn!(%id, "script intake interrupted");
        }
    });
    Ok(id)
}
async fn process(
    state: &AppState,
    record: Intake,
    content: Vec<u8>,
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
    let nonce = Uuid::new_v4();
    let (scanner, name, bytes) = (
        service.scanner.clone(),
        record.name.clone(),
        content.clone(),
    );
    let outcome = tokio::task::spawn_blocking(move || scanner.scan(nonce, &name, &bytes))
        .await
        .unwrap_or(Err("sandbox_failed"))
        .and_then(|report| {
            let verdict = report.verdict(nonce, &record.sha256)?;
            Ok((report, verdict))
        });
    let done = tenant.finish_scan(record.id, outcome).await?;
    let Some(verdict) = done.verdict.filter(|v| v.route != Route::Block) else {
        return Ok(());
    };
    if let Err(reason) = submit(state, &service, &record, &verdict, &content).await {
        tenant.fail_intake(record.id, reason).await?;
    }
    Ok(())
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
    let name = if verdict.route == Route::Sign {
        &binding.auto_policy
    } else {
        &binding.review_policy
    };
    let tenant = state.store.tenant(org);
    let policy = tenant
        .policy_named(record.project, name)
        .await
        .map_err(|_| "store_unavailable")?
        .filter(|p| usable(p, record.project, verdict.route))
        .ok_or("intake_policy_invalid")?;
    let keys = state.keys.as_ref().ok_or("signing_unavailable")?;
    let submission = Submission {
        request_id: record.id,
        policy: policy.id,
        digest_alg: DigestAlgorithm::Sha256,
        digest: authenticode::digest(content).map_err(|_| "script_encoding")?,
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
            &record.principal,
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
    let output = request
        .output
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    let bytes = authenticode::embed(&content, &key.chain, &output, request.timestamp.as_deref())
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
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
    pub when: String,
    pub who: String,
    pub status: Status,
}
impl Row {
    fn new(listed: &Listed, people: &People) -> Self {
        Self {
            id: listed.intake.id,
            name: listed.intake.name.clone(),
            when: when(listed.created_at),
            who: people.short(&listed.intake.principal.actor),
            status: status(listed),
        }
    }
}
async fn people_in(state: &AppState, p: &Principal, listed: &[Listed]) -> Result<People> {
    let actors = listed.iter().map(|l| l.intake.principal.actor.as_str());
    Ok(People::load(&state.store.tenant(p.org_id), &p.actor, actors).await?)
}
/// Counts for the overview, over the same uploads the scripts page lists for this person.
pub(crate) struct Summary {
    pub total: usize,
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
        .intakes((!all).then_some(p.actor.as_str()))
        .await?;
    let people = people_in(state, p, &listed[..listed.len().min(5)]).await?;
    let count = |f: fn(&Status) -> bool| listed.iter().filter(|l| f(&status(l))).count();
    Ok(Summary {
        total: listed.len(),
        busy: count(|s| s.busy),
        signed: count(|s| s.tone == "ok"),
        stopped: count(|s| s.tone == "bad"),
        all,
        recent: listed
            .iter()
            .take(5)
            .map(|l| Row::new(l, &people))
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
    let (label, tone, busy) = match display_state(listed) {
        "scanning" => ("Checking", "", true),
        "signing" | "gating" => ("Signing", "", true),
        "awaiting_approval" => ("Needs review", "warn", false),
        "signed" => ("Signed", "ok", false),
        "blocked" => ("Blocked", "bad", false),
        "rejected" => ("Denied", "bad", false),
        "expired" => ("Review expired", "bad", false),
        _ => ("Couldn\u{2019}t finish", "bad", false),
    };
    Status { label, tone, busy }
}
pub(crate) fn when(at: i64) -> String {
    time::OffsetDateTime::from_unix_timestamp(at)
        .ok()
        .map(|t| {
            format!(
                "{} {} {}, {:02}:{:02} UTC",
                t.day(),
                &t.month().to_string()[..3],
                t.year(),
                t.hour(),
                t.minute()
            )
        })
        .unwrap_or_default()
}
#[derive(Template)]
#[template(path = "scripts.html")]
pub(crate) struct ListTemplate {
    pub shell: web::Shell,
    pub can_upload: bool,
    pub all: bool,
    pub projects: Vec<(Uuid, String)>,
    pub rows: Vec<Row>,
    pub errors: Vec<(String, String)>,
    pub accepted: usize,
    pub busy: bool,
    pub max_files: usize,
}
async fn render_list(
    state: &AppState,
    org: Uuid,
    session: &brigalow_store::identity::Credential,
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
    let listed = tenant.intakes((!all).then_some(p.actor.as_str())).await?;
    let people = people_in(state, p, &listed).await?;
    let rows: Vec<Row> = listed.iter().map(|l| Row::new(l, &people)).collect();
    Ok(Html(
        ListTemplate {
            shell: web::Shell::load(state, org, session, "scripts").await?,
            can_upload: p.allows(Action::Submit) && !projects.is_empty(),
            all,
            projects,
            busy: rows.iter().any(|r| r.status.busy),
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
    headers: HeaderMap,
) -> Result<Html<String>> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    render_list(&state, org, &session, vec![], 0).await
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
    let (mut csrf, mut project, mut files, mut too_many) = (None, None, vec![], false);
    while let Some(field) = form.next_field().await.map_err(bad)? {
        match field.name() {
            Some("csrf") => csrf = Some(field.text().await.map_err(bad)?),
            Some("project") => {
                project = field.text().await.map_err(bad)?.parse::<Uuid>().ok();
            }
            Some("file") => {
                // The token precedes the files, so nothing is buffered for a forged request.
                web::csrf(&session, csrf.as_deref())?;
                let name = field.file_name().unwrap_or_default().to_string();
                let content = field.bytes().await.map_err(bad)?.to_vec();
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
        errors.push((
            "No file chosen".into(),
            "Choose at least one script.".into(),
        ));
    }
    let (count, mut last, mut accepted) = (files.len(), None, 0);
    for (name, content) in files {
        match accept(&state, &session.principal, project, &name, content).await {
            Ok(id) => {
                last = Some(id);
                accepted += 1;
            }
            Err(message) => errors.push((name, message)),
        }
    }
    if !errors.is_empty() {
        let page = render_list(&state, org, &session, errors, accepted).await?;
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
    pub line: Option<u32>,
}
#[derive(Template)]
#[template(path = "script.html")]
pub(crate) struct PageTemplate {
    pub shell: web::Shell,
    pub id: Uuid,
    pub name: String,
    pub when: String,
    pub who: String,
    pub sha256: String,
    pub size: usize,
    pub status: Status,
    pub headline: &'static str,
    pub advice: String,
    pub can_download: bool,
    pub can_decide: bool,
    pub reasons: Vec<Reason>,
    pub checked: bool,
    pub engine: String,
    pub lines: Vec<String>,
}
fn explain(listed: &Listed) -> (&'static str, &'static str) {
    let reasons = listed.intake.verdict.iter().flat_map(|v| &v.reasons);
    let rule = |name: &str| reasons.clone().any(|r| r.rule == name);
    let only_syntax = reasons
        .clone()
        .filter(|r| r.severity == intake::Severity::High)
        .all(|r| r.rule == "syntax-error");
    match display_state(listed) {
        "scanning" => (
            "Checking this script",
            "Scanning it for malware, then running it in a sealed sandbox. This usually takes a few minutes, and you can leave this page.",
        ),
        "signing" | "gating" => ("Signing this script", "The checks passed. The signature is being created."),
        "signed" => (
            "Your signed copy is ready",
            "Download it and use this copy, not your original. It\u{2019}s trusted only on computers your IT team has set up for your organisation\u{2019}s certificate. Editing it breaks the signature.",
        ),
        "awaiting_approval" => (
            "Waiting for a reviewer",
            "The uploader doesn\u{2019}t need to do anything. A reviewer has to decide before this can be signed. Check back here for the result.",
        ),
        "blocked" if rule("antivirus") => (
            "This file matches known malware",
            "It wasn\u{2019}t signed. Don\u{2019}t run it or upload it again. Tell your IT security team now.",
        ),
        "blocked" if only_syntax => (
            "PowerShell can\u{2019}t read this script",
            "It wasn\u{2019}t signed. Fix the line shown below and upload it again.",
        ),
        "blocked" => (
            "Not signed",
            "This script does something we don\u{2019}t sign. Ask whoever wrote it to change the items marked \u{201c}Stops signing\u{201d}. If you don\u{2019}t know where it came from, don\u{2019}t run it.",
        ),
        "rejected" => (
            "This script wasn\u{2019}t approved",
            "Talk to your reviewer or administrator before uploading it again.",
        ),
        "expired" => ("Not signed", "Nobody reviewed it in time. Upload it again to restart."),
        _ => (
            "The checks couldn\u{2019}t finish",
            "Nothing was signed. Upload the script again, and tell your administrator if it keeps happening.",
        ),
    }
}
async fn page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    service(&state)?;
    let session = web::session(&state, &headers, org).await?;
    let p = &session.principal;
    if !p.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let (listed, content) = visible(&state, p, id).await?;
    let shown = display_state(&listed);
    let (mut headline, advice) = explain(&listed);
    let mut advice = advice.to_string();
    let (mut can_decide, tenant) = (false, state.store.tenant(org));
    if shown == "awaiting_approval" {
        if let Some(request) = tenant.sign_request(id).await? {
            let people =
                People::load(&tenant, &p.actor, crate::approvals::involved(&request)).await?;
            if let Some(approval) = &request.approval {
                can_decide = approval.may_decide(p, crate::auth::now());
                if can_decide {
                    headline = "Waiting for your decision";
                    advice = "Read the findings and the source, then choose Approve or Deny. The buttons stay at the bottom of the screen.".into();
                } else if let Some(reason) = crate::approvals::why_not(approval, p, &people) {
                    headline = "Waiting for someone else to approve";
                    advice = reason;
                }
            }
        }
    }
    let reasons = listed
        .intake
        .verdict
        .iter()
        .flat_map(|v| &v.reasons)
        .map(|r| Reason {
            level: match r.severity {
                intake::Severity::High => "Stops signing",
                intake::Severity::Medium => "Needs review",
                _ => "Note",
            },
            tone: match r.severity {
                intake::Severity::High => "bad",
                intake::Severity::Medium => "warn",
                _ => "",
            },
            detail: r.detail.clone(),
            line: r.line,
        })
        .collect();
    let source = authenticode::source(&content).unwrap_or_default();
    let view = PageTemplate {
        shell: web::Shell::load(&state, org, &session, "scripts").await?,
        id,
        name: listed.intake.name.clone(),
        when: when(listed.created_at),
        who: people_in(&state, p, std::slice::from_ref(&listed))
            .await?
            .full(&listed.intake.principal.actor),
        sha256: listed.intake.sha256.clone(),
        size: listed.intake.size,
        status: status(&listed),
        headline,
        advice,
        can_download: shown == "signed",
        can_decide,
        reasons,
        checked: listed.intake.report.is_some(),
        engine: listed
            .intake
            .report
            .as_ref()
            .map(|r| r.antivirus.engine.clone())
            .unwrap_or_default(),
        lines: source.lines().map(visible_line).collect(),
    };
    Ok(Html(view.render().map_err(|_| {
        WebError(StatusCode::INTERNAL_SERVER_ERROR)
    })?))
}
/// Shows bidirectional and invisible characters, which can make code read differently to how it runs.
fn visible_line(line: &str) -> String {
    line.chars()
        .map(|c| match c {
            '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}' => {
                format!("\u{27e8}U+{:04X}\u{27e9}", c as u32)
            }
            c => c.to_string(),
        })
        .collect()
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
        match accept(&state, &p, project, &query.name, body.to_vec()).await {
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
        "status": display_state(&listed),
        "verdict": listed.intake.verdict,
        "report": listed.intake.report,
        "failure": listed.intake.failure,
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
