use crate::{
    intake::NOW_BLOCKED,
    outcome::{self, Outcome, Value, When},
    people::{People, Services},
    web::{self, Result, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form, Json,
};
use brigalow_core::{
    approvals::{Approval, Decision, WhyNot},
    policy::{RequestState, SignRequest, WITHDRAWN},
    rbac::{Action, Principal},
    windows::ReleaseWindow,
};
use brigalow_store::{folders::Source, Why};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use uuid::Uuid;
#[derive(Clone, Copy)]
pub enum Route {
    Decide,
    CreateWindow,
    Window,
    CloseWindow,
}
pub const ROUTES: [(Route, &str, &str); 4] = [
    (
        Route::Decide,
        "POST",
        "/v1/orgs/{org}/requests/{id}/decisions",
    ),
    (
        Route::CreateWindow,
        "POST",
        "/v1/orgs/{org}/keys/{id}/windows",
    ),
    (Route::Window, "GET", "/v1/orgs/{org}/windows/{id}"),
    (
        Route::CloseWindow,
        "POST",
        "/v1/orgs/{org}/windows/{id}/close",
    ),
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionInput {
    pub decision: Decision,
    /// Needed to deny. The person who asked sees it.
    #[serde(default)]
    pub reason: Option<String>,
}
/// Saves a decision. After an error nothing was decided, unless the database saved it and its answer was lost. Any signing
/// still has to be started.
async fn decide_as(
    state: &AppState,
    p: &Principal,
    id: Uuid,
    decision: Decision,
    reason: Option<&str>,
) -> Result<SignRequest> {
    let tenant = state.store.acting_for(p);
    let request = tenant
        .sign_request(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !p.permits_scope(request.project, Some(request.submission.policy)) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows_in(Action::Approve, request.project) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let keys = state
        .keys
        .as_ref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    let request = tenant
        .decide(
            p,
            id,
            decision,
            reason,
            state.mode == crate::config::Mode::Lab || keys.backend.is_lab(),
        )
        .await?;
    state.notifications.decided(&state.store, &request);
    if request.state == RequestState::Rejected {
        state.notifications.finished(&state.store, &request);
    }
    Ok(request)
}
fn to_sign(request: &SignRequest) -> bool {
    matches!(request.state, RequestState::Signing | RequestState::Gating)
}
pub async fn decide(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<DecisionInput>,
) -> Result<(StatusCode, Json<SignRequest>)> {
    let p = web::authenticate(&state, &headers, org, None, true).await?;
    if p.human {
        let session = web::quiet_session(&state, &headers, org).await?;
        crate::confirm::needed(&session.ok_or(WebError(StatusCode::UNAUTHORIZED))?)?;
    }
    let request = decide_as(&state, &p, id, input.decision, input.reason.as_deref()).await?;
    match to_sign(&request) {
        true => crate::signing::complete(&state, request).await,
        false => Ok((StatusCode::OK, Json(request))),
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowInput {
    pub name: String,
    pub starts_at: i64,
    pub ends_at: i64,
    pub cap: Option<u32>,
}
pub async fn create_window(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<WindowInput>,
) -> Result<(StatusCode, Json<ReleaseWindow>)> {
    let p = web::authenticate(&state, &headers, org, None, true).await?;
    let tenant = state.store.acting_for(&p);
    let key = tenant
        .key(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    web::may_manage_key(&p, key.project)?;
    let window = ReleaseWindow {
        id: Uuid::new_v4(),
        key: id,
        project: key.project,
        name: input.name,
        starts_at: input.starts_at,
        ends_at: input.ends_at,
        cap: input.cap,
        used: 0,
        closed: false,
    };
    tenant.create_window(&p.actor, &window).await?;
    Ok((StatusCode::CREATED, Json(window)))
}
pub async fn window(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Json<ReleaseWindow>> {
    let p = web::authenticate(&state, &headers, org, None, false).await?;
    let tenant = state.store.acting_for(&p);
    let window = tenant
        .window(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !p.permits_scope(window.project, None) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if let Some(scope) = &p.scope {
        if tenant.policy_key(scope.policy).await? != Some(window.key) {
            return Err(WebError(StatusCode::NOT_FOUND));
        }
    }
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if !p.allows_in(Action::Read, window.project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    Ok(Json(window))
}
pub async fn close_window(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<StatusCode> {
    let p = web::authenticate(&state, &headers, org, None, true).await?;
    let tenant = state.store.acting_for(&p);
    let window = tenant.window(id).await?;
    let window = window.ok_or(WebError(StatusCode::NOT_FOUND))?;
    web::may_manage_key(&p, window.project)?;
    tenant.close_window(id, &p.actor).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Template)]
#[template(path = "request.html")]
pub(crate) struct RequestTemplate<'a> {
    pub shell: web::Shell,
    pub id: Uuid,
    pub is_script: bool,
    pub artifact: &'a str,
    pub requester: String,
    pub digest: String,
    pub status: &'static str,
    pub tone: &'static str,
    pub policy_name: &'a str,
    pub key_id: String,
    pub algorithm: &'a str,
    pub trust: &'a str,
    pub claims: Vec<(String, String)>,
    pub metadata: Vec<(&'a str, &'a str)>,
    pub outcome: Option<Outcome>,
    pub decisions: Vec<Entry>,
    pub approval_summary: String,
    pub closes: Option<When>,
    pub gates: Vec<(String, String)>,
    pub can_decide: bool,
    /// The key it needs can't sign, so approving it is no use.
    pub key_off: bool,
    /// They approved it before, and that no longer counts.
    pub asked_again: bool,
    /// Whoever wrote it could be the person deciding. Brigalow knows only which build sent it.
    pub from_a_build: bool,
    /// If it came through an API token, whoever made that. Anyone who has the token can send files with it.
    pub token_by: Option<String>,
    /// They've approved it, it still counts, and they can still reject it.
    pub changed_mind: bool,
    /// They sent it, and it's still waiting.
    pub can_withdraw: bool,
    pub why_not: Option<String>,
}
/// Where a request came from, with what a reviewer has to check first.
pub(crate) fn came_from(claims: &BTreeMap<String, String>) -> Vec<(String, String)> {
    const FIRST: [&str; 11] = [
        "repository",
        "project_path",
        "rpo_id",
        "ref",
        "rpo_ref",
        "ref_protected",
        "environment",
        "environment_protected",
        "workflow",
        "workflow_ref",
        "sha",
    ];
    let place = |name: &str| match name {
        "iss" | "sub" => FIRST.len() + 1,
        name => FIRST.iter().position(|f| *f == name).unwrap_or(FIRST.len()),
    };
    let mut claims: Vec<_> = claims.iter().collect();
    claims.sort_by_key(|(name, _)| place(name));
    claims
        .into_iter()
        .map(|(name, value)| {
            let plain = crate::log::claim_name(name);
            let known = plain != name || FIRST.contains(&plain);
            let label = if known {
                crate::people::sentence(plain)
            } else {
                plain.into()
            };
            (label, value.clone())
        })
        .collect()
}
/// One reviewer's decision, as the page shows it.
pub(crate) struct Entry {
    pub who: String,
    pub label: &'static str,
    pub tone: &'static str,
    pub at: When,
    pub reason: Option<String>,
}
/// The same words and colours the script pages use for the same states.
fn status(state: RequestState, failure: Option<&str>) -> (&'static str, &'static str) {
    match state {
        RequestState::AwaitingApproval => ("Needs review", "warn"),
        RequestState::Gating => ("Running checks", ""),
        RequestState::Signing => ("Signing", ""),
        RequestState::Signed => ("Signed", "ok"),
        RequestState::Rejected if failure == Some("approval_denied") => ("Rejected", "bad"),
        RequestState::Rejected if failure == Some(WITHDRAWN) => ("Withdrawn", ""),
        RequestState::Expired => ("Not reviewed", "bad"),
        RequestState::Rejected | RequestState::Failed => ("Couldn\u{2019}t finish", "bad"),
    }
}
pub async fn page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    let tenant = state.store.acting_for(&session.principal);
    let request = tenant
        .sign_request(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !session
        .principal
        .permits_scope(request.project, Some(request.submission.policy))
    {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if !may_list(&session.principal, &request) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    let can_decide = request.state == RequestState::AwaitingApproval
        && request
            .approval
            .as_ref()
            .is_some_and(|a| a.may_decide(&session.principal, request.project, crate::auth::now()));
    let never = match request.state {
        RequestState::AwaitingApproval => {
            crate::intake::never_signed(&tenant, Some(&request)).await?
        }
        _ => None,
    };
    let (key_id, algorithm, trust) = match &request.key {
        Some(key) => (
            key.key.id.to_string(),
            match key.key.algorithm {
                brigalow_core::keys::Algorithm::Rsa3072 => "RSA-3072",
                brigalow_core::keys::Algorithm::P256 => "P-256",
                brigalow_core::keys::Algorithm::Ed25519 => "Ed25519",
            },
            match key.trust {
                brigalow_core::TrustTier::Lab => "Lab — test only",
                brigalow_core::TrustTier::Private => "Self-hosted trust",
                brigalow_core::TrustTier::Untrusted => "Untrusted",
                brigalow_core::TrustTier::ExternalCa => "External CA — operator configured",
            },
        ),
        None => ("Unavailable".into(), "Unavailable", "Untrusted"),
    };
    let progress = tenant.progress(id).await?;
    // Someone whose approval stopped counting is only in the list of decisions.
    let decided = progress.iter().flat_map(|p| &p.decisions);
    let names = involved(&request).chain(decided.map(|d| d.actor.as_str()));
    let people = People::load(&tenant, &session.principal.actor, names).await?;
    let people = people.with(Services::of(&state, org));
    let approval_summary = match &request.approval {
        Some(a) if a.rule.any_reviewer() => format!(
            "Needs {} approval{} from {}. One rejection stops it.",
            a.rule.required,
            if a.rule.required == 1 { "" } else { "s" },
            people.anyone(),
        ),
        Some(a) if a.rule.has_groups() => {
            let named_count = a.rule.named_people().count();
            let listed = crate::manage::list_groups(&people.groups(&a.rule));
            let from = match named_count {
                0 => listed,
                n => format!(
                    "{listed} or {n} named reviewer{}",
                    if n == 1 { "" } else { "s" }
                ),
            };
            format!(
                "Needs {} approval{} from {from}. One rejection stops it.",
                a.rule.required,
                if a.rule.required == 1 { "" } else { "s" },
            )
        }
        Some(a) => format!(
            "Needs {} of {} named reviewers. One rejection stops it.",
            a.rule.required,
            a.rule.approvers.len(),
        ),
        None => "This policy doesn\u{2019}t need approval.".into(),
    };
    let (mut status, mut tone) = status(request.state, request.failure.as_deref());
    if crate::again::blocked(&state, org, &[id])
        .await?
        .contains(&id)
    {
        (status, tone) = (NOW_BLOCKED.label, NOW_BLOCKED.tone);
    }
    let view = RequestTemplate {
        shell: web::Shell::load(&state, org, &session, "requests").await?,
        id,
        is_script: is_script(&request),
        artifact: &request.submission.artifact_name,
        requester: people.full(&request.requester),
        digest: request
            .submission
            .digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        status,
        tone,
        policy_name: request
            .policy
            .as_ref()
            .map(|p| p.name.as_str())
            .unwrap_or("Unavailable"),
        key_id,
        algorithm,
        trust,
        claims: came_from(&request.verified_claims),
        metadata: request
            .submission
            .metadata
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect(),
        outcome: progress
            .as_ref()
            .and_then(|p| outcome::request(p, &request.requester, &people))
            .or(never.map(|why| Outcome::cannot_sign("file", can_decide, why))),
        decisions: progress
            .iter()
            .flat_map(|p| &p.decisions)
            .map(|d| {
                let approved = d.decision == Decision::Approve;
                let theirs = !approved && d.actor == request.requester;
                Entry {
                    who: people.full(&d.actor),
                    label: match approved {
                        true if !d.counts => "Approved, but no longer counts",
                        true => "Approved",
                        false if theirs => "Withdrew it",
                        false => "Rejected",
                    },
                    tone: match approved {
                        true if !d.counts => "warn",
                        true => "ok",
                        false if theirs => "",
                        false => "bad",
                    },
                    at: When(d.at),
                    reason: d.reason.clone(),
                }
            })
            .collect(),
        closes: request
            .approval
            .as_ref()
            .filter(|_| request.state == RequestState::AwaitingApproval)
            .map(|a| When(a.expires_at)),
        gates: request
            .policy
            .as_ref()
            .map(|p| {
                p.gates
                    .iter()
                    .map(|name| {
                        let status = request
                            .gate_results
                            .iter()
                            .find(|r| &r.gate == name)
                            .map(|r| {
                                if r.passed {
                                    "Passed".to_string()
                                } else {
                                    format!("Failed: {}", r.reason)
                                }
                            })
                            .unwrap_or_else(|| "Not run yet".into());
                        (name.clone(), status)
                    })
                    .collect()
            })
            .unwrap_or_default(),
        approval_summary,
        can_decide,
        key_off: never.is_some(),
        can_withdraw: request.state == RequestState::AwaitingApproval
            && request.may_withdraw(&session.principal),
        changed_mind: request.state == RequestState::AwaitingApproval
            && request.approval.as_ref().is_some_and(|a| {
                a.may_change_mind(&session.principal, request.project, crate::auth::now())
            }),
        from_a_build: request.principal.as_ref().is_some_and(|p| !p.human),
        token_by: people.token(&request.requester),
        asked_again: progress
            .as_ref()
            .is_some_and(|r| outcome::asked_again(r, &session.principal)),
        why_not: request
            .approval
            .as_ref()
            .filter(|_| request.state == RequestState::AwaitingApproval)
            .and_then(|a| why_not(a, request.project, &session.principal, &people)),
    };
    Ok(Html(view.render().map_err(|_| {
        WebError(StatusCode::INTERNAL_SERVER_ERROR)
    })?))
}
#[derive(Template)]
#[template(path = "requests.html")]
pub(crate) struct QueueTemplate {
    pub shell: web::Shell,
    pub is_approver: bool,
    pub mine: Vec<Pending>,
    pub others: Vec<Pending>,
    pub decided: Vec<Settled>,
}
/// A request somebody decided.
pub(crate) struct Settled {
    pub href: String,
    pub name: String,
    pub who: String,
    pub label: &'static str,
    pub tone: &'static str,
    /// Who decided and why.
    pub note: String,
    pub at: Option<When>,
}
pub(crate) struct Pending {
    /// Scripts open on the page with their findings. Everything else opens the request.
    pub href: String,
    pub name: String,
    pub who: String,
    pub closes: Option<When>,
    /// Who can decide, when this person can't. The request's own page says why.
    pub who_can: Option<String>,
    /// How many files, when this is a folder with several waiting.
    pub files: Option<usize>,
    /// The signing key this request needs has been turned off, so it can only be rejected.
    pub key_off: bool,
    /// What became of the version before it, if there was one.
    pub before: Option<&'static str>,
    /// The ticket or change number whoever sent it gave. It's their words, so the page says so.
    pub ticket: Option<String>,
    /// Who approved it before, if that stopped counting.
    pub again: Option<String>,
    /// Another reviewer who has it open.
    pub open_by: Option<String>,
}
impl QueueTemplate {
    /// Where the button at the top goes: the first one that can be signed and that nobody else has open, or else the first.
    fn next(&self) -> Option<&Pending> {
        let can = || self.mine.iter().filter(|r| !r.key_off);
        can().find(|r| r.open_by.is_none()).or_else(|| can().next())
    }
}
/// Whether a pending request's signing key, or the key for the build record it needs, is no longer active.
fn request_key_off(r: &SignRequest, active: &HashSet<Uuid>) -> bool {
    let sign_off = r
        .key
        .as_ref()
        .map(|k| k.key.id)
        .or_else(|| r.policy.as_ref().map(|p| p.key))
        .is_none_or(|id| !active.contains(&id));
    sign_off || r.record_key().is_some_and(|id| !active.contains(&id))
}
/// Puts files from one folder together, where the first one was, so a big folder can't push everything else out
/// of sight. Each file still needs its own decision. Signable items stay ahead of ones whose signing key is off.
pub(crate) fn group(rows: Vec<(Pending, Option<&Source>)>, org: Uuid) -> Vec<Pending> {
    let mut folders = HashMap::<Uuid, (usize, bool)>::new();
    let again: HashSet<Uuid> = rows
        .iter()
        .filter(|(row, _)| row.again.is_some())
        .filter_map(|(_, source)| source.map(|s| s.folder))
        .collect();
    for (row, source) in &rows {
        if let Some(s) = source {
            let entry = folders.entry(s.folder).or_insert((0, true));
            entry.0 += 1;
            entry.1 &= row.key_off;
        }
    }
    let mut out = vec![];
    for (mut row, source) in rows {
        let several = |s: &&Source| folders.get(&s.folder).is_none_or(|(n, _)| *n > 1);
        if let Some(source) = source.filter(several) {
            // Only the first of them finds the folder still there.
            let Some((files, all_off)) = folders.remove(&source.folder) else {
                continue;
            };
            row.files = Some(files);
            // Its page finds one that's free.
            row.open_by = None;
            row.before = None;
            row.again = again.contains(&source.folder).then(|| {
                "Some were approved before, which no longer counts. They haven\u{2019}t changed"
                    .into()
            });
            row.name = source.name.clone();
            row.href = format!("/orgs/{org}/folders/{}?show=review#files", source.folder);
            row.key_off = all_off;
        }
        out.push(row);
    }
    out.sort_by_key(|r| r.key_off);
    out
}
/// How many requests are waiting for this person, and how many they can see in total.
pub(crate) async fn waiting(state: &AppState, p: &Principal) -> Result<(usize, usize)> {
    let now = crate::auth::now();
    let requests = visible_pending(state, p).await?;
    let mine = requests
        .iter()
        .filter(|r| {
            r.approval
                .as_ref()
                .is_some_and(|a| a.may_decide(p, r.project, now))
        })
        .count();
    Ok((mine, requests.len()))
}
async fn visible_pending(
    state: &AppState,
    p: &Principal,
) -> Result<Vec<brigalow_core::policy::SignRequest>> {
    let mut requests = state.store.acting_for(p).pending_requests().await?;
    requests.retain(|r| may_list(p, r));
    Ok(requests)
}
/// Requests whose requester has since sent another with the same name. A reviewer probably wants the newest one. Folders
/// have files with the same name in different places, so they're left out. Each file's own page looks harder than this.
/// `uploaded` is when each upload was sent. The deadline doesn't say that: it moves if a request goes back to the reviewers.
fn outdated(
    requests: &[SignRequest],
    in_folders: &HashMap<Uuid, Source>,
    uploaded: &HashMap<Uuid, i64>,
) -> HashSet<Uuid> {
    let alone = |r: &&SignRequest| !in_folders.contains_key(&r.submission.request_id);
    let name = |r: &SignRequest| {
        (
            r.requester.clone(),
            r.submission.artifact_name.to_lowercase(),
        )
    };
    let sent = |r: &SignRequest| uploaded.get(&r.submission.request_id).copied();
    let mut newest = HashMap::new();
    for r in requests.iter().filter(alone) {
        let last = newest.entry(name(r)).or_insert(None);
        *last = sent(r).max(*last);
    }
    let older = |r: &&SignRequest| newest.get(&name(r)).is_some_and(|last| sent(r) < *last);
    let older = requests.iter().filter(alone).filter(older);
    older.map(|r| r.submission.request_id).collect()
}
fn is_script(request: &SignRequest) -> bool {
    request
        .policy
        .as_ref()
        .is_some_and(|p| p.purpose == brigalow_core::Purpose::Intake)
}
/// Scripts are private to whoever uploaded them, and to the reviewers, administrators and auditors of their project. Anything
/// else is listed for everybody with a role for the whole organisation. Somebody in a team only sees their team's.
pub(crate) fn may_list(p: &Principal, r: &SignRequest) -> bool {
    p.permits_scope(r.project, Some(r.submission.policy))
        && (r.requester == p.actor
            || p.sees_all_in(r.project)
            || (!is_script(r) && p.allows(Action::Read)))
}
/// One sentence on why this person can't decide, and who can.
pub(crate) fn why_not(
    approval: &Approval,
    project: Uuid,
    p: &Principal,
    people: &People,
) -> Option<String> {
    let why = approval.why_not(p, project)?;
    Some(refusal(approval, project, p, people, why))
}
fn refusal(
    approval: &Approval,
    project: Uuid,
    p: &Principal,
    people: &People,
    why: WhyNot,
) -> String {
    let reason: String = match why {
        WhyNot::OwnRequest => "This is your own request, so you can\u{2019}t approve it.".into(),
        WhyNot::AlreadyDecided => "You\u{2019}ve already decided.".into(),
        WhyNot::NotNamed if approval.rule.has_groups() && !approval.rule.any_reviewer() => {
            let mut groups = crate::manage::list_groups(&people.groups(&approval.rule));
            if approval.rule.named_people().next().is_some() {
                groups.push_str(", or people it names,");
            }
            let it = match approval.rule.groups().count() {
                1 => "it",
                _ => "any of them",
            };
            match p.allows_in(Action::Approve, project) {
                // They have the role, so the group is all that's missing. They may have left it since they opened the page.
                true => format!("Its policy only lets people in {groups} approve it, and you weren\u{2019}t in {it} when you last signed in. If you are now, sign out and in again."),
                false => format!("Its policy only lets people in {groups} approve it, and they need the Approver role too. You don\u{2019}t have that."),
            }
        }
        WhyNot::NotNamed => "You aren\u{2019}t one of its named reviewers.".into(),
    };
    match people.whom_to_ask(approval, project) {
        Some(names) if people.knows_others(approval, project) => {
            format!("{reason} You can ask: {names}.")
        }
        Some(_) => format!("{reason} Brigalow doesn\u{2019}t know of anybody else who can approve it, so ask your administrator."),
        None => format!(
            "{reason} Nobody else is set up to approve it, so ask your administrator to add a reviewer."
        ),
    }
}
/// The same in a list, where "requested by you" is already on the row.
fn who_can(approval: &Approval, project: Uuid, p: &Principal, people: &People) -> Option<String> {
    let reason = approval.why_not(p, project)?;
    Some(match (people.who_can(approval, project), reason) {
        (None, _) => "Nobody yet. Ask your administrator to add a reviewer.".into(),
        (Some(names), WhyNot::AlreadyDecided) => format!(
            "{}. You\u{2019}ve already decided.",
            crate::people::sentence(&names)
        ),
        (Some(names), _) => crate::people::sentence(&names),
    })
}
/// Everyone whose name the approval pages may need.
pub(crate) fn involved(request: &brigalow_core::policy::SignRequest) -> impl Iterator<Item = &str> {
    request
        .approval
        .iter()
        .flat_map(|a| a.rule.approvers.iter().chain(a.decisions.keys()))
        .chain([&request.requester])
        .map(String::as_str)
}
pub async fn queue(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let p = &session.principal;
    let tenant = state.store.acting_for(p);
    let requests = visible_pending(&state, p).await?;
    let mut settled = tenant.decided_requests().await?;
    settled.retain(|(r, _)| may_list(p, r));
    settled.truncate(20);
    let people = People::load(
        &tenant,
        &p.actor,
        requests
            .iter()
            .chain(settled.iter().map(|(r, _)| r))
            .flat_map(involved),
    )
    .await?
    .with(Services::of(&state, org));
    let scripts = crate::intake::enabled(&state, org);
    let href = |r: &SignRequest| {
        let page = if scripts && is_script(r) {
            "scripts"
        } else {
            "requests"
        };
        format!("/orgs/{org}/{page}/{}", r.submission.request_id)
    };
    let ids: Vec<_> = settled
        .iter()
        .map(|(r, _)| r.submission.request_id)
        .collect();
    let blocked = crate::again::blocked(&state, org, &ids).await?;
    let decided = settled
        .iter()
        .map(|(r, progress)| {
            let (label, tone) = match blocked.contains(&r.submission.request_id) {
                true => (NOW_BLOCKED.label, NOW_BLOCKED.tone),
                false => status(r.state, r.failure.as_deref()),
            };
            Settled {
                href: href(r),
                name: r.submission.artifact_name.clone(),
                who: people.short(&r.requester),
                label,
                tone,
                note: outcome::settled(&progress.state, progress, &people),
                at: progress.closed_at.map(When),
            }
        })
        .collect();
    let ids: Vec<_> = requests.iter().map(|r| r.submission.request_id).collect();
    let sources = tenant.sources(&ids).await?;
    let versions = match p.allows_somewhere(Action::Approve) {
        true => tenant.new_versions(&ids).await?,
        false => HashMap::new(),
    };
    let mut tickets = tenant.tickets(&ids).await?;
    let now = crate::auth::now();
    let active: HashSet<Uuid> = match requests.is_empty() {
        true => HashSet::new(),
        false => tenant
            .active_keys()
            .await?
            .into_iter()
            .filter(|k| !crate::manage::has_ended(k, now))
            .map(|k| k.key.id)
            .collect(),
    };
    let uploaded = tenant.sent(&ids).await?;
    let outdated = outdated(&requests, &sources, &uploaded);
    let signed_since = tenant.newer_signed(&ids).await?;
    let mut again: HashMap<Uuid, Vec<String>> = HashMap::new();
    for (id, actor) in tenant.lapsed_approvals().await? {
        again.entry(id).or_default().push(actor);
    }
    let gone = again.values().flatten().map(String::as_str);
    let approved = People::load(&tenant, &p.actor, gone).await?;
    // Where several have to approve it, each of them has to read it anyway.
    let one = |r: &&SignRequest| r.approval.as_ref().is_some_and(|a| a.rule.required == 1);
    let open = requests.iter().filter(one).filter_map(|r| {
        let id = r.submission.request_id;
        Some((id, state.intake.as_ref()?.others_read(id, &p.actor, now)?))
    });
    let open: HashMap<Uuid, String> = open.collect();
    let by = open.values().map(String::as_str);
    let reading = People::load(&tenant, &p.actor, by).await?;
    let (mut mine, mut others) = (vec![], vec![]);
    for r in requests {
        let signed = signed_since.contains(&r.submission.request_id);
        let replaced = signed || outdated.contains(&r.submission.request_id);
        let source = sources.get(&r.submission.request_id);
        let can_decide = r
            .approval
            .as_ref()
            .is_some_and(|a| a.may_decide(p, r.project, now));
        let key_off = request_key_off(&r, &active);
        let who_can = r.approval.as_ref().and_then(|a| {
            who_can(a, r.project, p, &people).or_else(|| {
                (a.status(now) == brigalow_core::approvals::Status::Expired)
                    .then(|| "Nobody now. It has expired.".into())
            })
        });
        let row = Pending {
            href: href(&r),
            who: people.short(&r.requester),
            who_can,
            closes: r.approval.as_ref().map(|a| When(a.expires_at)),
            name: r.submission.artifact_name,
            files: None,
            key_off,
            before: versions
                .get(&r.submission.request_id)
                .filter(|_| can_decide)
                .map(|signed| match signed {
                    true => "Changed since it was last signed",
                    false => "Changed since it was rejected",
                })
                .filter(|_| !replaced)
                .or(replaced.then_some(match signed {
                    true => "They\u{2019}ve sent a newer one since, and it\u{2019}s signed",
                    false => "They\u{2019}ve sent a newer one since",
                })),
            ticket: tickets.remove(&r.submission.request_id),
            again: again.get(&r.submission.request_id).map(|who| {
                let who: Vec<_> = who.iter().map(|a| approved.mention(a)).collect();
                format!(
                    "Approved before by {}, which no longer counts. The file hasn\u{2019}t changed",
                    who.join(" and ")
                )
            }),
            open_by: open.get(&r.submission.request_id).map(|a| reading.short(a)),
        };
        if can_decide {
            mine.push((row, source));
        } else {
            others.push((row, source));
        }
    }
    Ok(Html(
        QueueTemplate {
            shell: web::Shell::load(&state, org, &session, "requests").await?,
            is_approver: p.allows_somewhere(Action::Approve),
            mine: group(mine, org),
            others: group(others, org),
            decided,
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?,
    ))
}
#[derive(Deserialize)]
pub struct DecisionForm {
    csrf: String,
    decision: Decision,
    #[serde(default)]
    reason: Option<String>,
    /// The files that the page said nobody has read. Missing on a page from before 1.104.
    seen: Option<String>,
}
pub async fn form(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<DecisionForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&input.csrf))?;
    if !session.principal.allows_somewhere(Action::Approve) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let reason = input.reason.as_deref();
    if brigalow_core::approvals::reason(input.decision, reason).is_err() {
        let back = crate::intake::page_for(&state, &session.principal, id).await;
        let page = web::ErrorTemplate {
            marking: state.portal.marking,
            heading: "Your reason is missing or too long",
            support: None,
            advice: "Nothing was decided. Go back and say why you\u{2019}re rejecting it, in up to 1,000 characters.".into(),
            actions: vec![(back, "Go back")],
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Html(page)).into_response());
    }
    let deny = input.decision == Decision::Deny;
    if deny && !reason.is_some_and(brigalow_core::approvals::explains) {
        let page = web::ErrorTemplate {
            marking: state.portal.marking,
            heading: "One word doesn\u{2019}t say what to change",
            support: None,
            advice: "Nothing was decided. Whoever uploaded it only has your reason to go by, and so does anyone who asks later why it took so long. Go back and say what\u{2019}s wrong, and what would fix it.".into(),
            actions: vec![(crate::intake::page_for(&state, &session.principal, id).await, "Go back")],
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Html(page)).into_response());
    }
    crate::confirm::needed(&session)?;
    if let (false, Some(seen)) = (deny, &input.seen) {
        // They can't have read a file that was signed after they opened the page.
        if crate::intake::new_unread(&state, &session.principal, id, seen).await? {
            let back = crate::intake::page_for(&state, &session.principal, id).await;
            let page = web::ErrorTemplate {
                marking: state.portal.marking,
                heading: "This script uses a file that was signed since you opened it",
                support: None,
                advice: "Nothing was approved. Nobody has read that file yet, and it can change what this script does. Go back, and the page says which one it is.".into(),
                actions: vec![(back, "Go back to the script")],
            };
            let page = page.render();
            let page = page.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
            return Ok((StatusCode::CONFLICT, Html(page)).into_response());
        }
    }
    let request = match decide_as(&state, &session.principal, id, input.decision, reason).await {
        Err(WebError(StatusCode::CONFLICT)) => {
            return too_late(&state, &session.principal, id).await
        }
        Err(WebError(StatusCode::FORBIDDEN)) => {
            return not_in_the_group(&state, &session.principal, id).await
        }
        done => done?,
    };
    if to_sign(&request) {
        // The decision is saved, however signing goes. The file's page says how it went, and an error here would look as
        // if the decision was lost.
        let _ = crate::signing::complete(&state, request).await;
    }
    let page = crate::intake::page_for(&state, &session.principal, id).await;
    Ok(Redirect::to(&page).into_response())
}
#[derive(Deserialize)]
pub struct WithdrawForm {
    csrf: String,
    #[serde(default)]
    reason: Option<String>,
}
/// Whoever sent a request takes it back. It never waits for the sign-in service: it only stops something.
pub async fn withdraw(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<WithdrawForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&input.csrf))?;
    let p = &session.principal;
    let tenant = state.store.acting_for(p);
    // Whether somebody else's request exists is nobody's business.
    let request = tenant.sign_request(id).await?;
    if !request.is_some_and(|r| r.may_withdraw(p)) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    match tenant.withdraw(p, id, input.reason.as_deref()).await {
        Ok(request) => {
            state.notifications.finished(&state.store, &request);
            let page = crate::intake::page_for(&state, p, id).await;
            Ok(Redirect::to(&page).into_response())
        }
        Err(brigalow_store::Error::Conflict) => {
            let request = tenant.sign_request(id).await?;
            let signed = request.is_some_and(|r| to_sign(&r) || r.state == RequestState::Signed);
            let page = web::ErrorTemplate {
                marking: state.portal.marking,
                heading: "It\u{2019}s too late to withdraw this",
                support: None,
                advice: match signed {
                    true => "The last approval came first, so it\u{2019}s signed or about to be. Open it and choose Stop this file, so nobody can download it.",
                    false => "It had already ended. Open it to see how.",
                }
                .into(),
                actions: vec![(crate::intake::page_for(&state, p, id).await, "Open it")],
            }
            .render()
            .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
            Ok((StatusCode::CONFLICT, Html(page)).into_response())
        }
        Err(other) => Err(other.into()),
    }
}
#[derive(Deserialize)]
pub struct MistakeForm {
    csrf: String,
    #[serde(default)]
    reason: String,
}
/// Whoever rejected a file says it was a mistake. Like withdrawing, it never waits for the sign-in service: nothing can be
/// signed because of it. The file has to be sent again, and somebody has to decide then.
pub async fn mistake(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<MistakeForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&input.csrf))?;
    let p = &session.principal;
    crate::intake::visible(&state, p, id).await?;
    let reason =
        crate::people::clean(&input.reason, 1000).filter(|r| brigalow_core::approvals::explains(r));
    let Some(reason) = reason else {
        let page = web::ErrorTemplate {
            marking: state.portal.marking,
            heading: "Say why it was a mistake",
            support: None,
            advice: "Nothing was changed. The next reviewer and your auditors only have your reason to go by, so use more than one word. For example, say which file you meant to reject.".into(),
            actions: vec![(format!("/orgs/{org}/scripts/{id}"), "Go back to the file")],
        }
        .render()
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
        return Ok((StatusCode::UNPROCESSABLE_ENTITY, Html(page)).into_response());
    };
    let tenant = state.store.acting_for(p);
    let request = tenant.rejected_by_mistake(&p.actor, id, &reason).await?;
    // They've had an email that says it was rejected.
    let id = id.to_string();
    state
        .store
        .whole(org, Why::Email)
        .queue_mail(
            &format!("mistake:{id}"),
            &request.requester,
            brigalow_store::mail::Kind::Outcome,
            &id,
            &serde_json::json!({}),
        )
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/scripts/{id}")).into_response())
}
/// For someone who was refused. If it's only because of the directory group that the policy names, it says so: they may have left the
/// group after they opened the page.
async fn not_in_the_group(state: &AppState, p: &Principal, id: Uuid) -> Result<Response> {
    const NO: WebError = WebError(StatusCode::FORBIDDEN);
    let tenant = state.store.acting_for(p);
    let request = tenant.sign_request(id).await?.filter(|r| may_list(p, r));
    let request = request.ok_or(NO)?;
    // Also for somebody who approved it before they left, and now wants to reject it.
    let approval = request
        .approval
        .as_ref()
        .filter(|a| a.rule.has_groups() && !a.rule.permits(p) && a.independent_of(&p.actor));
    let approval = approval.ok_or(NO)?;
    let people = People::load(&tenant, &p.actor, involved(&request)).await?;
    let people = people.with(Services::of(state, p.org_id));
    let why = refusal(approval, request.project, p, &people, WhyNot::NotNamed);
    let page = web::ErrorTemplate {
        marking: state.portal.marking,
        heading: "You can\u{2019}t decide about this one",
        support: None,
        advice: format!("Nothing was decided. {why}").into(),
        actions: vec![
            (crate::intake::page_for(state, p, id).await, "Go back"),
            (format!("/orgs/{}/requests", p.org_id), "Back to Approvals"),
        ],
    }
    .render()
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((StatusCode::FORBIDDEN, Html(page)).into_response())
}
/// For someone who decided on a page that was out of date. Says how it ended, and that their choice wasn't used.
async fn too_late(state: &AppState, p: &Principal, id: Uuid) -> Result<Response> {
    let tenant = state.store.acting_for(p);
    let request = tenant
        .sign_request(id)
        .await?
        .filter(|r| may_list(p, r))
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    let progress = tenant
        .progress(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    let people = People::load(&tenant, &p.actor, involved(&request)).await?;
    let people = people.with(Services::of(state, p.org_id));
    let how = match request.state {
        RequestState::AwaitingApproval => {
            "You\u{2019}ve already approved this one. It still needs someone else.".into()
        }
        RequestState::Signing | RequestState::Gating => {
            "It\u{2019}s been approved, and is being signed now.".into()
        }
        _ => outcome::late(&progress, &people),
    };
    let page = web::ErrorTemplate {
        marking: state.portal.marking,
        heading: "This was already decided",
        support: None,
        advice: format!("{how} What you just chose wasn\u{2019}t used.").into(),
        actions: vec![
            (
                crate::intake::page_for(state, p, id).await,
                "See what happened",
            ),
            (format!("/orgs/{}/requests", p.org_id), "Back to Approvals"),
        ],
    }
    .render()
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((StatusCode::CONFLICT, Html(page)).into_response())
}
pub async fn htmx() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("../static/vendor/htmx-4.0.1.min.js"),
    )
}
pub async fn complete_js() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("../static/complete.js"),
    )
}
pub async fn drafts_js() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("../static/drafts.js"),
    )
}
pub async fn frame_js() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("../static/frame.js"),
    )
}
pub async fn times_js() -> impl IntoResponse {
    (
        [("content-type", "text/javascript; charset=utf-8")],
        include_str!("../static/times.js"),
    )
}
pub async fn favicon() -> impl IntoResponse {
    (
        [("content-type", "image/svg+xml")],
        include_str!("../static/favicon.svg"),
    )
}
pub async fn ui_css() -> impl IntoResponse {
    (
        [("content-type", "text/css; charset=utf-8")],
        include_str!("../static/vendor/ui-sdk-core-0.1.0-beta.6-web.css"),
    )
}
pub async fn font(Path(name): Path<String>) -> Response {
    let bytes: &'static [u8] = match name.as_str() {
        "geist-latin.woff2" => include_bytes!("../static/vendor/fonts/geist-latin.woff2"),
        "geist-latin-ext.woff2" => include_bytes!("../static/vendor/fonts/geist-latin-ext.woff2"),
        "plex-mono-latin.woff2" => include_bytes!("../static/vendor/fonts/plex-mono-latin.woff2"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([("content-type", "font/woff2")], bytes).into_response()
}
pub async fn app_css() -> impl IntoResponse {
    (
        [("content-type", "text/css; charset=utf-8")],
        include_str!("../static/app.css"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use brigalow_core::{
        approvals::Rule as ApprovalRule,
        keys::{Algorithm, DigestAlgorithm, Key, KeyRecord, KeyState},
        policy::{Format, Policy, Submission, Timestamp},
        Purpose, TrustTier,
    };

    fn pending(name: &str, key_off: bool) -> Pending {
        Pending {
            href: format!("/orgs/1/scripts/{name}"),
            name: name.into(),
            who: "Sam Riley".into(),
            closes: Some(When(1_700_000_000)),
            who_can: None,
            files: None,
            key_off,
            before: None,
            ticket: None,
            again: None,
            open_by: None,
        }
    }

    #[test]
    fn group_orders_signable_items_before_key_off_and_tracks_folder_state() {
        let org = Uuid::from_u128(1);
        let dead_folder = Source {
            folder: Uuid::from_u128(10),
            name: "Old folder".into(),
            path: "a.ps1".into(),
            created_at: 100,
        };
        let mixed_folder = Source {
            folder: Uuid::from_u128(11),
            name: "Mixed folder".into(),
            path: "b.ps1".into(),
            created_at: 200,
        };
        let single_dead_folder = Source {
            folder: Uuid::from_u128(12),
            name: "Alone folder".into(),
            path: "c.ps1".into(),
            created_at: 300,
        };
        let rows = vec![
            (pending("Dead-First.ps1", true), None),
            (pending("dead-1.ps1", true), Some(&dead_folder)),
            (pending("dead-2.ps1", true), Some(&dead_folder)),
            (pending("mixed-dead.ps1", true), Some(&mixed_folder)),
            (pending("mixed-live.ps1", false), Some(&mixed_folder)),
            (pending("Live-A.ps1", false), None),
            (pending("alone-dead.ps1", true), Some(&single_dead_folder)),
            (pending("Live-B.ps1", false), None),
        ];
        let grouped = group(rows, org);
        let summary: Vec<(&str, Option<usize>, bool)> = grouped
            .iter()
            .map(|r| (r.name.as_str(), r.files, r.key_off))
            .collect();
        assert_eq!(
            summary,
            [
                // Signable items keep their relative order first (including mixed folders with any live file).
                ("Mixed folder", Some(2), false),
                ("Live-A.ps1", None, false),
                ("Live-B.ps1", None, false),
                // Key-off items keep their relative order afterwards (including all-off folders).
                ("Dead-First.ps1", None, true),
                ("Old folder", Some(2), true),
                ("alone-dead.ps1", None, true),
            ]
        );
    }

    #[test]
    fn request_key_off_detects_missing_or_inactive_keys() {
        let key_id = Uuid::from_u128(100);
        let other_id = Uuid::from_u128(200);
        let project = Uuid::from_u128(2);
        let active: HashSet<Uuid> = [key_id].into_iter().collect();
        let make_key = |id| KeyRecord {
            key: Key {
                id,
                algorithm: Algorithm::Rsa3072,
                purpose: Purpose::Intake,
            },
            project,
            backend: "hsm".into(),
            state: KeyState::Active,
            offline: false,
            trust: TrustTier::Private,
            anchor: None,
            public_key: vec![],
            chain: vec![],
            profile_ekus: vec![],
            revision: 0,
        };
        let make_policy = |key| Policy {
            id: Uuid::from_u128(3),
            name: "scripts-review".into(),
            project,
            key,
            purpose: Purpose::Intake,
            claims: BTreeMap::new(),
            algorithms: vec![Algorithm::Rsa3072],
            timestamp: Timestamp::Optional,
            approval: None,
            gates: vec![],
            attestation: false,
            attestation_key: None,
            people_and_tokens: false,
            digest: Default::default(),
        };
        let mut req = SignRequest {
            submission: Submission {
                request_id: Uuid::from_u128(4),
                policy: Uuid::from_u128(3),
                digest_alg: DigestAlgorithm::Sha256,
                digest: vec![0; 32],
                artifact_name: "Check.ps1".into(),
                format: Format::Raw,
                metadata: BTreeMap::new(),
            },
            project,
            requester: "sam".into(),
            verified_claims: BTreeMap::new(),
            state: RequestState::AwaitingApproval,
            policy: Some(make_policy(key_id)),
            key: Some(make_key(key_id)),
            output: None,
            timestamp: None,
            failure: None,
            approval: None,
            principal: None,
            window: None,
            gate_results: vec![],
            attestation: None,
        };
        assert!(!request_key_off(&req, &active));

        let sent = |id, name: &str, who: &str, at| {
            let rule = ApprovalRule {
                approvers: vec!["role:approver".into()],
                required: 1,
                ttl_seconds: 600,
            };
            let mut r = req.clone();
            r.submission.request_id = Uuid::from_u128(id);
            r.submission.artifact_name = name.into();
            r.requester = who.into();
            // Going by the deadline would be wrong: the first one went back to the reviewers after the second was sent.
            r.approval = Approval::new(rule, who.into(), i64::from(1000 - at)).ok();
            r
        };
        let waiting = [
            sent(1, "Fix.ps1", "sam", 100),
            sent(2, "fix.PS1", "sam", 200),
            sent(3, "Fix.ps1", "jo", 50),
            sent(4, "Fix.ps1", "sam", 10),
        ];
        let folder = Source {
            folder: Uuid::from_u128(9),
            name: "Tools".into(),
            path: "Old/Fix.ps1".into(),
            created_at: 1,
        };
        let in_folders = HashMap::from([(Uuid::from_u128(4), folder)]);
        assert_eq!(
            outdated(
                &waiting,
                &in_folders,
                &[(1, 100), (2, 200), (3, 50), (4, 10)]
                    .map(|(id, at)| (Uuid::from_u128(id), at))
                    .into()
            ),
            HashSet::from([Uuid::from_u128(1)])
        );

        req.key = Some(make_key(other_id));
        assert!(request_key_off(&req, &active));

        // Falls back to policy.key when key snapshot is absent.
        req.key = None;
        assert!(!request_key_off(&req, &active));

        req.policy = Some(make_policy(other_id));
        assert!(request_key_off(&req, &active));

        // Missing both fails closed.
        req.policy = None;
        assert!(request_key_off(&req, &active));

        // Disabled attestation key blocks waiting CI build uploads, not human uploads under the same policy.
        let att_id = Uuid::from_u128(300);
        let mut att_policy = make_policy(key_id);
        att_policy.attestation = true;
        att_policy.attestation_key = Some(att_id);
        att_policy.people_and_tokens = true;
        let mut att_req = req.clone();
        att_req.policy = Some(att_policy);
        att_req.key = Some(make_key(key_id));
        att_req.principal = Some(Principal {
            org_id: Uuid::from_u128(1),
            credential_owner: None,
            actor: serde_json::to_string(&("https://idp.test", "sam")).unwrap(),
            roles: vec![brigalow_core::rbac::Role::Submitter],
            scope: None,
            human: true,
            claims: BTreeMap::new(),
            in_projects: Default::default(),
            groups: Default::default(),
        });
        // Human upload isn't blocked when attestation key is off.
        assert!(!request_key_off(&att_req, &active));
        // Verified build upload IS blocked when attestation key is off, and unblocked when it's active.
        att_req.principal = Some(Principal {
            org_id: Uuid::from_u128(1),
            credential_owner: None,
            actor: serde_json::to_string(&(
                "https://token.actions.githubusercontent.com",
                "repo:acme/scripts:ref:refs/heads/main",
            ))
            .unwrap(),
            roles: vec![brigalow_core::rbac::Role::Submitter],
            scope: None,
            human: false,
            claims: BTreeMap::from([("repository".into(), "acme/scripts".into())]),
            in_projects: Default::default(),
            groups: Default::default(),
        });
        assert!(request_key_off(&att_req, &active));
        let mut both_active = active.clone();
        both_active.insert(att_id);
        assert!(!request_key_off(&att_req, &both_active));
    }
}
