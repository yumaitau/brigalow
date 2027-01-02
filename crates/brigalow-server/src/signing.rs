use crate::{
    notifications::Event,
    web::{authenticate, Result, WebError},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use brigalow_core::{
    keys::{Algorithm, KeyRecord, KeyState},
    policy::{Format, Policy, RequestState, SignRequest, Submission, Timestamp},
    rbac::{Action, Principal, Scope},
    Purpose,
};
use brigalow_store::{signing::Stamped, within, Why, PATIENCE};
use serde::Deserialize;
use std::collections::BTreeMap;
use uuid::Uuid;
pub const CREATE_POLICY: &str = "/v1/orgs/{org}/projects/{id}/policies";
pub const LOOKUP_POLICY: &str = "/v1/orgs/{org}/projects/{id}/policies/{name}";
pub const SUBMIT: &str = "/v1/orgs/{org}/projects/{id}/sign-requests";
#[derive(Clone, Copy)]
pub enum Route {
    CreatePolicy,
    LookupPolicy,
    Submit,
}
pub const ROUTES: [(Route, &str, &str); 3] = [
    (Route::CreatePolicy, "POST", CREATE_POLICY),
    (Route::LookupPolicy, "GET", LOOKUP_POLICY),
    (Route::Submit, "POST", SUBMIT),
];
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyInput {
    pub name: String,
    pub key: Uuid,
    pub purpose: Purpose,
    pub claims: BTreeMap<String, String>,
    pub algorithms: Vec<Algorithm>,
    pub timestamp: Timestamp,
    #[serde(default)]
    pub approval: Option<brigalow_core::approvals::Rule>,
    #[serde(default)]
    pub gates: Vec<String>,
    #[serde(default)]
    pub attestation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attestation_key: Option<Uuid>,
    /// With a key for build records on a policy for uploads: whether people and API tokens can use it too.
    #[serde(default)]
    pub people_and_tokens: bool,
    /// The hash in the signatures of uploaded files. SHA-256 if it's left out.
    #[serde(default)]
    pub digest: brigalow_core::keys::DigestAlgorithm,
}
pub async fn create_policy(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<PolicyInput>,
) -> Result<(StatusCode, Json<Policy>)> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    let tenant = state.store.acting_for(&p);
    if tenant.project_name(project).await?.is_none() || !crate::intake::reaches(&p, project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows_in(Action::ManageProject, project) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if input.timestamp == Timestamp::Required && state.tsa.is_none() {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    let mut policy = Policy {
        id: Uuid::new_v4(),
        name: input.name,
        project,
        key: input.key,
        purpose: input.purpose,
        claims: input.claims,
        algorithms: input.algorithms,
        timestamp: input.timestamp,
        approval: input.approval,
        gates: input.gates,
        attestation: input.attestation,
        attestation_key: input.attestation_key,
        people_and_tokens: input.people_and_tokens,
        digest: input.digest,
    };
    if !state.gates.configured(org, &policy.gates) {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    if let Some(rule) = &mut policy.approval {
        // Nobody could ever be in a group of a service that the organisation doesn't have.
        let services = crate::people::Services::of(&state, org);
        if !services.write_groups(&mut rule.approvers) {
            return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
        }
        // Everybody with the role could approve then, and the group would mean nothing. Whoever wrote both meant one of them. This is
        // only asked of new policies, so that one that's there already goes on.
        if rule.any_reviewer() && rule.has_groups() {
            return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
        }
    }
    let backend = state
        .keys
        .as_ref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    if !policy.digest.is_usual() {
        // Microsoft's service only gets asked for SHA-256. Anything else the store refuses by itself.
        let key = tenant.key(policy.key).await?;
        if key.is_some_and(|k| backend.backend.managed(&k.key)) {
            return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
        }
    }
    let lab = state.mode == crate::config::Mode::Lab || backend.backend.is_lab();
    let waits = crate::second::save(&state, &tenant, &p.actor, &policy, lab).await?;
    // Accepted, and not created: a second administrator has to confirm it on the Policies page.
    let status = match waits {
        true => StatusCode::ACCEPTED,
        false => StatusCode::CREATED,
    };
    Ok((status, Json(policy)))
}
pub async fn lookup_policy(
    State(state): State<AppState>,
    Path((org, project, name)): Path<(Uuid, Uuid, String)>,
    headers: HeaderMap,
) -> Result<Json<Policy>> {
    let unknown = state.store.whole(org, Why::WhoIsAsking);
    let policy = unknown.policy_named(project, &name).await?;
    let scope = policy.as_ref().map(|p| Scope {
        project,
        policy: p.id,
    });
    let p = authenticate(&state, &headers, org, scope.as_ref(), false).await?;
    let policy = policy.ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !p.permits_scope(project, Some(policy.id)) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.has_a_role() {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    // Names can be guessed, and a policy says which repositories it trusts.
    if !p.allows_in(Action::Read, project) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    Ok(Json(policy))
}
pub async fn submit(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Submission>,
) -> Result<(StatusCode, Json<SignRequest>)> {
    // Only a policy for uploads can use another hash, and nobody sends a hash for those.
    if !input.valid() || !input.digest_alg.is_usual() {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let unknown = state.store.whole(org, Why::WhoIsAsking);
    let scope = Scope {
        project,
        policy: input.policy,
    };
    // Unknown IDs still authenticate against configured authority before returning a uniform 404.
    let existing = unknown.policy(input.policy).await?;
    let known = existing.as_ref().map(|_| &scope);
    let p = authenticate(&state, &headers, org, known, true).await?;
    if !crate::intake::reaches(&p, project) && p.only_in_projects() {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows_in(Action::Submit, project) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    // Intake keys sign only digests Brigalow derived from bytes it scanned itself.
    // Check project and caller scope first so cross-project/out-of-scope intake policy IDs stay a uniform 404.
    if let Some(policy) = existing.filter(|policy| policy.project == project) {
        if !p.permits_scope(project, Some(policy.id)) {
            return Err(WebError(StatusCode::NOT_FOUND));
        }
        if policy.purpose == Purpose::Intake {
            return Err(WebError(StatusCode::FORBIDDEN));
        }
    }
    let backend = state
        .keys
        .as_ref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    let lab = state.mode == crate::config::Mode::Lab || backend.backend.is_lab();
    let request = prepare(&state, &p, project, input, lab).await?;
    if request.state == RequestState::Rejected {
        return Err(WebError(
            if matches!(
                request.failure.as_deref(),
                Some("unknown_policy_or_project" | "scope")
            ) {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::FORBIDDEN
            },
        ));
    }
    if request.state == RequestState::AwaitingApproval {
        return Ok((StatusCode::ACCEPTED, Json(request)));
    }
    complete(&state, request).await
}
const MAX_WORKERS: u32 = 8;

/// Bound concurrent external work independently of HTTP connection lifetimes.
#[derive(Clone)]
pub struct Workers(std::sync::Arc<tokio::sync::Semaphore>);
impl Default for Workers {
    fn default() -> Self {
        Self(std::sync::Arc::new(tokio::sync::Semaphore::new(
            MAX_WORKERS as usize,
        )))
    }
}
impl Workers {
    pub async fn drain(&self) {
        // Listener and queue scanner have stopped. Give active workers time to commit.
        if tokio::time::timeout(
            std::time::Duration::from_secs(20),
            self.0.acquire_many(MAX_WORKERS),
        )
        .await
        .is_err()
        {
            tracing::warn!("shutdown with signing work still dispatched");
        }
    }
}
fn dispatch(
    state: &AppState,
    org: Uuid,
    id: Uuid,
) -> Option<tokio::task::JoinHandle<Result<Option<SignRequest>>>> {
    let permit = state.workers.0.clone().try_acquire_owned().ok()?;
    let state = state.clone();
    Some(tokio::spawn(async move {
        let _permit = permit;
        let result = run_job(&state, org, id).await;
        if result.is_err() {
            tracing::warn!(%org, %id, "signing work interrupted; consult durable dispatch state");
        }
        result
    }))
}
pub fn wake_due_job(state: &AppState, org: Uuid, id: Uuid) {
    drop(dispatch(state, org, id));
}
pub async fn recover_jobs(
    state: &AppState,
    org: Uuid,
) -> std::result::Result<(), brigalow_store::Error> {
    let tenant = state.store.whole(org, Why::Signing);
    for id in tenant.due_signing_jobs().await? {
        if dispatch(state, org, id).is_none() {
            break;
        }
    }
    Ok(())
}
pub async fn complete(
    state: &AppState,
    request: SignRequest,
) -> Result<(StatusCode, Json<SignRequest>)> {
    let org = request
        .principal
        .as_ref()
        .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?
        .org_id;
    if let Some(task) = dispatch(state, org, request.submission.request_id) {
        // A dropped JoinHandle detaches the worker. Preserve synchronous results on fast paths.
        if let Ok(joined) = tokio::time::timeout(std::time::Duration::from_secs(2), task).await {
            let done = joined.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
            return told(done, request);
        }
    }
    Ok((StatusCode::ACCEPTED, Json(request)))
}
/// What to tell whoever sent or approved a request, once the worker has stopped. If it stopped because something went
/// wrong here, the request is saved all the same. `recover_jobs` carries on with it, or fails it after ten minutes if it
/// may have been signed. Anyone who asks about it finds out. An error would make them send it again.
fn told(
    done: Result<Option<SignRequest>>,
    request: SignRequest,
) -> Result<(StatusCode, Json<SignRequest>)> {
    match done {
        Ok(Some(done)) => match done.state {
            RequestState::Failed => Err(WebError(StatusCode::BAD_GATEWAY)),
            RequestState::Rejected => Err(WebError(StatusCode::FORBIDDEN)),
            _ => Ok((StatusCode::CREATED, Json(done))),
        },
        Ok(None) | Err(_) => Ok((StatusCode::ACCEPTED, Json(request))),
    }
}
async fn run_job(state: &AppState, org: Uuid, id: Uuid) -> Result<Option<SignRequest>> {
    use brigalow_crypto::Error as Crypto;
    use brigalow_store::Error;
    let tenant = state.store.whole(org, Why::Signing);
    let (mut request, mark) = loop {
        let mark = Uuid::new_v4();
        let Some(request) = take(&tenant, id, mark).await? else {
            return Ok(None);
        };
        if request.state == RequestState::Signing {
            break (request, mark);
        }
        if matches!(request.state, RequestState::Failed | RequestState::Rejected) {
            state.notifications.finished(&state.store, &request);
            return Ok(Some(request));
        }
        let name = request
            .policy
            .as_ref()
            .and_then(|p| p.gates.get(request.gate_results.len()))
            .ok_or(WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
        let outcome = state.gates.check_gate(&request, org, name).await;
        let service = state
            .keys
            .as_ref()
            .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
        let lab = state.mode == crate::config::Mode::Lab || service.backend.is_lab();
        let save = || tenant.finish_gates(id, outcome.clone(), lab);
        let next = match persist(save, &SAVE_AGAIN).await {
            // An earlier try was saved and only its answer was lost. Either the request is back in the queue, or that was
            // the end of it, and nobody has been told yet.
            (Err(Error::NotFound | Error::Conflict), true) => {
                let (now, _) = persist(|| tenant.sign_request(id), &SAVE_AGAIN[..5]).await;
                let ended = now?.filter(|r| {
                    r.state == RequestState::Rejected && r.gate_results.last() == Some(&outcome)
                });
                if let Some(request) = &ended {
                    state.notifications.finished(&state.store, request);
                }
                return Ok(ended);
            }
            (next, _) => next?,
        };
        if next.state == RequestState::Rejected {
            state.notifications.finished(&state.store, &next);
            return Ok(Some(next));
        }
    };
    if request.failure.is_some() {
        // It waited, for up to a day. Were it signed straight away, this would have been settled when it was approved.
        match persist(|| tenant.ask_again(id, mark), &SAVE_AGAIN[..5]).await {
            (Ok(None), false) => {}
            (Ok(Some(_)), _) => return Ok(None),
            // It may have gone back to the reviewers, with only the answer lost. If not, it's tried again.
            (Ok(None), true) => {
                put_back(&tenant, id, mark).await;
                return Ok(None);
            }
            (Err(e), _) => {
                put_back(&tenant, id, mark).await;
                return Err(e.into());
            }
        }
    }
    let mut stamped = Stamped::default();
    let (still, _) = persist(|| unchanged(&tenant, id, &request), &SAVE_AGAIN[..5]).await;
    let result = match still {
        Ok(Still::Good) => match may_use_key(state, &tenant, &request).await {
            Err(why) => Err(why),
            Ok(()) => match still_away(state, &request, &mut stamped).await {
                false => produce(state, &tenant, &request, &mut stamped).await,
                true => Err(Unsigned::Timestamp(Crypto::Backend)),
            },
        },
        Ok(Still::Changed) => Err(Unsigned::Changed),
        Ok(Still::ApproverBlocked) => Err(Unsigned::ApproverBlocked),
        // Nothing has been signed, so it goes back in the queue instead of failing after ten minutes.
        Err(e) => {
            put_back(&tenant, id, mark).await;
            return Err(e.into());
        }
    };
    match result {
        Ok((output, timestamp, attestation, chain)) => {
            // Record the certificate that made this signature, not the one seen at registration.
            if let (Some(chain), Some(key)) = (chain, request.key.as_mut()) {
                if let Ok(public) = brigalow_crypto::artifact_signing::leaf_public_key(&chain) {
                    key.public_key = public;
                }
                key.chain = chain;
            }
            request.attestation = attestation;
            request.output = Some(output);
            request.timestamp = timestamp;
            request.state = RequestState::Signed;
            // It may have had to wait for a service.
            request.failure = None;
        }
        Err(e) => {
            // Something that's only away for a while shouldn't cost anybody another upload and another approval.
            let away = match e {
                Unsigned::Timestamp(Crypto::Backend | Crypto::Unavailable) => Some(NO_TIMESTAMP),
                Unsigned::Key(Crypto::Backend) => Some("signing_unavailable"),
                Unsigned::RecordKey(Crypto::Backend) => Some(NO_RECORD_KEY),
                Unsigned::NoList => Some("revocation_unknown"),
                _ => None,
            };
            if let Some(reason) = away {
                let wait = || tenant.wait_for_service(id, mark, reason, &stamped);
                match persist(wait, &SAVE_AGAIN).await {
                    (Ok(true), _) => {
                        tracing::warn!(%org, %id, reason, "a service didn't answer, so this file waits and is tried again");
                        return Ok(None);
                    }
                    // An earlier try was saved, and only its answer was lost.
                    (Ok(false), true) if waits(&tenant, id, reason).await => return Ok(None),
                    (Ok(false), _) => {}
                    (Err(e), _) => return Err(e.into()),
                }
            }
            // The person only sees that signing failed. An operator needs to know which part of it.
            tracing::warn!(%org, %id, error = %e, "signing failed");
            request.state = RequestState::Failed;
            let key = request.key.as_ref();
            let ended = || key.is_some_and(|k| crate::manage::has_ended(k, crate::auth::now()));
            let policy = request.policy.as_ref();
            let upload = policy.is_some_and(|p| p.purpose == Purpose::Intake);
            let code = match e {
                Unsigned::Changed => "record_changed",
                Unsigned::ApproverBlocked => "approver_blocked",
                Unsigned::Revoked => "certificate_revoked",
                Unsigned::NoList => "revocation_unknown",
                Unsigned::RecordKeyOff => "key_off",
                Unsigned::RecordKey(Crypto::Backend) if upload => NO_RECORD_KEY,
                Unsigned::Timestamp(Crypto::Backend | Crypto::Unavailable) => {
                    "timestamp_unavailable"
                }
                Unsigned::Timestamp(Crypto::Certificate | Crypto::Algorithm) => {
                    "timestamp_untrusted"
                }
                Unsigned::Key(Crypto::Certificate) if ended() => "certificate_expired",
                _ => "signing_or_timestamp_failed",
            };
            request.failure = Some(code.into());
        }
    }
    let saved = || async {
        let now = tenant.sign_request(id).await?;
        let same = |r: SignRequest| {
            (r.state, r.failure, r.output)
                == (
                    request.state,
                    request.failure.clone(),
                    request.output.clone(),
                )
        };
        Ok(now.is_some_and(same))
    };
    let trying_again = || {
        tracing::warn!(%org, %id, state = request.state.as_str(), "the database didn't answer, so how this request ended isn't saved yet; trying again");
    };
    keep(
        || tenant.finish_sign(&request, &stamped),
        saved,
        trying_again,
        &SAVE_AGAIN,
        SAVE_LIMIT,
    )
    .await?;
    state.notifications.finished(&state.store, &request);
    Ok(Some(request))
}
/// Looks for the signing certificate on its authority's lists, if an operator asked for that. It comes before the key is used.
async fn may_use_key(
    state: &AppState,
    tenant: &brigalow_store::Whole,
    request: &SignRequest,
) -> std::result::Result<(), Unsigned> {
    use brigalow_crypto::revocation::Standing;
    let Some(key) = &request.key else {
        return Ok(());
    };
    match crate::revocation::about(state, tenant, key).await {
        None | Some(Standing::Good) => Ok(()),
        Some(Standing::Revoked) => Err(Unsigned::Revoked),
        Some(Standing::Unknown) => Err(Unsigned::NoList),
    }
}
/// What a file is waiting for, when the timestamp service doesn't answer.
const NO_TIMESTAMP: &str = "timestamp_unavailable";
/// The same when the key for build records is off where it's kept, or can't be reached.
const NO_RECORD_KEY: &str = "build_record_key_unavailable";
/// Whether a file that waited for a timestamp would have to again. This asks with a made-up signature first, so the signing
/// key isn't used each time only to find out.
async fn still_away(state: &AppState, request: &SignRequest, stamped: &mut Stamped) -> bool {
    if request.failure.as_deref() != Some(NO_TIMESTAMP) {
        return false;
    }
    // Someone turned timestamps off while it waited. Its policy needs one, or it wouldn't be waiting.
    let Some(tsa) = state.tsa.as_ref() else {
        return true;
    };
    let (away, told) = tsa.all_away(request.submission.request_id).await;
    stamped.add(told);
    away
}
/// Whether the database has it waiting for this.
async fn waits(tenant: &brigalow_store::Whole, id: Uuid, reason: &str) -> bool {
    let now = persist(|| tenant.sign_request(id), &SAVE_AGAIN[..5])
        .await
        .0;
    matches!(now, Ok(Some(r)) if r.state == RequestState::Signing && r.failure.as_deref() == Some(reason))
}
/// Takes a request from the queue. If the answer is lost, the database may have saved that this server has it. Nothing has
/// been signed, so it goes back in the queue. Otherwise it would sit there for ten minutes and then fail.
async fn take(
    tenant: &brigalow_store::Whole,
    id: Uuid,
    mark: Uuid,
) -> std::result::Result<Option<SignRequest>, brigalow_store::Error> {
    let taken = within(PATIENCE, tenant.claim_signing_job(id, mark)).await;
    if matches!(taken, Err(brigalow_store::Error::Unreachable)) {
        put_back(tenant, id, mark).await;
    }
    taken
}
/// Puts a request that nothing has been signed for back in the queue, once the database answers.
async fn put_back(tenant: &brigalow_store::Whole, id: Uuid, mark: Uuid) {
    use brigalow_store::Error;
    for wait in &SAVE_AGAIN {
        tokio::time::sleep(*wait).await;
        match within(SAVE_LIMIT, tenant.hand_back(id, mark)).await {
            Err(Error::Unreachable) => {}
            Ok(true) => {
                tracing::info!(%id, "the database didn't answer before this request was signed, so it's back in the queue");
                break;
            }
            _ => break,
        }
    }
}
/// Two minutes of waiting, and up to ten seconds more for each try. Another server gives up on a request ten minutes after it was started.
pub(crate) const SAVE_AGAIN: [std::time::Duration; 8] = {
    const fn secs(n: u64) -> std::time::Duration {
        std::time::Duration::from_secs(n)
    }
    [
        secs(1),
        secs(2),
        secs(4),
        secs(8),
        secs(15),
        secs(30),
        secs(30),
        secs(30),
    ]
};
/// How long one try can take. A database that vanishes doesn't always refuse: the connection can just go quiet.
const SAVE_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);
/// Does this again while the database doesn't answer. Also says whether an answer was lost, because then an earlier try
/// may have been saved.
pub(crate) async fn persist<T, F>(
    work: impl Fn() -> F,
    waits: &[std::time::Duration],
) -> (std::result::Result<T, brigalow_store::Error>, bool)
where
    F: std::future::Future<Output = std::result::Result<T, brigalow_store::Error>>,
{
    let mut unsure = false;
    for wait in waits {
        match within(SAVE_LIMIT, work()).await {
            Err(brigalow_store::Error::Unreachable) => unsure = true,
            done => return (done, unsure),
        }
        tokio::time::sleep(*wait).await;
    }
    (within(SAVE_LIMIT, work()).await, unsure)
}
/// Saves a new request, and tells other systems if it needs approval or was refused. That carries on if whoever asked
/// hangs up, because the request can be saved by then.
pub(crate) async fn prepare(
    state: &AppState,
    by: &Principal,
    project: Uuid,
    input: Submission,
    lab: bool,
) -> std::result::Result<SignRequest, brigalow_store::Error> {
    let (state, by) = (state.clone(), by.clone());
    let address = brigalow_store::address();
    let work = tokio::spawn(brigalow_store::coming_from(address, async move {
        let (tenant, id) = (state.store.acting_for(&by), input.request_id);
        let saving = tenant.prepare_sign(&by, project, input, lab);
        let prepared = within(PATIENCE, saving).await;
        match &prepared {
            Ok(request) => {
                if let Some(event) = news(request) {
                    tell(&state, request, event);
                }
            }
            Err(brigalow_store::Error::Unreachable) => tell_later(state, by, id),
            Err(_) => {}
        }
        prepared
    }));
    work.await.unwrap_or(Err(brigalow_store::Error::Database))
}
/// What other systems hear about a request that was just saved. The signing queue tells them how any others end.
fn news(request: &SignRequest) -> Option<Event> {
    match request.state {
        RequestState::AwaitingApproval => Some(Event::ApprovalRequested),
        RequestState::Rejected if request.policy.is_some() => Some(Event::RequestRejected),
        _ => None,
    }
}
fn tell(state: &AppState, request: &SignRequest, event: Event) {
    match event {
        Event::ApprovalRequested => state.notifications.requested(&state.store, request),
        _ => state.notifications.finished(&state.store, request),
    }
}
/// If the answer to saving a request was lost, this looks for it when things have settled, and tells other systems then,
/// unless they've heard or are about to. They don't hear if this server stops first, or the database stays away for
/// several minutes.
fn tell_later(state: AppState, by: Principal, id: Uuid) {
    // By then the database has usually either saved it or given up on it.
    const SETTLED: std::time::Duration = std::time::Duration::from_secs(30);
    tokio::spawn(async move {
        tokio::time::sleep(SETTLED).await;
        let tenant = state.store.whole(by.org_id, Why::Signing);
        let (found, _) = persist(|| tenant.sign_request(id), &SAVE_AGAIN).await;
        // Someone else's request can have that ID, if this one was refused because of it.
        let Some(request) = found.ok().flatten().filter(|r| r.requester == by.actor) else {
            return;
        };
        let Some(event) = news(&request) else { return };
        // The same request can have been sent again, or decided, since.
        let told = persist(|| tenant.told_others(id, event.as_str()), &SAVE_AGAIN).await;
        if matches!(told.0, Ok(false)) {
            tell(&state, &request, event);
        }
    });
}
/// Saves how a request ended. The HSM has signed by then and won't be asked again, so if the database doesn't answer,
/// this keeps trying. `saved` says whether it's there already: the database can save it and then lose the connection.
async fn keep<S, C>(
    save: impl Fn() -> S,
    saved: impl Fn() -> C,
    trying_again: impl Fn(),
    waits: &[std::time::Duration],
    limit: std::time::Duration,
) -> std::result::Result<(), brigalow_store::Error>
where
    S: std::future::Future<Output = std::result::Result<(), brigalow_store::Error>>,
    C: std::future::Future<Output = std::result::Result<bool, brigalow_store::Error>>,
{
    use brigalow_store::Error;
    let mut unsure = false;
    let mut waits = waits.iter();
    loop {
        let mut result = tokio::time::timeout(limit, save())
            .await
            .unwrap_or(Err(Error::Unreachable));
        if unsure && matches!(result, Err(Error::Conflict)) {
            let there = tokio::time::timeout(limit, saved()).await;
            result = match there.unwrap_or(Err(Error::Unreachable)) {
                Ok(true) => Ok(()),
                Ok(false) => Err(Error::Conflict),
                Err(e) => Err(e),
            };
        }
        match (result, waits.next()) {
            (Err(Error::Unreachable), Some(wait)) => {
                trying_again();
                unsure = true;
                tokio::time::sleep(*wait).await;
            }
            (result, _) => return result,
        }
    }
}
type Produced = (
    Vec<u8>,
    Option<Vec<u8>>,
    Option<serde_json::Value>,
    Option<Vec<Vec<u8>>>,
);
/// Which part of signing failed.
#[derive(Debug, thiserror::Error)]
enum Unsigned {
    #[error("{0}")]
    Key(#[from] brigalow_crypto::Error),
    #[error("timestamp: {0}")]
    Timestamp(brigalow_crypto::Error),
    #[error("key for build records: {0}")]
    RecordKey(brigalow_crypto::Error),
    #[error("the key for build records has been turned off")]
    RecordKeyOff,
    #[error("the request doesn't match what was uploaded and approved")]
    Changed,
    #[error("someone who approved it has been blocked, or has lost the role, since")]
    ApproverBlocked,
    #[error("the authority has revoked the signing certificate")]
    Revoked,
    #[error("no current list says whether the signing certificate was revoked")]
    NoList,
}
/// Whether a request is still what was asked for and approved.
enum Still {
    Good,
    Changed,
    /// Enough people approved it, but not without somebody who's been blocked since, or isn't an approver any more.
    ApproverBlocked,
}
/// Whether a request that's about to be signed is still the one that was checked and approved. Whoever can write to the
/// database can rewrite its record, but not the policy it was made under, a decision, or an uploaded file. This can't
/// stop someone who adds rows of their own, but it does stop a change to one that's there.
async fn unchanged(
    tenant: &brigalow_store::Whole,
    id: Uuid,
    request: &SignRequest,
) -> std::result::Result<Still, brigalow_store::Error> {
    if request.submission.request_id != id {
        return Ok(Still::Changed);
    }
    let Some((policy, decisions)) = tenant.fixed_facts(id).await? else {
        return Ok(Still::Changed);
    };
    let same =
        serde_json::to_value(&request.policy).ok() == serde_json::to_value(Some(&policy)).ok();
    if !same
        || request.key.as_ref().map(|k| k.key.id) != Some(policy.key)
        || !policy.accepts(request.submission.digest_alg)
    {
        return Ok(Still::Changed);
    }
    // Whoever sent it took it back, or a reviewer said no. Either is final.
    if decisions.iter().any(|(_, yes, _)| !yes) {
        return Ok(Still::Changed);
    }
    if let Some(rule) = &policy.approval {
        let Some(asked) = &request.approval else {
            return Ok(Still::Changed);
        };
        let counting: Vec<_> = decisions
            .iter()
            .filter(|(actor, ..)| {
                (rule.has_groups() || rule.names(actor)) && asked.independent_of(actor)
            })
            .collect();
        let required = usize::from(rule.required);
        if counting.len() < required {
            return Ok(Still::Changed);
        }
        if counting.iter().filter(|(.., gone)| !gone).count() < required {
            return Ok(Still::ApproverBlocked);
        }
    }
    // An upload's fingerprint was worked out from the file, which can't be changed.
    if policy.purpose == Purpose::Intake {
        let Some((listed, Some(content))) = tenant.intake(id).await? else {
            return Ok(Still::Changed);
        };
        // The build record says what the request says about its sender, so that has to be what came with the upload.
        if policy.attestation && !sent_by(request, &listed.intake.principal) {
            return Ok(Still::Changed);
        }
        let name = listed.intake.name;
        let hash = brigalow_crypto::artifact::hash_for(&name, policy.digest);
        if request.submission.digest_alg != hash {
            return Ok(Still::Changed);
        }
        let digest = tokio::task::spawn_blocking(move || {
            brigalow_crypto::artifact::digest(&name, &content, hash)
        })
        .await;
        let same =
            matches!(digest, Ok(Ok(d)) if d.as_slice() == request.submission.digest.as_slice());
        if !same {
            return Ok(Still::Changed);
        }
    }
    Ok(Still::Good)
}
/// Whether a request still says about its sender what the upload's own entry does. Only its roles and its policy can differ.
fn sent_by(request: &SignRequest, sender: &Principal) -> bool {
    request.principal.as_ref().is_some_and(|p| {
        (&p.actor, p.org_id, p.human, &p.claims)
            == (&sender.actor, sender.org_id, sender.human, &sender.claims)
            && (p.credential_owner.is_none() || p.credential_owner == sender.credential_owner)
    }) && request.requester == sender.actor
        && request.verified_claims == sender.claims
}

/// The key that signs this request's attestation, if it may be used right now.
async fn attestor(
    state: &AppState,
    request: &SignRequest,
) -> std::result::Result<KeyRecord, Unsigned> {
    use brigalow_crypto::Error;
    let service = state.keys.as_ref().ok_or(Error::Unavailable)?;
    let key = request.key.as_ref().ok_or(Error::Unavailable)?;
    let org = request.principal.as_ref().ok_or(Error::Unavailable)?.org_id;
    let id = request.record_key().ok_or(Error::Unavailable)?;
    let tenant = state.store.whole(org, Why::Signing);
    // Not for as long as the rest: this can come between signing something and saving it.
    let record = persist(|| tenant.key(id), &SAVE_AGAIN[..5])
        .await
        .0
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Unavailable)?;
    if matches!(record.state, KeyState::Disabled | KeyState::Retired) {
        return Err(Unsigned::RecordKeyOff);
    }
    if !record.can_attest(request.project)
        || record.backend != service.id
        || record.key.id == key.key.id
        || record.public_key == key.public_key
    {
        return Err(Error::Unavailable.into());
    }
    Ok(record)
}
/// Whether the key for build records is there and on where it's kept. Asking signs nothing.
async fn answers(
    service: &crate::keys::KeyService,
    attestor: &KeyRecord,
) -> std::result::Result<(), Unsigned> {
    use brigalow_crypto::Error;
    let (backend, key) = (service.backend.clone(), attestor.key.clone());
    let public = tokio::task::spawn_blocking(move || backend.public_key_if_on(&key)).await;
    let public = public.map_err(|_| Error::Backend).and_then(|p| p);
    match public.map_err(Unsigned::RecordKey)? == attestor.public_key {
        true => Ok(()),
        false => Err(Unsigned::RecordKey(Error::Unavailable)),
    }
}
async fn produce(
    state: &AppState,
    tenant: &brigalow_store::Whole,
    request: &SignRequest,
    stamped: &mut Stamped,
) -> std::result::Result<Produced, Unsigned> {
    use brigalow_crypto::{certificates, cms, Error};
    let service = state.keys.as_ref().ok_or(Error::Unavailable)?;
    let key = request.key.as_ref().ok_or(Error::Unavailable)?;
    let policy = request.policy.as_ref().ok_or(Error::Unavailable)?;
    if key.backend != service.id {
        return Err(Error::Unavailable.into());
    }
    let managed = service.backend.managed(&key.key);
    let now = u64::try_from(crate::auth::now()).map_err(|_| Error::Backend)?;
    let need_trusted = policy.purpose == Purpose::Release
        || (policy.purpose == Purpose::Intake
            && state.mode == crate::config::Mode::Production
            && !service.backend.is_lab());
    // Revalidate certificate expiry/path before producing each certificate-bearing signature.
    // Managed certificates arrive with the signature and are checked then.
    if managed {
        if key.profile_ekus.is_empty() {
            return Err(Error::Certificate.into());
        }
    } else if key.chain.is_empty() {
        if need_trusted {
            return Err(Error::Certificate.into());
        }
    } else {
        let roots: Vec<_> = service.anchors.iter().map(|a| a.der.clone()).collect();
        let trust = certificates::validate_chain(&key.public_key, &key.chain, &roots, now)?;
        if need_trusted && !certificates::release_allowed(trust) {
            return Err(Error::Certificate.into());
        }
    }
    let attests = request.record_key().is_some();
    if attests {
        // Before the file is signed, or each try would make another signature and timestamp, and throw them away.
        answers(service, &attestor(state, request).await?).await?;
    }
    let backend = service.backend.clone();
    let record = key;
    let key = key.clone();
    let input = request.submission.clone();
    let (mut output, signature, chain) = tokio::task::spawn_blocking(move || {
        if managed {
            return match input.format {
                Format::Raw => {
                    let s = backend.sign_certified(&key.key, &input.digest)?;
                    Ok((s.signature.clone(), s.signature, Some(s.chain)))
                }
                Format::Cms => {
                    let (s, chain) =
                        cms::detached_certified(backend.as_ref(), &key.key, &input.digest)?;
                    Ok((s.der, s.signature, Some(chain)))
                }
            };
        }
        if backend.public_key(&key.key)? != key.public_key {
            return Err(Error::Unavailable);
        }
        match input.format {
            Format::Raw => {
                let s = backend.sign_digest(&key.key, input.digest_alg, &input.digest)?;
                Ok((s.clone(), s, None))
            }
            Format::Cms => {
                let s = cms::detached(backend.as_ref(), &key.key, &input.digest, &key.chain)?;
                Ok((s.der, s.signature, None))
            }
        }
    })
    .await
    .map_err(|_| Error::Backend)??;
    if let Some(chain) = &chain {
        crate::keys::verify_managed(service, record, chain)?;
    }
    let mut token = None;
    if policy.timestamp != Timestamp::Disabled {
        let result = match &state.tsa {
            Some(tsa) => {
                let (result, told) = tsa.stamp(&signature, request.submission.request_id).await;
                stamped.add(told);
                result
            }
            None => Err(Error::Unavailable),
        };
        match result {
            Ok(t) => token = Some(t),
            Err(e) if policy.timestamp == Timestamp::Required => {
                return Err(Unsigned::Timestamp(e));
            }
            Err(_) => {}
        }
    }
    if request.submission.format == Format::Cms {
        if let Some(token) = &token {
            output = cms::attach_timestamp(&output, token)?;
        }
    }
    let attestation = if attests {
        // Looked at again: the timestamp may have taken a while, and someone may have turned this key off meanwhile.
        let attestor = attestor(state, request).await?;
        let backend = service.backend.clone();
        let request = request.clone();
        let envelope = if policy.purpose == Purpose::Intake {
            let (listed, content) = persist(
                || tenant.intake(request.submission.request_id),
                &SAVE_AGAIN[..5],
            )
            .await
            .0
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unavailable)?;
            let content = content.ok_or(Error::Unavailable)?;
            let name = listed.intake.name;
            let expected_unsigned = listed.intake.sha256;
            let embed_chain = chain.as_deref().unwrap_or(&record.chain).to_vec();
            let output_bytes = output.clone();
            let ts = token.clone();
            let hash = request.submission.digest_alg;
            tokio::task::spawn_blocking(move || {
                use sha2::{Digest, Sha256};
                if backend.public_key(&attestor.key)? != attestor.public_key {
                    return Err(Error::Unavailable);
                }
                let unsigned_sha256 = format!("{:x}", Sha256::digest(&content));
                if unsigned_sha256 != expected_unsigned {
                    return Err(Error::Unavailable);
                }
                let signed_bytes = brigalow_crypto::artifact::embed(
                    &name,
                    &content,
                    &embed_chain,
                    &output_bytes,
                    ts.as_deref(),
                    hash,
                )?;
                let signed_sha256 = format!("{:x}", Sha256::digest(&signed_bytes));
                brigalow_crypto::attestation::provenance_for_file(
                    backend.as_ref(),
                    &attestor.key,
                    &request,
                    &name,
                    &signed_sha256,
                    &unsigned_sha256,
                )
            })
            .await
        } else {
            tokio::task::spawn_blocking(move || {
                if backend.public_key(&attestor.key)? != attestor.public_key {
                    return Err(Error::Unavailable);
                }
                brigalow_crypto::attestation::provenance(backend.as_ref(), &attestor.key, &request)
            })
            .await
        };
        let envelope = envelope.map_err(|_| Error::Backend).and_then(|e| e);
        Some(envelope.map_err(Unsigned::RecordKey)?)
    } else {
        None
    };
    Ok((output, token, attestation, chain))
}
#[cfg(test)]
mod tests {
    use super::keep;
    use brigalow_store::Error;
    use std::{cell::RefCell, time::Duration};

    const HANG: Duration = Duration::from_millis(20);
    fn never() -> Result<bool, Error> {
        panic!("nobody should ask")
    }
    /// Runs `keep` against these answers, and says how it ended and how many times it tried to save.
    async fn run(
        answers: Vec<Result<(), Error>>,
        saved: fn() -> Result<bool, Error>,
    ) -> (Result<(), Error>, usize) {
        let left = RefCell::new(answers.into_iter());
        let tries = RefCell::new(0);
        let save = || {
            *tries.borrow_mut() += 1;
            let answer = left.borrow_mut().next().expect("it tried too often");
            async { answer }
        };
        let waits = [Duration::ZERO; 3];
        let end = keep(save, || async { saved() }, || (), &waits, HANG).await;
        let tries = *tries.borrow();
        (end, tries)
    }
    #[tokio::test]
    async fn a_signature_isnt_lost_when_the_database_drops_out() {
        let gone = || Err(Error::Unreachable);
        assert!(matches!(run(vec![Ok(())], never).await, (Ok(()), 1)));
        let back = vec![gone(), gone(), Ok(())];
        assert!(matches!(run(back, never).await, (Ok(()), 3)));
        // It was saved the first time, but the answer never came.
        let lost = || vec![gone(), Err(Error::Conflict)];
        assert!(matches!(run(lost(), || Ok(true)).await, (Ok(()), 2)));
        // Something else got there first, so this isn't what's saved.
        let other = run(lost(), || Ok(false)).await;
        assert!(matches!(other, (Err(Error::Conflict), 2)));
        // Without a lost answer, a conflict is what it says. It isn't tried again, and neither is any other error.
        let conflict = run(vec![Err(Error::Conflict)], never).await;
        assert!(matches!(conflict, (Err(Error::Conflict), 1)));
        let broken = run(vec![Err(Error::Database)], never).await;
        assert!(matches!(broken, (Err(Error::Database), 1)));
        // It stops in the end.
        let down = run(vec![gone(), gone(), gone(), gone()], never).await;
        assert!(matches!(down, (Err(Error::Unreachable), 4)));
        // Signing itself can take a few minutes, and another server gives up on the request after ten.
        let waits: Duration = super::SAVE_AGAIN.iter().sum();
        let tries = u32::try_from(super::SAVE_AGAIN.len() + 1).unwrap();
        let longest = waits + super::SAVE_LIMIT * 2 * tries;
        assert!((60..=300).contains(&longest.as_secs()), "{longest:?}");
    }
    #[tokio::test]
    async fn a_step_is_tried_again_and_knows_if_an_answer_was_lost() {
        let run = |answers: Vec<Result<u8, Error>>| async move {
            let left = RefCell::new(answers.into_iter());
            let work = || {
                let answer = left.borrow_mut().next().expect("it tried too often");
                async { answer }
            };
            super::persist(work, &[Duration::ZERO; 2]).await
        };
        let gone = || Err(Error::Unreachable);
        assert!(matches!(run(vec![Ok(1)]).await, (Ok(1), false)));
        assert!(matches!(run(vec![gone(), Ok(1)]).await, (Ok(1), true)));
        let saved = run(vec![gone(), Err(Error::NotFound)]).await;
        assert!(matches!(saved, (Err(Error::NotFound), true)));
        let never = run(vec![Err(Error::NotFound)]).await;
        assert!(matches!(never, (Err(Error::NotFound), false)));
        let down = run(vec![gone(), gone(), gone()]).await;
        assert!(matches!(down, (Err(Error::Unreachable), true)));
    }
    #[test]
    fn a_saved_request_is_never_reported_as_failed() {
        use crate::web::WebError;
        use axum::http::StatusCode;
        use brigalow_core::policy::SignRequest;
        let request = |state: &str| -> SignRequest {
            serde_json::from_value(serde_json::json!({
                "submission": {"request_id": uuid::Uuid::nil(), "policy": uuid::Uuid::nil(), "digest_alg": "sha256",
                               "digest": vec![0; 32], "artifact_name": "a", "format": "raw", "metadata": {}},
                "project": uuid::Uuid::nil(), "requester": "x", "verified_claims": {}, "state": state, "policy": null,
                "key": null, "output": null, "timestamp": null, "failure": null
            }))
            .unwrap()
        };
        let code = |done| match super::told(done, request("signing")) {
            Ok((status, _)) => status,
            Err(WebError(status)) => status,
        };
        let away = WebError(StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(code(Err(away)), StatusCode::ACCEPTED);
        assert_eq!(code(Ok(None)), StatusCode::ACCEPTED);
        assert_eq!(code(Ok(Some(request("signed")))), StatusCode::CREATED);
        // These really are the end of it.
        assert_eq!(code(Ok(Some(request("failed")))), StatusCode::BAD_GATEWAY);
        assert_eq!(code(Ok(Some(request("rejected")))), StatusCode::FORBIDDEN);
    }
    #[tokio::test]
    async fn a_database_that_goes_quiet_is_tried_again_too() {
        let tries = RefCell::new(0);
        let told = RefCell::new(0);
        let save = || {
            *tries.borrow_mut() += 1;
            let first = *tries.borrow() == 1;
            async move {
                if first {
                    std::future::pending::<()>().await;
                }
                Err(Error::Conflict)
            }
        };
        // The first try was saved after all, and only the answer went missing.
        let saved = || async { Ok(true) };
        let waits = [Duration::ZERO; 3];
        let end = keep(save, saved, || *told.borrow_mut() += 1, &waits, HANG).await;
        assert!(matches!(end, Ok(())));
        assert_eq!((*tries.borrow(), *told.borrow()), (2, 1));
        let quiet = || std::future::pending::<Result<(), Error>>();
        let end = keep(quiet, || async { never() }, || (), &waits, HANG).await;
        assert!(matches!(end, Err(Error::Unreachable)));
    }
}
