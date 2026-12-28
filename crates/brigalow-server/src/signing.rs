use crate::{
    web::{authenticate, Result, WebError},
    AppState,
};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use brigalow_core::{
    keys::Algorithm,
    policy::{Format, Policy, RequestState, SignRequest, Submission, Timestamp},
    rbac::{Action, Scope},
    Purpose,
};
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
}
pub async fn create_policy(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<PolicyInput>,
) -> Result<(StatusCode, Json<Policy>)> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    let tenant = state.store.tenant(org);
    if tenant.project_name(project).await?.is_none() {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    if input.timestamp == Timestamp::Required && state.tsa.is_none() {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    let policy = Policy {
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
    };
    if !state.gates.configured(org, &policy.gates) {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    let backend = state
        .keys
        .as_ref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    tenant
        .create_policy(
            &p.actor,
            &policy,
            state.mode == crate::config::Mode::Lab || backend.backend.is_lab(),
        )
        .await?;
    Ok((StatusCode::CREATED, Json(policy)))
}
pub async fn lookup_policy(
    State(state): State<AppState>,
    Path((org, project, name)): Path<(Uuid, Uuid, String)>,
    headers: HeaderMap,
) -> Result<Json<Policy>> {
    let policy = state.store.tenant(org).policy_named(project, &name).await?;
    let scope = policy.as_ref().map(|p| Scope {
        project,
        policy: p.id,
    });
    let p = authenticate(&state, &headers, org, scope.as_ref(), false).await?;
    let policy = policy.ok_or(WebError(StatusCode::NOT_FOUND))?;
    if !p.permits_scope(project, Some(policy.id)) {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(Json(policy))
}
pub async fn submit(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Submission>,
) -> Result<(StatusCode, Json<SignRequest>)> {
    if !input.valid() {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let tenant = state.store.tenant(org);
    let scope = Scope {
        project,
        policy: input.policy,
    };
    // Unknown IDs still authenticate against configured authority before returning a uniform 404.
    let existing = tenant.policy(input.policy).await?;
    let known = existing.as_ref().map(|_| &scope);
    let p = authenticate(&state, &headers, org, known, true).await?;
    if !p.allows(Action::Submit) {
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
    let request = tenant
        .prepare_sign(
            &p,
            project,
            input,
            state.mode == crate::config::Mode::Lab || backend.backend.is_lab(),
        )
        .await?;
    if request.state == RequestState::Rejected {
        if request.policy.is_some() {
            state.notifications.finished(&tenant, &request);
        }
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
        state.notifications.requested(&tenant, &request);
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
    for id in state.store.tenant(org).due_signing_jobs().await? {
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
            if let Some(done) =
                joined.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))??
            {
                return match done.state {
                    RequestState::Failed => Err(WebError(StatusCode::BAD_GATEWAY)),
                    RequestState::Rejected => Err(WebError(StatusCode::FORBIDDEN)),
                    _ => Ok((StatusCode::CREATED, Json(done))),
                };
            }
        }
    }
    Ok((StatusCode::ACCEPTED, Json(request)))
}
async fn run_job(state: &AppState, org: Uuid, id: Uuid) -> Result<Option<SignRequest>> {
    let tenant = state.store.tenant(org);
    let mut request = loop {
        let Some(request) = tenant.claim_signing_job(id).await? else {
            return Ok(None);
        };
        if request.state == RequestState::Signing {
            break request;
        }
        if matches!(request.state, RequestState::Failed | RequestState::Rejected) {
            state.notifications.finished(&tenant, &request);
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
        let next = tenant
            .finish_gates(
                id,
                outcome,
                state.mode == crate::config::Mode::Lab || service.backend.is_lab(),
            )
            .await?;
        if next.state == RequestState::Rejected {
            state.notifications.finished(&tenant, &next);
            return Ok(Some(next));
        }
    };
    let result = produce(state, &request).await;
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
        }
        Err(e) => {
            // The person only sees that signing failed. An operator needs to know which part of it.
            tracing::warn!(%org, %id, error = %e, "signing failed");
            request.state = RequestState::Failed;
            request.failure = Some("signing_or_timestamp_failed".into());
        }
    }
    tenant.finish_sign(&request).await?;
    state.notifications.finished(&tenant, &request);
    Ok(Some(request))
}
/// Asks again when the timestamp service is busy or doesn't answer. That's safe, because a timestamp covers a signature
/// that's already made: the signing key isn't used again. A wrong answer is never asked for twice.
async fn stamped(
    tsa: &brigalow_crypto::timestamp::Client,
    signature: &[u8],
    id: Uuid,
) -> std::result::Result<Vec<u8>, brigalow_crypto::Error> {
    use brigalow_crypto::Error;
    let mut waits = tsa.waits.iter();
    loop {
        let now = u64::try_from(crate::auth::now()).map_err(|_| Error::Backend)?;
        match tsa.stamp(signature, now).await {
            Err(Error::Backend) => match waits.next() {
                Some(wait) => {
                    tracing::info!(%id, "the timestamp service didn't answer; trying again");
                    tokio::time::sleep(*wait).await;
                }
                None => {
                    tracing::warn!(%id, "the timestamp service didn't answer");
                    return Err(Error::Backend);
                }
            },
            Err(e) => {
                tracing::warn!(%id, "the timestamp service sent an answer that can't be trusted");
                return Err(e);
            }
            done => return done,
        }
    }
}
type Produced = (
    Vec<u8>,
    Option<Vec<u8>>,
    Option<serde_json::Value>,
    Option<Vec<Vec<u8>>>,
);
/// The key that signs this request's attestation, if it may be used right now.
async fn attestor(
    state: &AppState,
    request: &SignRequest,
) -> std::result::Result<brigalow_core::keys::KeyRecord, brigalow_crypto::Error> {
    use brigalow_crypto::Error;
    let service = state.keys.as_ref().ok_or(Error::Unavailable)?;
    let key = request.key.as_ref().ok_or(Error::Unavailable)?;
    let policy = request.policy.as_ref().ok_or(Error::Unavailable)?;
    let org = request.principal.as_ref().ok_or(Error::Unavailable)?.org_id;
    let id = policy.attestation_key.ok_or(Error::Unavailable)?;
    let record = state
        .store
        .tenant(org)
        .key(id)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Unavailable)?;
    if !record.can_attest(request.project)
        || record.backend != service.id
        || record.key.id == key.key.id
        || record.public_key == key.public_key
    {
        return Err(Error::Unavailable);
    }
    Ok(record)
}
async fn produce(
    state: &AppState,
    request: &SignRequest,
) -> std::result::Result<Produced, brigalow_crypto::Error> {
    use brigalow_crypto::{certificates, cms, Error};
    let service = state.keys.as_ref().ok_or(Error::Unavailable)?;
    let key = request.key.as_ref().ok_or(Error::Unavailable)?;
    let policy = request.policy.as_ref().ok_or(Error::Unavailable)?;
    if key.backend != service.id {
        return Err(Error::Unavailable);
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
            return Err(Error::Certificate);
        }
    } else if key.chain.is_empty() {
        if need_trusted {
            return Err(Error::Certificate);
        }
    } else {
        let roots: Vec<_> = service.anchors.iter().map(|a| a.der.clone()).collect();
        let trust = certificates::validate_chain(&key.public_key, &key.chain, &roots, now)?;
        if need_trusted && !certificates::release_allowed(trust) {
            return Err(Error::Certificate);
        }
    }
    if policy.attestation {
        // Before the file is signed, so a wrong setting doesn't leave a signature that can't be attested.
        attestor(state, request).await?;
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
            Some(tsa) => stamped(tsa, &signature, request.submission.request_id).await,
            None => Err(Error::Unavailable),
        };
        match result {
            Ok(t) => token = Some(t),
            Err(e) if policy.timestamp == Timestamp::Required => return Err(e),
            Err(_) => {}
        }
    }
    if request.submission.format == Format::Cms {
        if let Some(token) = &token {
            output = cms::attach_timestamp(&output, token)?;
        }
    }
    let attestation = if policy.attestation {
        // Looked at again: the timestamp may have taken a while, and someone may have turned this key off meanwhile.
        let attestor = attestor(state, request).await?;
        let backend = service.backend.clone();
        let request = request.clone();
        Some(
            tokio::task::spawn_blocking(move || {
                if backend.public_key(&attestor.key)? != attestor.public_key {
                    return Err(Error::Unavailable);
                }
                brigalow_crypto::attestation::provenance(backend.as_ref(), &attestor.key, &request)
            })
            .await
            .map_err(|_| Error::Backend)??,
        )
    } else {
        None
    };
    Ok((output, token, attestation, chain))
}
