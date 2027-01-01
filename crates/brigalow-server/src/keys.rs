//! Custodian-only lifecycle. All responses contain public metadata only.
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
    keys::{Algorithm, KeyRecord, KeyState},
    rbac::Action,
    Purpose, TrustTier,
};
use brigalow_crypto::{artifact_signing, certificates, KeyBackend};
use serde::Deserialize;
use std::sync::Arc;
use uuid::Uuid;
#[derive(Clone)]
pub struct KeyService {
    pub backend: Arc<dyn KeyBackend>,
    pub id: String,
    pub anchors: Vec<Anchor>,
}
#[derive(Clone)]
pub struct Anchor {
    pub name: String,
    pub tier: TrustTier,
    pub der: Vec<u8>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    Csr,
    Import,
    Activate,
    Disable,
    Retire,
}
pub const MUTATIONS: [(&str, Operation); 5] = [
    ("csr", Operation::Csr),
    ("certificate", Operation::Import),
    ("activate", Operation::Activate),
    ("disable", Operation::Disable),
    ("retire", Operation::Retire),
];
pub const CREATE: &str = "/v1/orgs/{org}/projects/{id}/keys";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Generate {
    pub remote_key: Option<Uuid>,
    pub algorithm: Algorithm,
    pub purpose: Purpose,
    pub offline: bool,
}
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub subject: Option<String>,
    pub chain: Option<Vec<Vec<u8>>>,
    /// For `activate`: the SHA-256 of the certificate that whoever asks has looked at.
    pub seen: Option<String>,
}
fn service(state: &AppState) -> Result<&KeyService> {
    state
        .keys
        .as_ref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))
}
fn crypto(_: brigalow_crypto::Error) -> WebError {
    WebError(StatusCode::UNPROCESSABLE_ENTITY)
}
async fn current_chain(
    service: &KeyService,
    key: &brigalow_core::keys::Key,
) -> Result<Vec<Vec<u8>>> {
    let (backend, key) = (service.backend.clone(), key.clone());
    tokio::task::spawn_blocking(move || artifact_signing::current_chain(backend.as_ref(), &key))
        .await
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
        .map_err(crypto)
}
/// A replaced certificate must chain to the same anchor and carry the same profile identity that
/// a custodian accepted. Anything else is a different signer.
pub(crate) fn verify_managed(
    service: &KeyService,
    record: &KeyRecord,
    chain: &[Vec<u8>],
) -> brigalow_crypto::Result<()> {
    let anchor = service
        .anchors
        .iter()
        .find(|a| Some(&a.name) == record.anchor.as_ref())
        .ok_or(brigalow_crypto::Error::Certificate)?;
    let at = u64::try_from(crate::auth::now()).map_err(|_| brigalow_crypto::Error::Backend)?;
    let trust = certificates::validate_chain(
        &artifact_signing::leaf_public_key(chain)?,
        chain,
        std::slice::from_ref(&anchor.der),
        at,
    )?;
    if trust != TrustTier::Private
        || record.profile_ekus.is_empty()
        || artifact_signing::profile_ekus(chain)? != record.profile_ekus
    {
        return Err(brigalow_crypto::Error::Certificate);
    }
    Ok(())
}
pub async fn generate(
    State(state): State<AppState>,
    Path((org, project)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Json(input): Json<Generate>,
) -> Result<(StatusCode, Json<KeyRecord>)> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    crate::web::within_reach(&p, project)?;
    let tenant = state.store.acting_for(&p);
    if tenant.project_name(project).await?.is_none() {
        return Err(WebError(StatusCode::NOT_FOUND));
    }
    if !p.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let service = service(&state)?;
    if state.mode == crate::config::Mode::Lab && input.purpose == Purpose::Release {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    if input.purpose == Purpose::Attestation && input.offline {
        return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
    }
    let backend = service.backend.clone();
    let remote = input.remote_key.is_some();
    let (key, public_key) = tokio::task::spawn_blocking(move || {
        let key = if let Some(id) = input.remote_key {
            let key = backend.remote_key(id, org, project)?;
            if key.algorithm != input.algorithm
                || key.purpose != input.purpose
                || (input.purpose == Purpose::Attestation && backend.managed(&key))
            {
                return Err(brigalow_crypto::Error::Unavailable);
            }
            key
        } else {
            backend.generate(input.algorithm, input.purpose)?
        };
        let public = if backend.managed(&key) {
            artifact_signing::current_chain(backend.as_ref(), &key)
                .and_then(|chain| artifact_signing::leaf_public_key(&chain))
        } else {
            backend.public_key(&key)
        };
        match public {
            Ok(public) => Ok((key, public)),
            Err(e) => {
                if !remote {
                    let _ = backend.disable(&key);
                }
                Err(e)
            }
        }
    })
    .await
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
    .map_err(|error| {
        if remote {
            WebError(StatusCode::NOT_FOUND)
        } else {
            crypto(error)
        }
    })?;
    let record = KeyRecord {
        key,
        project,
        backend: service.id.clone(),
        state: KeyState::Generated,
        offline: input.offline,
        trust: if service.backend.is_lab() {
            TrustTier::Lab
        } else {
            TrustTier::Untrusted
        },
        public_key,
        anchor: None,
        chain: vec![],
        profile_ekus: vec![],
        revision: 0,
    };
    if let Err(e) = tenant.insert_key(&p.actor, &record, remote).await {
        if !remote {
            let backend = service.backend.clone();
            let key = record.key.clone();
            let _ = tokio::task::spawn_blocking(move || backend.disable(&key)).await;
        }
        return Err(e.into());
    }
    Ok((StatusCode::CREATED, Json(record)))
}
pub async fn mutate(
    state: AppState,
    org: Uuid,
    id: Uuid,
    headers: HeaderMap,
    input: Input,
    operation: Operation,
) -> Result<(StatusCode, Json<serde_json::Value>)> {
    let p = authenticate(&state, &headers, org, None, true).await?;
    let tenant = state.store.whole(org, brigalow_store::Why::Keys);
    let mut record = tenant
        .key(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    crate::web::within_reach(&p, record.project)?;
    if !p.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let service = service(&state)?;
    if record.backend != service.id {
        return Err(WebError(StatusCode::CONFLICT));
    }
    if record.key.purpose == Purpose::Attestation
        && matches!(operation, Operation::Csr | Operation::Import)
    {
        return Err(WebError(StatusCode::CONFLICT));
    }
    let action = match operation {
        Operation::Csr => {
            if !matches!(record.state, KeyState::Generated | KeyState::Certified) {
                return Err(WebError(StatusCode::CONFLICT));
            }
            let subject = input.subject.ok_or(WebError(StatusCode::BAD_REQUEST))?;
            if subject.len() > 1024 {
                return Err(WebError(StatusCode::BAD_REQUEST));
            }
            let backend = service.backend.clone();
            let key = record.key.clone();
            let asked = serde_json::json!({ "subject": subject });
            let csr = tokio::task::spawn_blocking(move || {
                certificates::csr(backend.as_ref(), &key, &subject)
            })
            .await
            .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
            .map_err(crypto)?;
            tenant
                .record(&p.actor, "key.csr", &id.to_string(), asked)
                .await?;
            return Ok((StatusCode::OK, Json(serde_json::json!({"csr":csr}))));
        }
        Operation::Import => {
            if !matches!(record.state, KeyState::Generated | KeyState::Certified) {
                return Err(WebError(StatusCode::CONFLICT));
            }
            let managed = service.backend.managed(&record.key);
            let chain = if managed {
                // The service supplies its own certificate; an uploaded one would be ignored.
                if input.chain.is_some() {
                    return Err(WebError(StatusCode::BAD_REQUEST));
                }
                let chain = current_chain(service, &record.key).await?;
                record.public_key = artifact_signing::leaf_public_key(&chain).map_err(crypto)?;
                record.profile_ekus = artifact_signing::profile_ekus(&chain).map_err(crypto)?;
                chain
            } else {
                input.chain.ok_or(WebError(StatusCode::BAD_REQUEST))?
            };
            let at = u64::try_from(crate::auth::now())
                .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
            let all_roots: Vec<_> = service.anchors.iter().map(|a| a.der.clone()).collect();
            let mut trust =
                match certificates::validate_chain(&record.public_key, &chain, &all_roots, at) {
                    Ok(trust) => trust,
                    Err(error) => {
                        // The status alone would leave whoever is installing with nothing to go on.
                        let why = certificates::mistake(&chain, at)
                            .or_else(|| certificates::outdated(&chain, &all_roots, at))
                            .or_else(|| certificates::unsupported(&chain, &all_roots));
                        let Some(why) = why else {
                            return Err(crypto(error));
                        };
                        let status = StatusCode::UNPROCESSABLE_ENTITY;
                        let mut body = crate::web::refusal(status);
                        body["message"] = why.into();
                        return Ok((status, Json(body)));
                    }
                };
            record.anchor = None;
            if trust == TrustTier::Private {
                for anchor in &service.anchors {
                    if certificates::validate_chain(
                        &record.public_key,
                        &chain,
                        std::slice::from_ref(&anchor.der),
                        at,
                    )
                    .is_ok_and(|tier| tier == TrustTier::Private)
                    {
                        trust = anchor.tier;
                        record.anchor = Some(anchor.name.clone());
                        break;
                    }
                }
            }
            // Later certificates are accepted only under this anchor, so there must be one.
            if managed && record.anchor.is_none() {
                return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
            }
            record.trust = if service.backend.is_lab() {
                TrustTier::Lab
            } else {
                trust
            };
            record.chain = crate::manage::kept(service, record.anchor.as_deref(), chain, at);
            record.state = KeyState::Certified;
            "key.certificate_imported"
        }
        Operation::Activate => {
            // Somebody else may have loaded another certificate since, and it can't be changed after this. Commands from before
            // 1.100 don't say which one they mean, so then it has to be the one that the same person loaded.
            let right = match &input.seen {
                Some(seen) => crate::manage::same_print(seen, &record.chain),
                None => crate::manage::loaded_by(&tenant, id, &p.actor).await?,
            };
            let ended = crate::manage::has_ended(&record, crate::auth::now());
            if !record.chain.is_empty() && (!right || ended) {
                let status = StatusCode::CONFLICT;
                let mut body = crate::web::refusal(status);
                body["message"] = match ended {
                    true => "The certificate has ended. Load a new one.".into(),
                    false => "Somebody else loaded the certificate that this key has now. Look at it on the key\u{2019}s page. If it\u{2019}s right, activate the key there, or send its SHA-256 as \"seen\".".into(),
                };
                return Ok((status, Json(body)));
            }
            if let Some(why) = crate::revocation::refusal(&state, &tenant, &record).await {
                let status = StatusCode::CONFLICT;
                let mut body = crate::web::refusal(status);
                body["message"] = why.into();
                return Ok((status, Json(body)));
            }
            if !crate::second::may_activate(&state, &tenant, id, &p.actor).await? {
                let status = StatusCode::CONFLICT;
                let mut body = crate::web::refusal(status);
                body["message"] = crate::second::SAME_CUSTODIAN.into();
                return Ok((status, Json(body)));
            }
            if !record.activate() {
                return Err(WebError(StatusCode::CONFLICT));
            }
            // Resolve the persistent backend object before granting signing authority.
            if service.backend.managed(&record.key) {
                let chain = current_chain(service, &record.key).await?;
                verify_managed(service, &record, &chain)
                    .map_err(|_| WebError(StatusCode::CONFLICT))?;
            } else {
                let backend = service.backend.clone();
                let key = record.key.clone();
                let public = tokio::task::spawn_blocking(move || backend.public_key(&key))
                    .await
                    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
                    .map_err(crypto)?;
                if public != record.public_key {
                    return Err(WebError(StatusCode::CONFLICT));
                }
            }
            "key.activated"
        }
        Operation::Disable => {
            if record.state == KeyState::Retired {
                return Err(WebError(StatusCode::CONFLICT));
            }
            record.state = KeyState::Disabled;
            "key.disabled"
        }
        Operation::Retire => {
            if record.state != KeyState::Disabled {
                return Err(WebError(StatusCode::CONFLICT));
            }
            record.state = KeyState::Retired;
            "key.retired"
        }
    };
    let certificate = match operation {
        Operation::Import | Operation::Activate => {
            crate::manage::certificate_details(&record.chain)
        }
        _ => serde_json::Value::Null,
    };
    tenant
        .update_key_with(&p.actor, action, &record, certificate)
        .await?;
    if operation == Operation::Activate {
        crate::manage::tell_of_activation(&tenant, &p.actor, &record).await?;
    }
    // DB authority is revoked first. A backend error cannot leave signing enabled in Brigalow.
    if matches!(operation, Operation::Disable | Operation::Retire) {
        let backend = service.backend.clone();
        let key = record.key.clone();
        tokio::task::spawn_blocking(move || backend.disable(&key))
            .await
            .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
            .map_err(crypto)?;
    }
    record.revision = record.revision.saturating_add(1);
    let record = serde_json::to_value(record);
    let record = record.map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((StatusCode::OK, Json(record)))
}
