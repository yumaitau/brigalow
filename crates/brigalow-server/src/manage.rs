//! Browser pages for keys, certificates, signing policies and release windows.
//! Public metadata and custodian/administrator lifecycle actions only — never exports private keys.
use crate::{
    auth,
    outcome::When,
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::{
    approvals::Rule as ApprovalRule,
    keys::{Algorithm, KeyRecord, KeyState},
    policy::{Policy, Timestamp},
    rbac::Action,
    windows::ReleaseWindow,
    Purpose, TrustTier,
};
use brigalow_crypto::{artifact_signing, certificates};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use uuid::Uuid;

const EXPIRY_WARN_SECS: i64 = 30 * 86_400;

pub(crate) fn algorithm_label(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::Rsa3072 => "RSA-3072",
        Algorithm::P256 => "ECDSA P-256",
        Algorithm::Ed25519 => "Ed25519",
    }
}

pub(crate) fn purpose_label(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::Test => "Test",
        Purpose::Release => "Release",
        Purpose::Attestation => "Attestation",
        Purpose::Intake => "Portal intake",
    }
}

pub(crate) fn trust_view(tier: TrustTier) -> (&'static str, &'static str) {
    match tier {
        TrustTier::Private => ("ok", "Self-hosted trust"),
        TrustTier::ExternalCa => ("ok", "External CA"),
        TrustTier::Lab => ("warn", "Lab only"),
        TrustTier::Untrusted => ("bad", "Untrusted"),
    }
}

pub(crate) fn state_view(state: KeyState) -> (&'static str, &'static str) {
    match state {
        KeyState::Active => ("ok", "Active"),
        KeyState::Certified => ("", "Certified"),
        KeyState::Generated => ("", "Generated"),
        KeyState::Disabled => ("warn", "Disabled"),
        KeyState::Retired => ("", "Retired"),
    }
}

/// Evaluates certificate validity for the leaf cert in `chain`.
/// Returns `(badge_tone, label, needs_attention)`.
pub(crate) fn expiry_status(chain: &[Vec<u8>], now: i64) -> (&'static str, String, bool) {
    let certs = certificates::inspect_chain(chain);
    let Some(leaf) = certs.first() else {
        return ("", "No certificate".into(), false);
    };
    if now >= leaf.not_after {
        return ("bad", "Expired".into(), true);
    }
    if now < leaf.not_before {
        return ("warn", "Not yet valid".into(), true);
    }
    let remaining = leaf.not_after.saturating_sub(now);
    let days = (remaining / 86_400).max(1);
    if remaining <= EXPIRY_WARN_SECS {
        let unit = if days == 1 { "day" } else { "days" };
        ("warn", format!("Expires in {days} {unit}"), true)
    } else {
        ("ok", format!("Valid ({days} days left)"), false)
    }
}

/// Counts active keys whose leaf certificate is expired or expiring within 30 days.
pub(crate) fn expiring_active_keys(keys: &[KeyRecord], now: i64) -> usize {
    keys.iter()
        .filter(|k| k.state == KeyState::Active && !k.chain.is_empty())
        .filter(|k| expiry_status(&k.chain, now).2)
        .count()
}

fn short_id(id: Uuid) -> String {
    let s = id.to_string();
    s[..8].to_string()
}

fn sha256_colon_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 3);
    for (idx, b) in digest.iter().enumerate() {
        use std::fmt::Write as _;
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02X}");
    }
    out
}

pub(crate) struct KeyRow {
    pub id: Uuid,
    pub short_id: String,
    pub project: String,
    pub algorithm: &'static str,
    pub purpose: &'static str,
    pub offline: bool,
    pub backend: String,
    pub state_tone: &'static str,
    pub state_label: &'static str,
    pub trust_tone: &'static str,
    pub trust_label: &'static str,
    pub anchor: String,
    pub expiry_tone: &'static str,
    pub expiry_label: String,
}

pub(crate) struct ProjectOption {
    pub id: Uuid,
    pub name: String,
}

#[derive(Template)]
#[template(path = "keys.html")]
pub(crate) struct KeysTemplate {
    pub shell: Shell,
    pub rows: Vec<KeyRow>,
    pub projects: Vec<ProjectOption>,
    pub expiring_count: usize,
    pub expired_count: usize,
    pub backend_id: String,
    pub can_manage_keys: bool,
    pub notice: Option<(String, String)>,
    pub error: Option<String>,
}

pub(crate) struct CertView {
    pub role: &'static str,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub sha256: String,
    pub not_before: When,
    pub not_after: When,
    pub expiry_tone: &'static str,
    pub expiry_label: String,
    pub ekus: String,
    pub is_ca: bool,
}

pub(crate) struct BoundPolicy {
    pub id: Uuid,
    pub name: String,
    pub purpose: &'static str,
}

#[derive(Template)]
#[template(path = "key.html")]
pub(crate) struct KeyTemplate {
    pub shell: Shell,
    pub id: Uuid,
    pub short_id: String,
    pub project: String,
    pub backend: String,
    pub algorithm: &'static str,
    pub purpose: &'static str,
    pub offline: bool,
    pub state_tone: &'static str,
    pub state_label: &'static str,
    pub trust_tone: &'static str,
    pub trust_label: &'static str,
    pub anchor: Option<String>,
    pub public_fingerprint: String,
    pub revision: i64,
    pub certs: Vec<CertView>,
    pub policies: Vec<BoundPolicy>,
    pub can_manage_keys: bool,
    pub managed: bool,
    pub can_csr: bool,
    pub can_import: bool,
    pub can_activate: bool,
    pub activate_hint: Option<String>,
    pub can_disable: bool,
    pub can_retire: bool,
    pub csr_pem: Option<String>,
    pub notice: Option<(String, String)>,
    pub error: Option<String>,
}

pub(crate) struct PolicyRow {
    pub name: String,
    pub project: String,
    pub purpose: &'static str,
    pub key_id: Uuid,
    pub key_short: String,
    pub key_trust_tone: &'static str,
    pub key_trust_label: &'static str,
    pub algorithms: String,
    pub timestamp: &'static str,
    pub approval: String,
    pub claims: Vec<(String, String)>,
    pub gates: String,
    pub attestation: bool,
}

pub(crate) struct WindowRow {
    pub id: Uuid,
    pub name: String,
    pub project: String,
    pub key_id: Uuid,
    pub key_short: String,
    pub status_tone: &'static str,
    pub status_label: &'static str,
    pub starts_at: When,
    pub ends_at: When,
    pub usage: String,
    pub can_close: bool,
}

pub(crate) struct KeyOption {
    pub id: Uuid,
    pub label: String,
}

#[derive(Template)]
#[template(path = "policies.html")]
pub(crate) struct PoliciesTemplate {
    pub shell: Shell,
    pub policies: Vec<PolicyRow>,
    pub windows: Vec<WindowRow>,
    pub projects: Vec<ProjectOption>,
    pub active_keys: Vec<KeyOption>,
    pub attestation_keys: Vec<KeyOption>,
    pub offline_keys: Vec<KeyOption>,
    pub can_manage_projects: bool,
    pub can_manage_keys: bool,
    pub notice: Option<(String, String)>,
    pub error: Option<String>,
}

fn html(page: std::result::Result<String, askama::Error>) -> Result<Html<String>> {
    page.map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn keys_view(
    shell: Shell,
    keys: &[KeyRecord],
    projects: &[(Uuid, String)],
    backend_id: String,
    can_manage_keys: bool,
    now: i64,
    notice: Option<(String, String)>,
    error: Option<String>,
) -> KeysTemplate {
    let project_names: BTreeMap<Uuid, &str> = projects
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    let mut expired_count = 0usize;
    let mut expiring_count = 0usize;
    let rows = keys
        .iter()
        .map(|k| {
            let (state_tone, state_label) = state_view(k.state);
            let (trust_tone, trust_label) = trust_view(k.trust);
            let (expiry_tone, expiry_label, needs_attention) = expiry_status(&k.chain, now);
            if k.state == KeyState::Active && needs_attention {
                if expiry_tone == "bad" {
                    expired_count += 1;
                } else {
                    expiring_count += 1;
                }
            }
            KeyRow {
                id: k.key.id,
                short_id: short_id(k.key.id),
                project: project_names
                    .get(&k.project)
                    .copied()
                    .unwrap_or("Unknown project")
                    .to_string(),
                algorithm: algorithm_label(k.key.algorithm),
                purpose: purpose_label(k.key.purpose),
                offline: k.offline,
                backend: k.backend.clone(),
                state_tone,
                state_label,
                trust_tone,
                trust_label,
                anchor: k.anchor.clone().unwrap_or_else(|| "None".into()),
                expiry_tone,
                expiry_label,
            }
        })
        .collect();
    KeysTemplate {
        shell,
        rows,
        projects: projects
            .iter()
            .map(|(id, name)| ProjectOption {
                id: *id,
                name: name.clone(),
            })
            .collect(),
        expiring_count,
        expired_count,
        backend_id,
        can_manage_keys,
        notice,
        error,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn key_detail_view(
    shell: Shell,
    record: &KeyRecord,
    project: String,
    policies: &[Policy],
    can_manage_keys: bool,
    managed: bool,
    now: i64,
    csr_pem: Option<String>,
    notice: Option<(String, String)>,
    error: Option<String>,
) -> KeyTemplate {
    let (state_tone, state_label) = state_view(record.state);
    let (trust_tone, trust_label) = trust_view(record.trust);
    let raw_certs = certificates::inspect_chain(&record.chain);
    let certs = raw_certs
        .into_iter()
        .enumerate()
        .map(|(idx, c)| {
            let (expiry_tone, expiry_label) = if now >= c.not_after {
                ("bad", "Expired".into())
            } else if now < c.not_before {
                ("warn", "Not yet valid".into())
            } else {
                let rem = c.not_after.saturating_sub(now);
                let days = (rem / 86_400).max(1);
                if rem <= EXPIRY_WARN_SECS {
                    let unit = if days == 1 { "day" } else { "days" };
                    ("warn", format!("Expires in {days} {unit}"))
                } else {
                    ("ok", format!("Valid ({days} days left)"))
                }
            };
            CertView {
                role: if idx == 0 {
                    "Leaf signing certificate"
                } else {
                    "Intermediate certificate"
                },
                subject: c.subject,
                issuer: c.issuer,
                serial: c.serial_hex,
                sha256: c.sha256_hex,
                not_before: When(c.not_before),
                not_after: When(c.not_after),
                expiry_tone,
                expiry_label,
                ekus: if c.ekus.is_empty() {
                    "None".into()
                } else {
                    c.ekus.join(", ")
                },
                is_ca: c.is_ca,
            }
        })
        .collect();
    let can_certify = matches!(record.state, KeyState::Generated | KeyState::Certified)
        && record.key.purpose != Purpose::Attestation;
    let can_activate = record.clone().activate();
    let activate_hint = if !can_activate
        && matches!(record.state, KeyState::Generated | KeyState::Certified)
    {
        if record.key.purpose == Purpose::Release {
            Some("Import a certificate chained to a configured trust anchor before activating a release key.".into())
        } else if record.key.purpose == Purpose::Intake && record.trust == TrustTier::Untrusted {
            Some("Import a certificate chained to a configured trust anchor before activating a portal intake key.".into())
        } else {
            None
        }
    } else {
        None
    };
    let bound: Vec<BoundPolicy> = policies
        .iter()
        .filter(|p| p.key == record.key.id || p.attestation_key == Some(record.key.id))
        .map(|p| BoundPolicy {
            id: p.id,
            name: p.name.clone(),
            purpose: purpose_label(p.purpose),
        })
        .collect();
    KeyTemplate {
        shell,
        id: record.key.id,
        short_id: short_id(record.key.id),
        project,
        backend: record.backend.clone(),
        algorithm: algorithm_label(record.key.algorithm),
        purpose: purpose_label(record.key.purpose),
        offline: record.offline,
        state_tone,
        state_label,
        trust_tone,
        trust_label,
        anchor: record.anchor.clone(),
        public_fingerprint: if record.public_key.is_empty() {
            "Unavailable".into()
        } else {
            sha256_colon_hex(&record.public_key)
        },
        revision: record.revision,
        certs,
        policies: bound,
        can_manage_keys,
        managed,
        can_csr: can_certify && !managed,
        can_import: can_certify,
        can_activate,
        activate_hint,
        can_disable: matches!(
            record.state,
            KeyState::Generated | KeyState::Certified | KeyState::Active
        ),
        can_retire: record.state == KeyState::Disabled,
        csr_pem,
        notice,
        error,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn policies_view(
    shell: Shell,
    projects: &[(Uuid, String)],
    keys: &[KeyRecord],
    policies: &[Policy],
    windows: &[ReleaseWindow],
    can_manage_projects: bool,
    can_manage_keys: bool,
    now: i64,
    notice: Option<(String, String)>,
    error: Option<String>,
) -> PoliciesTemplate {
    let project_names: BTreeMap<Uuid, &str> = projects
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    let key_map: BTreeMap<Uuid, &KeyRecord> = keys.iter().map(|k| (k.key.id, k)).collect();

    let policy_rows = policies
        .iter()
        .map(|p| {
            let (key_trust_tone, key_trust_label) = key_map
                .get(&p.key)
                .map(|k| trust_view(k.trust))
                .unwrap_or(("bad", "Missing key"));
            let approval = match &p.approval {
                None => "Automatic (no human approval)".into(),
                Some(rule) => {
                    let hrs = (rule.ttl_seconds / 3600).max(1);
                    let unit = if hrs == 1 { "hour" } else { "hours" };
                    format!(
                        "{} of {} approvers · expires in {} {}",
                        rule.required,
                        rule.approvers.len(),
                        hrs,
                        unit
                    )
                }
            };
            let timestamp = match p.timestamp {
                Timestamp::Required => "Required",
                Timestamp::Optional => "Optional",
                Timestamp::Disabled => "Disabled",
            };
            PolicyRow {
                name: p.name.clone(),
                project: project_names
                    .get(&p.project)
                    .copied()
                    .unwrap_or("Unknown project")
                    .to_string(),
                purpose: purpose_label(p.purpose),
                key_id: p.key,
                key_short: short_id(p.key),
                key_trust_tone,
                key_trust_label,
                algorithms: p
                    .algorithms
                    .iter()
                    .map(|a| algorithm_label(*a))
                    .collect::<Vec<_>>()
                    .join(", "),
                timestamp,
                approval,
                claims: p
                    .claims
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
                gates: if p.gates.is_empty() {
                    "None".into()
                } else {
                    p.gates.join(", ")
                },
                attestation: p.attestation,
            }
        })
        .collect();

    let window_rows = windows
        .iter()
        .map(|w| {
            let (status_tone, status_label) = if w.closed {
                ("", "Closed")
            } else if now < w.starts_at {
                ("", "Scheduled")
            } else if now >= w.ends_at {
                ("", "Ended")
            } else if w.cap.is_some_and(|c| w.used >= c) {
                ("warn", "Cap reached")
            } else {
                ("ok", "Open now")
            };
            let usage = match w.cap {
                Some(cap) => format!("{} / {}", w.used, cap),
                None => format!("{} (no cap)", w.used),
            };
            WindowRow {
                id: w.id,
                name: w.name.clone(),
                project: project_names
                    .get(&w.project)
                    .copied()
                    .unwrap_or("Unknown project")
                    .to_string(),
                key_id: w.key,
                key_short: short_id(w.key),
                status_tone,
                status_label,
                starts_at: When(w.starts_at),
                ends_at: When(w.ends_at),
                usage,
                can_close: can_manage_keys && !w.closed && now < w.ends_at,
            }
        })
        .collect();

    let active_keys = keys
        .iter()
        .filter(|k| k.state == KeyState::Active && k.key.purpose != Purpose::Attestation)
        .map(|k| KeyOption {
            id: k.key.id,
            label: format!(
                "{} · {} · {} ({})",
                short_id(k.key.id),
                purpose_label(k.key.purpose),
                algorithm_label(k.key.algorithm),
                project_names.get(&k.project).copied().unwrap_or("Unknown"),
            ),
        })
        .collect();

    let attestation_keys = keys
        .iter()
        .filter(|k| k.state == KeyState::Active && k.key.purpose == Purpose::Attestation)
        .map(|k| KeyOption {
            id: k.key.id,
            label: format!(
                "{} · {} ({})",
                short_id(k.key.id),
                algorithm_label(k.key.algorithm),
                project_names.get(&k.project).copied().unwrap_or("Unknown"),
            ),
        })
        .collect();

    let offline_keys = keys
        .iter()
        .filter(|k| k.state == KeyState::Active && k.offline)
        .map(|k| KeyOption {
            id: k.key.id,
            label: format!(
                "{} · {} · {} ({})",
                short_id(k.key.id),
                purpose_label(k.key.purpose),
                algorithm_label(k.key.algorithm),
                project_names.get(&k.project).copied().unwrap_or("Unknown"),
            ),
        })
        .collect();

    PoliciesTemplate {
        shell,
        policies: policy_rows,
        windows: window_rows,
        projects: projects
            .iter()
            .map(|(id, name)| ProjectOption {
                id: *id,
                name: name.clone(),
            })
            .collect(),
        active_keys,
        attestation_keys,
        offline_keys,
        can_manage_projects,
        can_manage_keys,
        notice,
        error,
    }
}

pub async fn keys_list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    if !credential.principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let shell = Shell::load(&state, org, &credential, "keys").await?;
    let keys = tenant.keys().await?;
    let projects = tenant.projects().await?;
    let backend_id = state
        .keys
        .as_ref()
        .map(|k| k.id.clone())
        .unwrap_or_else(|| "Not configured".into());
    html(
        keys_view(
            shell,
            &keys,
            &projects,
            backend_id,
            credential.principal.allows(Action::ManageKey),
            auth::now(),
            None,
            None,
        )
        .render(),
    )
}

#[derive(Deserialize)]
pub struct CreateKeyForm {
    csrf: String,
    project: Uuid,
    algorithm: String,
    purpose: String,
    #[serde(default)]
    offline: Option<String>,
    #[serde(default)]
    remote_key: String,
}

fn parse_algorithm(value: &str) -> Option<Algorithm> {
    match value {
        "rsa3072" => Some(Algorithm::Rsa3072),
        "p256" => Some(Algorithm::P256),
        "ed25519" => Some(Algorithm::Ed25519),
        _ => None,
    }
}

fn parse_purpose(value: &str) -> Option<Purpose> {
    match value {
        "release" => Some(Purpose::Release),
        "test" => Some(Purpose::Test),
        "intake" => Some(Purpose::Intake),
        "attestation" => Some(Purpose::Attestation),
        _ => None,
    }
}

pub async fn create_key_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<CreateKeyForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    if !credential.principal.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let render_err = |msg: String| async {
        let shell = Shell::load(&state, org, &credential, "keys").await?;
        let keys = tenant.keys().await?;
        let projects = tenant.projects().await?;
        let backend_id = state
            .keys
            .as_ref()
            .map(|k| k.id.clone())
            .unwrap_or_else(|| "Not configured".into());
        Ok::<_, WebError>(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                html(
                    keys_view(
                        shell,
                        &keys,
                        &projects,
                        backend_id,
                        true,
                        auth::now(),
                        None,
                        Some(msg),
                    )
                    .render(),
                )?,
            )
                .into_response(),
        )
    };
    if tenant.project_name(input.project).await?.is_none() {
        return render_err("Choose an existing project.".into()).await;
    }
    let Some(algorithm) = parse_algorithm(&input.algorithm) else {
        return render_err("Choose a supported algorithm.".into()).await;
    };
    let Some(purpose) = parse_purpose(&input.purpose) else {
        return render_err("Choose a valid key purpose.".into()).await;
    };
    let offline = input.offline.is_some();
    let remote_trimmed = input.remote_key.trim();
    let remote_key = if remote_trimmed.is_empty() {
        None
    } else {
        match Uuid::parse_str(remote_trimmed) {
            Ok(id) if !id.is_nil() => Some(id),
            _ => return render_err("Remote key ID must be a valid UUID.".into()).await,
        }
    };
    if state.mode == crate::config::Mode::Lab && purpose == Purpose::Release {
        return render_err("Release keys are not available in lab mode.".into()).await;
    }
    if purpose == Purpose::Attestation && offline {
        return render_err("Attestation keys must be online.".into()).await;
    }
    let Some(service) = state.keys.as_ref() else {
        return render_err("No signing key backend is configured on this server.".into()).await;
    };
    let backend = service.backend.clone();
    let remote = remote_key.is_some();
    let project = input.project;
    let generated = tokio::task::spawn_blocking(move || {
        let key = if let Some(id) = remote_key {
            let key = backend.remote_key(id, org, project)?;
            if key.algorithm != algorithm
                || key.purpose != purpose
                || (purpose == Purpose::Attestation && backend.managed(&key))
            {
                return Err(brigalow_crypto::Error::Unavailable);
            }
            key
        } else {
            backend.generate(algorithm, purpose)?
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
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
    let (key, public_key) = match generated {
        Ok(pair) => pair,
        Err(_) => {
            return render_err(if remote {
                "That remote key binding was not found for this project, algorithm and purpose."
                    .into()
            } else {
                "The key backend could not generate that key. Cloud HSM backends require registering an operator-bound remote key ID.".into()
            })
            .await;
        }
    };
    let key_id = key.id;
    let record = KeyRecord {
        key,
        project,
        backend: service.id.clone(),
        state: KeyState::Generated,
        offline,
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
    if let Err(e) = tenant
        .insert_key(&credential.principal.actor, &record, remote)
        .await
    {
        if !remote {
            let backend = service.backend.clone();
            let key = record.key.clone();
            let _ = tokio::task::spawn_blocking(move || backend.disable(&key)).await;
        }
        return match e {
            brigalow_store::Error::Conflict => {
                render_err("That key is already registered.".into()).await
            }
            other => Err(other.into()),
        };
    }
    Ok(Redirect::to(&format!("/orgs/{org}/keys/{key_id}")).into_response())
}

pub async fn key_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    if !credential.principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let record = tenant
        .key(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    let project = tenant
        .project_name(record.project)
        .await?
        .unwrap_or_else(|| "Unknown project".into());
    let policies = tenant.policies().await?;
    let managed = state
        .keys
        .as_ref()
        .is_some_and(|s| s.id == record.backend && s.backend.managed(&record.key));
    let shell = Shell::load(&state, org, &credential, "keys").await?;
    html(
        key_detail_view(
            shell,
            &record,
            project,
            &policies,
            credential.principal.allows(Action::ManageKey),
            managed,
            auth::now(),
            None,
            None,
            None,
        )
        .render(),
    )
}

#[derive(Deserialize)]
pub struct KeyActionForm {
    csrf: String,
    #[serde(rename = "do")]
    action: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    chain_pem: String,
}

pub(crate) fn parse_pem_chain(pem: &str) -> std::result::Result<Vec<Vec<u8>>, &'static str> {
    use der::{DecodePem, Encode};
    let mut chain = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after_start = &rest[start..];
        let Some(end_rel) = after_start.find("-----END CERTIFICATE-----") else {
            return Err("Certificate PEM is missing an END CERTIFICATE marker.");
        };
        let end = end_rel + "-----END CERTIFICATE-----".len();
        let block = &after_start[..end];
        if chain.len() >= 10 {
            return Err("At most 10 certificates may be imported in one chain.");
        }
        let cert = x509_cert::Certificate::from_pem(block)
            .map_err(|_| "One of the PEM certificates could not be parsed.")?;
        let der = cert
            .to_der()
            .map_err(|_| "Certificate could not be encoded as DER.")?;
        if der.len() > 65_536 {
            return Err("Certificate exceeds the 64 KiB limit.");
        }
        chain.push(der);
        rest = &after_start[end..];
    }
    if chain.is_empty() {
        return Err("Paste at least one PEM certificate (leaf first).");
    }
    Ok(chain)
}

pub async fn mutate_key_form(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<KeyActionForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    if !credential.principal.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let mut record = tenant
        .key(id)
        .await?
        .ok_or(WebError(StatusCode::NOT_FOUND))?;
    let project = tenant
        .project_name(record.project)
        .await?
        .unwrap_or_else(|| "Unknown project".into());
    let policies = tenant.policies().await?;
    let service = state
        .keys
        .as_ref()
        .ok_or(WebError(StatusCode::SERVICE_UNAVAILABLE))?;
    let managed = service.id == record.backend && service.backend.managed(&record.key);

    let cred = &credential;
    let render_page = |status: StatusCode,
                       rec: &KeyRecord,
                       csr_pem: Option<String>,
                       notice: Option<(String, String)>,
                       error: Option<String>| {
        let state = state.clone();
        let rec = rec.clone();
        let project = project.clone();
        let policies = policies.clone();
        async move {
            let shell = Shell::load(&state, org, cred, "keys").await?;
            Ok::<_, WebError>(
                (
                    status,
                    html(
                        key_detail_view(
                            shell,
                            &rec,
                            project,
                            &policies,
                            true,
                            managed,
                            auth::now(),
                            csr_pem,
                            notice,
                            error,
                        )
                        .render(),
                    )?,
                )
                    .into_response(),
            )
        }
    };

    if record.backend != service.id {
        return render_page(
            StatusCode::CONFLICT,
            &record,
            None,
            None,
            Some(
                "This key belongs to a different key backend than the one running on this server."
                    .into(),
            ),
        )
        .await;
    }

    match input.action.as_str() {
        "csr" => {
            if !matches!(record.state, KeyState::Generated | KeyState::Certified)
                || record.key.purpose == Purpose::Attestation
                || managed
            {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("A certificate request can only be generated for an unretired, non-managed signing key before activation.".into()),
                )
                .await;
            }
            let subject = input.subject.trim().to_string();
            if subject.is_empty() || subject.len() > 1024 {
                return render_page(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &record,
                    None,
                    None,
                    Some(
                        "Enter a valid X.509 subject, such as CN=Example Code Signing, O=Example."
                            .into(),
                    ),
                )
                .await;
            }
            let backend = service.backend.clone();
            let key = record.key.clone();
            let csr = tokio::task::spawn_blocking(move || {
                certificates::csr(backend.as_ref(), &key, &subject)
            })
            .await
            .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
            match csr {
                Ok(pem) => {
                    tenant
                        .record(
                            &credential.principal.actor,
                            "key.csr",
                            &id.to_string(),
                            serde_json::json!({}),
                        )
                        .await?;
                    render_page(
                        StatusCode::OK,
                        &record,
                        Some(pem),
                        Some((
                            "Certificate request created".into(),
                            "Send this PKCS#10 request to your certificate authority, then import the issued certificate chain below.".into(),
                        )),
                        None,
                    )
                    .await
                }
                Err(_) => render_page(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &record,
                    None,
                    None,
                    Some(
                        "Could not create a certificate request. Check the X.509 subject syntax."
                            .into(),
                    ),
                )
                .await,
            }
        }
        "import" => {
            if !matches!(record.state, KeyState::Generated | KeyState::Certified)
                || record.key.purpose == Purpose::Attestation
            {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("Certificates can only be imported before activation.".into()),
                )
                .await;
            }
            let chain = if managed {
                let backend = service.backend.clone();
                let key = record.key.clone();
                let fetched = tokio::task::spawn_blocking(move || {
                    artifact_signing::current_chain(backend.as_ref(), &key)
                })
                .await
                .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
                let Ok(chain) = fetched else {
                    return render_page(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &record,
                        None,
                        None,
                        Some("Could not fetch the current managed certificate chain.".into()),
                    )
                    .await;
                };
                let (Ok(pub_key), Ok(ekus)) = (
                    artifact_signing::leaf_public_key(&chain),
                    artifact_signing::profile_ekus(&chain),
                ) else {
                    return render_page(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        &record,
                        None,
                        None,
                        Some("The managed certificate chain could not be verified.".into()),
                    )
                    .await;
                };
                record.public_key = pub_key;
                record.profile_ekus = ekus;
                chain
            } else {
                match parse_pem_chain(&input.chain_pem) {
                    Ok(chain) => chain,
                    Err(msg) => {
                        return render_page(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            &record,
                            None,
                            None,
                            Some(msg.into()),
                        )
                        .await;
                    }
                }
            };
            let at = u64::try_from(auth::now())
                .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
            let all_roots: Vec<_> = service.anchors.iter().map(|a| a.der.clone()).collect();
            let Ok(mut trust) =
                certificates::validate_chain(&record.public_key, &chain, &all_roots, at)
            else {
                return render_page(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &record,
                    None,
                    None,
                    Some("Certificate rejected. Ensure the leaf matches this key, is currently valid, has the Code Signing EKU, and is ordered leaf-first.".into()),
                )
                .await;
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
            if managed && record.anchor.is_none() {
                return render_page(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &record,
                    None,
                    None,
                    Some("Managed certificates must chain to a configured trust anchor.".into()),
                )
                .await;
            }
            record.trust = if service.backend.is_lab() {
                TrustTier::Lab
            } else {
                trust
            };
            record.chain = chain;
            record.state = KeyState::Certified;
            tenant
                .update_key(
                    &credential.principal.actor,
                    "key.certificate_imported",
                    &record,
                )
                .await?;
            record.revision = record.revision.saturating_add(1);
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Certificate chain imported".into(),
                    "Review the certificate details and trust tier below, then activate the key when ready.".into(),
                )),
                None,
            )
            .await
        }
        "activate" => {
            if !record.activate() {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("This key cannot be activated in its current state or trust tier.".into()),
                )
                .await;
            }
            let backend_ok = if managed {
                let backend = service.backend.clone();
                let key = record.key.clone();
                let chain = tokio::task::spawn_blocking(move || {
                    artifact_signing::current_chain(backend.as_ref(), &key)
                })
                .await
                .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
                chain.is_ok_and(|c| crate::keys::verify_managed(service, &record, &c).is_ok())
            } else {
                let backend = service.backend.clone();
                let key = record.key.clone();
                let expected = record.public_key.clone();
                tokio::task::spawn_blocking(move || backend.public_key(&key))
                    .await
                    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
                    .is_ok_and(|public| public == expected)
            };
            if !backend_ok {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("The key backend could not verify this key’s public material.".into()),
                )
                .await;
            }
            tenant
                .update_key(&credential.principal.actor, "key.activated", &record)
                .await?;
            record.revision = record.revision.saturating_add(1);
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Key activated".into(),
                    "Project administrators can now bind this key to a signing policy.".into(),
                )),
                None,
            )
            .await
        }
        "disable" => {
            if record.state == KeyState::Retired {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("A retired key cannot be disabled.".into()),
                )
                .await;
            }
            record.state = KeyState::Disabled;
            tenant
                .update_key(&credential.principal.actor, "key.disabled", &record)
                .await?;
            let backend = service.backend.clone();
            let key = record.key.clone();
            let _ = tokio::task::spawn_blocking(move || backend.disable(&key)).await;
            record.revision = record.revision.saturating_add(1);
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Key disabled".into(),
                    "Brigalow will refuse all new signing requests for this key.".into(),
                )),
                None,
            )
            .await
        }
        "retire" => {
            if record.state != KeyState::Disabled {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("Disable the key before retiring it.".into()),
                )
                .await;
            }
            record.state = KeyState::Retired;
            tenant
                .update_key(&credential.principal.actor, "key.retired", &record)
                .await?;
            let backend = service.backend.clone();
            let key = record.key.clone();
            let _ = tokio::task::spawn_blocking(move || backend.disable(&key)).await;
            record.revision = record.revision.saturating_add(1);
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Key retired".into(),
                    "This key is permanently retired and cannot be reactivated.".into(),
                )),
                None,
            )
            .await
        }
        _ => Err(WebError(StatusCode::BAD_REQUEST)),
    }
}

pub async fn policies_list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    if !credential.principal.allows(Action::Read) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let shell = Shell::load(&state, org, &credential, "policies").await?;
    let projects = tenant.projects().await?;
    let keys = tenant.keys().await?;
    let policies = tenant.policies().await?;
    let windows = tenant.windows().await?;
    html(
        policies_view(
            shell,
            &projects,
            &keys,
            &policies,
            &windows,
            credential.principal.allows(Action::ManageProject),
            credential.principal.allows(Action::ManageKey),
            auth::now(),
            None,
            None,
        )
        .render(),
    )
}

#[derive(Deserialize)]
pub struct CreatePolicyForm {
    csrf: String,
    project: Uuid,
    name: String,
    key: Uuid,
    purpose: String,
    timestamp: String,
    #[serde(default)]
    required_approvals: String,
    #[serde(default)]
    approvers: String,
    #[serde(default)]
    approval_hours: String,
    #[serde(default)]
    claims: String,
    #[serde(default)]
    gates: String,
    #[serde(default)]
    attestation_key: String,
}

fn parse_claims_lines(raw: &str) -> std::result::Result<BTreeMap<String, String>, &'static str> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err("Each workload claim must be written as name=value on its own line.");
        };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || v.is_empty() {
            return Err("Workload claim names and values cannot be blank.");
        }
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

pub async fn create_policy_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<CreatePolicyForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    if !credential.principal.allows(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let can_manage_keys = credential.principal.allows(Action::ManageKey);
    let render_err = |msg: String| async {
        let shell = Shell::load(&state, org, &credential, "policies").await?;
        let projects = tenant.projects().await?;
        let keys = tenant.keys().await?;
        let policies = tenant.policies().await?;
        let windows = tenant.windows().await?;
        Ok::<_, WebError>(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                html(
                    policies_view(
                        shell,
                        &projects,
                        &keys,
                        &policies,
                        &windows,
                        true,
                        can_manage_keys,
                        auth::now(),
                        None,
                        Some(msg),
                    )
                    .render(),
                )?,
            )
                .into_response(),
        )
    };
    let Some(purpose) = parse_purpose(&input.purpose) else {
        return render_err("Choose a valid policy purpose.".into()).await;
    };
    let timestamp = match input.timestamp.as_str() {
        "required" => Timestamp::Required,
        "optional" => Timestamp::Optional,
        "disabled" => Timestamp::Disabled,
        _ => return render_err("Choose a valid timestamp setting.".into()).await,
    };
    if timestamp == Timestamp::Required && state.tsa.is_none() {
        return render_err(
            "Timestamping cannot be required until a TSA is configured on the server.".into(),
        )
        .await;
    }
    let claims = match parse_claims_lines(&input.claims) {
        Ok(c) => c,
        Err(msg) => return render_err(msg.into()).await,
    };
    let approval = if !input.required_approvals.trim().is_empty()
        || !input.approvers.trim().is_empty()
    {
        let Ok(required) = input.required_approvals.trim().parse::<u16>() else {
            return render_err("Required approvals must be a whole number.".into()).await;
        };
        let approvers: Vec<String> = input
            .approvers
            .split([',', '\n'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let hours: u32 = if input.approval_hours.trim().is_empty() {
            24
        } else {
            match input.approval_hours.trim().parse::<u32>() {
                Ok(h) if (1..=168).contains(&h) => h,
                _ => {
                    return render_err("Approval expiry must be between 1 and 168 hours.".into())
                        .await
                }
            }
        };
        Some(ApprovalRule {
            required,
            approvers,
            ttl_seconds: hours * 3600,
        })
    } else {
        None
    };
    let gates: Vec<String> = input
        .gates
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if !state.gates.configured(org, &gates) {
        return render_err(
            "One or more named pre-sign gates are not configured on this server.".into(),
        )
        .await;
    }
    let attestation_key = if input.attestation_key.trim().is_empty() {
        None
    } else {
        match Uuid::parse_str(input.attestation_key.trim()) {
            Ok(id) if !id.is_nil() => Some(id),
            _ => return render_err("Invalid attestation key selection.".into()).await,
        }
    };
    let Some(key_record) = tenant.key(input.key).await? else {
        return render_err("Selected signing key was not found.".into()).await;
    };
    let Some(backend) = state.keys.as_ref() else {
        return render_err("No signing key backend is configured.".into()).await;
    };
    let policy = Policy {
        id: Uuid::new_v4(),
        name: input.name.trim().to_string(),
        project: input.project,
        key: input.key,
        purpose,
        claims,
        algorithms: vec![key_record.key.algorithm],
        timestamp,
        approval,
        gates,
        attestation: attestation_key.is_some(),
        attestation_key,
    };
    let lab = state.mode == crate::config::Mode::Lab || backend.backend.is_lab();
    match tenant
        .create_policy(&credential.principal.actor, &policy, lab)
        .await
    {
        Ok(()) => Ok(Redirect::to(&format!("/orgs/{org}/policies")).into_response()),
        Err(brigalow_store::Error::Conflict) => {
            render_err("A policy with that name already exists in this project.".into()).await
        }
        Err(brigalow_store::Error::Invalid | brigalow_store::Error::NotFound) => {
            render_err("Policy rejected. Check that the key is active, belongs to the chosen project, matches the policy purpose, and meets production trust requirements.".into()).await
        }
        Err(other) => Err(other.into()),
    }
}

#[derive(Deserialize)]
pub struct CreateWindowForm {
    csrf: String,
    key: Uuid,
    name: String,
    duration_hours: String,
    #[serde(default)]
    cap: String,
}

pub async fn create_window_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(input): Form<CreateWindowForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    if !credential.principal.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let can_manage_projects = credential.principal.allows(Action::ManageProject);
    let render_err = |msg: String| async {
        let shell = Shell::load(&state, org, &credential, "policies").await?;
        let projects = tenant.projects().await?;
        let keys = tenant.keys().await?;
        let policies = tenant.policies().await?;
        let windows = tenant.windows().await?;
        Ok::<_, WebError>(
            (
                StatusCode::UNPROCESSABLE_ENTITY,
                html(
                    policies_view(
                        shell,
                        &projects,
                        &keys,
                        &policies,
                        &windows,
                        can_manage_projects,
                        true,
                        auth::now(),
                        None,
                        Some(msg),
                    )
                    .render(),
                )?,
            )
                .into_response(),
        )
    };
    let Some(key) = tenant.key(input.key).await? else {
        return render_err("Selected offline key was not found.".into()).await;
    };
    let Ok(hours) = input.duration_hours.trim().parse::<i64>() else {
        return render_err("Duration must be a whole number of hours (1 to 720).".into()).await;
    };
    if !(1..=720).contains(&hours) {
        return render_err("Duration must be between 1 and 720 hours.".into()).await;
    }
    let cap = if input.cap.trim().is_empty() {
        None
    } else {
        match input.cap.trim().parse::<u32>() {
            Ok(c) if (1..=10_000).contains(&c) => Some(c),
            _ => return render_err("Signature cap must be between 1 and 10,000.".into()).await,
        }
    };
    let starts_at = auth::now();
    let window = ReleaseWindow {
        id: Uuid::new_v4(),
        name: input.name.trim().to_string(),
        project: key.project,
        key: key.key.id,
        starts_at,
        ends_at: starts_at.saturating_add(hours * 3600),
        cap,
        used: 0,
        closed: false,
    };
    match tenant
        .create_window(&credential.principal.actor, &window)
        .await
    {
        Ok(()) => Ok(Redirect::to(&format!("/orgs/{org}/policies")).into_response()),
        Err(brigalow_store::Error::Conflict) => {
            render_err("That key already has an overlapping release window.".into()).await
        }
        Err(brigalow_store::Error::Invalid | brigalow_store::Error::NotFound) => render_err(
            "Release window rejected. Check the name and confirm the key is active and offline."
                .into(),
        )
        .await,
        Err(other) => Err(other.into()),
    }
}

#[derive(Deserialize)]
pub struct CloseWindowForm {
    csrf: String,
}

pub async fn close_window_form(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    headers: HeaderMap,
    Form(input): Form<CloseWindowForm>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    web::csrf(&credential, Some(&input.csrf))?;
    if !credential.principal.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    state
        .store
        .tenant(org)
        .close_window(id, &credential.principal.actor)
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/policies")).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_chain_parser_validates_and_rejects_malformed_input() {
        assert!(parse_pem_chain("").is_err());
        assert!(parse_pem_chain("not a pem").is_err());
        assert!(parse_pem_chain("-----BEGIN CERTIFICATE-----\nabc").is_err());
        assert!(
            parse_pem_chain("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
                .is_err()
        );
    }

    #[test]
    fn claims_line_parser_trims_and_rejects_malformed_lines() {
        let parsed =
            parse_claims_lines("  issuer = https://gitlab.com \n\n ref = refs/heads/main ")
                .unwrap();
        assert_eq!(
            parsed.get("issuer").map(String::as_str),
            Some("https://gitlab.com")
        );
        assert_eq!(
            parsed.get("ref").map(String::as_str),
            Some("refs/heads/main")
        );
        assert!(parse_claims_lines("missing-equals").is_err());
        assert!(parse_claims_lines("=empty-key").is_err());
    }
}
