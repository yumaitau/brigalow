//! Browser pages for keys, certificates, signing policies and release windows.
//! Public metadata and custodian/administrator lifecycle actions only — never exports private keys.
use crate::{
    auth,
    keys::KeyService,
    outcome::When,
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::{
    approvals::{Rule as ApprovalRule, ANY_REVIEWER},
    keys::{Algorithm, KeyRecord, KeyState},
    policy::{Policy, Timestamp},
    rbac::{Action, Principal, Role},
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

fn algorithm_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::Rsa3072 => "rsa3072",
        Algorithm::P256 => "p256",
        Algorithm::Ed25519 => "ed25519",
    }
}

pub(crate) fn purpose_label(purpose: Purpose) -> &'static str {
    match purpose {
        Purpose::Test => "Tests",
        Purpose::Release => "Releases",
        Purpose::Attestation => "Build records",
        Purpose::Intake => "Uploaded files",
    }
}

pub(crate) fn trust_view(key: &KeyRecord) -> (&'static str, &'static str) {
    if key.chain.is_empty() && key.trust == TrustTier::Untrusted {
        return ("", "No certificate yet");
    }
    match key.trust {
        TrustTier::Private => ("ok", "Self-hosted trust"),
        TrustTier::ExternalCa => ("ok", "External CA"),
        TrustTier::Lab => ("warn", "Lab only"),
        TrustTier::Untrusted => ("bad", "Untrusted"),
    }
}

pub(crate) fn state_view(state: KeyState) -> (&'static str, &'static str) {
    match state {
        KeyState::Active => ("ok", "Active"),
        KeyState::Certified => ("", "Ready to activate"),
        KeyState::Generated => ("", "Not active yet"),
        KeyState::Disabled => ("warn", "Disabled"),
        KeyState::Retired => ("", "Retired"),
    }
}

/// Keys and policies say how releases are protected, so only people who look after them, and auditors, see them.
pub(crate) fn may_see(principal: &Principal) -> bool {
    [Action::Audit, Action::ManageKey, Action::ManageProject]
        .into_iter()
        .any(|action| principal.allows(action))
}
fn readable(principal: &Principal) -> Result<()> {
    may_see(principal)
        .then_some(())
        .ok_or(WebError(StatusCode::FORBIDDEN))
}

/// A badge's colour and words for a certificate's dates, and whether someone needs to act.
fn dates(from: i64, to: i64, now: i64) -> (&'static str, String, bool) {
    if now >= to {
        return ("bad", "Expired".into(), true);
    }
    if now < from {
        return ("warn", "Not valid yet".into(), true);
    }
    let remaining = to.saturating_sub(now);
    let days = (remaining / 86_400).max(1);
    let unit = if days == 1 { "day" } else { "days" };
    if remaining <= EXPIRY_WARN_SECS {
        ("warn", format!("Expires in {days} {unit}"), true)
    } else {
        ("ok", format!("{days} {unit} left"), false)
    }
}
/// Microsoft replaces an Artifact Signing certificate every day, so the stored one's dates mean nothing.
fn renews_itself(key: &KeyRecord) -> bool {
    !key.profile_ekus.is_empty()
}
pub(crate) fn expiry_status(key: &KeyRecord, now: i64) -> (&'static str, String, bool) {
    if renews_itself(key) {
        return ("ok", "Renews itself".into(), false);
    }
    match certificates::inspect_chain(&key.chain).first() {
        Some(leaf) => dates(leaf.not_before, leaf.not_after, now),
        // Attestation keys never have one.
        None if key.key.purpose == Purpose::Attestation => ("", "Not needed".into(), false),
        None => ("", "None yet".into(), false),
    }
}
/// How many of these certificates have ended, or will within 30 days.
pub(crate) fn ending_soon(certificates_in_use: Vec<Vec<u8>>, now: i64) -> usize {
    certificates_in_use
        .into_iter()
        .filter_map(|der| certificates::inspect_chain(&[der]).into_iter().next())
        .filter(|leaf| dates(leaf.not_before, leaf.not_after, now).2)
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
    /// What keys can be made here. None means they're made in Azure and added by their ID.
    pub makes: Vec<(&'static str, &'static str)>,
    pub entered: Entered,
    pub can_manage_keys: bool,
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
    /// It signs uploaded files, so there's a list of them.
    pub signs_uploads: bool,
    pub offline: bool,
    pub state_tone: &'static str,
    pub state_label: &'static str,
    pub trust_tone: &'static str,
    pub trust_label: &'static str,
    pub anchor: Option<String>,
    pub public_fingerprint: String,
    pub certs: Vec<CertView>,
    pub policies: Vec<BoundPolicy>,
    pub can_manage_keys: bool,
    pub managed: bool,
    /// The certificate is replaced by the service that holds the key.
    pub renews: bool,
    pub attests: bool,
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
    pub key_note: &'static str,
    pub timestamp: &'static str,
    pub approval: String,
    /// What uploads use it for, if it's a policy for uploads.
    pub uploads: Option<&'static str>,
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

pub(crate) struct Reviewer {
    pub actor: String,
    pub name: String,
    pub login: String,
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
    pub active_keys: Vec<KeyOption>,
    pub attestation_keys: Vec<KeyOption>,
    pub offline_keys: Vec<KeyOption>,
    pub reviewers: Vec<Reviewer>,
    pub entered: Entered,
    pub entered_window: Entered,
    pub can_manage_projects: bool,
    pub can_manage_keys: bool,
    pub notice: Option<(String, String)>,
    pub error: Option<String>,
}

/// With only one project, its name on every row would say nothing.
fn several<'a>(mut projects: impl Iterator<Item = &'a String>) -> bool {
    let first = projects.next();
    projects.any(|p| Some(p) != first)
}
impl KeysTemplate {
    fn several_projects(&self) -> bool {
        several(self.rows.iter().map(|k| &k.project))
    }
}
impl PoliciesTemplate {
    fn several_projects(&self) -> bool {
        let windows = self.windows.iter().map(|w| &w.project);
        several(self.policies.iter().map(|p| &p.project).chain(windows))
    }
}

/// What someone typed into a form, so they don't lose it when something needs fixing.
#[derive(Default)]
pub(crate) struct Entered(Vec<(String, String)>);
impl Entered {
    pub(crate) fn of<'a>(&'a self, name: &str, otherwise: &'a str) -> &'a str {
        if self.0.is_empty() {
            return otherwise;
        }
        self.0
            .iter()
            .find(|(n, _)| n == name)
            .map_or("", |(_, v)| v.as_str())
    }
    /// Whether somebody has filled in this form, so it opens again with what they typed.
    pub(crate) fn any(&self) -> bool {
        !self.0.is_empty()
    }
    pub(crate) fn has(&self, name: &str, value: &str) -> bool {
        self.0.iter().any(|(n, v)| n == name && v == value)
    }
}
impl Entered {
    fn one(&self, name: &str) -> &str {
        self.of(name, "").trim()
    }
    /// The form repeats a field for each ticked box, so forms are read as pairs.
    fn read(fields: Vec<(String, String)>) -> Result<Self> {
        if fields.is_empty() || fields.len() > 100 {
            return Err(WebError(StatusCode::BAD_REQUEST));
        }
        Ok(Self(fields))
    }
}
/// What just happened, after a form sends someone back to a page.
#[derive(Deserialize, Default)]
pub struct Done {
    #[serde(default)]
    done: String,
}
impl Done {
    fn notice(&self) -> Option<(String, String)> {
        let (heading, detail) = match self.done.as_str() {
            "key" => ("Key added", "It can\u{2019}t sign anything yet. The next step is below."),
            "policy" => ("Policy created", "Pipelines can use it now. For files uploaded to Brigalow, ask whoever runs the server to put its name in the settings."),
            "opened" => ("Release window open", "The key can sign until the window closes."),
            "closed" => ("Release window closed", "The key can\u{2019}t sign again until someone opens another one."),
            _ => return None,
        };
        Some((heading.into(), detail.into()))
    }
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
    service: Option<&KeyService>,
    can_manage_keys: bool,
    now: i64,
    entered: Entered,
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
            let (trust_tone, trust_label) = trust_view(k);
            let (expiry_tone, expiry_label, needs_attention) = expiry_status(k, now);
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
                anchor: k.anchor.clone().unwrap_or_default(),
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
        backend_id: service.map(|s| s.id.clone()).unwrap_or_default(),
        makes: service
            .map(|s| s.backend.makes())
            .unwrap_or_default()
            .iter()
            .map(|a| (algorithm_name(*a), algorithm_label(*a)))
            .collect(),
        entered,
        can_manage_keys,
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
    let (trust_tone, trust_label) = trust_view(record);
    let raw_certs = certificates::inspect_chain(&record.chain);
    let certs = raw_certs
        .into_iter()
        .enumerate()
        .map(|(idx, c)| {
            let (expiry_tone, expiry_label, _) = if renews_itself(record) {
                ("ok", "Renews itself".to_string(), false)
            } else {
                dates(c.not_before, c.not_after, now)
            };
            CertView {
                role: if idx == 0 {
                    "Signing certificate"
                } else {
                    "Issuer\u{2019}s certificate"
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
            }
        })
        .collect();
    let can_certify = matches!(record.state, KeyState::Generated | KeyState::Certified)
        && record.key.purpose != Purpose::Attestation;
    let can_activate = record.clone().activate();
    let waiting = matches!(record.state, KeyState::Generated | KeyState::Certified);
    let activate_hint = (waiting && !can_activate).then(|| {
        "Import a certificate from an issuer this server trusts. Then you can activate the key."
            .to_string()
    });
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
        signs_uploads: record.key.purpose == Purpose::Intake && shell.scripts,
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
        certs,
        policies: bound,
        can_manage_keys,
        managed,
        renews: renews_itself(record),
        attests: record.key.purpose == Purpose::Attestation,
        can_csr: can_certify && !managed,
        can_import: can_certify,
        can_activate,
        activate_hint,
        can_disable: record.state != KeyState::Retired,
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
    in_use: &[(Uuid, String, bool)],
    reviewers: Vec<Reviewer>,
    (entered, entered_window): (Entered, Entered),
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
            // The key's own page has the rest. Here, only what someone should notice.
            let key_note = key_map
                .get(&p.key)
                .map_or("Key missing", |k| match trust_view(k) {
                    ("ok", ..) => "",
                    (_, label, ..) => label,
                });
            let approval = match &p.approval {
                None => "No reviewer".to_string(),
                Some(rule) => {
                    let hours = (rule.ttl_seconds / 3600).max(1);
                    let who = if rule.any_reviewer() {
                        format!(
                            "{} {}",
                            rule.required,
                            if rule.required == 1 {
                                "approver"
                            } else {
                                "approvers"
                            }
                        )
                    } else {
                        match rule.approvers.len() {
                            1 => "1 named person".into(),
                            n => format!("{} of {n} named people", rule.required),
                        }
                    };
                    let unit = if hours == 1 { "hour" } else { "hours" };
                    format!("{who}, within {hours} {unit}")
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
                key_note,
                timestamp,
                approval,
                uploads: (p.purpose == Purpose::Intake).then(|| {
                    let used = |(project, name, _): &&(Uuid, String, bool)| {
                        *project == p.project && *name == p.name
                    };
                    match in_use.iter().find(used) {
                        Some((_, _, false)) => "In use for uploads that pass every check",
                        Some((_, _, true)) => "In use for uploads a person has to approve",
                        None => "Not in use for uploads",
                    }
                }),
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
                ("warn", "Limit reached")
            } else {
                ("ok", "Open now")
            };
            let usage = match w.cap {
                Some(cap) => format!("{} of {}", w.used, cap),
                None => format!("{}, no limit", w.used),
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
                "{}, {}, {} ({})",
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
                "{}, {} ({})",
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
                "{}, {}, {} ({})",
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
        active_keys,
        attestation_keys,
        offline_keys,
        reviewers,
        entered,
        entered_window,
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
    readable(&credential.principal)?;
    let tenant = state.store.tenant(org);
    let shell = Shell::load(&state, org, &credential, "keys").await?;
    let keys = tenant.keys().await?;
    let projects = tenant.projects().await?;
    html(
        keys_view(
            shell,
            &keys,
            &projects,
            state.keys.as_ref(),
            credential.principal.allows(Action::ManageKey),
            auth::now(),
            Entered::default(),
            None,
        )
        .render(),
    )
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
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    let entered = Entered::read(fields)?;
    web::csrf(&credential, Some(entered.one("csrf")))?;
    if !credential.principal.allows(Action::ManageKey) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.tenant(org);
    let render_err = |msg: String| async {
        let shell = Shell::load(&state, org, &credential, "keys").await?;
        let page = keys_view(
            shell,
            &tenant.keys().await?,
            &tenant.projects().await?,
            state.keys.as_ref(),
            true,
            auth::now(),
            Entered(entered.0.clone()),
            Some(msg),
        );
        let page = html(page.render())?;
        Ok::<_, WebError>((StatusCode::UNPROCESSABLE_ENTITY, page).into_response())
    };
    let project = Uuid::parse_str(entered.one("project")).unwrap_or_default();
    if tenant.project_name(project).await?.is_none() {
        return render_err("Choose a project.".into()).await;
    }
    let Some(service) = state.keys.as_ref() else {
        return render_err(
            "This server has nowhere to keep keys yet. Whoever runs it needs to connect an HSM."
                .into(),
        )
        .await;
    };
    let offline = entered.has("offline", "1");
    // Azure's keys are described in the server's settings, so there's nothing else to ask for.
    let remote = service.backend.makes().is_empty();
    let (remote_key, algorithm, purpose) = if remote {
        let id = Uuid::parse_str(entered.one("remote_key")).unwrap_or_default();
        let backend = service.backend.clone();
        let found = tokio::task::spawn_blocking(move || backend.remote_key(id, org, project))
            .await
            .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?;
        match found {
            Ok(key) => (Some(id), key.algorithm, key.purpose),
            Err(_) => return render_err("The server\u{2019}s settings have no key with that ID for this project. Check both with whoever runs the server.".into()).await,
        }
    } else {
        let Some(algorithm) = parse_algorithm(entered.one("algorithm"))
            .filter(|a| service.backend.makes().contains(a))
        else {
            return render_err("Choose an algorithm from the list.".into()).await;
        };
        let Some(purpose) = parse_purpose(entered.one("purpose")) else {
            return render_err("Choose what the key is for.".into()).await;
        };
        (None, algorithm, purpose)
    };
    if state.mode == crate::config::Mode::Lab && purpose == Purpose::Release {
        return render_err("This is a test server, so it can\u{2019}t have release keys.".into())
            .await;
    }
    if purpose == Purpose::Attestation && offline {
        return render_err("A key for build records can\u{2019}t be offline.".into()).await;
    }
    let backend = service.backend.clone();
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
            return render_err(
                if remote {
                    "Azure didn\u{2019}t answer for that key. Check that it\u{2019}s enabled there, then try again."
                } else {
                    "The HSM couldn\u{2019}t make that key. Check that it\u{2019}s connected and has room, then try again."
                }
                .into(),
            )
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
                render_err("That key has been added already.".into()).await
            }
            other => Err(other.into()),
        };
    }
    Ok(Redirect::to(&format!("/orgs/{org}/keys/{key_id}?done=key")).into_response())
}

pub async fn key_page(
    State(state): State<AppState>,
    Path((org, id)): Path<(Uuid, Uuid)>,
    Query(done): Query<Done>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    readable(&credential.principal)?;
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
            done.notice(),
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
            return Err("Part of the certificate is missing. Copy it again, including the END CERTIFICATE line.");
        };
        let end = end_rel + "-----END CERTIFICATE-----".len();
        let block = &after_start[..end];
        if chain.len() >= 10 {
            return Err("Paste 10 certificates or fewer.");
        }
        let cert = x509_cert::Certificate::from_pem(block)
            .map_err(|_| "One of those certificates can\u{2019}t be read. Copy it again.")?;
        let der = cert
            .to_der()
            .map_err(|_| "One of those certificates can\u{2019}t be read. Copy it again.")?;
        if der.len() > 65_536 {
            return Err("One of those certificates is too big.");
        }
        chain.push(der);
        rest = &after_start[end..];
    }
    if chain.is_empty() {
        return Err(
            "Paste the certificate, including its BEGIN CERTIFICATE and END CERTIFICATE lines.",
        );
    }
    Ok(chain)
}

/// Brigalow has already stopped using the key. This stops it in the HSM too, and says so if that didn't work.
async fn stopped(
    service: &KeyService,
    record: &KeyRecord,
    heading: &str,
    detail: &str,
) -> Result<(Option<(String, String)>, Option<String>)> {
    let (backend, key) = (service.backend.clone(), record.key.clone());
    let refused = tokio::task::spawn_blocking(move || backend.disable(&key))
        .await
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))?
        .is_err();
    let notice = Some((heading.to_string(), detail.to_string()));
    let warning = refused.then(|| {
        "The HSM didn\u{2019}t confirm that the key is disabled there. Brigalow won\u{2019}t use it, but check the key in the HSM itself.".to_string()
    });
    Ok((notice, warning))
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
            Some("This key is in a different HSM from the one this server uses.".into()),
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
                    Some("You can only make a certificate request for a signing key that isn\u{2019}t active yet.".into()),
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
                    Some("Enter a name such as CN=Example Code Signing, O=Example.".into()),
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
                            "Certificate request ready".into(),
                            "Send it to whoever issues your certificates. When they send the certificate back, import it below.".into(),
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
                        "That didn\u{2019}t work. Write the name like this: CN=Example Code Signing, O=Example."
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
                    Some("You can only import a certificate before the key is active.".into()),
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
                        Some("Artifact Signing didn\u{2019}t send its certificate. Try again in a few minutes.".into()),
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
                        Some(
                            "Artifact Signing sent a certificate Brigalow couldn\u{2019}t check."
                                .into(),
                        ),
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
                    Some("That certificate can\u{2019}t be used. It must be for this key, in date and allowed to sign code. Put it first, then its issuers in order.".into()),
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
                    Some(
                        "That certificate comes from an issuer this server doesn\u{2019}t trust."
                            .into(),
                    ),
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
                    "Certificate imported".into(),
                    "Check its details below. If they\u{2019}re right, activate the key.".into(),
                )),
                None,
            )
            .await
        }
        "activate" => {
            let mut activated = record.clone();
            if !activated.activate() {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("This key can\u{2019}t be activated yet. Import a certificate from an issuer this server trusts first.".into()),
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
                chain.is_ok_and(|c| crate::keys::verify_managed(service, &activated, &c).is_ok())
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
                    Some("Nothing changed. The key\u{2019}s HSM or service didn\u{2019}t confirm it holds this key, so check that it\u{2019}s available and try again.".into()),
                )
                .await;
            }
            tenant
                .update_key(&credential.principal.actor, "key.activated", &activated)
                .await?;
            record = activated;
            record.revision = record.revision.saturating_add(1);
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Key activated".into(),
                    "An administrator can now use it in a signing policy.".into(),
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
                    Some("This key is retired already.".into()),
                )
                .await;
            }
            record.state = KeyState::Disabled;
            tenant
                .update_key(&credential.principal.actor, "key.disabled", &record)
                .await?;
            record.revision = record.revision.saturating_add(1);
            let (notice, error) = stopped(
                service,
                &record,
                "Key disabled",
                "Brigalow won\u{2019}t sign anything with it from now on.",
            )
            .await?;
            render_page(StatusCode::OK, &record, None, notice, error).await
        }
        "retire" => {
            if record.state != KeyState::Disabled {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("Disable the key first, then retire it.".into()),
                )
                .await;
            }
            record.state = KeyState::Retired;
            tenant
                .update_key(&credential.principal.actor, "key.retired", &record)
                .await?;
            record.revision = record.revision.saturating_add(1);
            let (notice, error) = stopped(
                service,
                &record,
                "Key retired",
                "It can\u{2019}t be used again.",
            )
            .await?;
            render_page(StatusCode::OK, &record, None, notice, error).await
        }
        _ => Err(WebError(StatusCode::BAD_REQUEST)),
    }
}

pub async fn policies_list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(done): Query<Done>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    readable(&credential.principal)?;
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
            &crate::intake::policies_in_use(&state, org),
            reviewers(&tenant).await?,
            Default::default(),
            credential.principal.allows(Action::ManageProject),
            credential.principal.allows(Action::ManageKey),
            auth::now(),
            done.notice(),
            None,
        )
        .render(),
    )
}

fn parse_claims_lines(raw: &str) -> std::result::Result<BTreeMap<String, String>, &'static str> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err("Write each line under Only these pipelines as name=value, such as ref=refs/heads/main.");
        };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() || v.is_empty() {
            return Err("Each line under Only these pipelines needs a name and a value, such as ref=refs/heads/main.");
        }
        if map.insert(k.to_string(), v.to_string()).is_some() {
            return Err(
                "Only these pipelines has the same name twice. Each name can have one value.",
            );
        }
    }
    Ok(map)
}

/// People who could be named as a reviewer: they have the Approver role and aren't blocked.
async fn reviewers(tenant: &brigalow_store::Tenant) -> Result<Vec<Reviewer>> {
    Ok(tenant
        .users()
        .await?
        .into_iter()
        .filter(|u| !u.access.blocked && u.roles().contains(&Role::Approver))
        .map(|u| Reviewer {
            login: u.login.unwrap_or_default(),
            actor: u.actor,
            name: u.name,
        })
        .collect())
}

pub async fn create_policy_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    let entered = Entered::read(fields)?;
    let one = |name: &str| entered.one(name);
    web::csrf(&credential, Some(one("csrf")))?;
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
                        &crate::intake::policies_in_use(&state, org),
                        reviewers(&tenant).await?,
                        (Entered(entered.0.clone()), Entered::default()),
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
    let timestamp = match one("timestamp") {
        "required" => Timestamp::Required,
        "optional" => Timestamp::Optional,
        "disabled" => Timestamp::Disabled,
        _ => return render_err("Choose whether signatures need a timestamp.".into()).await,
    };
    if timestamp == Timestamp::Required && state.tsa.is_none() {
        return render_err(
            "This server has no timestamp service, so a policy can\u{2019}t insist on timestamps."
                .into(),
        )
        .await;
    }
    let claims = match parse_claims_lines(one("claims")) {
        Ok(c) => c,
        Err(msg) => return render_err(msg.into()).await,
    };
    let approval = match one("review") {
        "none" => None,
        review @ ("anyone" | "named") => {
            let Ok(required) = one("required").parse::<u16>() else {
                return render_err("Enter how many people must approve.".into()).await;
            };
            let hours = one("hours").parse::<u32>().unwrap_or(0);
            if !(1..=168).contains(&hours) {
                return render_err("Give reviewers from 1 to 168 hours (a week) to decide.".into())
                    .await;
            }
            let approvers = if review == "anyone" {
                if !one("approver").is_empty() {
                    return render_err("You ticked people, but chose Anyone with the Approver role. Choose Only the people ticked below, or untick them.".into()).await;
                }
                vec![ANY_REVIEWER.to_string()]
            } else {
                let mut chosen: Vec<String> = entered
                    .0
                    .iter()
                    .filter(|(n, _)| n == "approver")
                    .map(|(_, v)| v.clone())
                    .collect();
                chosen.sort_unstable();
                chosen.dedup();
                let able = reviewers(&tenant).await?;
                if chosen.iter().any(|c| !able.iter().any(|a| a.actor == *c)) {
                    return render_err(
                        "Someone you chose no longer has the Approver role. Choose again.".into(),
                    )
                    .await;
                }
                chosen
            };
            let rule = ApprovalRule {
                required,
                approvers,
                ttl_seconds: hours * 3600,
            };
            if !rule.valid() {
                return render_err(
                    if required == 0 {
                        "At least 1 person must approve."
                    } else if review == "named" {
                        "Tick at least as many people as must approve, and no more than 32."
                    } else {
                        "No more than 32 people can be asked to approve."
                    }
                    .into(),
                )
                .await;
            }
            Some(rule)
        }
        _ => return render_err("Choose who approves requests.".into()).await,
    };
    let gates: Vec<String> = one("gates")
        .split([',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if !state.gates.configured(org, &gates) {
        return render_err(
            "This server has no check with one of those names. Whoever runs it can tell you which ones it has.".into(),
        )
        .await;
    }
    let attestation_key = match one("attestation_key") {
        "" => None,
        id => match Uuid::parse_str(id) {
            Ok(id) if !id.is_nil() => Some(id),
            _ => return render_err("Choose a key for build records from the list.".into()).await,
        },
    };
    let key_record = match Uuid::parse_str(one("key")) {
        Ok(id) => tenant.key(id).await?,
        Err(_) => None,
    };
    let Some(key_record) = key_record else {
        return render_err("Choose a key.".into()).await;
    };
    let purpose = key_record.key.purpose;
    let name = one("name").to_string();
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    if name.is_empty() || name.len() > 64 || !name.bytes().all(plain) {
        return render_err(
            "Give the policy a name using only small letters, numbers and dashes, such as windows-release.".into(),
        )
        .await;
    }
    let missing: Vec<&str> = ["repository", "ref", "environment"]
        .into_iter()
        .filter(|c| !claims.contains_key(*c))
        .collect();
    let protected = claims.get("ref_protected").is_some_and(|v| v == "true");
    if purpose == Purpose::Release && !(missing.is_empty() && protected) {
        return render_err("A release policy must say which pipelines can use it. Under Only these pipelines, add lines for repository, ref and environment, and the line ref_protected=true.".into()).await;
    }
    let Some(backend) = state.keys.as_ref() else {
        return render_err(
            "This server has nowhere to keep keys yet. Whoever runs it needs to connect an HSM."
                .into(),
        )
        .await;
    };
    let policy = Policy {
        id: Uuid::new_v4(),
        name,
        // A key belongs to one project, and so do its policies.
        project: key_record.project,
        key: key_record.key.id,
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
        Ok(()) => Ok(Redirect::to(&format!("/orgs/{org}/policies?done=policy")).into_response()),
        Err(brigalow_store::Error::Conflict) => {
            render_err("This project already has a policy with that name.".into()).await
        }
        Err(brigalow_store::Error::Invalid | brigalow_store::Error::NotFound) => {
            render_err("That key can\u{2019}t be used in a policy. It must be active and have a certificate from an issuer this server trusts.".into()).await
        }
        Err(other) => Err(other.into()),
    }
}

pub async fn create_window_form(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let credential = web::session(&state, &headers, org).await?;
    let entered = Entered::read(fields)?;
    web::csrf(&credential, Some(entered.one("csrf")))?;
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
                        &crate::intake::policies_in_use(&state, org),
                        reviewers(&tenant).await?,
                        (Entered::default(), Entered(entered.0.clone())),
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
    let chosen = Uuid::parse_str(entered.one("key")).unwrap_or_default();
    let Some(key) = tenant.key(chosen).await? else {
        return render_err("Choose an offline key.".into()).await;
    };
    let Ok(hours) = entered.one("duration_hours").parse::<i64>() else {
        return render_err("Enter how many hours to open it for, from 1 to 168 (a week).".into())
            .await;
    };
    if !(1..=168).contains(&hours) {
        return render_err("A release window can be open for 1 to 168 hours (a week).".into())
            .await;
    }
    let cap = if entered.one("cap").is_empty() {
        None
    } else {
        match entered.one("cap").parse::<u32>() {
            Ok(c) if (1..=10_000).contains(&c) => Some(c),
            _ => {
                return render_err("The most signatures must be a number from 1 to 10,000.".into())
                    .await
            }
        }
    };
    let starts_at = auth::now();
    let window = ReleaseWindow {
        id: Uuid::new_v4(),
        name: entered.one("name").to_string(),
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
        Ok(()) => Ok(Redirect::to(&format!("/orgs/{org}/policies?done=opened")).into_response()),
        Err(brigalow_store::Error::Conflict) => {
            render_err("That key already has a release window at that time.".into()).await
        }
        Err(brigalow_store::Error::Invalid | brigalow_store::Error::NotFound) => {
            render_err(
                "Give the window a name of up to 200 characters, and choose an active offline key."
                    .into(),
            )
            .await
        }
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
    Ok(Redirect::to(&format!("/orgs/{org}/policies?done=closed")).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_project_is_only_named_when_there_are_several() {
        let several = |names: &[&str]| {
            let names: Vec<_> = names.iter().map(|n| n.to_string()).collect();
            several(names.iter())
        };
        assert!(!several(&[]) && !several(&["a"]) && !several(&["a", "a"]));
        assert!(several(&["a", "b"]) && several(&["a", "a", "b"]));
    }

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
