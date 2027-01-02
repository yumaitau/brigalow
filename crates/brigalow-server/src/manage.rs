//! Browser pages for keys, certificates, signing policies and release windows.
//! Public metadata and custodian/administrator lifecycle actions only — never exports private keys.
use crate::{
    auth,
    intake::{InUse, Uses},
    keys::KeyService,
    outcome::When,
    people::Services,
    revocation::Said,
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
    approvals::{
        group_entry, group_of, group_parts, valid_group_id, Rule as ApprovalRule, ANY_REVIEWER,
        GROUP_PREFIX, MAX_GROUP_CHARS,
    },
    keys::{binding_allowed, Algorithm, DigestAlgorithm, KeyRecord, KeyState},
    policy::{Policy, Timestamp},
    rbac::{Action, Principal, Role},
    windows::ReleaseWindow,
    Purpose, TrustTier,
};
use brigalow_crypto::{artifact_signing, certificates};
use brigalow_store::Why;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

/// Replacing a key takes about two months, because other teams have to act too. Emails start then as well.
pub(crate) const EXPIRY_WARN_DAYS: i64 = 60;
const EXPIRY_WARN_SECS: i64 = EXPIRY_WARN_DAYS * 86_400;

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

/// For an active key that somebody turned off where it's kept.
const KEPT_OFF: (&str, &str) = ("bad", "Off where it\u{2019}s kept");
/// The same for one key. With a certificate that can't be used, the label says what's missing. `revoked` is whether the
/// authority has revoked it.
pub(crate) fn key_state(key: &KeyRecord, revoked: bool, now: i64) -> (&'static str, &'static str) {
    if key.state != KeyState::Certified {
        return state_view(key.state);
    }
    if revoked {
        return ("bad", "Certificate revoked");
    }
    if has_ended(key, now) {
        return ("bad", "Certificate expired");
    }
    if key.clone().activate() {
        return state_view(key.state);
    }
    match key.trust {
        // An issuing certificate that wasn't loaded, or a root that the server doesn't have.
        TrustTier::Untrusted => ("warn", "Issuer missing"),
        _ => ("warn", "Can\u{2019}t be activated"),
    }
}
/// What to do about a certificate that can't be activated, for as long as it's there.
fn cannot_activate(key: &KeyRecord, now: i64) -> Option<String> {
    if key.state != KeyState::Certified {
        return None;
    }
    if has_ended(key, now) {
        return Some("This certificate has expired, so the key can\u{2019}t be activated. Ask your authority for a new one, from the same request, and load that.".into());
    }
    let unknown = key.trust == TrustTier::Untrusted && !key.clone().activate();
    let issuer = certificates::unknown_issuer(&key.chain).filter(|_| unknown)?;
    Some(format!("You can\u{2019}t activate the key yet, because this server doesn\u{2019}t know who issued its certificate: \u{201c}{issuer}\u{201d}. Load it again, together with every other certificate you were sent. If that\u{2019}s all of them, whoever runs the server has to add your authority\u{2019}s root certificate first."))
}

/// Keys and policies say how releases are protected, so only people who look after them, and auditors, see them.
const LOOKS_AFTER: [Action; 3] = [Action::Audit, Action::ManageKey, Action::ManageProject];
pub(crate) fn may_see(principal: &Principal) -> bool {
    let mut actions = LOOKS_AFTER.into_iter();
    actions.any(|action| principal.allows_somewhere(action))
}
/// Whether they see the keys and policies of this project.
pub(crate) fn may_see_in(principal: &Principal, project: Uuid) -> bool {
    let mut actions = LOOKS_AFTER.into_iter();
    actions.any(|action| principal.allows_in(action, project))
}
fn readable(principal: &Principal) -> Result<()> {
    may_see(principal)
        .then_some(())
        .ok_or(WebError(StatusCode::FORBIDDEN))
}

/// A badge's colour and words for a certificate's dates, and whether someone needs to act.
pub(crate) fn dates(from: i64, to: i64, now: i64) -> (&'static str, String, bool) {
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
/// Whether a key can't sign any more because its certificate has expired. That's for good: an active key can't be given
/// another certificate.
pub(crate) fn has_ended(key: &KeyRecord, now: i64) -> bool {
    !renews_itself(key)
        && certificates::inspect_chain(&key.chain)
            .first()
            .is_some_and(|leaf| now > leaf.not_after)
}
/// The active keys that applies to.
pub(crate) async fn ended_keys(
    tenant: &brigalow_store::Tenant,
) -> std::result::Result<Vec<Uuid>, brigalow_store::Error> {
    ended_by(tenant, crate::auth::now()).await
}
async fn ended_by(
    tenant: &brigalow_store::Tenant,
    now: i64,
) -> std::result::Result<Vec<Uuid>, brigalow_store::Error> {
    let keys = tenant.active_keys().await?.into_iter();
    Ok(keys
        .filter(|k| has_ended(k, now))
        .map(|k| k.key.id)
        .collect())
}
/// How many seconds apart the server's clock and the database's are, if that's more than two good clocks ever would be.
/// One of them is wrong then, and Brigalow can't tell which.
pub(crate) fn clocks_apart(here: i64, there: i64) -> Option<u64> {
    Some(here.abs_diff(there)).filter(|&apart| apart > 300)
}
/// How far apart they are, from the first minute, for the person who can have it put right. A build's identity is refused
/// when this server is more than half a minute slow, long before anything has to be held back.
pub(crate) fn clocks_drift(here: i64, there: i64) -> Option<String> {
    let apart = Some(here.abs_diff(there)).filter(|&apart| apart >= 60)?;
    Some(match apart / 60 {
        1 => "more than a minute".into(),
        minutes => format!("{minutes} minutes"),
    })
}
/// Closes what can never be signed any more, so nobody has to clear it from their list. Whoever sent it is told, and it
/// can be sent again once there's a new key.
///
/// It can't be undone, so nothing is closed for its certificate while the clocks disagree. `now` is the server's.
pub async fn close_unsignable(
    state: &AppState,
    tenant: &brigalow_store::Whole,
    now: i64,
) -> std::result::Result<(), brigalow_store::Error> {
    let ended = match clocks_apart(now, tenant.clock().await?) {
        None => ended_by(tenant, now).await?,
        Some(apart) => {
            // It's asked every 20 seconds. Once in ten minutes is enough to say so.
            if now % 600 < 20 {
                tracing::warn!(apart, "this server's clock and the database's are too far apart, so no request is closed for its certificate; correct the one that's wrong");
            }
            vec![]
        }
    };
    for request in &tenant.close_unsignable(&ended).await? {
        state.notifications.finished(&state.store, request);
    }
    Ok(())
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
/// Which of these certificates have ended, or will soon.
pub(crate) fn ending_soon(certificates: Vec<(Uuid, Vec<u8>)>, now: i64) -> Vec<Uuid> {
    certificates
        .into_iter()
        .filter(|(_, der)| {
            certificates::inspect_chain(std::slice::from_ref(der))
                .first()
                .is_some_and(|leaf| dates(leaf.not_before, leaf.not_after, now).2)
        })
        .map(|(id, _)| id)
        .collect()
}
/// Keys that uploads have moved on from. They stay active so people can download what they signed, and nobody needs
/// to do anything when their certificates end.
pub(crate) async fn replaced(
    state: &AppState,
    org: Uuid,
) -> std::result::Result<HashSet<Uuid>, brigalow_store::Error> {
    let uploads: Vec<(Uuid, String)> = crate::intake::policies_in_use(state, org)
        .into_iter()
        .map(|(project, name, _)| (project, name))
        .collect();
    let tenant = state.store.whole(org, Why::Keys);
    let keys = tenant.replaced_keys(&uploads).await?;
    Ok(keys.into_iter().collect())
}
/// How many certificates someone needs to replace now, among the keys that this person sees.
pub(crate) async fn to_replace(state: &AppState, p: &Principal) -> Result<usize> {
    let org = p.org_id;
    let certificates = state.store.acting_for(p).active_certificates().await?;
    let theirs = certificates.into_iter();
    let theirs = theirs.filter(|(project, ..)| may_see_in(p, *project));
    let theirs = theirs
        .map(|(_, id, certificate)| (id, certificate))
        .collect();
    let mut ending = ending_soon(theirs, auth::now());
    // This runs for every page, and there's usually nothing to look up.
    if !ending.is_empty() {
        let replaced = replaced(state, org).await?;
        ending.retain(|id| !replaced.contains(id));
    }
    Ok(ending.len())
}

/// Keys that are ready, and that wait for this person because somebody else got them ready. None unless a second key
/// custodian is needed. This runs for every page a custodian opens.
pub(crate) async fn to_activate(state: &AppState, org: Uuid, p: &Principal) -> Result<Vec<Uuid>> {
    let service = state.keys.as_ref();
    let Some(service) = service.filter(|_| state.portal.second_person) else {
        return Ok(vec![]);
    };
    if !p.allows(Action::ManageKey) {
        return Ok(vec![]);
    }
    let (tenant, now) = (state.store.whole(org, Why::Keys), auth::now());
    let mut keys = tenant.unfinished_keys().await?;
    keys.retain(|k| k.backend == service.id && k.clone().activate() && !has_ended(k, now));
    if keys.is_empty() {
        return Ok(vec![]);
    }
    let said = crate::revocation::said(state, &tenant, org, &keys).await?;
    let mut waiting = vec![];
    for key in keys.iter().filter(|k| !said.revoked.contains(&k.key.id)) {
        let by = crate::revocation::prepared_by(state, &tenant, org, key).await?;
        if by.is_some_and(|by| by != p.actor) {
            waiting.push(key.key.id);
        }
    }
    Ok(waiting)
}
pub(crate) fn short_id(id: Uuid) -> String {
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
    /// A few words under the status and the certificate, if there's more to say.
    pub state_note: &'static str,
    pub expiry_note: &'static str,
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
    /// What's left to do before anything can be signed, on a new site.
    pub setup: Option<Vec<SetupStep>>,
    /// Projects that people can upload to, and that can't sign yet because something isn't made.
    pub unready: Vec<MissingIn>,
    /// Keys that uploads need and that don't sign. An expired certificate has a message of its own here.
    pub halt: Option<crate::intake::Halt>,
}
/// One thing to do before the first file can be signed.
pub(crate) struct SetupStep {
    pub title: &'static str,
    /// The same, for the middle of a sentence.
    pub next: &'static str,
    pub detail: &'static str,
    pub link: Option<(String, &'static str)>,
    pub done: bool,
    pub now: bool,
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

/// A certificate request that somebody has made. It isn't kept, but another one for the same key is just as good.
pub(crate) struct Asked {
    pub who: String,
    pub at: When,
    pub subject: Option<String>,
}
/// A public certificate that every computer needs, as a file.
pub(crate) struct ForComputers {
    pub name: String,
    pub what: &'static str,
    pub store: &'static str,
    pub file: String,
    pub link: String,
}
pub(crate) fn for_computers(chain: &[Vec<u8>], root: Option<&[u8]>) -> Vec<ForComputers> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let one = |der: &[u8], what, store, file: String| {
        let read = certificates::inspect_chain(&[der.to_vec()]);
        ForComputers {
            name: read
                .into_iter()
                .next()
                .map(|c| c.subject)
                .unwrap_or_default(),
            what,
            store,
            file,
            link: format!("data:application/pkix-cert;base64,{}", STANDARD.encode(der)),
        }
    };
    let mut all = vec![];
    if let Some(root) = root {
        all.push(one(
            root,
            "Your authority\u{2019}s root",
            "Trusted Root Certification Authorities",
            "root.cer".into(),
        ));
    }
    for (n, der) in chain.iter().enumerate().skip(1) {
        all.push(one(
            der,
            "Issuing certificate",
            "Intermediate Certification Authorities",
            format!("issuing-{n}.cer"),
        ));
    }
    if let Some(der) = chain.first() {
        all.push(one(
            der,
            "Signing certificate",
            "Trusted Publishers",
            "signing.cer".into(),
        ));
    }
    all
}

pub(crate) struct BoundPolicy {
    pub id: Uuid,
    pub name: String,
    pub purpose: &'static str,
    /// What uploads use it for, if it's a policy for uploads.
    pub uploads: Option<&'static str>,
    /// True when the server's upload settings currently use this policy.
    pub in_use: bool,
}

/// What's wrong with a certificate, as its authority sees it.
pub(crate) struct Revoked {
    pub tone: &'static str,
    pub heading: &'static str,
    pub detail: String,
}
impl Revoked {
    pub(crate) fn of(
        said: Option<brigalow_crypto::revocation::Standing>,
        lists: &[String],
    ) -> Option<Self> {
        use brigalow_crypto::revocation::Standing;
        Some(match said? {
            Standing::Good => return None,
            Standing::Revoked => Self {
                tone: "bad",
                heading: "The authority has revoked this certificate",
                detail: "Brigalow doesn\u{2019}t use the key, so nothing more is signed with it, and nobody can download what it signed. Ask the authority why before you do anything else. If somebody could have misused the key, follow SOP 9. You need a new key and a new certificate either way.".into(),
            },
            Standing::Unknown => Self {
                tone: "warn",
                heading: "Brigalow can\u{2019}t tell whether this certificate was revoked",
                detail: format!("It has no current list from the authority that issued it, so files wait. Ask whoever runs Brigalow to look at {}.", lists.join(" and ")),
            },
        })
    }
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
    /// What the Windows team needs. Empty until the key can sign, and for a certificate that changes by itself.
    pub for_computers: Vec<ForComputers>,
    pub policies: Vec<BoundPolicy>,
    /// Names of bound policies currently configured for uploaded files.
    pub in_use_policies: Vec<String>,
    /// "bad" when the key is off or expired, and only then is there a badge.
    pub in_use_tone: &'static str,
    /// Summary shown above bound policies when at least one is in use for uploaded files.
    pub in_use_summary: Option<&'static str>,
    /// How many requests it still has to sign.
    pub waiting: i64,
    /// How many uploaded files it signed, and how many of those have no timestamp.
    pub signed: (i64, i64),
    /// Whether the person looking can list everyone's files. Someone who's only a key custodian can't, and an
    /// empty list would look as if the key had signed nothing.
    pub lists_files: bool,
    /// Whether it can sign, so "Nothing" is worth saying.
    pub active: bool,
    pub can_manage_keys: bool,
    pub managed: bool,
    /// The certificate is replaced by the service that holds the key.
    pub renews: bool,
    pub attests: bool,
    pub can_csr: bool,
    pub can_import: bool,
    pub can_activate: bool,
    pub activate_hint: Option<String>,
    /// The certificate this page shows, for `KeyActionForm::seen`.
    pub seen: String,
    /// Who asked for a certificate last, when and for which name, until there's one that's in use.
    pub asked: Option<Asked>,
    /// Who loaded the certificate, and when.
    pub loaded: Option<(String, When)>,
    /// What to look at before activating it.
    pub doubts: Vec<String>,
    pub can_disable: bool,
    pub can_retire: bool,
    /// What somebody still has to do where the key is kept, once it's turned off here.
    pub stays_on: Option<String>,
    /// Brigalow would use it, and somebody turned it off where it's kept.
    pub kept_off: bool,
    /// What the authority's lists said about the certificate last time, if that's a problem.
    pub revoked: Option<Revoked>,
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
    pub key_note_tone: &'static str,
    pub key_note: String,
    /// Why, if the note doesn't say.
    pub key_why: &'static str,
    pub timestamp: &'static str,
    /// Only said when it isn't SHA-256.
    pub digest: Option<&'static str>,
    pub approval: String,
    /// What uploads use it for, if it's a policy for uploads.
    pub uploads: Option<&'static str>,
    pub claims: Vec<(String, String)>,
    pub gates: String,
    /// Who gets a build record, if anybody does.
    pub build_record: &'static str,
    pub attestation_note_tone: &'static str,
    pub attestation_note: String,
}

pub(crate) struct WindowRow {
    pub id: Uuid,
    pub name: String,
    pub project: String,
    pub key_id: Uuid,
    pub key_short: String,
    pub key_note_tone: &'static str,
    pub key_note: String,
    /// Why, if the note doesn't say.
    pub key_why: &'static str,
    pub status_tone: &'static str,
    pub status_label: &'static str,
    pub status_note: &'static str,
    pub starts_at: When,
    pub ends_at: When,
    pub usage: String,
    pub can_close: bool,
}

pub(crate) struct Reviewer {
    pub actor: String,
    pub name: String,
    pub login: String,
    /// The projects where they can, if it isn't everywhere. They can't be named for another one's key.
    pub only: String,
}

/// A directory group already configured to give the Approver role, offered as a quick choice on the policy form.
pub(crate) struct ApproverGroup {
    /// The entry that goes into the policy.
    pub entry: String,
    /// What people see.
    pub id: String,
    /// The projects where it gives Approver, or empty if for the whole organisation.
    pub only: String,
}

pub(crate) struct KeyOption {
    pub id: Uuid,
    pub label: String,
}

pub(crate) struct Waiting {
    pub id: Uuid,
    pub row: PolicyRow,
    pub timestamp: &'static str,
    /// The reviewers it names, if not anyone with the role will do.
    pub named: Vec<String>,
    pub by: String,
    pub at: When,
    /// The person looking proposed it, so they can't confirm it.
    pub yours: bool,
    /// They make policies for its project. Somebody can see one without that, because they look after every key.
    pub can_decide: bool,
    pub algorithms: Vec<String>,
    pub attestation_key: Option<Uuid>,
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
    pub approver_groups: Vec<ApproverGroup>,
    /// The organisation's sign-in services, if a typed group could be from more than one.
    pub services: Vec<String>,
    /// Names that uploads are set to use, with no policy that they can use behind them.
    pub missing: Vec<String>,
    /// The same for each project, if people can upload to several.
    pub missing_in: Vec<MissingIn>,
    /// Which files can't be signed because of that, and the settings with those names: on Azure, and in config.toml.
    pub missing_for: (&'static str, Vec<(&'static str, &'static str)>),
    /// The ones that do have a policy, but it has no approvers or it's for something else.
    pub unusable: Vec<String>,
    /// Policies that a second administrator has to confirm.
    pub waiting: Vec<Waiting>,
    pub second_person: bool,
    /// Keys that uploads need and that don't sign.
    pub halt: Option<crate::intake::Halt>,
    /// Active keys that can't be in a policy, and why.
    pub left_out: Option<String>,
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
        let waiting = self.waiting.iter().map(|w| &w.row.project);
        let all = self.policies.iter().map(|p| &p.project);
        several(all.chain(windows).chain(waiting))
    }
}

/// What someone typed into a form, so they don't lose it when something needs fixing.
#[derive(Default)]
pub(crate) struct Entered(pub(crate) Vec<(String, String)>);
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
    /// The policy it was about.
    #[serde(default)]
    policy: String,
}
impl Done {
    fn notice(&self) -> Option<(String, String)> {
        let (heading, detail) = match self.done.as_str() {
            "key" => (
                "Key added",
                "It can\u{2019}t sign anything yet. The next step is below.",
            ),
            "proposed" => (
                "Policy proposed",
                "Nothing can use it yet. Another administrator has to confirm it on this page.",
            ),
            "confirmed" => ("Policy confirmed", "It\u{2019}s in the list below."),
            "removed" => ("Proposal removed", "Nothing was ever signed with it."),
            "policy" => ("Policy created", "It\u{2019}s in the list below."),
            "opened" => (
                "Release window open",
                "The key can sign until the window closes.",
            ),
            "closed" => (
                "Release window closed",
                "The key can\u{2019}t sign again until someone opens another one.",
            ),
            _ => return None,
        };
        Some((heading.into(), detail.into()))
    }
}

/// What's true of a policy that somebody has just made, and what's left to do, if anything.
pub(crate) fn what_now(policy: &Policy, in_use: &[InUse], offline: bool) -> String {
    if policy.purpose != Purpose::Intake {
        return match offline {
            true => {
                "Pipelines can use it while a key custodian has a release window open for its key."
            }
            false => "Pipelines can use it now.",
        }
        .into();
    }
    let name = |(project, name, _): &&InUse| *project == policy.project && *name == policy.name;
    // Somebody has to read those files, and nobody would.
    if policy.approval.is_none()
        && in_use
            .iter()
            .filter(name)
            .any(|(.., uses)| uses.by_a_person())
    {
        return "Uploads can\u{2019}t use it. The server\u{2019}s settings want a policy with approvers under this name, and this one has none. Make another one with a new name, and ask whoever runs the server to put that in the settings.".into();
    }
    match upload_use(policy, in_use) {
        (Some(used), true) if offline => format!("{used}. Its key is offline, so nothing is signed until a key custodian opens a release window. Outside one, files fail and have to be uploaded again."),
        (Some(used), true) => format!("{used}. There\u{2019}s nothing else to set up for it."),
        _ => "Uploads don\u{2019}t use it yet. Ask whoever runs the server to put its name in the settings.".into(),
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
    replaced: &HashSet<Uuid>,
    said: &Said,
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
            let revoked = said.revoked.contains(&k.key.id);
            let (mut state_tone, mut state_label) = key_state(k, revoked, now);
            let kept_off = said.kept_off.contains(&k.key.id);
            if kept_off {
                (state_tone, state_label) = KEPT_OFF;
            }
            let (trust_tone, trust_label) = trust_view(k);
            let (mut expiry_tone, mut expiry_label, needs_attention) = expiry_status(k, now);
            if replaced.contains(&k.key.id) {
                expiry_tone = "";
            } else if k.state == KeyState::Active && needs_attention {
                if expiry_tone == "bad" {
                    expired_count += 1;
                } else {
                    expiring_count += 1;
                }
            }
            let mut expiry_note = "";
            if revoked {
                (expiry_tone, expiry_label) = ("bad", "Revoked".into());
            } else if said.unknown.contains(&k.key.id) {
                expiry_tone = "warn";
                expiry_note = "Nobody can say if it was revoked";
            }
            let missing = k.state == KeyState::Certified && state_tone == "warn";
            let state_note = match shell.to_activate.contains(&k.key.id) {
                true => "Waiting for you to activate it",
                false if missing => "Open it to see what to load",
                false if kept_off => "Files wait until it\u{2019}s on again",
                false => "",
            };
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
                state_note,
                expiry_note,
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
        setup: None,
        unready: vec![],
        halt: None,
    }
}

/// What someone should notice about a key referenced by a policy or release window.
/// Non-active key state and leaf certificate expiry take priority over trust tier.
fn policy_key_note(key: Option<&KeyRecord>, said: &Said, now: i64) -> (&'static str, String) {
    let Some(k) = key else {
        return ("bad", "Key missing".into());
    };
    if said.revoked.contains(&k.key.id) && k.state == KeyState::Active {
        return ("bad", "Certificate revoked".into());
    }
    if k.state != KeyState::Active {
        let (_, label) = key_state(k, said.revoked.contains(&k.key.id), now);
        let tone = match k.state {
            KeyState::Disabled | KeyState::Retired => "bad",
            KeyState::Generated | KeyState::Certified => "warn",
            KeyState::Active => "",
        };
        return (tone, label.into());
    }
    if said.kept_off.contains(&k.key.id) {
        return (KEPT_OFF.0, KEPT_OFF.1.into());
    }
    let (expiry_tone, expiry_label, needs_attention) = expiry_status(k, now);
    if expiry_tone != "bad" && said.unknown.contains(&k.key.id) {
        return ("warn", "May be revoked".into());
    }
    if needs_attention {
        return (expiry_tone, expiry_label);
    }
    match trust_view(k) {
        ("ok", _) => ("", String::new()),
        (tone, label) => (tone, label.into()),
    }
}

/// Why a key was turned off, if that was the authority's doing.
fn key_why(key: Uuid, keys: &[KeyRecord], said: &Said) -> &'static str {
    let off = |k: &KeyRecord| matches!(k.state, KeyState::Disabled | KeyState::Retired);
    let key = keys.iter().find(|k| k.key.id == key);
    match key.is_some_and(|k| off(k) && said.revoked.contains(&k.key.id)) {
        true => "Certificate revoked",
        false => "",
    }
}
/// Whether an upload policy is currently configured in the portal settings, and what for.
fn upload_use(policy: &Policy, in_use: &[InUse]) -> (Option<&'static str>, bool) {
    if policy.purpose != Purpose::Intake {
        return (None, false);
    }
    let here = in_use
        .iter()
        .filter(|(project, ..)| *project == policy.project);
    let Some((.., uses)) = here.clone().find(|(_, name, _)| *name == policy.name) else {
        return (Some("Not in use for uploads"), false);
    };
    // Kinds with a policy of their own don't use the one for everything else.
    let own = |is: fn(&Uses) -> bool| here.clone().any(|(.., uses)| is(uses));
    let what = match uses {
        Uses {
            automatic: true, ..
        } => "In use for uploads that pass every check",
        Uses { reviewed: true, .. } => match (own(|u| u.macros), own(|u| u.programs)) {
            (false, false) => "In use for uploads a person has to approve",
            (true, false) => "In use for uploads a person has to approve, except Office macros",
            (false, true) => "In use for uploads a person has to approve, except programs",
            (true, true) => "In use for scripts a person has to approve",
        },
        Uses {
            macros: true,
            programs: true,
            ..
        } => "In use for Office macros and programs",
        Uses { macros: true, .. } => "In use for Office macros",
        _ => "In use for programs",
    };
    (Some(what), true)
}
/// The policies that one project's uploads need and that aren't there, when people can upload to several.
pub(crate) struct MissingIn {
    /// Its name, or its ID if there's no such project.
    pub project: String,
    pub known: bool,
    pub policies: Vec<String>,
    pub needs_key: bool,
}
pub(crate) fn missing_in(
    unready: &[crate::intake::Unready],
    projects: &[(Uuid, String)],
) -> Vec<MissingIn> {
    let one = |u: &crate::intake::Unready| {
        let name = projects.iter().find(|(id, _)| *id == u.project);
        MissingIn {
            project: name.map_or_else(|| u.project.to_string(), |(_, name)| name.clone()),
            known: name.is_some(),
            policies: u.policies.clone(),
            needs_key: u.needs_key,
        }
    };
    unready.iter().map(one).collect()
}
/// Which files can't be signed without these policies, for the start of a sentence, and the options that name them.
fn without(missing: &[&InUse]) -> (&'static str, Vec<(&'static str, &'static str)>) {
    let any = |is: fn(&Uses) -> bool| missing.iter().any(|(.., uses)| is(uses));
    let (all, macros, programs) = (
        any(|u| u.automatic || u.reviewed),
        any(|u| u.macros),
        any(|u| u.programs),
    );
    let what = match (all, macros, programs) {
        (false, true, false) => "Office macros",
        (false, false, true) => "Programs",
        (false, true, true) => "Office macros and programs",
        _ => "Uploads",
    };
    let options = [
        (all, ("--policies", "auto_policy or review_policy")),
        (macros, ("--macro-policy", "macro_policy")),
        (programs, ("--program-policy", "program_policy")),
    ];
    let options = options.into_iter().filter(|(is, _)| *is);
    (what, options.map(|(_, names)| names).collect())
}

impl KeyTemplate {
    /// The request as a file, without another round trip. It isn't secret.
    fn request_link(&self, pem: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine};
        format!("data:application/pkcs10;base64,{}", STANDARD.encode(pem))
    }
    /// Adds what it still has to sign, and which files it signed have no timestamp.
    async fn counted(mut self, state: &AppState, p: &Principal) -> Result<Self> {
        // How many it signed and still has to sign, whoever asks. It all belongs to the key's own project, and a custodian has to
        // know before they turn it off.
        let tenant = state.store.whole(p.org_id, Why::Keys);
        self.lists_files = p.sees_others();
        self.kept_off = self.active
            && state.keys.as_ref().is_some_and(|s| {
                s.id == self.backend && s.backend.off_where_kept().contains(&self.id)
            });
        if self.can_activate
            && !crate::second::may_activate(state, &tenant, self.id, &p.actor).await?
        {
            self.can_activate = false;
            self.activate_hint = Some(
                match self.certs.is_empty() {
                    true => "You made this key, so a second key custodian has to activate it.",
                    false => "You loaded this certificate, so a second key custodian has to check it and activate the key.",
                }
                .into(),
            );
        }
        if self.can_retire {
            let record = tenant.key(self.id).await?;
            let service = state.keys.as_ref();
            self.stays_on = record.zip(service).and_then(|(r, s)| {
                let ours = r.backend == s.id;
                ours.then(|| s.backend.stays_on(&r.key)).flatten()
            });
        }
        if let Some(record) = tenant.key(self.id).await? {
            let revoked = crate::revocation::on_page(state, &tenant, &record).await?;
            self = self.with_revoked(&record, revoked, auth::now());
        }
        if self.can_import && !self.managed {
            let events = tenant.key_events(self.id).await?;
            let last = |action: &str| events.iter().rev().find(|e| e.action == action);
            let actors = events.iter().map(|e| e.actor.as_str());
            let people = crate::people::People::load(&tenant, &p.actor, actors).await?;
            let asked = last("key.csr");
            let subject = asked.and_then(|e| e.details["subject"].as_str());
            if let Some(record) = tenant.key(self.id).await? {
                self.doubts = doubts(&record.chain, subject, auth::now());
            }
            self.asked = asked.map(|e| Asked {
                who: crate::people::starting(&people.mention(&e.actor)),
                at: When(e.at),
                subject: subject.map(Into::into),
            });
            self.loaded = last("key.certificate_imported")
                .filter(|_| !self.certs.is_empty())
                .map(|e| (people.mention(&e.actor), When(e.at)));
        }
        if self.active && !self.renews && !self.attests {
            let record = tenant.key(self.id).await?;
            let anchors = state.keys.iter().flat_map(|s| &s.anchors);
            if let Some(record) = record {
                let root = anchors
                    .into_iter()
                    .find(|a| Some(&a.name) == record.anchor.as_ref());
                self.for_computers = for_computers(&record.chain, root.map(|a| a.der.as_slice()));
            }
        }
        if replaced(state, p.org_id).await?.contains(&self.id) {
            for certificate in &mut self.certs {
                certificate.expiry_tone = "";
            }
        }
        let waiting = tenant.waiting_for_key(self.id).await?;
        let find = |unstamped| brigalow_store::register::Find {
            key: Some(self.id),
            unstamped,
            ..Default::default()
        };
        let (all, unstamped) = match self.signs_uploads {
            true => (
                tenant.count_signed(&find(false)).await?.0,
                tenant.count_signed(&find(true)).await?.0,
            ),
            false => (0, 0),
        };
        Ok(self.with_waiting(waiting).with_signed(all, unstamped))
    }
    /// What the authority says about the certificate, wherever the page talks about it.
    pub(crate) fn with_revoked(
        mut self,
        record: &KeyRecord,
        revoked: Option<Revoked>,
        now: i64,
    ) -> Self {
        let gone = revoked.as_ref().is_some_and(|r| r.tone == "bad");
        if let Some(signing) = self.certs.first_mut().filter(|_| gone) {
            (signing.expiry_tone, signing.expiry_label) = ("bad", "Revoked".into());
        }
        if gone {
            (self.state_tone, self.state_label) = key_state(record, true, now);
            if self.can_activate {
                self.can_activate = false;
                self.activate_hint = Some(
                    "You can\u{2019}t activate this key with a certificate that was revoked."
                        .into(),
                );
            }
        }
        self.revoked = revoked;
        self
    }
    pub(crate) fn with_waiting(mut self, waiting: i64) -> Self {
        self.waiting = waiting;
        self
    }
    pub(crate) fn with_signed(mut self, all: i64, unstamped: i64) -> Self {
        self.signed = (all, unstamped);
        self
    }
    pub(crate) fn with_in_use(
        mut self,
        policies: &[Policy],
        record: &KeyRecord,
        in_use: &[InUse],
        now: i64,
    ) -> Self {
        self.policies = policies
            .iter()
            .filter(|p| p.key == record.key.id || p.attestation_key == Some(record.key.id))
            .map(|p| {
                let (uploads, used) = upload_use(p, in_use);
                BoundPolicy {
                    id: p.id,
                    name: p.name.clone(),
                    purpose: purpose_label(p.purpose),
                    uploads,
                    in_use: used,
                }
            })
            .collect();
        let cert_expired = expiry_status(record, now).0 == "bad";
        self.in_use_policies = self
            .policies
            .iter()
            .filter(|p| p.in_use)
            .map(|p| p.name.clone())
            .collect();
        self.in_use_tone = if record.state == KeyState::Active && !cert_expired {
            "new"
        } else {
            "bad"
        };
        self.in_use_summary =
            (!self.in_use_policies.is_empty()).then_some(if record.state != KeyState::Active {
                "The server\u{2019}s settings still point uploaded files to a policy on this key."
            } else if cert_expired {
                "Uploaded files are using this key right now, but its certificate has expired."
            } else {
                "Uploaded files are using this key right now."
            });
        self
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
    let (state_tone, state_label) = key_state(record, false, now);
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
    let can_activate = record.clone().activate() && !has_ended(record, now);
    let waiting = matches!(record.state, KeyState::Generated | KeyState::Certified);
    // Right after something went wrong, the message at the top says the same.
    let missing = cannot_activate(record, now).filter(|_| !managed && error.is_none());
    let activate_hint = (waiting && !can_activate).then(|| {
        if let Some(missing) = missing {
            return missing;
        }
        match managed {
            true => "Get the certificate, then activate the key.",
            false => "Ask for a certificate, load it here, then activate the key. The certificate has to come from an authority this server knows.",
        }
        .to_string()
    });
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
        for_computers: vec![],
        policies: vec![],
        in_use_policies: vec![],
        in_use_tone: "new",
        in_use_summary: None,
        waiting: 0,
        signed: (0, 0),
        lists_files: true,
        active: record.state == KeyState::Active,
        can_manage_keys,
        managed,
        renews: renews_itself(record),
        attests: record.key.purpose == Purpose::Attestation,
        can_csr: can_certify && !managed,
        can_import: can_certify,
        can_activate,
        activate_hint,
        seen: certificate_print(&record.chain),
        asked: None,
        loaded: None,
        doubts: vec![],
        can_disable: record.state != KeyState::Retired,
        can_retire: record.state == KeyState::Disabled,
        stays_on: None,
        kept_off: false,
        revoked: None,
        csr_pem,
        notice,
        error,
    }
    .with_in_use(policies, record, &[], now)
}

/// The keys that somebody can choose for a new policy, the ones for build records, and a word about active keys that it leaves out.
fn keys_to_offer(
    keys: &[KeyRecord],
    projects: &[(Uuid, String)],
    bound_attestation: &HashSet<Uuid>,
    lab: bool,
) -> (Vec<KeyOption>, Vec<KeyOption>, Option<String>) {
    let project_names: BTreeMap<Uuid, &str> =
        projects.iter().map(|(id, n)| (*id, n.as_str())).collect();
    // A key that the store would refuse isn't offered. The form says so, because people can see that it's active.
    let signing =
        |k: &&KeyRecord| k.state == KeyState::Active && k.key.purpose != Purpose::Attestation;
    let bindable = |k: &&KeyRecord| binding_allowed(k, k.key.purpose, lab);
    let left_out = keys.iter().filter(signing).filter(|k| !bindable(k)).count();
    let active = keys
        .iter()
        .filter(signing)
        .filter(bindable)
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

    let attestation = keys
        .iter()
        .filter(|k| {
            k.state == KeyState::Active
                && k.key.purpose == Purpose::Attestation
                && !bound_attestation.contains(&k.key.id)
        })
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
    let left_out = (left_out > 0).then(|| match left_out {
        1 => format!(
            "1 active key can\u{2019}t be in a policy. {}",
            no_policy(lab)
        ),
        n => format!(
            "{n} active keys can\u{2019}t be in a policy. {}",
            no_policy(lab)
        ),
    });
    (active, attestation, left_out)
}
/// Formats directory group names for policy tables and request summaries, showing up to 4 inline.
pub(crate) fn list_groups(groups: &[String]) -> String {
    match groups {
        [only] => format!("group {only}"),
        first if first.len() <= 4 => format!("groups {}", first.join(", ")),
        _ => format!(
            "groups {} and {} more",
            groups[..4].join(", "),
            groups.len() - 4
        ),
    }
}

fn policy_row(
    p: &Policy,
    projects: &[(Uuid, String)],
    keys: &[KeyRecord],
    said: &Said,
    in_use: &[InUse],
    services: &Services,
    now: i64,
) -> PolicyRow {
    // The key's own page has the rest. Here, only what someone should notice.
    let (mut key_note_tone, key_note) =
        policy_key_note(keys.iter().find(|k| k.key.id == p.key), said, now);
    let (uploads, used) = upload_use(p, in_use);
    // Nobody can delete an old policy, so after every change of key one is left behind. That isn't a problem.
    if uploads.is_some() && !used {
        key_note_tone = "";
    }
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
            } else if rule.has_groups() {
                let named = rule.named_people().count();
                let word = if rule.required == 1 {
                    "approver"
                } else {
                    "approvers"
                };
                let listed = list_groups(&services.groups(rule));
                match named {
                    0 => format!("{} {word} from {listed}", rule.required),
                    n => format!(
                        "{} {word} from {listed} or {n} named {}",
                        rule.required,
                        if n == 1 { "person" } else { "people" }
                    ),
                }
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
    let (mut attestation_note_tone, attestation_note) = match p.attestation_key {
        Some(id) => {
            let (tone, note) = policy_key_note(keys.iter().find(|k| k.key.id == id), said, now);
            match tone {
                "bad" | "warn" => (tone, format!("Build-record key: {}", note.to_lowercase())),
                _ => ("", String::new()),
            }
        }
        None => ("", String::new()),
    };
    if uploads.is_some() && !used {
        attestation_note_tone = "";
    }
    PolicyRow {
        name: p.name.clone(),
        project: projects
            .iter()
            .find(|(id, _)| *id == p.project)
            .map_or("Unknown project", |(_, name)| name.as_str())
            .to_string(),
        purpose: purpose_label(p.purpose),
        key_id: p.key,
        key_short: short_id(p.key),
        key_note_tone,
        key_note,
        key_why: key_why(p.key, keys, said),
        timestamp,
        digest: (!p.digest.is_usual()).then(|| p.digest.name()),
        approval,
        uploads,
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
        build_record: match (p.attestation, p.purpose) {
            (false, _) => "",
            (_, Purpose::Intake) if p.people_and_tokens => {
                "Keeps a build record for files from builds."
            }
            (_, Purpose::Intake) => "Keeps a build record, and only takes files from builds.",
            _ => "Keeps a build record.",
        },
        attestation_note_tone,
        attestation_note,
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn policies_view(
    shell: Shell,
    projects: &[(Uuid, String)],
    (keys, said): (&[KeyRecord], &Said),
    policies: &[Policy],
    windows: &[ReleaseWindow],
    in_use: &[InUse],
    services: &Services,
    reviewers: Vec<Reviewer>,
    (entered, entered_window): (Entered, Entered),
    can_manage_projects: bool,
    can_manage_keys: bool,
    lab: bool,
    now: i64,
    notice: Option<(String, String)>,
    error: Option<String>,
) -> PoliciesTemplate {
    let project_names: BTreeMap<Uuid, &str> = projects
        .iter()
        .map(|(id, name)| (*id, name.as_str()))
        .collect();
    let key_map: BTreeMap<Uuid, &KeyRecord> = keys.iter().map(|k| (k.key.id, k)).collect();

    let is = |p: &&Policy, (project, name, _): &InUse| p.project == *project && p.name == *name;
    let usable = |u: &&InUse| {
        policies
            .iter()
            .any(|p| is(&p, u) && crate::intake::fits(p, u.2))
    };
    let missing: Vec<&InUse> = in_use.iter().filter(|u| !usable(u)).collect();
    let missing_for = without(&missing);
    let there = missing
        .iter()
        .filter(|u| policies.iter().any(|p| is(&p, u)));
    let unusable = there.map(|(_, name, _)| name.clone()).collect();
    let missing = missing.iter().map(|(_, name, _)| name.clone()).collect();
    let policy_rows = policies
        .iter()
        .map(|p| policy_row(p, projects, keys, said, in_use, services, now))
        .collect();

    let window_rows = windows
        .iter()
        .map(|w| {
            let key = key_map.get(&w.key).copied();
            let (key_note_tone, key_note) = policy_key_note(key, said, now);
            let (mut status_tone, status_label) = if w.closed {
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
            let active_window = !w.closed && now < w.ends_at && !w.cap.is_some_and(|c| w.used >= c);
            let status_note = if active_window {
                match key {
                    None => "Key missing, so it can\u{2019}t sign",
                    Some(k) if k.state == KeyState::Disabled => {
                        "Key is disabled, so it can\u{2019}t sign"
                    }
                    Some(k) if k.state == KeyState::Retired => {
                        "Key is retired, so it can\u{2019}t sign"
                    }
                    Some(k) if k.state != KeyState::Active => {
                        "Key isn\u{2019}t active, so it can\u{2019}t sign"
                    }
                    Some(k) if expiry_status(k, now).0 == "bad" => {
                        "Certificate expired, so it can\u{2019}t sign"
                    }
                    _ => "",
                }
            } else {
                ""
            };
            if !status_note.is_empty() && status_tone == "ok" {
                status_tone = "";
            }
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
                key_note_tone,
                key_note,
                key_why: key_why(w.key, keys, said),
                status_tone,
                status_label,
                status_note,
                starts_at: When(w.starts_at),
                ends_at: When(w.ends_at),
                usage,
                can_close: can_manage_keys && !w.closed && now < w.ends_at,
            }
        })
        .collect();

    let bound_attestation: HashSet<Uuid> =
        policies.iter().filter_map(|p| p.attestation_key).collect();
    let (active_keys, attestation_keys, left_out) =
        keys_to_offer(keys, projects, &bound_attestation, lab);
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
        waiting: vec![],
        second_person: false,
        halt: None,
        left_out,
        shell,
        policies: policy_rows,
        windows: window_rows,
        active_keys,
        attestation_keys,
        offline_keys,
        missing,
        missing_for,
        missing_in: vec![],
        unusable,
        reviewers,
        approver_groups: vec![],
        services: services.several(),
        entered,
        entered_window,
        can_manage_projects,
        can_manage_keys,
        notice,
        error,
    }
}

/// Why an active key can't be in a policy.
fn no_policy(lab: bool) -> &'static str {
    match lab {
        true => "This server is in lab mode, which is only for tests. There, a policy for uploaded files needs Brigalow\u{2019}s own test keys, and a release can\u{2019}t be signed at all. To use a key from an HSM, whoever runs the server has to change the mode to production.",
        false => "A policy needs a key with a certificate from an issuer that this server trusts.",
    }
}

/// What people send to a certificate authority with the request. It asks for what `validate_chain` needs.
pub(crate) const ASK: &str = "Please issue a code signing certificate from the attached request.

- Enhanced key usage: Code Signing (1.3.6.1.5.5.7.3.3)
- Key usage: Digital Signature
- Not a certificate authority
- Keep the name that's in the request
- Valid for a year, or as long as your rules allow

Please send back the certificate, and every issuing certificate above it. A .cer, .crt or .p7b file is fine. Please don't send a .pfx file. The private key is in our key vault and stays there.

We also need your root certificate, if we don't have it yet.";

/// The policies that a new site needs.
fn to_make(in_use: &[InUse]) -> &'static str {
    let any = |is: fn(&Uses) -> bool| in_use.iter().any(|(.., uses)| is(uses));
    match (any(|u| u.macros), any(|u| u.programs)) {
        (false, false) => "An administrator makes two policies that use it: one for harmless scripts, and one for files a reviewer decides on. They need the names that the server\u{2019}s settings use.",
        (true, false) => "An administrator makes three policies that use it: one for harmless scripts, one for Office macros, and one for other files a reviewer decides on. They need the names that the server\u{2019}s settings use.",
        (false, true) => "An administrator makes three policies that use it: one for harmless scripts, one for programs, and one for other files a reviewer decides on. They need the names that the server\u{2019}s settings use.",
        (true, true) if any(|u| u.macros && u.programs) => "An administrator makes three policies that use it: one for harmless scripts, one for Office macros and programs, and one for other files a reviewer decides on. They need the names that the server\u{2019}s settings use.",
        (true, true) => "An administrator makes four policies that use it: one for harmless scripts, one for Office macros, one for programs, and one for other files a reviewer decides on. They need the names that the server\u{2019}s settings use.",
    }
}

/// What's left to do on a new site before anything can be signed. `None` once any upload can be, or if one ever was: a key
/// that's been turned off, one that has ended and a second project each have their own messages. `None` too if nobody
/// uploads files here. `managed` is for a key whose certificate comes from the service that holds it.
pub(crate) fn setup_steps(
    keys: &[KeyRecord],
    policies: &[Policy],
    in_use: &[InUse],
    ever_signed: bool,
    managed: bool,
) -> Option<Vec<SetupStep>> {
    if in_use.is_empty() || ever_signed {
        return None;
    }
    let keys: Vec<_> = keys
        .iter()
        .filter(|k| k.key.purpose == Purpose::Intake)
        // Somebody may have activated the wrong one, turned it off and started again.
        .filter(|k| !matches!(k.state, KeyState::Disabled | KeyState::Retired))
        .collect();
    let active = |id: Uuid| {
        let key = keys.iter().find(|k| k.key.id == id);
        key.is_some_and(|k| k.state == KeyState::Active)
    };
    let works = |(project, name, uses): &InUse| {
        policies.iter().any(|p| {
            p.project == *project
                && p.name == *name
                && p.purpose == Purpose::Intake
                && (!uses.by_a_person() || p.approval.is_some())
                && active(p.key)
        })
    };
    // All the policies of a project. Without one of them, some files still couldn't be signed.
    let projects: std::collections::BTreeSet<Uuid> = in_use.iter().map(|(p, ..)| *p).collect();
    let ready_for = |project: &Uuid| in_use.iter().filter(|u| u.0 == *project).all(works);
    if projects.iter().any(ready_for) {
        return None;
    }
    let is = |state: KeyState| keys.iter().find(|k| k.state == state);
    let ready = is(KeyState::Active).is_some();
    // Loaded, and from an authority this server knows, or it couldn't be activated.
    let loaded = keys
        .iter()
        .find(|k| k.state == KeyState::Certified && (**k).clone().activate());
    let page = |k: Option<&&KeyRecord>| k.map(|k| (format!("keys/{}", k.key.id), "Open the key"));
    let unfinished = is(KeyState::Generated).or(is(KeyState::Certified));
    let mut steps = vec![
        SetupStep {
            title: "Add the key",
            next: "add the key",
            detail: "It signs your files, and never leaves the key vault. A key custodian adds it on this page.",
            link: None,
            done: !keys.is_empty(),
            now: false,
        },
        SetupStep {
            title: "Get it a certificate",
            next: "get the key a certificate",
            detail: match managed {
                true => "The certificate tells computers whose key it is. Microsoft issues this one, so there\u{2019}s nothing to send. Get it on the key\u{2019}s page.",
                false => "The certificate tells computers whose key it is. Make a request on the key\u{2019}s page and send it to your certificate authority. When the certificate comes back, load it there.",
            },
            link: page(unfinished),
            done: ready || loaded.is_some(),
            now: false,
        },
        SetupStep {
            title: "Activate the key",
            next: "activate the key",
            detail: "Check who the certificate is issued to and when it ends. You can\u{2019}t change it afterwards.",
            link: page(loaded),
            done: ready,
            now: false,
        },
        SetupStep {
            title: "Have your computers trust it",
            next: "have your computers trust it",
            detail: "Your Windows team puts these certificates on every computer. The key\u{2019}s page has the files. Brigalow can\u{2019}t see whether that\u{2019}s done, and you don\u{2019}t have to wait for it.",
            link: Some(("help/certificate#computers".into(), "How to do that")),
            done: false,
            now: false,
        },
        SetupStep {
            title: "Say what the key may sign",
            next: "make the signing policies that uploads use",
            detail: to_make(in_use),
            link: Some(("policies".into(), "Open Policies")),
            done: false,
            now: false,
        },
    ];
    // Nothing here says when the computers are done, so that one is due along with whatever comes after it.
    if let Some(at) = steps.iter().position(|s| !s.done) {
        steps[at].now = true;
        if at == 3 {
            steps[4].now = true;
        }
    }
    Some(steps)
}
/// The one that's stopping people from signing. Two can be due at once: nobody has to wait for the computers, and nothing is
/// signed without what comes after them.
pub(crate) fn next_step(steps: &[SetupStep]) -> Option<&'static str> {
    steps.iter().rfind(|s| s.now).map(|s| s.next)
}
pub(crate) async fn setup(state: &AppState, org: Uuid) -> Result<Option<Vec<SetupStep>>> {
    let in_use = crate::intake::policies_in_use(state, org);
    if in_use.is_empty() {
        return Ok(None);
    }
    let tenant = state.store.whole(org, Why::SetUp);
    if tenant.signed_since().await?.is_some() {
        return Ok(None);
    }
    let keys = tenant.keys().await?;
    let managed = state.keys.as_ref().is_some_and(|s| {
        let mut waiting = keys.iter().filter(|k| k.state == KeyState::Generated);
        waiting.any(|k| s.id == k.backend && s.backend.managed(&k.key))
    });
    let policies = tenant.policies().await?;
    Ok(setup_steps(&keys, &policies, &in_use, false, managed))
}

pub async fn keys_list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let credential = web::session(&state, &headers, org).await?;
    readable(&credential.principal)?;
    let p = &credential.principal;
    let tenant = state.store.whole(org, Why::Keys);
    let shell = Shell::load(&state, org, &credential, "keys").await?;
    let (mut keys, mut projects) = (tenant.keys().await?, tenant.projects().await?);
    keys.retain(|k| may_see_in(p, k.project));
    projects.retain(|(project, _)| may_see_in(p, *project));
    let mut page = keys_view(
        shell,
        &keys,
        &projects,
        state.keys.as_ref(),
        &replaced(&state, org).await?,
        &crate::revocation::said(&state, &tenant, org, &keys).await?,
        credential.principal.allows(Action::ManageKey),
        auth::now(),
        Entered::default(),
        None,
    );
    // The steps are for the people who set the whole site up.
    if !p.only_in_projects() {
        page.setup = setup(&state, org).await?;
    }
    let halt = crate::intake::halt(&state, p).await?;
    page.halt = halt.and_then(|h| h.without_ended());
    if page.setup.is_none() {
        let found = crate::intake::not_ready(&state, org, |one| may_see_in(p, one)).await?;
        page.unready = missing_in(&found, &projects);
    }
    html(page.render())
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
    crate::confirm::needed(&credential)?;
    let tenant = state.store.whole(org, Why::Keys);
    let render_err = |msg: String| async {
        let shell = Shell::load(&state, org, &credential, "keys").await?;
        let keys = tenant.keys().await?;
        let page = keys_view(
            shell,
            &keys,
            &tenant.projects().await?,
            state.keys.as_ref(),
            &replaced(&state, org).await?,
            &crate::revocation::said(&state, &tenant, org, &keys).await?,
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
    let tenant = state.store.acting_for(&credential.principal);
    let record = tenant
        .key(id)
        .await?
        .filter(|key| may_see_in(&credential.principal, key.project))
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
    let in_use = crate::intake::policies_in_use(&state, org);
    let now = auth::now();
    html(
        key_detail_view(
            shell,
            &record,
            project,
            &policies,
            credential.principal.allows(Action::ManageKey),
            managed,
            now,
            None,
            done.notice(),
            None,
        )
        .with_in_use(&policies, &record, &in_use, now)
        .counted(&state, &credential.principal)
        .await?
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
    /// The fingerprint of the certificate they were looking at.
    #[serde(default)]
    seen: String,
}

/// Whether this is a PKCS #12 file, `.pfx` or `.p12`, whatever it's called. It starts with a sequence and version 3, which no
/// certificate does.
fn is_a_key_file(der: &[u8]) -> bool {
    let header = match der.get(1) {
        Some(n) if *n < 0x80 => 2,
        Some(n) => 2 + usize::from(n & 0x7f),
        None => return false,
    };
    der[0] == 0x30 && der.get(header..header + 3) == Some(&[2, 1, 3])
}
/// The certificates in what someone pasted, or in the files they chose. It takes what authorities really send: one or more
/// certificates, or a whole chain in one block. Windows calls both of those CERTIFICATE.
pub(crate) fn parse_pem_chain(pem: &str) -> std::result::Result<Vec<Vec<u8>>, &'static str> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use der::{Decode, Encode};
    const UNREADABLE: &str = "That isn\u{2019}t a certificate, or part of it is missing. If you chose a file, check that it\u{2019}s the one your authority sent, and not an email or a web page. If you pasted text, copy all of it, from BEGIN to END.";
    const SECRET: &str = "That has a private key in it. Brigalow didn\u{2019}t keep it, and never needs one: its own key stays in the vault. Paste only the certificate that your authority issued from the request on this page.";
    // Whoever has that key can sign as them, so they need to hear it wasn't kept here, and that it isn't needed.
    if pem.contains("PRIVATE KEY-----") {
        return Err(SECRET);
    }
    let mut chain = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find("-----BEGIN ") {
        let block = &rest[start + "-----BEGIN ".len()..];
        let Some((label, block)) = block.split_once("-----") else {
            break;
        };
        let end = format!("-----END {label}-----");
        let Some((body, after)) = block.split_once(end.as_str()) else {
            return Err("Part of the certificate is missing. Copy it again, including the END CERTIFICATE line.");
        };
        rest = after;
        match label {
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" | "PKCS7" | "CMS" => {}
            "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
                return Err("That\u{2019}s the certificate request, not the certificate. Send it to your certificate authority, then load what they send back.")
            }
            _ => continue,
        }
        let body: String = body.split_whitespace().collect();
        if body.len() > 1_400_000 {
            return Err("One of those certificates is too big.");
        }
        let bytes = STANDARD.decode(body).map_err(|_| UNREADABLE)?;
        if is_a_key_file(&bytes) {
            return Err(SECRET);
        }
        let found = match x509_cert::Certificate::from_der(&bytes) {
            Ok(one) => vec![one.to_der().map_err(|_| UNREADABLE)?],
            Err(_) => certificates::bundled(&bytes).ok_or(UNREADABLE)?,
        };
        for der in found {
            if der.len() > 65_536 {
                return Err("One of those certificates is too big.");
            }
            if !chain.contains(&der) {
                chain.push(der);
            }
        }
        if chain.len() > 10 {
            return Err("Load 10 certificates or fewer.");
        }
    }
    if chain.is_empty() {
        return Err(
            "Choose the certificate file you were sent, or paste the certificate, including its BEGIN CERTIFICATE and END CERTIFICATE lines.",
        );
    }
    Ok(chain)
}

/// What a key keeps of a chain: only what leads to the root it's trusted by. With another root in the settings, the way to
/// that one could be shorter, and computers that only have this one would miss a step.
pub(crate) fn kept(
    service: &KeyService,
    anchor: Option<&str>,
    chain: Vec<Vec<u8>>,
    at: u64,
) -> Vec<Vec<u8>> {
    let root = service
        .anchors
        .iter()
        .find(|a| Some(a.name.as_str()) == anchor);
    root.and_then(|a| certificates::leading_to_a_root(&chain, std::slice::from_ref(&a.der), at))
        .unwrap_or(chain)
}
/// Whether this is the fingerprint of a key's certificate, however somebody wrote it.
pub(crate) fn same_print(seen: &str, chain: &[Vec<u8>]) -> bool {
    let plain = |s: &str| -> String {
        let digits = s.chars().filter(char::is_ascii_hexdigit);
        digits.map(|c| c.to_ascii_lowercase()).collect()
    };
    plain(seen).len() == 64 && plain(seen) == plain(&certificate_print(chain))
}
/// Whether this person loaded the certificate that a key has now.
pub(crate) async fn loaded_by(
    tenant: &brigalow_store::Whole,
    key: Uuid,
    actor: &str,
) -> Result<bool> {
    let events = tenant.key_events(key).await?;
    let mut loaded = events
        .iter()
        .rev()
        .filter(|e| e.action == "key.certificate_imported");
    Ok(loaded.next().is_some_and(|e| e.actor == actor))
}
/// The key here that one of these certificates is for, if there is one, and whether it's still waiting for it. Two people can
/// each have started with a key, and somebody replacing a certificate can choose last year's file.
async fn elsewhere(tenant: &brigalow_store::Tenant, sent: &str) -> Result<Option<(Uuid, bool)>> {
    use der::{Decode, Encode};
    let public = |der: &Vec<u8>| {
        let c = x509_cert::Certificate::from_der(der).ok()?;
        c.tbs_certificate.subject_public_key_info.to_der().ok()
    };
    let sent: Vec<_> = parse_pem_chain(sent)
        .unwrap_or_default()
        .iter()
        .filter_map(public)
        .collect();
    let mut keys = tenant.keys().await?.into_iter();
    Ok(keys.find(|k| sent.contains(&k.public_key)).map(|k| {
        let waits = matches!(k.state, KeyState::Generated | KeyState::Certified);
        (k.key.id, waits)
    }))
}
/// What the audit log says about a certificate, so that nobody can swap one without leaving a trace.
pub(crate) fn certificate_details(chain: &[Vec<u8>]) -> serde_json::Value {
    let Some(c) = certificates::inspect_chain(chain).into_iter().next() else {
        return serde_json::Value::Null;
    };
    serde_json::json!({"issued_to":c.subject,"issued_by":c.issuer,"serial":c.serial_hex,"sha256":c.sha256_hex.replace(':', "").to_lowercase(),
        "starts":c.not_before,"ends":c.not_after})
}
/// The fingerprint of a key's certificate, for making sure that the one somebody activates is the one they looked at.
fn certificate_print(chain: &[Vec<u8>]) -> String {
    let read = certificates::inspect_chain(chain).into_iter().next();
    read.map(|c| c.sha256_hex).unwrap_or_default()
}
/// What to look at before activating a key, because the certificate can't be changed afterwards.
pub(crate) fn doubts(chain: &[Vec<u8>], asked: Option<&str>, now: i64) -> Vec<String> {
    let Some(c) = certificates::inspect_chain(chain).into_iter().next() else {
        return vec![];
    };
    let mut all = vec![];
    let (got, asked) = (
        certificates::publisher(&c.subject),
        asked.and_then(certificates::publisher),
    );
    if let (Some(got), Some(asked)) = (&got, &asked) {
        if !got.eq_ignore_ascii_case(asked) {
            all.push(format!("It\u{2019}s issued to \u{201c}{got}\u{201d}, and you asked for \u{201c}{asked}\u{201d}. Windows shows people that name as the publisher. If it\u{2019}s wrong, ask your authority to issue it again from the same request, and to keep the name that\u{2019}s in it. Microsoft\u{2019}s authority does that when its template says \u{201c}Supply in the request\u{201d}."));
        }
    }
    let left = (c.not_after - now) / 86_400;
    if c.not_after <= now {
        all.push("It has ended, so the key can\u{2019}t sign with it. Ask your authority for a new one, from the same request, and load that.".into());
    } else if left < 60 {
        let days = if left == 1 {
            "1 day".into()
        } else {
            format!("{left} days")
        };
        all.push(format!("It ends in {days}. Then you\u{2019}d need a new key and a new certificate. Ask your authority for one that lasts a year, or as long as their rules allow."));
    }
    all
}
/// Tells every administrator and key custodian that a key can sign now, and with which certificate. If somebody has taken over
/// one of their accounts, the others hear.
pub(crate) async fn tell_of_activation(
    tenant: &brigalow_store::Whole,
    by: &str,
    record: &KeyRecord,
) -> Result<()> {
    let mut details = certificate_details(&record.chain);
    if details.is_null() {
        return Ok(());
    }
    details["by"] = by.into();
    let id = record.key.id.to_string();
    for user in tenant.users().await? {
        let looks_after = [Role::OrgAdmin, Role::KeyCustodian];
        if !user.access.blocked && user.roles().iter().any(|r| looks_after.contains(r)) {
            let reason = format!("key-active:{id}:{}", user.actor);
            tenant
                .queue_mail(
                    &reason,
                    &user.actor,
                    brigalow_store::mail::Kind::KeyActive,
                    &id,
                    &details,
                )
                .await?;
        }
    }
    Ok(())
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
    if input.action != "disable" {
        crate::confirm::needed(&credential)?;
    }
    let tenant = state.store.whole(org, Why::Keys);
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
            let in_use = crate::intake::policies_in_use(&state, org);
            let now = auth::now();
            Ok::<_, WebError>(
                (
                    status,
                    html(
                        key_detail_view(
                            shell, &rec, project, &policies, true, managed, now, csr_pem, notice,
                            error,
                        )
                        .with_in_use(&policies, &rec, &in_use, now)
                        .counted(&state, &cred.principal)
                        .await?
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
            let asked = subject.clone();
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
                            serde_json::json!({ "subject": asked }),
                        )
                        .await?;
                    render_page(
                        StatusCode::OK,
                        &record,
                        Some(pem),
                        Some((
                            "Certificate request ready".into(),
                            "Send it to your certificate authority. When they send the certificate back, load it below.".into(),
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
                let sent = parse_pem_chain(&input.chain_pem).map_err(String::from);
                let at = u64::try_from(auth::now()).unwrap_or_default();
                match sent.and_then(|all| certificates::arrange(&record.public_key, &all, at)) {
                    Ok(chain) => chain,
                    Err(msg) => {
                        let msg = match elsewhere(&tenant, &input.chain_pem).await? {
                            Some((other, false)) => format!("That\u{2019}s the certificate of an older key here, {}. This key needs a new one, issued from its own request.", short_id(other)),
                            Some((other, true)) => format!("That\u{2019}s for another key here, {}. Open that one under Keys and load it there. This key needs the certificate that was issued from its own request.", short_id(other)),
                            None => msg,
                        };
                        return render_page(
                            StatusCode::UNPROCESSABLE_ENTITY,
                            &record,
                            None,
                            None,
                            Some(msg),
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
                let why = certificates::mistake(&chain, at)
                    .or_else(|| certificates::outdated(&chain, &all_roots, at))
                    .or_else(|| certificates::unsupported(&chain, &all_roots))
                    .unwrap_or_else(|| {
                        "That certificate can\u{2019}t be used. One of its issuers may have ended, or may not be allowed to issue certificates for signing code. Ask your certificate authority to check it.".into()
                    });
                return render_page(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    &record,
                    None,
                    None,
                    Some(why),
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
            // It's kept, so it can be looked at, but the key can't be activated until the server knows who issued it.
            let unknown = (record.trust == TrustTier::Untrusted)
                .then(|| certificates::unknown_issuer(&chain))
                .flatten();
            record.chain = kept(service, record.anchor.as_deref(), chain, at);
            record.state = KeyState::Certified;
            let details = certificate_details(&record.chain);
            tenant
                .update_key_with(
                    &credential.principal.actor,
                    "key.certificate_imported",
                    &record,
                    details,
                )
                .await?;
            record.revision = record.revision.saturating_add(1);
            if let Some(issuer) = unknown {
                return render_page(
                    StatusCode::OK,
                    &record,
                    None,
                    None,
                    Some(format!("The certificate is for this key, but this server doesn\u{2019}t know who issued it: \u{201c}{issuer}\u{201d}. If you were sent more certificates, load them all together. If that\u{2019}s all of them, the server needs your authority\u{2019}s root certificate. Whoever runs it adds that to the settings: the Administrator Guide has the steps, in guide 4, \u{201c}Give Brigalow the root first\u{201d}. Then load yours again.")),
                )
                .await;
            }
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Certificate loaded".into(),
                    match state.portal.second_person {
                        true => "Check its details below. If they\u{2019}re right, ask another key custodian to activate the key. It\u{2019}s on their Overview, but Brigalow doesn\u{2019}t email them.",
                        false => "Check its details below. If they\u{2019}re right, activate the key.",
                    }
                    .into(),
                )),
                None,
            )
            .await
        }
        "activate" => {
            // Somebody else may have loaded another one since, and it can't be changed after this.
            if has_ended(&record, auth::now()) {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("Nothing was activated, because this certificate has ended. Ask your authority for a new one, from the same request, and load that.".into()),
                )
                .await;
            }
            if !record.chain.is_empty() && !same_print(&input.seen, &record.chain) {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some("Nothing was activated. Somebody has loaded another certificate since you opened this page. It\u{2019}s below now. Check who it\u{2019}s issued to, and who loaded it, before you activate the key.".into()),
                )
                .await;
            }
            if let Some(why) = crate::revocation::refusal(&state, &tenant, &record).await {
                let status = StatusCode::CONFLICT;
                return render_page(status, &record, None, None, Some(why.into())).await;
            }
            if !crate::second::may_activate(&state, &tenant, id, &credential.principal.actor)
                .await?
            {
                return render_page(
                    StatusCode::CONFLICT,
                    &record,
                    None,
                    None,
                    Some(crate::second::SAME_CUSTODIAN.into()),
                )
                .await;
            }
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
                .update_key_with(
                    &credential.principal.actor,
                    "key.activated",
                    &activated,
                    certificate_details(&activated.chain),
                )
                .await?;
            tell_of_activation(&tenant, &credential.principal.actor, &activated).await?;
            record = activated;
            record.revision = record.revision.saturating_add(1);
            render_page(
                StatusCode::OK,
                &record,
                None,
                Some((
                    "Key activated".into(),
                    "An administrator can now use it in a signing policy. Your Windows team can put the certificates below on your computers.".into(),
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

/// Brigalow only keeps the groups that a policy names, so it doesn't know yet who's in a new policy's groups.
pub(crate) fn groups_count_from_now(detail: &mut String, policy: &Policy) {
    if policy
        .approval
        .as_ref()
        .is_some_and(|rule| rule.has_groups())
    {
        detail.push_str(" Ask the people in its directory groups to sign out and in again. Until they do, Brigalow doesn\u{2019}t know that they\u{2019}re in one, and they can\u{2019}t approve.");
    }
}
pub async fn policies_list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(done): Query<Done>,
    headers: HeaderMap,
) -> Result<Response> {
    let credential = web::session(&state, &headers, org).await?;
    readable(&credential.principal)?;
    let mut notice = done.notice();
    if let (Some((_, detail)), Ok(id)) = (&mut notice, Uuid::parse_str(&done.policy)) {
        let p = &credential.principal;
        let tenant = state.store.acting_for(p);
        let policy = tenant.policy(id).await?;
        if let Some(policy) = policy.filter(|policy| may_see_in(p, policy.project)) {
            let key = tenant.key(policy.key).await?;
            let in_use = crate::intake::policies_in_use(&state, org);
            *detail = what_now(&policy, &in_use, key.is_some_and(|k| k.offline));
            groups_count_from_now(detail, &policy);
        } else if done.done == "proposed" {
            let waiting = tenant.proposals().await?.into_iter().map(|w| w.policy);
            let theirs = |w: &Policy| w.id == id && may_see_in(p, w.project);
            if let Some(policy) = waiting.into_iter().find(theirs) {
                groups_count_from_now(detail, &policy);
            }
        }
    }
    policies_page(&state, org, &credential, Default::default(), notice, None).await
}
/// With what somebody typed into either form, if something was wrong with it.
pub(crate) async fn policies_page(
    state: &AppState,
    org: Uuid,
    credential: &brigalow_store::identity::Credential,
    entered: (Entered, Entered),
    notice: Option<(String, String)>,
    error: Option<String>,
) -> Result<Response> {
    let p = &credential.principal;
    let tenant = state.store.whole(org, Why::Keys);
    // A policy has repository names in it, and who reviews. Somebody in a team only sees their own.
    let (mut projects, mut keys) = (tenant.projects().await?, tenant.keys().await?);
    projects.retain(|(project, _)| may_see_in(p, *project));
    keys.retain(|key| may_see_in(p, key.project));
    let (mut policies, mut windows) = (tenant.policies().await?, tenant.windows().await?);
    policies.retain(|policy| may_see_in(p, policy.project));
    windows.retain(|window| may_see_in(p, window.project));
    let mut proposals = tenant.proposals().await?;
    proposals.retain(|waits| may_see_in(p, waits.policy.project));
    let mut named: Vec<&str> = vec![];
    for proposal in &proposals {
        named.push(&proposal.by);
        if let Some(rule) = &proposal.policy.approval {
            named.extend(rule.approvers.iter().map(String::as_str));
        }
    }
    let people = crate::people::People::load(&tenant, &p.actor, named.into_iter()).await?;
    let services = Services::of(state, org);
    let status = match error {
        Some(_) => StatusCode::UNPROCESSABLE_ENTITY,
        None => StatusCode::OK,
    };
    let mut in_use = crate::intake::policies_in_use(state, org);
    in_use.retain(|(project, ..)| may_see_in(p, *project));
    let several = in_use.iter().any(|(project, ..)| *project != in_use[0].0);
    let said = crate::revocation::said(state, &tenant, org, &keys).await?;
    let backend = state.keys.as_ref().map(|s| &s.backend);
    let lab = state.mode == crate::config::Mode::Lab || backend.is_some_and(|b| b.is_lab());
    let mut page = policies_view(
        Shell::load(state, org, credential, "policies").await?,
        &projects,
        (&keys, &said),
        &policies,
        &windows,
        &in_use,
        &services,
        reviewers_for(&tenant, p).await?,
        entered,
        p.allows_somewhere(Action::ManageProject),
        p.allows(Action::ManageKey),
        lab,
        auth::now(),
        notice,
        error,
    );
    // Somebody can see a key without making policies for its project, because they look after every key.
    let theirs = |key: &&KeyRecord| p.allows_in(Action::ManageProject, key.project);
    let theirs: Vec<KeyRecord> = keys.iter().filter(theirs).cloned().collect();
    let bound_attestation: HashSet<Uuid> = policies
        .iter()
        .filter_map(|p| p.attestation_key)
        .chain(proposals.iter().filter_map(|pr| pr.policy.attestation_key))
        .collect();
    (page.active_keys, page.attestation_keys, page.left_out) =
        keys_to_offer(&theirs, &projects, &bound_attestation, lab);
    let waiting = proposals.iter().map(|proposal| Waiting {
        id: proposal.policy.id,
        row: policy_row(
            &proposal.policy,
            &projects,
            &keys,
            &said,
            &in_use,
            &services,
            auth::now(),
        ),
        timestamp: match proposal.policy.timestamp {
            Timestamp::Required => "Needed",
            Timestamp::Optional => "Added if the service is up",
            Timestamp::Disabled => {
                "Never added, so signatures stop working when the certificate ends"
            }
        },
        named: match &proposal.policy.approval {
            Some(rule) if !rule.any_reviewer() => {
                // Up to 4 groups with no named people are already shown inline in `row.approval`.
                let shown_inline = rule.has_groups()
                    && rule.named_people().next().is_none()
                    && rule.groups().count() <= 4;
                if shown_inline {
                    vec![]
                } else {
                    rule.approvers
                        .iter()
                        .map(|a| match group_of(a) {
                            Some(key) => format!("Group: {}", services.group(key)),
                            None => people.mention(a),
                        })
                        .collect()
                }
            }
            _ => vec![],
        },
        by: match proposal.by == p.actor {
            true => "You".into(),
            false => people.mention(&proposal.by),
        },
        at: When(proposal.at),
        yours: proposal.by == p.actor,
        can_decide: p.allows_in(Action::ManageProject, proposal.policy.project),
        algorithms: proposal
            .policy
            .algorithms
            .iter()
            .map(|a| {
                format!(
                    "{} with {}",
                    algorithm_label(*a),
                    proposal.policy.digest.name()
                )
            })
            .collect(),
        attestation_key: proposal.policy.attestation_key,
    });
    let waiting: Vec<Waiting> = waiting.collect();
    let mut page = PoliciesTemplate {
        waiting,
        approver_groups: approver_groups_for(state, org, p, &projects, &services),
        second_person: state.portal.second_person,
        halt: crate::intake::halt(state, p).await?,
        ..page
    };
    if several {
        // Each project has its own, so they're listed by project instead.
        let theirs = |project| may_see_in(p, project);
        let found = crate::intake::not_ready(state, org, theirs).await?;
        (page.missing, page.missing_in) = (vec![], missing_in(&found, &projects));
    }
    Ok((status, html(page.render())?).into_response())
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

/// People who could be named as a reviewer in one of these projects: they have the Approver role there, or for the whole
/// organisation, and aren't blocked.
async fn reviewers(
    tenant: &brigalow_store::Tenant,
    of: impl Fn(Uuid) -> bool,
) -> Result<Vec<Reviewer>> {
    let approves = |u: &brigalow_store::access::User| {
        u.roles().contains(&Role::Approver) || u.approves_in().any(&of)
    };
    let names = tenant.projects().await?;
    Ok(tenant
        .users()
        .await?
        .into_iter()
        .filter(|u| !u.access.blocked && approves(u))
        .map(|u| Reviewer {
            only: match u.roles().contains(&Role::Approver) {
                true => String::new(),
                false => crate::teams::named(&names, u.approves_in().filter(|p| of(*p))),
            },
            login: u.login.unwrap_or_default(),
            actor: u.actor,
            name: u.name,
        })
        .collect())
}

/// The same, in the projects that this person makes policies for.
async fn reviewers_for(tenant: &brigalow_store::Tenant, p: &Principal) -> Result<Vec<Reviewer>> {
    reviewers(tenant, |project| {
        p.allows_in(Action::ManageProject, project)
    })
    .await
}

/// Directory groups already configured to grant `Approver`, either everywhere or in projects this person manages.
fn approver_groups_for(
    state: &AppState,
    org: Uuid,
    p: &Principal,
    projects: &[(Uuid, String)],
    services: &Services,
) -> Vec<ApproverGroup> {
    let mut wide = std::collections::BTreeSet::new();
    let mut scoped: BTreeMap<String, Vec<Uuid>> = BTreeMap::new();
    for authority in state
        .identity
        .iter()
        .flat_map(|i| &i.config.authorities)
        .filter(|a| a.org_id == org)
    {
        let Some(human) = &authority.human else {
            continue;
        };
        for (group, role) in &human.group_roles {
            if *role == Role::Approver {
                wide.insert(group_entry(&authority.issuer, group));
            }
        }
        for gp in &human.group_projects {
            if gp.role == Role::Approver && p.allows_in(Action::ManageProject, gp.project) {
                scoped
                    .entry(group_entry(&authority.issuer, &gp.group))
                    .or_default()
                    .push(gp.project);
            }
        }
    }
    let offer = |entry: &str, only: String| ApproverGroup {
        id: services.group(group_of(entry).unwrap_or(entry)),
        entry: entry.into(),
        only,
    };
    let mut all: Vec<ApproverGroup> = wide.iter().map(|e| offer(e, String::new())).collect();
    for (entry, projs) in scoped {
        if !wide.contains(&entry) {
            all.push(offer(&entry, crate::teams::named(projects, projs)));
        }
    }
    all.sort_by(|a, b| a.id.cmp(&b.id));
    all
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
    let p = &credential.principal;
    if !p.allows_somewhere(Action::ManageProject) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    crate::confirm::needed(&credential)?;
    let tenant = state.store.acting_for(p);
    let render_err = |msg: String| {
        policies_page(
            &state,
            org,
            &credential,
            (Entered(entered.0.clone()), Entered::default()),
            None,
            Some(msg),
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
    let ticked_groups: Vec<String> = entered
        .0
        .iter()
        .filter(|(n, _)| n == "approver_group")
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    let typed_groups: Vec<String> = one("approver_groups")
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let any_groups_entered = !ticked_groups.is_empty() || !typed_groups.is_empty();
    let approval = match one("review") {
        "none" => None,
        review @ ("anyone" | "named" | "groups") => {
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
                if any_groups_entered {
                    return render_err("You chose directory groups, but chose Anyone with the Approver role. Choose People in these directory groups, or clear them.".into()).await;
                }
                vec![ANY_REVIEWER.to_string()]
            } else if review == "named" {
                if any_groups_entered {
                    return render_err("You chose directory groups, but chose Only the people ticked below. Choose People in these directory groups, or clear them.".into()).await;
                }
                let mut chosen: Vec<String> = entered
                    .0
                    .iter()
                    .filter(|(n, _)| n == "approver")
                    .map(|(_, v)| v.clone())
                    .collect();
                chosen.sort_unstable();
                chosen.dedup();
                let able = reviewers_for(&tenant, p).await?;
                if chosen.iter().any(|c| !able.iter().any(|a| a.actor == *c)) {
                    return render_err(
                        "Someone you chose no longer has the Approver role. Choose again.".into(),
                    )
                    .await;
                }
                chosen
            } else {
                if !one("approver").is_empty() {
                    return render_err("You ticked people, but chose People in these directory groups. Choose Only the people ticked below, or untick them.".into()).await;
                }
                if !any_groups_entered {
                    return render_err("Enter or tick at least one directory group.".into()).await;
                }
                if typed_groups.iter().any(|g| g.starts_with(GROUP_PREFIX)) {
                    return render_err(
                        "Enter each directory group ID or name by itself, without a group: prefix."
                            .into(),
                    )
                    .await;
                }
                if typed_groups.iter().any(|g| !valid_group_id(g)) {
                    return render_err(format!(
                        "A directory group ID can\u{2019}t be longer than {MAX_GROUP_CHARS} characters or have control or hidden characters."
                    ))
                    .await;
                }
                let services = Services::of(&state, org);
                // The boxes come from the form, so they're looked at as well.
                let known = |entry: &String| {
                    let parts = group_of(entry).and_then(group_parts);
                    parts.is_some_and(|(issuer, _)| services.has(&issuer))
                };
                if !ticked_groups.iter().all(known) {
                    return render_err("One of the groups you ticked isn\u{2019}t from a sign-in service that\u{2019}s set up here. Choose again.".into()).await;
                }
                let mut groups = ticked_groups;
                if !typed_groups.is_empty() {
                    let from = match services.0.as_slice() {
                        [only] => Some(only),
                        all => all.iter().find(|(_, name)| name == one("approver_service")),
                    };
                    let Some((issuer, _)) = from else {
                        return render_err(
                            match services.0.is_empty() {
                                true => "Nobody can sign in with a directory here yet, so a policy can\u{2019}t go by its groups.",
                                false => "Choose which sign-in service the groups you typed are from. Two services can each have a group with the same name.",
                            }
                            .into(),
                        )
                        .await;
                    };
                    groups.extend(typed_groups.iter().map(|g| group_entry(issuer, g)));
                }
                groups.sort_unstable();
                groups.dedup();
                if groups.len() > 32 {
                    return render_err("Choose no more than 32 directory groups.".into()).await;
                }
                groups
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
    // The key decides the project, and it comes from the form.
    let theirs = |key: &KeyRecord| p.allows_in(Action::ManageProject, key.project);
    let Some(key_record) = key_record.filter(theirs) else {
        return render_err("Choose a key.".into()).await;
    };
    if let Some(rule) = approval.as_ref().filter(|rule| !rule.any_reviewer()) {
        let named: Vec<&str> = rule.named_people().collect();
        if !named.is_empty() {
            let able = reviewers(&tenant, |project| project == key_record.project).await?;
            let can = |chosen: &&str| able.iter().any(|a| a.actor == **chosen);
            if !named.iter().all(can) {
                return render_err(
                    "Someone you chose isn\u{2019}t an approver in the project that this key is for. Choose again.".into(),
                )
                .await;
            }
        }
    }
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
    let digest = match one("digest") {
        "" | "sha256" => DigestAlgorithm::Sha256,
        "sha384" => DigestAlgorithm::Sha384,
        "sha512" => DigestAlgorithm::Sha512,
        _ => return render_err("Choose a hash from the list.".into()).await,
    };
    if !digest.is_usual() && purpose != Purpose::Intake {
        return render_err("Only a policy for uploaded files can use SHA-384 or SHA-512.".into())
            .await;
    }
    if !digest.suits(key_record.key.algorithm) {
        return render_err("Only an RSA key can use SHA-384 or SHA-512.".into()).await;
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
        // It's ticked until somebody takes that away, and it only says something about uploads with a key for build records.
        people_and_tokens: entered.has("people_and_tokens", "yes")
            && attestation_key.is_some()
            && purpose == Purpose::Intake,
        digest,
    };
    if !digest.is_usual() && backend.backend.managed(&key_record.key) {
        return render_err("Azure Artifact Signing only signs with SHA-256 here.".into()).await;
    }
    let lab = state.mode == crate::config::Mode::Lab || backend.backend.is_lab();
    let actor = &credential.principal.actor;
    match crate::second::save(&state, &tenant, actor, &policy, lab).await {
        Ok(waits) => {
            let to = match waits {
                // The page has more to say about one that names a group.
                true if policy.approval.as_ref().is_some_and(|r| r.has_groups()) => {
                    format!("/orgs/{org}/policies?policy={}&done=proposed", policy.id)
                }
                true => format!("/orgs/{org}/policies?done=proposed"),
                false => format!("/orgs/{org}/policies?policy={}&done=policy", policy.id),
            };
            Ok(Redirect::to(&to).into_response())
        }
        Err(brigalow_store::Error::Conflict) => {
            let att_taken = if let Some(att_id) = policy.attestation_key {
                let existing = tenant.policies().await?.into_iter();
                let waiting = tenant.proposals().await?.into_iter().map(|p| p.policy);
                existing
                    .chain(waiting)
                    .any(|p| p.attestation_key == Some(att_id))
            } else {
                false
            };
            render_err(
                if att_taken {
                    "That build-record key is already bound to another policy. Create a new build-record key for this policy."
                } else if state.portal.second_person {
                    "This project already has a policy with that name, or one that waits for a second administrator."
                } else {
                    "This project already has a policy with that name."
                }
                .into(),
            )
            .await
        }
        Err(brigalow_store::Error::Invalid | brigalow_store::Error::NotFound) => {
            let msg = match key_record.state {
                KeyState::Active => format!("That key can\u{2019}t be used in a policy. {}", no_policy(lab)),
                _ => "That key can\u{2019}t be used in a policy, because it isn\u{2019}t active. Choose one that is.".into(),
            };
            render_err(msg).await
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
    crate::confirm::needed(&credential)?;
    let tenant = state.store.acting_for(&credential.principal);
    let render_err = |msg: String| {
        policies_page(
            &state,
            org,
            &credential,
            (Entered::default(), Entered(entered.0.clone())),
            None,
            Some(msg),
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
        .acting_for(&credential.principal)
        .close_window(id, &credential.principal.actor)
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/policies?done=closed")).into_response())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn two_good_clocks_are_never_called_wrong() {
        let now = 1_800_000_000;
        for near in [now, now - 300, now + 300] {
            assert_eq!(clocks_apart(now, near), None);
        }
        assert_eq!(clocks_apart(now, now + 301), Some(301));
        assert_eq!(clocks_apart(now, now - 86_400), Some(86_400));
        // The administrator hears about it sooner.
        for near in [now, now - 59, now + 59] {
            assert_eq!(clocks_drift(now, near), None);
        }
        assert_eq!(clocks_drift(now, now + 60).unwrap(), "more than a minute");
        assert_eq!(clocks_drift(now, now - 270).unwrap(), "4 minutes");
    }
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

    /// What Windows, OpenSSL and people send: text or not, one by one or in one file, in any order, with the root or without.
    #[test]
    fn at_key_09_certificates_load_however_an_authority_sends_them() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let dir = tempfile::tempdir().unwrap();
        let run = |args: &str| {
            let done = std::process::Command::new("openssl")
                .args(args.split(' '))
                .current_dir(dir.path())
                .output()
                .unwrap();
            assert!(done.status.success(), "{args}: {done:?}");
        };
        let read = |name: &str| std::fs::read(dir.path().join(name)).unwrap();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write(
            "ca.ext",
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n",
        );
        write("leaf.ext", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n");
        write("web.ext", "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n");
        for (name, by, ext) in [
            ("root", "root", "ca"),
            ("issuing", "root", "ca"),
            ("leaf", "issuing", "leaf"),
            ("web", "issuing", "web"),
            ("other", "issuing", "leaf"),
        ] {
            // The wrong kind is issued for the same key.
            let key = if name == "web" { "leaf" } else { name };
            if name != "web" {
                run(&format!(
                    "genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out {key}.key"
                ));
            }
            run(&format!(
                "req -new -key {key}.key -subj /CN={name} -out {name}.csr"
            ));
            let sign = match name == by {
                true => format!("-signkey {name}.key"),
                false => format!("-CA {by}.pem -CAkey {by}.key -CAcreateserial"),
            };
            run(&format!(
                "x509 -req -in {name}.csr {sign} -days 30 -extfile {ext}.ext -out {name}.pem"
            ));
            run(&format!("x509 -in {name}.pem -outform DER -out {name}.der"));
        }
        run("crl2pkcs7 -nocrl -certfile root.pem -certfile leaf.pem -certfile issuing.pem -out chain.p7b");
        run("crl2pkcs7 -nocrl -certfile root.pem -certfile leaf.pem -certfile issuing.pem -outform DER -out chain.der");
        let text = |name: &str| String::from_utf8(read(name)).unwrap();
        // How the page sends a file that isn't text, and how `certreq` writes a whole chain.
        let wrapped = |name: &str| {
            format!(
                "-----BEGIN CERTIFICATE-----\r\n{}\r\n-----END CERTIFICATE-----\r\n",
                STANDARD.encode(read(name))
            )
        };
        let key = {
            use der::{Decode, Encode};
            let leaf = x509_cert::Certificate::from_der(&read("leaf.der")).unwrap();
            leaf.tbs_certificate
                .subject_public_key_info
                .to_der()
                .unwrap()
        };
        let load = |sent: &str| {
            let all = parse_pem_chain(sent).map_err(String::from)?;
            certificates::arrange(&key, &all, crate::auth::now() as u64)
        };
        let right = vec![read("leaf.der"), read("issuing.der")];
        for sent in [
            text("leaf.pem") + &text("issuing.pem"),
            text("root.pem") + &text("issuing.pem") + &text("leaf.pem"),
            wrapped("issuing.der") + &wrapped("leaf.der"),
            text("chain.p7b"),
            wrapped("chain.der"),
            wrapped("chain.der") + &text("leaf.pem"),
        ] {
            assert_eq!(load(&sent).unwrap(), right, "{sent}");
        }
        let at = u64::try_from(crate::auth::now()).unwrap();
        let trusted = certificates::validate_chain(&key, &right, &[read("root.der")], at);
        assert_eq!(trusted.unwrap(), TrustTier::Private);
        // Only the leaf: the server says whose certificate is missing.
        let alone = load(&text("leaf.pem")).unwrap();
        let known = certificates::validate_chain(&key, &alone, &[read("root.der")], at);
        assert_eq!(known.unwrap(), TrustTier::Untrusted);
        let missing = certificates::unknown_issuer(&alone).unwrap();
        assert_eq!(missing, "CN=issuing");
        // The first try was the wrong kind, and somebody chooses both files.
        let both = load(&(text("web.pem") + &text("leaf.pem") + &text("issuing.pem"))).unwrap();
        assert_eq!(both, right);
        // An authority whose certificate was issued again has two with one name. Both are kept, so the right one is there.
        run("req -new -key other.key -subj /CN=issuing -out again.csr");
        run("x509 -req -in again.csr -CA root.pem -CAkey root.key -CAcreateserial -days 30 -extfile ca.ext -out again.pem");
        let again = load(&(text("again.pem") + &text("issuing.pem") + &text("leaf.pem"))).unwrap();
        assert_eq!((again.len(), &again[0]), (3, &right[0]));
        let trusted = certificates::validate_chain(&key, &again, &[read("root.der")], at);
        assert_eq!(trusted.unwrap(), TrustTier::Private);
        let files = for_computers(&right, Some(&read("root.der")));
        let stores: Vec<_> = files.iter().map(|f| (f.file.as_str(), f.store)).collect();
        assert_eq!(
            stores,
            [
                ("root.cer", "Trusted Root Certification Authorities"),
                ("issuing-1.cer", "Intermediate Certification Authorities"),
                ("signing.cer", "Trusted Publishers"),
            ]
        );
        // Somebody adds one that only has the right name. It isn't kept, or it would be in every signature and on every computer.
        run("req -new -x509 -key other.key -subj /CN=issuing -days 30 -out x.pem");
        run("req -new -key other.key -subj /CN=issuing -out fake.csr");
        run("x509 -req -in fake.csr -CA other.pem -CAkey other.key -CAcreateserial -days 30 -extfile ca.ext -out fake.pem");
        let mixed = load(&(text("leaf.pem") + &text("fake.pem") + &text("issuing.pem"))).unwrap();
        assert_eq!(mixed.len(), 3);
        let kept = certificates::leading_to_a_root(&mixed, &[read("root.der")], at);
        assert_eq!(kept.unwrap(), right);
        // Authorities that were set up long ago, each with what to ask for.
        let root = [read("root.der")];
        assert!(certificates::outdated(&right, &root, at).is_none());
        run("x509 -req -in leaf.csr -CA issuing.pem -CAkey issuing.key -sha1 -days 30 -extfile leaf.ext -out sha1.pem");
        run("genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out short.key");
        run("req -new -key short.key -subj /CN=short -out short.csr");
        run("x509 -req -in short.csr -CA root.pem -CAkey root.key -CAcreateserial -days 30 -extfile ca.ext -out short.pem");
        run("x509 -req -in leaf.csr -CA short.pem -CAkey short.key -CAcreateserial -days 30 -extfile leaf.ext -out byshort.pem");
        for (sent, says, at) in [
            (
                text("sha1.pem") + &text("issuing.pem"),
                "again with SHA-256",
                at,
            ),
            (
                text("byshort.pem") + &text("short.pem"),
                "only 1024 bits",
                at,
            ),
            (
                text("leaf.pem") + &text("issuing.pem"),
                "has ended, so nothing it issued",
                at + 40 * 86_400,
            ),
        ] {
            let chain = load(&sent).unwrap();
            assert!(
                certificates::validate_chain(&key, &chain, &root, at).is_err(),
                "{says}"
            );
            let why = certificates::outdated(&chain, &root, at).unwrap_or_default();
            assert!(why.contains(says), "{why}");
        }
        // Right, but not what anybody wants for a year.
        let now = i64::try_from(at).unwrap();
        let said = doubts(&right, Some("CN=Example Signing, O=Example"), now);
        assert!(
            said.len() == 2
                && said[0].contains(
                    "\u{201c}leaf\u{201d}, and you asked for \u{201c}Example Signing\u{201d}"
                )
        );
        assert!(said[1].contains("It ends in "), "{said:?}");
        assert_eq!(doubts(&right, Some("O=Example, CN=LEAF"), now).len(), 1);
        assert!(doubts(&right, None, now + 40 * 86_400)[0].contains("It has ended"));
        let print = certificate_print(&right);
        assert!(
            same_print(&print, &right)
                && same_print(&print.replace(':', "").to_lowercase(), &right)
        );
        assert!(
            !same_print("", &right) && !same_print("", &[]) && !same_print(&print[..20], &right)
        );
        // A key file with another name, and a file that's something else.
        run("pkcs12 -export -inkey leaf.key -in leaf.pem -passout pass:x -out answer.pfx");
        assert!(load(&wrapped("answer.pfx"))
            .unwrap_err()
            .contains("private key"));
        write("mail.txt", "Hello, your certificate is ready.");
        assert!(load(&wrapped("mail.txt"))
            .unwrap_err()
            .contains("not an email"));
        let log = certificate_details(&right);
        assert!(log["issued_to"] == "CN=leaf" && log["sha256"].as_str().unwrap().len() == 64);
        // The mistakes people and authorities make, each with what to do about it.
        let wrong = load(&(text("other.pem") + &text("issuing.pem"))).unwrap_err();
        assert!(wrong.contains("None of these is for this key") && wrong.contains("CN=other"));
        let web = load(&(text("web.pem") + &text("issuing.pem"))).unwrap();
        let why = certificates::mistake(&web, at).unwrap();
        assert!(why.contains("isn\u{2019}t for signing code"));
        assert!(certificates::mistake(&right, at).is_none());
        let year = 365 * 86_400;
        assert!(certificates::mistake(&right, at + year)
            .unwrap()
            .contains("has ended"));
        assert!(certificates::mistake(&right, at - year)
            .unwrap()
            .contains("isn\u{2019}t valid yet"));
        assert!(load(&text("leaf.csr"))
            .unwrap_err()
            .contains("certificate request, not"));
        let secret = load(&(text("leaf.pem") + &text("leaf.key"))).unwrap_err();
        assert!(secret.contains("private key") && secret.contains("never needs one"));
        assert!(load(&wrapped("leaf.ext")).is_err());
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

    const TEST_NOW: i64 = 1_798_000_500;

    fn test_shell(at: &'static str) -> Shell {
        Shell {
            marking: None,
            lock: None,
            at,
            org: Uuid::from_u128(1),
            org_name: "Department of Examples".into(),
            name: Some("Priya Shah".into()),
            role: "Key custodian, Administrator".into(),
            lab: false,
            scripts: true,
            takes: Default::default(),
            can_upload: false,
            editor: false,
            to_review: 0,
            to_read: 0,
            now_blocked: 0,
            can_manage_users: true,
            teams: false,
            limited: false,
            to_admit: 0,
            can_see_keys: true,
            expiring_keys: 0,
            to_activate: vec![],
            to_confirm: 0,
            can_audit: true,
            failing_feeds: vec![],
            threat_problems: 0,
            email_failing: false,
            webhooks_late: None,
            siem: "SIEM",
            support: None,
            logo: false,
            csrf: "csrf-token".into(),
        }
    }

    pub(crate) fn cert_der(not_before: i64, not_after: i64) -> Vec<u8> {
        use der::{
            asn1::{BitString, ObjectIdentifier, UtcTime},
            Encode,
        };
        use std::{str::FromStr, time::Duration};
        use x509_cert::{
            name::Name,
            serial_number::SerialNumber,
            spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
            time::{Time, Validity},
            Certificate, TbsCertificate, Version,
        };
        let alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2"),
            parameters: None,
        };
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: alg.clone(),
            subject_public_key: BitString::from_bytes(&[0x04; 65]).unwrap(),
        };
        let time = |ts: i64| {
            let secs = u64::try_from(ts).unwrap();
            Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(secs)).unwrap())
        };
        let tbs = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&[1]).unwrap(),
            signature: alg.clone(),
            issuer: Name::from_str("CN=Test CA").unwrap(),
            validity: Validity {
                not_before: time(not_before),
                not_after: time(not_after),
            },
            subject: Name::from_str("CN=Test Signer").unwrap(),
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        };
        let der = Certificate {
            tbs_certificate: tbs,
            signature_algorithm: alg,
            signature: BitString::from_bytes(&[0u8; 64]).unwrap(),
        }
        .to_der()
        .unwrap();
        assert_eq!(
            certificates::inspect_chain(std::slice::from_ref(&der)).len(),
            1
        );
        der
    }

    fn test_key(
        id: u128,
        state: KeyState,
        purpose: Purpose,
        trust: TrustTier,
        chain: Vec<Vec<u8>>,
    ) -> KeyRecord {
        KeyRecord {
            key: brigalow_core::keys::Key {
                id: Uuid::from_u128(id << 96 | id),
                algorithm: Algorithm::Rsa3072,
                purpose,
            },
            project: Uuid::from_u128(2),
            backend: "hsm-sydney".into(),
            state,
            offline: false,
            trust,
            anchor: matches!(trust, TrustTier::Private | TrustTier::ExternalCa)
                .then(|| "Example Code Signing Root".into()),
            public_key: vec![0x30, 0x82, 0x01, 0x22],
            chain,
            profile_ekus: vec![],
            revision: 1,
        }
    }

    fn test_policy(id: u128, name: &str, key: Uuid, purpose: Purpose) -> Policy {
        Policy {
            id: Uuid::from_u128(id),
            name: name.into(),
            project: Uuid::from_u128(2),
            key,
            purpose,
            claims: BTreeMap::new(),
            algorithms: vec![Algorithm::Rsa3072],
            timestamp: Timestamp::Required,
            approval: None,
            gates: vec![],
            attestation: false,
            attestation_key: None,
            people_and_tokens: false,
            digest: Default::default(),
        }
    }

    #[test]
    fn policies_template_surfaces_key_state_expiry_and_skips_self_renewing() {
        let project = Uuid::from_u128(2);
        let valid_cert = vec![cert_der(TEST_NOW - 86_400, TEST_NOW + 180 * 86_400)];
        let expiring_cert = vec![cert_der(TEST_NOW - 86_400, TEST_NOW + 9 * 86_400)];
        let expired_cert = vec![cert_der(TEST_NOW - 90 * 86_400, TEST_NOW - 60)];
        let future_cert = vec![cert_der(TEST_NOW + 86_400, TEST_NOW + 180 * 86_400)];

        let healthy = test_key(
            1,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let expired = test_key(
            2,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::Private,
            expired_cert.clone(),
        );
        let expiring = test_key(
            3,
            KeyState::Active,
            Purpose::Release,
            TrustTier::ExternalCa,
            expiring_cert,
        );
        let not_yet = test_key(
            4,
            KeyState::Active,
            Purpose::Release,
            TrustTier::Private,
            future_cert,
        );
        let mut renews = test_key(
            5,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::ExternalCa,
            expired_cert.clone(),
        );
        renews.profile_ekus = vec!["1.3.6.1.4.1.311.97.1".into()];
        // Only an expired one can never sign again. One that isn't valid yet still can.
        let can_sign = [&healthy, &expiring, &not_yet, &renews];
        assert!(has_ended(&expired, TEST_NOW));
        assert!(!can_sign.into_iter().any(|k| has_ended(k, TEST_NOW)));
        let disabled = test_key(
            6,
            KeyState::Disabled,
            Purpose::Intake,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let mut disabled_renews = test_key(
            7,
            KeyState::Disabled,
            Purpose::Intake,
            TrustTier::ExternalCa,
            valid_cert.clone(),
        );
        disabled_renews.profile_ekus = vec!["1.3.6.1.4.1.311.97.1".into()];
        let retired = test_key(
            8,
            KeyState::Retired,
            Purpose::Release,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let generated = test_key(
            9,
            KeyState::Generated,
            Purpose::Test,
            TrustTier::Private,
            vec![],
        );
        let certified = test_key(
            10,
            KeyState::Certified,
            Purpose::Test,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let lab_valid = test_key(
            11,
            KeyState::Active,
            Purpose::Test,
            TrustTier::Lab,
            valid_cert.clone(),
        );
        let lab_expired = test_key(
            12,
            KeyState::Active,
            Purpose::Test,
            TrustTier::Lab,
            expired_cert,
        );
        let untrusted = test_key(
            13,
            KeyState::Active,
            Purpose::Test,
            TrustTier::Untrusted,
            valid_cert,
        );
        let no_cert = test_key(
            14,
            KeyState::Active,
            Purpose::Test,
            TrustTier::Untrusted,
            vec![],
        );
        let missing_id = Uuid::from_u128(99 << 96 | 99);

        let keys = vec![
            healthy.clone(),
            expired.clone(),
            expiring.clone(),
            not_yet.clone(),
            renews.clone(),
            disabled.clone(),
            disabled_renews.clone(),
            retired.clone(),
            generated.clone(),
            certified.clone(),
            lab_valid.clone(),
            lab_expired.clone(),
            untrusted.clone(),
            no_cert.clone(),
        ];
        let policies = vec![
            test_policy(101, "healthy", healthy.key.id, Purpose::Intake),
            test_policy(102, "expired", expired.key.id, Purpose::Intake),
            test_policy(103, "expiring", expiring.key.id, Purpose::Release),
            test_policy(104, "not-yet", not_yet.key.id, Purpose::Release),
            test_policy(105, "renews", renews.key.id, Purpose::Intake),
            test_policy(106, "disabled", disabled.key.id, Purpose::Intake),
            test_policy(
                107,
                "disabled-renews",
                disabled_renews.key.id,
                Purpose::Intake,
            ),
            test_policy(108, "retired", retired.key.id, Purpose::Release),
            test_policy(109, "generated", generated.key.id, Purpose::Test),
            test_policy(110, "certified", certified.key.id, Purpose::Test),
            test_policy(111, "missing", missing_id, Purpose::Release),
            test_policy(112, "lab-valid", lab_valid.key.id, Purpose::Test),
            test_policy(113, "lab-expired", lab_expired.key.id, Purpose::Test),
            test_policy(114, "untrusted", untrusted.key.id, Purpose::Test),
            test_policy(115, "no-cert", no_cert.key.id, Purpose::Test),
        ];

        let view = policies_view(
            test_shell("policies"),
            &[(project, "Internal scripts".into())],
            (&keys, &Default::default()),
            &policies,
            &[],
            &[
                (project, "disabled".into(), Uses::AUTOMATIC),
                (project, "expired".into(), Uses::REVIEWED),
            ],
            &Default::default(),
            vec![],
            Default::default(),
            true,
            true,
            false,
            TEST_NOW,
            None,
            None,
        );

        let note = |name: &str| {
            let row = view.policies.iter().find(|r| r.name == name).unwrap();
            (row.key_note_tone, row.key_note.as_str())
        };
        assert_eq!(note("healthy"), ("", ""));
        assert_eq!(note("expired"), ("bad", "Expired"));
        assert_eq!(note("expiring"), ("warn", "Expires in 9 days"));
        assert_eq!(note("not-yet"), ("warn", "Not valid yet"));
        assert_eq!(note("renews"), ("", ""));
        assert_eq!(note("disabled"), ("bad", "Disabled"));
        // Nothing uses this one any more.
        assert_eq!(note("disabled-renews"), ("", "Disabled"));
        assert_eq!(note("retired"), ("bad", "Retired"));
        assert_eq!(note("generated"), ("warn", "Not active yet"));
        assert_eq!(note("certified"), ("warn", "Ready to activate"));
        assert_eq!(note("missing"), ("bad", "Key missing"));
        assert_eq!(note("lab-valid"), ("warn", "Lab only"));
        assert_eq!(note("lab-expired"), ("bad", "Expired"));
        assert_eq!(note("untrusted"), ("bad", "Untrusted"));
        assert_eq!(note("no-cert"), ("", "No certificate yet"));

        let html = view.render().unwrap();
        for expected in [
            r#"<span class="badge" data-tone="bad">Expired</span>"#,
            r#"<span class="badge" data-tone="warn">Expires in 9 days</span>"#,
            r#"<span class="badge" data-tone="warn">Not valid yet</span>"#,
            r#"<span class="badge" data-tone="bad">Disabled</span>"#,
            r#"<span class="badge" data-tone="bad">Retired</span>"#,
            r#"<span class="badge" data-tone="warn">Not active yet</span>"#,
            r#"<span class="badge" data-tone="warn">Ready to activate</span>"#,
            r#"<span class="badge" data-tone="bad">Key missing</span>"#,
            r#"<span class="badge" data-tone="warn">Lab only</span>"#,
            r#"<span class="badge" data-tone="bad">Untrusted</span>"#,
            "<small>No certificate yet</small>",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        assert!(!html.contains(" style="));
        let lower = html.to_lowercase();
        for forbidden in ["export", "publicly trusted", "public trust"] {
            assert!(!lower.contains(forbidden), "unexpected {forbidden}");
        }
    }

    #[test]
    fn policies_template_surfaces_disabled_and_retired_keys_on_release_windows() {
        let project = Uuid::from_u128(2);
        let valid_cert = vec![cert_der(TEST_NOW - 86_400, TEST_NOW + 180 * 86_400)];
        let expired_cert = vec![cert_der(TEST_NOW - 90 * 86_400, TEST_NOW - 60)];

        let mut active = test_key(
            21,
            KeyState::Active,
            Purpose::Release,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let mut disabled = test_key(
            22,
            KeyState::Disabled,
            Purpose::Release,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let mut retired = test_key(
            23,
            KeyState::Retired,
            Purpose::Release,
            TrustTier::Private,
            valid_cert,
        );
        let mut expired = test_key(
            24,
            KeyState::Active,
            Purpose::Release,
            TrustTier::Private,
            expired_cert,
        );
        active.offline = true;
        disabled.offline = true;
        retired.offline = true;
        expired.offline = true;

        let window = |id, name: &str, key: Uuid, closed: bool| ReleaseWindow {
            id: Uuid::from_u128(id),
            name: name.into(),
            project,
            key,
            starts_at: TEST_NOW - 1800,
            ends_at: TEST_NOW + 7200,
            cap: Some(10),
            used: 1,
            closed,
        };
        let view = policies_view(
            test_shell("policies"),
            &[(project, "Internal scripts".into())],
            (
                &[
                    active.clone(),
                    disabled.clone(),
                    retired.clone(),
                    expired.clone(),
                ],
                &Default::default(),
            ),
            &[],
            &[
                window(301, "Open active", active.key.id, false),
                window(302, "Open disabled", disabled.key.id, false),
                window(303, "Open retired", retired.key.id, false),
                window(304, "Open expired", expired.key.id, false),
                window(305, "Closed retired", retired.key.id, true),
            ],
            &[],
            &Default::default(),
            vec![],
            Default::default(),
            true,
            true,
            false,
            TEST_NOW,
            None,
            None,
        );

        let row = |name: &str| view.windows.iter().find(|w| w.name == name).unwrap();
        assert_eq!(
            (
                row("Open active").key_note_tone,
                row("Open active").key_note.as_str(),
                row("Open active").status_note
            ),
            ("", "", "")
        );
        assert_eq!(row("Open active").status_tone, "ok");

        let d = row("Open disabled");
        assert_eq!(
            (d.key_note_tone, d.key_note.as_str(), d.status_tone),
            ("bad", "Disabled", "")
        );
        assert_eq!(d.status_note, "Key is disabled, so it can\u{2019}t sign");
        assert!(d.can_close);

        let r = row("Open retired");
        assert_eq!((r.key_note_tone, r.key_note.as_str()), ("bad", "Retired"));
        assert_eq!(r.status_note, "Key is retired, so it can\u{2019}t sign");

        let e = row("Open expired");
        assert_eq!((e.key_note_tone, e.key_note.as_str()), ("bad", "Expired"));
        assert_eq!(
            e.status_note,
            "Certificate expired, so it can\u{2019}t sign"
        );

        let c = row("Closed retired");
        assert_eq!(
            (c.key_note_tone, c.key_note.as_str(), c.status_note),
            ("bad", "Retired", "")
        );
        assert!(!c.can_close);

        let html = view.render().unwrap();
        for expected in [
            r#"<span class="badge" data-tone="bad">Disabled</span>"#,
            "Key is disabled, so it can\u{2019}t sign",
            "Key is retired, so it can\u{2019}t sign",
            "Certificate expired, so it can\u{2019}t sign",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn key_template_surfaces_in_use_portal_policies_and_disable_warning() {
        let project = Uuid::from_u128(2);
        let valid_cert = vec![cert_der(TEST_NOW - 86_400, TEST_NOW + 180 * 86_400)];
        let expired_cert = vec![cert_der(TEST_NOW - 90 * 86_400, TEST_NOW - 60)];

        let key = test_key(
            41,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let other_key = test_key(
            42,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::Private,
            valid_cert.clone(),
        );
        let policies = vec![
            test_policy(401, "uploads", key.key.id, Purpose::Intake),
            test_policy(402, "uploads-review", key.key.id, Purpose::Intake),
            test_policy(403, "uploads-old", key.key.id, Purpose::Intake),
            test_policy(404, "other-uploads", other_key.key.id, Purpose::Intake),
        ];
        let in_use = vec![
            (project, "uploads".into(), Uses::AUTOMATIC),
            (project, "uploads-review".into(), Uses::REVIEWED),
            (project, "other-uploads".into(), Uses::AUTOMATIC),
        ];

        // Active key with two in-use policies and one unused policy.
        let active_view = key_detail_view(
            test_shell("keys"),
            &key,
            "Internal scripts".into(),
            &policies,
            true,
            false,
            TEST_NOW,
            None,
            None,
            None,
        )
        .with_in_use(&policies, &key, &in_use, TEST_NOW);
        assert_eq!(
            active_view.in_use_policies,
            vec!["uploads", "uploads-review"]
        );
        assert_eq!(active_view.in_use_tone, "new");
        assert_eq!(
            active_view.in_use_summary,
            Some("Uploaded files are using this key right now.")
        );
        let html = active_view.render().unwrap();
        // The words beside each one say so. A badge is only for a problem.
        assert!(!html.contains(">In use</span>"));
        for expected in [
            "Uploaded files are using this key right now.",
            "In use for uploads that pass every check",
            "In use for uploads a person has to approve",
            "Not in use for uploads",
            "You can\u{2019}t turn it back on.",
            "<strong>Uploaded files are using this key right now</strong> (<code>uploads</code>, <code>uploads-review</code>). Disabling it will stop new uploads from being signed",
        ] {
            assert!(html.contains(expected), "missing {expected}");
        }
        assert!(!html.contains("other-uploads"));
        let (_, dialog) = html.split_once(r#"role="dialog""#).unwrap();
        let (dialog, _) = dialog.split_once("</div>").unwrap();
        assert!(!dialog.contains("uploads-old"));
        assert!(!html.contains(" style="));
        let lower = html.to_lowercase();
        for forbidden in ["export", "publicly trusted", "public trust"] {
            assert!(!lower.contains(forbidden), "unexpected {forbidden}");
        }

        // Active key whose bound policy is NOT in use: no portal-stop warning in the Disable dialog.
        let unused_policies = [test_policy(403, "uploads-old", key.key.id, Purpose::Intake)];
        let unused_view = key_detail_view(
            test_shell("keys"),
            &key,
            "Internal scripts".into(),
            &unused_policies,
            true,
            false,
            TEST_NOW,
            None,
            None,
            None,
        )
        .with_in_use(&unused_policies, &key, &in_use, TEST_NOW);
        assert!(unused_view.in_use_policies.is_empty());
        assert_eq!(unused_view.in_use_summary, None);
        let unused_html = unused_view.render().unwrap();
        assert!(unused_html.contains("Not in use for uploads"));
        assert!(!unused_html.contains("Uploaded files are using this key right now"));
        assert!(unused_html.contains("You can\u{2019}t turn it back on."));

        // Disabled key still referenced by portal settings: red In use badge + retire dialog note.
        let disabled_key = test_key(
            41,
            KeyState::Disabled,
            Purpose::Intake,
            TrustTier::Private,
            valid_cert,
        );
        let disabled_policies = [test_policy(
            401,
            "uploads",
            disabled_key.key.id,
            Purpose::Intake,
        )];
        let disabled_view = key_detail_view(
            test_shell("keys"),
            &disabled_key,
            "Internal scripts".into(),
            &disabled_policies,
            true,
            false,
            TEST_NOW,
            None,
            None,
            None,
        )
        .with_in_use(&disabled_policies, &disabled_key, &in_use, TEST_NOW);
        assert_eq!(disabled_view.in_use_tone, "bad");
        assert_eq!(
            disabled_view.in_use_summary,
            Some(
                "The server\u{2019}s settings still point uploaded files to a policy on this key."
            )
        );
        let disabled_html = disabled_view.render().unwrap();
        assert!(disabled_html.contains(r#"<span class="badge" data-tone="bad">In use</span>"#));
        assert!(disabled_html.contains(
            "The server\u{2019}s settings still point uploaded files to <code>uploads</code>."
        ));

        // Active key with an expired certificate still referenced by portal settings.
        let expired_key = test_key(
            41,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::Private,
            expired_cert,
        );
        let expired_policies = [test_policy(
            401,
            "uploads",
            expired_key.key.id,
            Purpose::Intake,
        )];
        let expired_view = key_detail_view(
            test_shell("keys"),
            &expired_key,
            "Internal scripts".into(),
            &expired_policies,
            true,
            false,
            TEST_NOW,
            None,
            None,
            None,
        )
        .with_in_use(&expired_policies, &expired_key, &in_use, TEST_NOW);
        assert_eq!(expired_view.in_use_tone, "bad");
        assert_eq!(
            expired_view.in_use_summary,
            Some("Uploaded files are using this key right now, but its certificate has expired.")
        );

        // Policy names are Askama-escaped in both the bound policies table and the Disable dialog.
        let xss_name = "<script>alert(1)</script>";
        let xss_policies = [test_policy(405, xss_name, key.key.id, Purpose::Intake)];
        let xss_view = key_detail_view(
            test_shell("keys"),
            &key,
            "Internal scripts".into(),
            &xss_policies,
            true,
            false,
            TEST_NOW,
            None,
            None,
            None,
        )
        .with_in_use(
            &xss_policies,
            &key,
            &[(project, xss_name.into(), Uses::AUTOMATIC)],
            TEST_NOW,
        );
        let xss_html = xss_view.render().unwrap();
        assert!(!xss_html.contains(xss_name));
        assert!(xss_html.contains("&#60;script&#62;alert(1)&#60;/script&#62;"));
    }

    #[test]
    fn disabled_attestation_key_shows_on_policies_and_bound_keys_are_excluded() {
        let project = Uuid::from_u128(2);
        let projects = [(project, "Internal scripts".to_string())];
        let sign_key = test_key(
            50,
            KeyState::Active,
            Purpose::Intake,
            TrustTier::Lab,
            vec![],
        );
        let att_active = test_key(
            51,
            KeyState::Active,
            Purpose::Attestation,
            TrustTier::Untrusted,
            vec![],
        );
        let att_bound = test_key(
            52,
            KeyState::Active,
            Purpose::Attestation,
            TrustTier::Untrusted,
            vec![],
        );
        let att_off = test_key(
            53,
            KeyState::Disabled,
            Purpose::Attestation,
            TrustTier::Untrusted,
            vec![],
        );
        let keys = [
            sign_key.clone(),
            att_active.clone(),
            att_bound.clone(),
            att_off.clone(),
        ];
        let mut policy_off = test_policy(500, "uploads-auto", sign_key.key.id, Purpose::Intake);
        policy_off.attestation = true;
        policy_off.attestation_key = Some(att_off.key.id);
        let mut policy_ok = test_policy(501, "uploads-review", sign_key.key.id, Purpose::Intake);
        policy_ok.attestation = true;
        policy_ok.attestation_key = Some(att_bound.key.id);

        let in_use = [
            (project, "uploads-auto".to_string(), Uses::AUTOMATIC),
            (project, "uploads-review".to_string(), Uses::REVIEWED),
        ];
        let view = policies_view(
            test_shell("policies"),
            &projects,
            (&keys, &Said::default()),
            &[policy_off, policy_ok],
            &[],
            &in_use,
            &Default::default(),
            vec![],
            (Entered::default(), Entered::default()),
            true,
            true,
            true,
            TEST_NOW,
            None,
            None,
        );
        // Bound and disabled attestation keys are excluded from the dropdown; free active key remains.
        assert_eq!(view.attestation_keys.len(), 1);
        assert_eq!(view.attestation_keys[0].id, att_active.key.id);
        // Active upload policy with disabled attestation key gets a bad badge; healthy one gets no note.
        assert_eq!(view.policies[0].attestation_note_tone, "bad");
        assert_eq!(
            view.policies[0].attestation_note,
            "Build-record key: disabled"
        );
        assert_eq!(view.policies[1].attestation_note_tone, "");
        assert_eq!(view.policies[1].attestation_note, "");
        let html = view.render().unwrap();
        assert!(html.contains("Build-record key: disabled"));
        // Somebody who took the tick away gets the form back without it.
        let ticked = "value=\"yes\" checked";
        assert!(html.contains(ticked));
        let mut again = view;
        again.entered = Entered(vec![("name".into(), "Wrong".into())]);
        assert!(!again.render().unwrap().contains(ticked));
    }
}
