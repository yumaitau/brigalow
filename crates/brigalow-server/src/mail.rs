//! Email through Microsoft Graph, signed in as Brigalow's managed identity. Messages tell people what
//! needs them and link to it. They never decide anything: that needs a sign-in and the script's page.
use crate::{outcome::When, portal::Support, web::WebError, AppState};
use askama::Template;
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::policy::MISTAKEN;
use brigalow_core::{
    again::Concern,
    keys::KeyState,
    policy::{RequestState, SignRequest},
    rbac::{Action, Principal, Role},
    Purpose,
};
use brigalow_store::{
    access::User,
    again::Which,
    mail::{Kind, Mail},
    within, Whole, Why,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;
use zeroize::Zeroizing;

const HOUR: i64 = 3600;
/// Folders sent longer ago than this have nothing left to say. No request stays open for more than a week.
const FOLDER_DAYS: i32 = 40;
/// About a week of tries, so a mailbox that breaks over a long weekend doesn't lose what still matters by then.
const MOST_TRIES: i32 = 6 + 7 * 24;
/// How long to wait after a message has failed this many times before. A minute at first, then longer. After an hour
/// of that it's tried on the hour, so everything waiting for one person goes in one message when email is back.
fn wait_after(tries: i32, now: i64) -> i64 {
    match tries {
        ..=5 => 60 << tries.max(0),
        _ => HOUR - now.rem_euclid(HOUR),
    }
}
/// How long a file from a folder waits before its reviewers hear about it, in case more are on the way.
const FOLDER_SETTLES: i64 = 10 * 60;
/// Travels inside each message, so it shows without anyone's mail system fetching a picture. It's
/// `templates/_logo.html` on the header's own colour, for mail programs that change colours at night.
const LOGO: &[u8] = include_bytes!("../static/mail-logo.png");
pub(crate) const LOGO_ID: &str = "brigalow-logo";
/// Certificates are worth a reminder this many days before they expire.
const CERTIFICATE_DAYS: [i64; 5] = [1, 7, 14, 30, crate::manage::EXPIRY_WARN_DAYS];

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub org: Uuid,
    /// The mailbox to send from.
    pub from: String,
    /// The managed identity that's allowed to send from it.
    pub client_id: Uuid,
    /// Only when the mailbox is in another Microsoft 365 organisation: its tenant, and the app that
    /// organisation approved. The app trusts the managed identity, so there's still no password.
    pub tenant_id: Option<Uuid>,
    pub app_id: Option<Uuid>,
    #[serde(default = "login")]
    pub login_url: String,
    #[serde(default = "graph")]
    pub graph_url: String,
    pub tls_ca_file: Option<PathBuf>,
    /// Remind reviewers this long after a request arrives, and this long before it closes.
    #[serde(default = "a_day")]
    pub remind_after_hours: Vec<u32>,
    #[serde(default = "a_day")]
    pub remind_before_hours: Vec<u32>,
    /// Such as "Australia/Sydney". Email can't work out the reader's own.
    #[serde(default = "utc")]
    pub time_zone: String,
}
fn utc() -> String {
    "UTC".into()
}
fn graph() -> String {
    "https://graph.microsoft.com".into()
}
fn login() -> String {
    "https://login.microsoftonline.com".into()
}
/// What a managed identity's token is for when it stands in for an app's password.
const EXCHANGE: &str = "api://AzureADTokenExchange";
fn a_day() -> Vec<u32> {
    vec![24]
}
#[derive(Default)]
struct WatchedKeys {
    /// Whether the first look has cleared finished `key-off` rows: for keys already back on at startup, and any that were never
    /// sent for keys that are still off.
    synced: bool,
    /// Active keys on this backend that were off where they're kept on the previous check.
    off: BTreeSet<Uuid>,
}
pub struct Mailer {
    pub org: Uuid,
    pub from: String,
    pub after: Vec<u32>,
    pub before: Vec<u32>,
    send: url::Url,
    client: reqwest::Client,
    identity: Arc<brigalow_crypto::azure::ManagedIdentity>,
    elsewhere: Option<Elsewhere>,
    /// Brigalow's own address, for links.
    site: String,
    zone: String,
    keys_off: std::sync::Mutex<WatchedKeys>,
}
/// Signs in to the tenant the mailbox is in, when that isn't Brigalow's own.
struct Elsewhere {
    token_url: url::Url,
    app_id: Uuid,
    scope: String,
    /// The token, and when to get a new one.
    cached: tokio::sync::Mutex<Option<(Zeroizing<String>, i64)>>,
}
impl Elsewhere {
    async fn token(
        &self,
        client: &reqwest::Client,
        own: &str,
    ) -> Result<Zeroizing<String>, &'static str> {
        #[derive(Deserialize)]
        struct Answer {
            access_token: String,
            expires_in: i64,
        }
        #[derive(Default, Deserialize)]
        struct Refusal {
            #[serde(default)]
            error_codes: Vec<u32>,
        }
        let now = crate::auth::now();
        let mut cached = self.cached.lock().await;
        if let Some((token, _)) = cached.as_ref().filter(|(_, until)| *until > now) {
            return Ok(token.clone());
        }
        let response = client
            .post(self.token_url.clone())
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", &self.app_id.to_string()),
                ("scope", &self.scope),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", own),
            ])
            .send()
            .await
            .map_err(|_| "Brigalow couldn\u{2019}t reach Microsoft\u{2019}s sign-in service.")?;
        if !response.status().is_success() {
            let refusal: Refusal = bounded_json(response, 64 * 1024).await.unwrap_or_default();
            // Entra's two ways of saying the app isn't in that tenant.
            return Err(
                if refusal
                    .error_codes
                    .iter()
                    .any(|c| matches!(c, 700_016 | 7_000_229))
                {
                    "The organisation that owns the mailbox hasn\u{2019}t approved Brigalow\u{2019}s email app."
                } else {
                    "The organisation that owns the mailbox didn\u{2019}t let Brigalow sign in."
                },
            );
        }
        let answer: Answer = bounded_json(response, 64 * 1024)
            .await
            .filter(|a: &Answer| !a.access_token.is_empty() && a.expires_in > 0)
            .ok_or(
                "Microsoft\u{2019}s sign-in service gave an answer Brigalow can\u{2019}t use.",
            )?;
        let token = Zeroizing::new(answer.access_token);
        let ttl = answer.expires_in.clamp(0, 86_400 * 30).saturating_sub(300);
        *cached = Some((token.clone(), now.saturating_add(ttl)));
        Ok(token)
    }
}
async fn bounded_json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
    max: usize,
) -> Option<T> {
    let mut body = vec![];
    while let Some(chunk) = response.chunk().await.ok()? {
        if body.len().checked_add(chunk.len())? > max {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).ok()
}
/// One plain address: no display name, no list, nothing that could add a header.
pub(crate) fn address(value: &str) -> bool {
    let local = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~.".contains(c);
    if value.len() > 254 {
        return false;
    }
    let Some((name, domain)) = value.split_once('@') else {
        return false;
    };
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || !name.chars().all(local)
    {
        return false;
    }
    let labels: Vec<_> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels.last().is_some_and(|tld| tld.len() >= 2)
}
pub fn build(configs: &[Config], site: Option<&str>) -> Result<Vec<Arc<Mailer>>, &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    configs
        .iter()
        .map(|c| {
            if !seen.insert(c.org) {
                return Err("only one email sender for each organisation");
            }
            let site = site.ok_or("email needs sign-in to be set up, so links have an address")?;
            let resource = match c.app_id {
                Some(_) => EXCHANGE,
                None => c.graph_url.trim_end_matches('/'),
            };
            let identity = crate::config::managed_identity(c.client_id, resource)
                .map_err(|_| "email needs a managed identity")?;
            Ok(Arc::new(Mailer::new(c, site, identity)?))
        })
        .collect()
}
impl Mailer {
    pub fn new(
        c: &Config,
        site: &str,
        identity: brigalow_crypto::azure::ManagedIdentity,
    ) -> Result<Self, &'static str> {
        if !address(&c.from) {
            return Err("invalid email sender address");
        }
        let zone = |c: char| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+');
        if c.time_zone.is_empty() || c.time_zone.len() > 64 || !c.time_zone.chars().all(zone) {
            return Err("invalid email time zone");
        }
        let hours = || c.remind_after_hours.iter().chain(&c.remind_before_hours);
        if hours().count() > 10 || hours().any(|h| !(1..=168).contains(h)) {
            return Err("invalid email reminder times");
        }
        let mut send = url::Url::parse(&c.graph_url).map_err(|_| "invalid Graph address")?;
        if send.scheme() != "https" || send.host_str().is_none() || send.path() != "/" {
            return Err("invalid Graph address");
        }
        send.path_segments_mut()
            .map_err(|()| "invalid Graph address")?
            .pop_if_empty()
            .extend(["v1.0", "users", &c.from, "sendMail"]);
        let elsewhere = match (c.tenant_id, c.app_id) {
            (None, None) => None,
            (Some(tenant), Some(app_id)) => {
                let mut token_url =
                    url::Url::parse(&c.login_url).map_err(|_| "invalid sign-in address")?;
                if token_url.scheme() != "https"
                    || token_url.host_str().is_none()
                    || token_url.path() != "/"
                {
                    return Err("invalid sign-in address");
                }
                token_url.set_path(&format!("/{tenant}/oauth2/v2.0/token"));
                Some(Elsewhere {
                    token_url,
                    app_id,
                    scope: format!("{}/.default", c.graph_url.trim_end_matches('/')),
                    cached: Default::default(),
                })
            }
            _ => return Err("a mailbox in another tenant needs both tenant_id and app_id"),
        };
        let mut client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20));
        if let Some(path) = &c.tls_ca_file {
            client =
                crate::config::add_ca_bundle(client, path).map_err(|_| "invalid Graph TLS CA")?;
        }
        Ok(Self {
            org: c.org,
            from: c.from.clone(),
            after: c.remind_after_hours.clone(),
            before: c.remind_before_hours.clone(),
            send,
            client: client.build().map_err(|_| "cannot build email client")?,
            identity: Arc::new(identity),
            elsewhere,
            site: site.trim_end_matches('/').into(),
            zone: c.time_zone.clone(),
            keys_off: Default::default(),
        })
    }
}
/// One thing in a message.
pub(crate) struct Item {
    pub title: String,
    pub link: String,
    pub lines: Vec<(&'static str, String)>,
    /// What whoever sent it gave as the ticket or change number. Their words, so the message says so.
    pub ticket: Option<String>,
}
pub(crate) struct Section {
    pub heading: &'static str,
    pub button: &'static str,
    pub items: Vec<Item>,
    /// How many more there are than fit, and where to see them all.
    pub more: usize,
    pub all: String,
}
/// What an administrator can do when nobody can approve a file.
fn nobody_can(
    approval: Option<&brigalow_core::approvals::Approval>,
    services: &crate::people::Services,
    name: &dyn Fn(&str) -> String,
) -> String {
    let what = match approval {
        None => "Open Users, and make somebody an approver who didn\u{2019}t upload it. They have to sign in once first. Then they get an email about what\u{2019}s waiting.",
        Some(a) if a.rule.any_reviewer() => "Open Users, and make somebody an approver who didn\u{2019}t upload it. They have to sign in once first. Then they get an email about what\u{2019}s waiting.",
        Some(a) if a.rule.has_groups() => {
            let named: Vec<String> = a.rule.named_people().map(name).collect();
            let or = match named.is_empty() {
                true => String::new(),
                false => format!(", or {}", named.join(" or ")),
            };
            let groups = crate::manage::list_groups(&services.groups(&a.rule));
            return format!("Its policy asks for somebody in {groups}{or}. They need the Approver role too, and nobody who\u{2019}s left can approve it now. Open Users, and give the role to somebody in the group. Or add an approver to the group in your directory, and ask them to sign in again. If neither works, make another policy (SOP 7) and have the file sent again.");
        }
        Some(_) => "The policy says who may approve it, and none of them can now. Open Policies to see who. Give one of them the Approver role back on Users, or make a policy that names somebody else (SOP 7) and have the file sent again.",
    };
    what.into()
}
/// How many of one kind a message lists. After an outage there can be hundreds, and nobody reads that far.
const MOST_LISTED: usize = 30;
#[derive(Template)]
#[template(path = "mail.html")]
pub(crate) struct MailTemplate {
    pub subject: String,
    pub name: String,
    pub org_name: String,
    pub sections: Vec<Section>,
    pub site: String,
    pub support: Option<Arc<Support>>,
    pub logo: &'static str,
}
pub(crate) fn principal(org: Uuid, user: &User) -> Principal {
    Principal {
        org_id: org,
        actor: user.actor.clone(),
        credential_owner: None,
        roles: if user.access.blocked {
            vec![]
        } else {
            user.roles()
        },
        scope: None,
        human: true,
        claims: BTreeMap::new(),
        in_projects: match user.access.blocked {
            true => BTreeMap::new(),
            false => user.in_projects(),
        },
        groups: match user.access.blocked {
            true => vec![],
            false => user.groups.clone(),
        },
    }
}
/// The largest reminder time that has passed, so a server that was off sends one reminder, not five.
fn due_after(hours: &[u32], waited: i64) -> Option<u32> {
    hours
        .iter()
        .copied()
        .filter(|h| waited >= i64::from(*h) * HOUR)
        .max()
}
/// The smallest "before it closes" time that has been reached, if there was ever longer than that.
fn due_before(hours: &[u32], left: i64, allowed: i64) -> Option<u32> {
    hours
        .iter()
        .copied()
        .filter(|h| {
            let h = i64::from(*h) * HOUR;
            left <= h && allowed > h + HOUR
        })
        .min()
}
/// What this person was given in one handover and can still look after.
async fn given(
    tenant: &Whole,
    handover: Uuid,
    person: &Principal,
) -> Result<Option<brigalow_store::owners::Handed>, brigalow_store::Error> {
    let (any, inside) = (
        crate::owners::keeps_any(person),
        crate::owners::keeps_in(person),
    );
    match any || crate::owners::keeps_own(person) {
        true => tenant.handed(handover, &person.actor, any, &inside).await,
        false => Ok(None),
    }
}
/// Who looks after each of these files, leaving out anyone who can't open it. They don't hear about it.
async fn who_owns<'a>(
    tenant: &Whole,
    people: &'a [(&'a User, Principal)],
    files: &[Uuid],
) -> Result<BTreeMap<Uuid, &'a str>, brigalow_store::Error> {
    let mut out = BTreeMap::new();
    for (file, one) in tenant.owners(files).await? {
        let owner = people
            .iter()
            .find(|(u, _)| Some(&u.actor) == one.owner.as_ref());
        if let Some((user, _)) =
            owner.filter(|(_, p)| crate::owners::may_open(p, one.project, &one.sent_by))
        {
            out.insert(file, user.actor.as_str());
        }
    }
    Ok(out)
}
/// When a certificate stops working, as Unix seconds.
fn expires(der: &[u8]) -> Option<i64> {
    use der::Decode;
    let certificate = x509_cert::Certificate::from_der(der).ok()?;
    let end = certificate.tbs_certificate.validity.not_after;
    i64::try_from(end.to_unix_duration().as_secs()).ok()
}
/// Short display prefix for a key UUID, matching the Keys page.
fn key_short_id(id: Uuid) -> String {
    let text = id.to_string();
    text[..8].to_string()
}
/// Administrators and key custodians who aren't blocked, each listed once.
fn certificate_recipients<'a>(people: &'a [(&'a User, Principal)]) -> Vec<&'a str> {
    let mut seen = BTreeSet::new();
    people
        .iter()
        .filter(|(u, p)| {
            !u.access.blocked && (p.allows(Action::ManageIdentity) || p.allows(Action::ManageKey))
        })
        .map(|(u, _)| u.actor.as_str())
        .filter(|actor| seen.insert(*actor))
        .collect()
}
/// Which reminder mark applies to a certificate ending at `end`, or `None` if it isn't due yet.
/// `0` means it has already expired, distinct from pre-expiry day marks so expiry itself is sent once.
fn certificate_mark(end: i64, now: i64) -> Option<i64> {
    if end <= now {
        return Some(0);
    }
    let days = (end - now).div_euclid(24 * HOUR);
    CERTIFICATE_DAYS.into_iter().find(|d| days <= *d)
}
/// Email content for an expiring or already-expired signing certificate.
fn certificate_item(
    id: Uuid,
    project: Option<&str>,
    end: i64,
    now: i64,
    moment: String,
    link: String,
) -> Item {
    let expired = end <= now;
    let mut lines = vec![("Key", key_short_id(id))];
    if let Some(project) = project.filter(|p| !p.is_empty()) {
        lines.push(("Project", project.to_string()));
    }
    if expired {
        lines.push(("Expired", moment));
        lines.push((
            "What to do",
            "Brigalow can\u{2019}t sign with this key until it\u{2019}s replaced. SOP 8 in the Standard Operating Procedures has the steps.".into(),
        ));
    } else {
        lines.push(("Expires", moment));
        lines.push((
            "What to do",
            "Start replacing it now. SOP 8 in the Standard Operating Procedures has the steps."
                .into(),
        ));
    }
    Item {
        title: if expired {
            "A signing certificate has expired"
        } else {
            "A signing certificate is about to expire"
        }
        .into(),
        link,
        lines,
        ticket: None,
    }
}
/// What a key that's off where it's kept stops: what to call it, and what happens to the files that need it.
fn stopped_by(purpose: Purpose) -> (&'static str, &'static str, &'static str) {
    let soon = "Brigalow signs what waits within about ten minutes.";
    match purpose {
        Purpose::Attestation => (
            "key for build records",
            "No build record is signed with it, and no other key is used instead. Files that builds upload under its policy wait for up to a day. What a pipeline sends by its hash isn\u{2019}t signed, and has to be sent again. Files that don\u{2019}t get a build record are signed as usual.",
            soon,
        ),
        Purpose::Intake => (
            "signing key",
            "Nothing is signed with it, and no other key is used instead. Uploaded files that need it wait for up to a day.",
            soon,
        ),
        _ => (
            "signing key",
            "Nothing is signed with it, and no other key is used instead. What pipelines send by its hash isn\u{2019}t signed, and doesn\u{2019}t wait.",
            "Then run those pipelines again.",
        ),
    }
}
/// Email content for an active key that's off where it's kept, such as in Azure Key Vault.
fn key_off_item(id: Uuid, purpose: Purpose, project: Option<&str>, link: String) -> Item {
    let (what, stops, then) = stopped_by(purpose);
    let project = project.filter(|p| !p.is_empty());
    let mut lines = vec![("Key", key_short_id(id))];
    if let Some(project) = project {
        lines.push(("Project", project.to_string()));
    }
    lines.push((
        "What happened",
        format!("Somebody turned it off where it\u{2019}s kept, such as in Azure Key Vault, or deleted it there. {stops}"),
    ));
    lines.push((
        "What to do",
        format!("If it was a mistake, ask whoever looks after the vault to turn it on again. {then} If it was on purpose, disable the key in Brigalow too, and replace it with SOP 8. If no other project has a key, have this one turned on again first, and leave it on until SOP 8 has disconnected it: Brigalow can\u{2019}t start again while it\u{2019}s off."),
    ));
    Item {
        title: match project {
            Some(project) => format!("A {what} for {project} is off where it\u{2019}s kept"),
            None => format!(
                "{} {} is off where it\u{2019}s kept",
                crate::people::sentence(what),
                key_short_id(id)
            ),
        },
        link,
        lines,
        ticket: None,
    }
}
/// The signing key bound to a request, or `None` if missing or inconsistent.
fn request_key_id(request: &SignRequest) -> Option<Uuid> {
    match (&request.policy, &request.key) {
        (Some(policy), Some(key)) if policy.key == key.key.id => Some(policy.key),
        (Some(_), Some(_)) => None,
        (Some(policy), None) => Some(policy.key),
        (None, Some(key)) => Some(key.key.id),
        (None, None) => None,
    }
}
/// Whether a request's signing key is in the set of currently active keys, and the key for its build record, if it needs one.
fn request_key_active(request: &SignRequest, active: &BTreeSet<Uuid>) -> bool {
    request_key_id(request).is_some_and(|id| active.contains(&id))
        && request.record_key().is_none_or(|id| active.contains(&id))
}
async fn request_key_is_active(
    tenant: &Whole,
    request: &SignRequest,
) -> Result<bool, brigalow_store::Error> {
    let Some(key_id) = request_key_id(request) else {
        return Ok(false);
    };
    let works = |k: brigalow_core::keys::KeyRecord| {
        k.state == KeyState::Active && !crate::manage::has_ended(&k, crate::auth::now())
    };
    for id in [Some(key_id), request.record_key()].into_iter().flatten() {
        if !tenant.key(id).await?.is_some_and(works) {
            return Ok(false);
        }
    }
    Ok(true)
}
/// Whether a key that signs files or build records is off in the vault right now. Asking for its public key makes the vault look
/// again at one that was off, and it may be back. Nobody has to hear about a key that's only for tests.
async fn off_in_vault(
    state: &AppState,
    tenant: &Whole,
    id: Uuid,
) -> Result<Option<brigalow_core::keys::KeyRecord>, brigalow_store::Error> {
    let Some(service) = &state.keys else {
        return Ok(None);
    };
    let ours = |k: &brigalow_core::keys::KeyRecord| {
        k.state == KeyState::Active && k.backend == service.id && k.key.purpose != Purpose::Test
    };
    let Some(record) = tenant.key(id).await?.filter(ours) else {
        return Ok(None);
    };
    let (backend, key) = (service.backend.clone(), record.key.clone());
    let off = tokio::task::spawn_blocking(move || {
        let _ = backend.public_key(&key);
        backend.off_where_kept().contains(&key.id)
    });
    // If nobody can tell, the vault's last word stands.
    let off = off.await.unwrap_or(true);
    Ok(off.then_some(record))
}
impl Mailer {
    /// Works out who needs telling about what. Safe to repeat: each reason is only ever queued once.
    pub async fn plan(
        &self,
        state: &AppState,
        tenant: &Whole,
    ) -> Result<(), brigalow_store::Error> {
        let now = crate::auth::now();
        let users = tenant.users().await?;
        let people: Vec<_> = users
            .iter()
            .map(|u| (u, principal(self.org, u)))
            .filter(|(u, _)| !u.access.blocked)
            .collect();
        let admins: Vec<_> = people
            .iter()
            .filter(|(_, p)| p.allows(Action::ManageIdentity))
            .map(|(u, _)| u.actor.as_str())
            .collect();
        let none = json!({});
        let active_keys = tenant.active_keys().await?;
        // Only those that can sign what's waiting. An expired one still gets its own email below.
        let active_ids: BTreeSet<Uuid> = active_keys
            .iter()
            .filter(|k| !crate::manage::has_ended(k, now))
            .map(|k| k.key.id)
            .collect();
        let pending = tenant.pending_requests().await?;
        let ids: Vec<_> = pending.iter().map(|r| r.submission.request_id).collect();
        let sources = tenant.sources(&ids).await?;
        // A folder can have hundreds of files, so it's one message a day for each person, not one for each file.
        // Which files are blocked doesn't change whether it's finished. The message itself looks again.
        for folder in tenant.folders(None, Some(FOLDER_DAYS), &[]).await? {
            let c = folder.counts;
            let done = c.files > 0 && c.busy == 0 && c.review == 0;
            if done && users.iter().any(|u| u.actor == folder.owner) {
                let at = folder.added_at.unwrap_or_default();
                let subject = folder.id.to_string();
                let reason = format!("folder-done:{subject}:{at}");
                tenant
                    .queue_mail(&reason, &folder.owner, Kind::FolderDone, &subject, &none)
                    .await?;
            }
        }
        let mut told = BTreeSet::new();
        let lapsed = tenant.lapsed_approvals().await?.into_iter();
        let lapsed: BTreeSet<Uuid> = lapsed.map(|(id, _)| id).collect();
        for request in &pending {
            let Some(approval) = &request.approval else {
                continue;
            };
            // Don't ask reviewers to decide on requests whose signing key is off or expired.
            if !request_key_active(request, &active_ids) {
                continue;
            }
            let id = request.submission.request_id;
            // For a file from a folder, everything below is about the folder, at most once a day.
            let folder = sources.get(&id);
            let about = folder.map_or(id, |f| f.folder);
            let day = folder.map(|f| (now - f.created_at).div_euclid(24 * HOUR));
            let allowed = i64::from(approval.rule.ttl_seconds);
            let left = approval.expires_at - now;
            let waited = allowed - left;
            let mut anyone = false;
            for (user, person) in &people {
                if !approval.may_decide(person, request.project, now) {
                    continue;
                }
                anyone = true;
                let to = &user.actor;
                if let Some(day) = day {
                    // The first message waits a little, so it can count more than one file.
                    let closing = due_before(&self.before, left, allowed);
                    let first =
                        (waited >= FOLDER_SETTLES).then(|| format!("folder:{about}:{day}:{to}"));
                    let last = closing.map(|h| format!("folder-closing:{about}:{h}:{day}:{to}"));
                    let again = lapsed.contains(&id).then(|| {
                        let day = approval.expires_at.div_euclid(24 * HOUR);
                        format!("folder-again:{about}:{day}:{to}")
                    });
                    for reason in first.into_iter().chain(last).chain(again) {
                        if told.insert(reason.clone()) {
                            tenant
                                .queue_mail(&reason, to, Kind::Folder, &about.to_string(), &none)
                                .await?;
                        }
                    }
                    continue;
                }
                let mut queue = vec![(format!("review:{id}:{to}"), Kind::Review)];
                // They've had that one, and somebody approved it. Now that doesn't count, and whoever it was may have left. So
                // everyone hears, each time it happens.
                if lapsed.contains(&id) {
                    queue.push((
                        format!("again:{id}:{}:{to}", approval.expires_at),
                        Kind::Review,
                    ));
                }
                if let Some(h) = due_after(&self.after, waited) {
                    queue.push((format!("remind:{id}:{h}:{to}"), Kind::Remind));
                }
                if let Some(h) = due_before(&self.before, left, allowed) {
                    queue.push((format!("closing:{id}:{h}:{to}"), Kind::Closing));
                }
                for (reason, kind) in queue {
                    tenant
                        .queue_mail(&reason, to, kind, &id.to_string(), &none)
                        .await?;
                }
            }
            if !anyone {
                for to in &admins {
                    tenant
                        .queue_mail(
                            &match day {
                                Some(day) => format!("nobody:{about}:{day}:{to}"),
                                None => format!("nobody:{id}:{to}"),
                            },
                            to,
                            Kind::Nobody,
                            &id.to_string(),
                            &none,
                        )
                        .await?;
                }
            }
        }
        for request in tenant.just_closed().await? {
            let id = request.submission.request_id;
            if users.iter().any(|u| u.actor == request.requester) {
                tenant
                    .queue_mail(
                        &format!("outcome:{id}"),
                        &request.requester,
                        Kind::Outcome,
                        &id.to_string(),
                        &none,
                    )
                    .await?;
            }
        }
        let mut alerts: Vec<(String, Kind, String, serde_json::Value)> = vec![];
        let cert_recipients = certificate_recipients(&people);
        let replaced = crate::manage::replaced(state, self.org).await?;
        for key in active_keys.iter().filter(|k| !replaced.contains(&k.key.id)) {
            // A certificate its own service replaces doesn't need anyone to do anything.
            let end = key.chain.first().and_then(|c| expires(c));
            if let (Some(end), true) = (end, key.profile_ekus.is_empty()) {
                if let Some(mark) = certificate_mark(end, now) {
                    let details = json!({ "ends": end });
                    let subject = key.key.id.to_string();
                    for to in &cert_recipients {
                        let reason = format!("certificate:{subject}:{end}:{mark}:{to}");
                        tenant
                            .queue_mail(&reason, to, Kind::Certificate, &subject, &details)
                            .await?;
                    }
                }
            }
        }
        if let Some(service) = &state.keys {
            let off = service.backend.off_where_kept();
            let mut off_keys = vec![];
            let mut on_keys = vec![];
            let theirs = active_keys.iter().filter(|k| k.backend == service.id);
            for key in theirs.filter(|k| k.key.purpose != Purpose::Test) {
                if off.contains(&key.key.id) {
                    off_keys.push(key.key.id);
                } else {
                    on_keys.push(key.key.id);
                }
            }
            let (first, to_forget): (bool, Vec<String>) = {
                let watched = self.keys_off.lock().unwrap_or_else(|e| e.into_inner());
                let back = on_keys
                    .iter()
                    .filter(|id| !watched.synced || watched.off.contains(id));
                (!watched.synced, back.map(Uuid::to_string).collect())
            };
            if !to_forget.is_empty() {
                tenant.forget_key_off(&to_forget).await?;
            }
            let still_off: Vec<String> = off_keys.iter().map(Uuid::to_string).collect();
            tenant.forget_unsent_key_off(&still_off, first).await?;
            {
                let mut watched = self.keys_off.lock().unwrap_or_else(|e| e.into_inner());
                watched.synced = true;
                watched.off = off_keys.iter().copied().collect();
            }
            if !off_keys.is_empty() {
                let mut queued = vec![];
                for id in off_keys {
                    let subject = id.to_string();
                    for to in &cert_recipients {
                        queued.push((format!("key-off:{subject}:{to}"), *to, subject.clone()));
                    }
                }
                let reasons: Vec<String> = queued.iter().map(|(r, ..)| r.clone()).collect();
                let known = tenant.mail_known(&reasons).await?;
                for (reason, to, subject) in queued {
                    if !known.contains(&reason) {
                        tenant
                            .queue_mail(&reason, to, Kind::KeyOff, &subject, &none)
                            .await?;
                    }
                }
            }
        }
        for token in tenant.tokens().await? {
            if let Some(mark) = token.warning(now) {
                alerts.push((
                    format!("token:{}:{mark}", token.id),
                    Kind::Token,
                    token.id.to_string(),
                    json!({ "ends": token.ends }),
                ));
            }
        }
        for feed in state.portal.feeds.iter().filter(|f| f.org == self.org) {
            if let Some(since) = tenant.feed(&feed.name).await?.failing_since {
                if since + HOUR < now {
                    let details = json!({ "since": since });
                    alerts.push((
                        format!("siem:{}:{since}", feed.name),
                        Kind::Siem,
                        feed.name.clone(),
                        details,
                    ));
                }
            }
        }
        let threats = crate::threats::of(&state.portal.threats, self.org);
        for feed in &threats {
            if let Some(since) = tenant.threat_feed(&feed.name).await?.failing_since {
                if since + 24 * HOUR < now {
                    let details = json!({ "since": since });
                    alerts.push((
                        format!("feed:{}:{since}", feed.name),
                        Kind::Feed,
                        feed.name.clone(),
                        details,
                    ));
                }
            }
        }
        let lates = crate::threats::late_among(&threats, tenant, None, 10_000).await?;
        // A second match on the same script is news too.
        let which = |late: &brigalow_store::intel::LateMatch| match late.again {
            true => format!("threat:{}:{}", late.intake, late.found_at),
            false => format!("threat:{}", late.intake),
        };
        for late in &lates {
            alerts.push((
                which(late),
                Kind::Threat,
                late.intake.to_string(),
                json!({"script":late.script,"feed":late.found.feed,"found":late.found.found}),
            ));
        }
        // Whoever has a copy hears too, once: when the administrators haven't been told yet. A list can be wrong, so they're
        // asked to wait, not to delete anything.
        let first = |late: &&brigalow_store::intel::LateMatch| -> Vec<String> {
            admins
                .iter()
                .map(|to| format!("{}:{to}", which(late)))
                .collect()
        };
        let all: Vec<String> = lates.iter().flat_map(|l| first(&l)).collect();
        let known = tenant.mail_known(&all).await?;
        let new: Vec<_> = lates
            .iter()
            // Not only new to somebody who's just become an administrator, or everybody would hear about old ones again.
            .filter(|l| l.found_at > now - 24 * HOUR && !first(l).iter().any(|r| known.contains(r)))
            .collect();
        let had = tenant
            .held_by(&new.iter().map(|l| l.intake).collect::<Vec<_>>())
            .await?;
        let about: Vec<Uuid> = new.iter().map(|l| l.intake).collect();
        let owners = who_owns(tenant, &people, &about).await?;
        for late in new {
            let id = late.intake.to_string();
            let details = json!({"script":late.script,"feed":late.found.feed,"found":late.found.found,"holder":true});
            for (user, _) in &people {
                let theirs = had.contains(&(late.intake, user.actor.clone()));
                let owns = owners.get(&late.intake) == Some(&user.actor.as_str());
                if (theirs || owns) && !admins.contains(&user.actor.as_str()) {
                    let reason = format!("{}:{}", which(late), user.actor);
                    let mut details = details.clone();
                    if !theirs {
                        details["owner"] = true.into();
                    }
                    tenant
                        .queue_mail(&reason, &user.actor, Kind::Threat, &id, &details)
                        .await?;
                }
            }
        }
        // A list that takes an entry out leaves the files blocked, because it may not have been a mistake. Somebody decides.
        let mut gone = BTreeMap::new();
        for late in lates.iter().filter(|l| l.withdrawn) {
            let entry = (&late.found.feed, &late.found.listed);
            gone.entry(entry).or_insert((late, 0)).1 += 1;
        }
        for ((feed, listed), (late, files)) in gone {
            alerts.push((
                format!("withdrawn:{}:{}", late.intake, late.found_at),
                Kind::Withdrawn,
                feed.clone(),
                json!({"feed":feed,"listed":listed,"files":files}),
            ));
        }
        self.tell_its_over(state, tenant, &threats, &lates).await?;
        let blocked = tenant.found_later(Which::Blocked).await?;
        let about: Vec<Uuid> = blocked.iter().map(|f| f.intake).collect();
        let keep = who_owns(tenant, &people, &about).await?;
        let mut told: Vec<(&brigalow_store::again::LaterFile, Vec<&str>)> = vec![];
        for file in &blocked {
            let mut to = admins.clone();
            // Whoever uploaded it probably has a copy. If a token did, that's whoever made the token.
            for actor in [Some(file.uploader.as_str()), file.owner.as_deref()] {
                let actor =
                    actor.filter(|a| !to.contains(a) && people.iter().any(|(u, _)| u.actor == *a));
                to.extend(actor);
            }
            told.push((file, to));
        }
        // It can be blocked again after it's been cleared, and that's news too.
        // Copies of the same file are stopped together, and that's one message.
        let reason = |file: &brigalow_store::again::LaterFile, to: &str| {
            let id = file.intake.to_string();
            let what = file.stopped.as_ref().map_or(&id, |_| &file.sha256);
            format!("blocked:{what}:{}:{to}", file.changed_at())
        };
        // Whoever downloaded it may still have it, or have passed it on. Nobody can download it now, so it's enough to look
        // once, before anyone's told about any of them: it means reading the audit log. Only this upload's own downloads
        // count. Someone else's may be the same file, but its name is nobody else's business.
        let all = told
            .iter()
            .flat_map(|(f, to)| to.iter().map(|to| reason(f, to)));
        let known = tenant.mail_known(&all.collect::<Vec<_>>()).await?;
        let new = told
            .iter()
            .filter(|(f, to)| to.iter().any(|to| !known.contains(&reason(f, to))));
        let new: Vec<Uuid> = new.map(|(f, _)| f.intake).collect();
        let had = tenant.downloaded_by(&new).await?;
        for (file, to) in &told {
            // Before the ones who only downloaded it: that it's theirs to look after says more.
            if let Some(owner) = keep.get(&file.intake).filter(|o| !to.contains(o)) {
                let id = file.intake.to_string();
                let details = json!({ "owner": true });
                tenant
                    .queue_mail(&reason(file, owner), owner, Kind::Blocked, &id, &details)
                    .await?;
            }
        }
        for (file, to) in &told {
            let id = file.intake.to_string();
            for (user, _) in &people {
                let theirs = (file.intake, user.actor.clone());
                if had.contains(&theirs) && !to.contains(&user.actor.as_str()) {
                    let details = json!({ "downloaded": true });
                    tenant
                        .queue_mail(
                            &reason(file, &user.actor),
                            &user.actor,
                            Kind::Blocked,
                            &id,
                            &details,
                        )
                        .await?;
                }
            }
        }
        for (file, to) in &told {
            let id = file.intake.to_string();
            for to in to {
                tenant
                    .queue_mail(&reason(file, to), to, Kind::Blocked, &id, &none)
                    .await?;
            }
        }
        // However many there are, that's one message a day.
        let unread = tenant.found_later(Which::Unread).await?;
        if let Some(newest) = unread.first().map(|f| f.found_at) {
            for (user, p) in &people {
                // Only what's theirs, also for when it goes. Otherwise somebody in a team would hear each time that another team
                // has a new one.
                let theirs = || unread.iter().filter(|f| p.sees_all_in(f.project));
                let Some(newest) = theirs().next().map(|f| f.found_at) else {
                    continue;
                };
                let projects = theirs().map(|f| f.project);
                if p.allows(Action::ManageIdentity)
                    || crate::again::reviews_any(state, p, projects).await?
                {
                    let day = newest.div_euclid(24 * HOUR);
                    let reason = format!("unread:{day}:{}", user.actor);
                    tenant
                        .queue_mail(&reason, &user.actor, Kind::Unread, "signed", &none)
                        .await?;
                }
            }
            // Whoever reviews has had it above, and nobody gets the same one twice. Only news: an upgrade, or setting email up,
            // doesn't bring back what was found long ago.
            let about: Vec<Uuid> = unread.iter().map(|f| f.intake).collect();
            let mut theirs: BTreeMap<&str, i64> = BTreeMap::new();
            for (file, owner) in who_owns(tenant, &people, &about).await? {
                let limited = |(u, p): &(&User, Principal)| u.actor == owner && p.is_limited();
                let found = unread.iter().find(|f| f.intake == file);
                let found = found.map_or(newest, |f| f.found_at);
                let last = match people.iter().any(limited) {
                    true => found,
                    false => newest,
                };
                let before = theirs.entry(owner).or_insert(last);
                *before = last.max(*before);
            }
            let details = json!({ "owner": true });
            for (owner, newest) in theirs {
                if newest <= now - 24 * HOUR {
                    continue;
                }
                let day = newest.div_euclid(24 * HOUR);
                let reason = format!("unread:{day}:{owner}");
                tenant
                    .queue_mail(&reason, owner, Kind::Unread, "signed", &details)
                    .await?;
            }
        }
        self.ask_owners(state, tenant, &users, &admins).await?;
        for user in &users {
            // Somebody with only a role in a project isn't waiting for anything.
            if !user.access.blocked && !user.has_a_role() && user.seen_at + 24 * HOUR > now {
                alerts.push((
                    format!("access:{}", user.actor),
                    Kind::Access,
                    user.actor.clone(),
                    json!({ "name": user.name, "login": user.login }),
                ));
            }
        }
        // Early enough to stop it, if it's a mistake.
        if let Some(r) = tenant.retention().await? {
            if r.starts_at > now && r.signed_days.or(r.other_days).is_some() {
                let at = r.changed_at;
                alerts.push((
                    format!("retention:{at}"),
                    Kind::Retention,
                    r.changed_by,
                    json!({ "starts": r.starts_at, "changed_at": at, "signed": r.signed_days, "other": r.other_days }),
                ));
            }
        }
        for hold in tenant.holds(None).await? {
            if let Some(ends) = hold.ends_at {
                alerts.push((
                    format!("hold:{}:{}", hold.file, hold.changed_at),
                    Kind::Hold,
                    hold.file.to_string(),
                    json!({ "name": hold.name, "by": hold.changed_by, "reason": hold.reason, "ends": ends, "changed_at": hold.changed_at }),
                ));
            }
        }
        let all: Vec<String> = alerts
            .iter()
            .flat_map(|(reason, ..)| admins.iter().map(move |to| format!("{reason}:{to}")))
            .collect();
        // Nearly always every one of them, so there's nothing more to do.
        let known = tenant.mail_known(&all).await?;
        for (reason, kind, subject, details) in alerts {
            for to in &admins {
                let reason = format!("{reason}:{to}");
                if !known.contains(&reason) {
                    tenant
                        .queue_mail(&reason, to, kind, &subject, &details)
                        .await?;
                }
            }
        }
        Ok(())
    }
    /// Asks each owner once about the files that are due together: two weeks before, and when they're due. If nobody can answer for
    /// them, the administrators hear instead, so that they can choose somebody.
    async fn ask_owners(
        &self,
        state: &AppState,
        tenant: &Whole,
        users: &[User],
        admins: &[&str],
    ) -> Result<(), brigalow_store::Error> {
        let asks = tenant.review_period().await?;
        if asks.is_none_or(|r| r.months.is_none()) {
            return Ok(());
        }
        let listed = crate::again::listed(state, self.org).await?;
        let keepers = crate::owners::keepers(self.org, users);
        let mut queue = vec![];
        for one in tenant.due_together(&keepers, &listed).await? {
            let kind = match one.overdue {
                true => Kind::NeededNow,
                false => Kind::NeededSoon,
            };
            let to = match &one.owner {
                Some(owner) => vec![owner.as_str()],
                None => admins.to_vec(),
            };
            let nobody = if one.owner.is_none() { "nobody:" } else { "" };
            for to in to {
                let reason = format!("{}:{}:{nobody}{to}", kind.as_str(), one.due);
                let details = json!({ "due": one.due, "nobody": one.owner.is_none() });
                queue.push((reason, kind, to.to_string(), details));
            }
        }
        let reasons: Vec<String> = queue.iter().map(|q| q.0.clone()).collect();
        let known = tenant.mail_known(&reasons).await?;
        for (reason, kind, to, details) in queue {
            if !known.contains(&reason) {
                tenant
                    .queue_mail(&reason, &to, kind, "signed", &details)
                    .await?;
            }
        }
        Ok(())
    }
    /// Whoever was asked not to run a file, because it was on a threat list, hears when they can use it again.
    async fn tell_its_over(
        &self,
        state: &AppState,
        tenant: &Whole,
        threats: &[std::sync::Arc<crate::threats::Feed>],
        lates: &[brigalow_store::intel::LateMatch],
    ) -> Result<(), brigalow_store::Error> {
        let mut told = tenant.told_to_wait().await?;
        told.retain(|t| {
            !lates.iter().any(|l| l.intake == t.file)
                // One that isn't used any more, perhaps only by accident, hasn't said that anything is fine.
                && threats.iter().any(|f| t.details["feed"] == f.name.as_str())
        });
        let files: Vec<Uuid> = told.iter().map(|t| t.file).collect();
        let blocked = crate::again::blocked(state, self.org, &files).await?;
        for t in told.into_iter().filter(|t| !blocked.contains(&t.file)) {
            if self.usable(state, tenant, t.file).await? {
                let file = t.file.to_string();
                let reason = format!("over:{}", t.reason);
                tenant
                    .queue_mail(&reason, &t.actor, Kind::ThreatOver, &file, &t.details)
                    .await?;
            }
        }
        Ok(())
    }
    /// Whether nothing at all is wrong with a signed file now.
    async fn usable(
        &self,
        state: &AppState,
        tenant: &Whole,
        file: Uuid,
    ) -> Result<bool, brigalow_store::Error> {
        Ok(!crate::again::blocked(state, self.org, &[file])
            .await?
            .contains(&file)
            && tenant.signed_with_a_working_key(file).await?)
    }
    async fn time(&self, tenant: &Whole, at: i64) -> String {
        let local = tenant.local_time(&self.zone, at).await;
        local.unwrap_or_else(|_| plain(at))
    }
    /// Only the day. Files are due when one ends in UTC, so it's the day that last moment falls on here.
    async fn day(&self, tenant: &Whole, due: i64) -> String {
        let time = self.time(tenant, due - 1).await;
        time.split(',').next().unwrap_or_default().to_string()
    }
    fn page(&self, path: &str) -> String {
        let page = format!("{}/orgs/{}/{path}", self.site, self.org);
        page.trim_end_matches('/').into()
    }
    /// Whether an alert still applies, and this person may still know. `plan` asks the same things. An email can wait for
    /// days if the mailbox isn't working, and by then it may be fixed, or they may not be an administrator any more.
    async fn applies(
        &self,
        state: &AppState,
        tenant: &Whole,
        mail: &Mail,
        person: &Principal,
    ) -> Result<bool, brigalow_store::Error> {
        let Some(kind) = Kind::parse(&mail.kind) else {
            tracing::error!(
                kind = mail.kind,
                "an email wasn't sent, because nothing says who may get this kind"
            );
            return Ok(false);
        };
        let admin = person.allows(Action::ManageIdentity);
        let may = match who_may_get(kind) {
            // Somebody who's just lost that role hears about it, once.
            Who::Administrators => admin || locked_out(mail, &person.actor),
            Who::KeyHolders => admin || person.allows(Action::ManageKey),
            Who::InProject | Who::Theirs | Who::WhoeverAsked => true,
        };
        if !may {
            return Ok(false);
        }
        let since = mail.details["since"].as_i64();
        Ok(match kind {
            Kind::Siem => {
                let mut feeds = state.portal.feeds.iter().filter(|f| f.org == self.org);
                admin
                    && feeds.any(|f| f.name == mail.subject)
                    && since.is_some()
                    && tenant.feed(&mail.subject).await?.failing_since == since
            }
            Kind::Feed => {
                let feeds = crate::threats::of(&state.portal.threats, self.org);
                admin
                    && feeds.iter().any(|f| f.name == mail.subject)
                    && since.is_some()
                    && tenant.threat_feed(&mail.subject).await?.failing_since == since
            }
            Kind::Access => {
                let users = tenant.users().await?;
                let user = users.iter().find(|u| u.actor == mail.subject);
                admin && user.is_some_and(|u| !u.access.blocked && !u.has_a_role())
            }
            Kind::Threat | Kind::Blocked if mail.details["owner"] == true => {
                let file: Uuid = mail.subject.parse().unwrap_or_default();
                let owner = tenant.owners(&[file]).await?.remove(&file);
                let theirs = owner.is_some_and(|one| {
                    one.owner.as_ref() == Some(&person.actor)
                        && crate::owners::may_open(person, one.project, &one.sent_by)
                });
                let feeds = crate::threats::of(&state.portal.threats, self.org);
                theirs
                    && (kind == Kind::Blocked
                        || crate::threats::late(&feeds, tenant, Some(file))
                            .await?
                            .iter()
                            .any(|l| mail.details["feed"] == l.found.feed))
            }
            Kind::Threat => {
                let feeds = crate::threats::of(&state.portal.threats, self.org);
                let file = mail.subject.parse().unwrap_or_default();
                let late = crate::threats::late(&feeds, tenant, Some(file)).await?;
                let said = |key: &str| mail.details[key].as_str();
                (admin || mail.details["holder"] == true)
                    && late.iter().any(|l| {
                        said("feed") == Some(l.found.feed.as_str())
                            && said("found") == Some(l.found.found.as_str())
                    })
            }
            Kind::Withdrawn => {
                let feeds = crate::threats::of(&state.portal.threats, self.org);
                let late = crate::threats::late_among(&feeds, tenant, None, 100_000).await?;
                admin
                    && late.iter().any(|l| {
                        l.withdrawn
                            && mail.details["feed"] == l.found.feed
                            && mail.details["listed"] == l.found.listed
                    })
            }
            Kind::ThreatOver => {
                let file = mail.subject.parse().unwrap_or_default();
                self.usable(state, tenant, file).await?
            }
            // In a folder it's about one file for the whole day, so once that's settled `plan` can choose another.
            Kind::Nobody => {
                let id = mail.subject.parse().unwrap_or_default();
                let request = tenant.sign_request(id).await?;
                let waiting = request.filter(|r| r.state == RequestState::AwaitingApproval);
                let (users, now) = (tenant.users().await?, crate::auth::now());
                let someone = |a: &brigalow_core::approvals::Approval, project: Uuid| {
                    users
                        .iter()
                        .filter(|u| !u.access.blocked && !u.address_moved)
                        .any(|u| a.may_decide(&principal(self.org, u), project, now))
                };
                admin
                    && waiting
                        .and_then(|r| r.approval.zip(Some(r.project)))
                        .is_some_and(|(a, project)| a.expires_at > now && !someone(&a, project))
            }
            Kind::Power => admin || locked_out(mail, &person.actor),
            Kind::Retention | Kind::Hold | Kind::Token | Kind::PolicyNew | Kind::TokenNew => admin,
            // Somebody may have confirmed or removed it by the time email is back.
            Kind::PolicyWaiting => {
                let waits = tenant.proposals().await?;
                let waits = waits.iter().map(|w| &w.policy);
                let mut this = waits.filter(|policy| policy.id.to_string() == mail.subject);
                this.any(|policy| person.allows_in(Action::ManageProject, policy.project))
            }
            Kind::Certificate => admin || person.allows(Action::ManageKey),
            Kind::KeyOff => {
                let Ok(id) = mail.subject.parse::<Uuid>() else {
                    return Ok(false);
                };
                (admin || person.allows(Action::ManageKey))
                    && off_in_vault(state, tenant, id).await?.is_some()
            }
            Kind::Blocked if !admin && mail.details["downloaded"] == true => true,
            Kind::Blocked if !admin => {
                let id = mail.subject.parse().unwrap_or_default();
                let file = tenant.found_later(Which::One(id)).await?.pop();
                file.is_some_and(|f| {
                    f.uploader == person.actor || f.owner.as_ref() == Some(&person.actor)
                })
            }
            // The message itself counts what's still theirs.
            Kind::Unread if mail.details["owner"] == true => true,
            Kind::Unread if !admin => {
                let unread = tenant.found_later(Which::Unread).await?;
                let projects = unread.iter().map(|f| f.project);
                crate::again::reviews_any(state, person, projects).await?
            }
            // They may have lost the role that lets them open the files since.
            Kind::Owner => {
                let handover = mail.subject.parse().unwrap_or_default();
                given(tenant, handover, person).await?.is_some()
            }
            // An administrator hears about every file.
            Kind::Blocked | Kind::Unread => true,
            // `item` looks up whether the person can still decide on these, asks for the same role, or only says what became of
            // what they sent themselves.
            Kind::Review
            | Kind::Remind
            | Kind::Closing
            | Kind::Folder
            | Kind::FolderDone
            | Kind::Outcome
            | Kind::KeyActive
            | Kind::KeyRevoked
            | Kind::NeededSoon
            | Kind::NeededNow
            | Kind::Test => true,
        })
    }
    /// What to say about one queued message, or `None` if it isn't needed any more.
    async fn item(
        &self,
        state: &AppState,
        tenant: &Whole,
        mail: &Mail,
        person: &Principal,
        names: &BTreeMap<String, String>,
    ) -> Result<Option<Item>, brigalow_store::Error> {
        let Some(kind) = Kind::parse(&mail.kind) else {
            return Ok(None);
        };
        let name = |actor: &str| {
            names
                .get(actor)
                .cloned()
                .unwrap_or_else(|| crate::people::short_id(actor))
        };
        let text = |key: &str| mail.details[key].as_str().unwrap_or_default().to_string();
        // Whichever time this message is about.
        let moment = ["since", "ends", "starts"]
            .iter()
            .find_map(|k| mail.details[*k].as_i64());
        let passed = moment.is_some_and(|at| at <= crate::auth::now());
        let moment = match moment {
            Some(at) => self.time(tenant, at).await,
            None => String::new(),
        };
        let item = |title: String, path: &str, lines| {
            Some(Item {
                title,
                link: self.page(path),
                lines,
                ticket: None,
            })
        };
        Ok(match kind {
            Kind::Review | Kind::Remind | Kind::Closing | Kind::Nobody | Kind::Outcome => {
                let Ok(id) = mail.subject.parse::<Uuid>() else {
                    return Ok(None);
                };
                let Some(request) = tenant.sign_request(id).await? else {
                    return Ok(None);
                };
                let link = crate::intake::page_for(state, person, id).await;
                let mut item = Item {
                    title: request.submission.artifact_name.clone(),
                    link: format!("{}{link}", self.site),
                    lines: vec![],
                    ticket: None,
                };
                let now = crate::auth::now();
                if kind == Kind::Outcome {
                    let Some(mut lines) = result(&request, tenant, &name).await? else {
                        return Ok(None);
                    };
                    // Somebody without any role can't open their own file either. They hear what became of it, and not who decided
                    // or what they said.
                    if !person.has_a_role() {
                        lines.truncate(1);
                        lines.push(("What to do next", ASK.into()));
                    }
                    item.lines = lines;
                } else {
                    let wanted = request.state == RequestState::AwaitingApproval
                        && request.approval.as_ref().is_some_and(|a| {
                            a.expires_at > now
                                && ((kind == Kind::Nobody
                                    && person.allows(Action::ManageIdentity))
                                    || a.may_decide(person, request.project, now))
                        })
                        && request_key_is_active(tenant, &request).await?;
                    if !wanted {
                        return Ok(None);
                    }
                    item.lines.push(("Asked for by", name(&request.requester)));
                    let tickets = tenant.tickets(&[id]).await?;
                    item.ticket = tickets.into_values().next();
                    if let Some(approval) = &request.approval {
                        let by = self.time(tenant, approval.expires_at).await;
                        item.lines.push(("Decide by", by));
                    }
                    if kind == Kind::Nobody {
                        if let Some(from) = tenant.sources(&[id]).await?.remove(&id) {
                            let folder = tenant.folder(from.folder, &[]).await?;
                            let waiting = folder.map_or(1, |f| f.counts.review.max(1));
                            item.lines.push(("Waiting", match waiting {
                                1 => format!("1 file in {}", from.name),
                                n => format!("{n} files in {}. This is one of them", from.name),
                            }));
                        }
                        let services = crate::people::Services::of(state, self.org);
                        let what = nobody_can(request.approval.as_ref(), &services, &name);
                        item.lines.push(("What to do", what));
                    }
                    let before = tenant.progress(id).await?;
                    let before = before.iter().flat_map(|p| &p.decisions);
                    let before: Vec<_> = before.filter(|d| !d.counts).map(|d| name(&d.actor)).collect();
                    if !before.is_empty() {
                        let role_desc = match request
                            .approval
                            .as_ref()
                            .is_some_and(|a| a.rule.has_groups() && !a.rule.any_reviewer())
                        {
                            true => "still an approver in the policy\u{2019}s group",
                            false => "still an approver",
                        };
                        let why = format!("{} approved it before, but Brigalow couldn\u{2019}t tell that they\u{2019}re {role_desc}. The file hasn\u{2019}t changed.", before.join(" and "));
                        item.lines.push(("Why again", why));
                    }
                }
                Some(item)
            }
            Kind::Folder | Kind::FolderDone => {
                let Ok(id) = mail.subject.parse::<Uuid>() else {
                    return Ok(None);
                };
                let listed = crate::again::listed(state, self.org).await?;
                let Some(folder) = tenant.folder(id, &listed).await? else {
                    return Ok(None);
                };
                let c = folder.counts;
                let path = format!("folders/{id}");
                if kind == Kind::FolderDone {
                    let mut lines = vec![("Signed", format!("{} of {}", c.signed, c.files))];
                    for (label, n) in [
                        ("Now blocked", c.blocked_since),
                        ("Not signed", c.stopped),
                        ("Left out", c.left_out),
                    ] {
                        if n > 0 {
                            lines.push((label, n.to_string()));
                        }
                    }
                    let next = match person.has_a_role() {
                        true => "Download the signed copies and the report.",
                        false => ASK,
                    };
                    lines.push(("What to do next", next.into()));
                    return Ok(item(folder.name, &path, lines));
                }
                let now = crate::auth::now();
                let pending = tenant.pending_requests().await?;
                let active: BTreeSet<Uuid> = tenant
                    .active_keys()
                    .await?
                    .into_iter()
                    .filter(|k| !crate::manage::has_ended(k, now))
                    .map(|k| k.key.id)
                    .collect();
                let ids: Vec<_> = pending.iter().map(|r| r.submission.request_id).collect();
                let sources = tenant.sources(&ids).await?;
                let theirs = pending.iter().filter(|r| {
                    let source = sources.get(&r.submission.request_id);
                    source.is_some_and(|s| s.folder == id) && request_key_active(r, &active)
                });
                let closes: Vec<_> = theirs
                    .filter_map(|r| Some((r.approval.as_ref()?, r.project)))
                    .filter(|(a, project)| a.may_decide(person, *project, now))
                    .map(|(a, _)| a.expires_at)
                    .collect();
                let Some(soonest) = closes.iter().min() else {
                    return Ok(None);
                };
                let lapsed = tenant.lapsed_approvals().await?;
                let before = |r: &&brigalow_core::policy::SignRequest| {
                    let id = r.submission.request_id;
                    sources.get(&id).is_some_and(|s| s.folder.to_string() == mail.subject)
                        && lapsed.iter().any(|(of, _)| *of == id)
                };
                let again = pending.iter().filter(before).count();
                let waiting = match closes.len() {
                    1 => "1 file".into(),
                    n => format!("{n} files"),
                };
                let mut lines = vec![
                    ("Waiting for you", waiting),
                    ("Sent by", name(&folder.owner)),
                    ("Decide by", self.time(tenant, *soonest).await),
                ];
                if again > 0 {
                    let some = if again == 1 { "1 was".into() } else { format!("{again} were") };
                    let group_lapsed = pending.iter().filter(before).any(|r| {
                        r.approval
                            .as_ref()
                            .is_some_and(|a| a.rule.has_groups() && !a.rule.any_reviewer())
                    });
                    let role_desc = match group_lapsed {
                        true => "still an approver in the policy\u{2019}s group",
                        false => "still an approver",
                    };
                    lines.push(("Why again", format!("{some} approved before, but Brigalow couldn\u{2019}t tell that whoever did it is {role_desc}. The files haven\u{2019}t changed.")));
                }
                item(folder.name, &format!("{path}?show=review"), lines)
            }
            Kind::KeyActive => {
                if !(person.allows(Action::ManageIdentity) || person.allows(Action::ManageKey)) {
                    return Ok(None);
                }
                let ends = mail.details["ends"].as_i64().unwrap_or_default();
                item(
                    crate::manage::short_id(mail.subject.parse().unwrap_or_default()),
                    &format!("keys/{}", mail.subject),
                    vec![
                        ("Activated by", name(mail.details["by"].as_str().unwrap_or_default())),
                        ("Its certificate is for", text("issued_to")),
                        ("Issued by", text("issued_by")),
                        ("Ends", self.time(tenant, ends).await),
                        (
                            "What to do",
                            "If you know about this, nothing. If you don\u{2019}t, ask whoever did it. If they didn\u{2019}t, turn the key off and tell your security team.".into(),
                        ),
                    ],
                )
            }
            Kind::KeyRevoked => {
                if !(person.allows(Action::ManageIdentity) || person.allows(Action::ManageKey)) {
                    return Ok(None);
                }
                item(
                    crate::manage::short_id(mail.subject.parse().unwrap_or_default()),
                    &format!("keys/{}", mail.subject),
                    vec![
                        ("What happened", "The certificate authority has revoked its certificate, so Brigalow has turned the key off. Nothing more is signed with it, and nobody can download what it signed.".into()),
                        (
                            "What to do",
                            "Ask the authority why, straight away. If somebody could have misused the key, follow SOP 9. You need a new key and a new certificate either way.".into(),
                        ),
                    ],
                )
            }
            Kind::KeyOff => {
                if !(person.allows(Action::ManageIdentity) || person.allows(Action::ManageKey)) {
                    return Ok(None);
                }
                let Ok(id) = mail.subject.parse::<Uuid>() else {
                    return Ok(None);
                };
                // `applies` has just asked the vault about it.
                let Some(key) = tenant.key(id).await? else {
                    return Ok(None);
                };
                let project = tenant.project_name(key.project).await?;
                Some(key_off_item(
                    id,
                    key.key.purpose,
                    project.as_deref(),
                    self.page(&format!("keys/{id}")),
                ))
            }
            Kind::Certificate => {
                if !(person.allows(Action::ManageIdentity) || person.allows(Action::ManageKey)) {
                    return Ok(None);
                }
                let Ok(id) = mail.subject.parse::<Uuid>() else {
                    return Ok(None);
                };
                let Some(key) = tenant.key(id).await? else {
                    return Ok(None);
                };
                if key.state != KeyState::Active
                    || !key.profile_ekus.is_empty()
                    || crate::manage::replaced(state, self.org)
                        .await?
                        .contains(&id)
                {
                    return Ok(None);
                }
                let Some(end) = key
                    .chain
                    .first()
                    .and_then(|c| expires(c))
                    .or_else(|| mail.details["ends"].as_i64())
                else {
                    return Ok(None);
                };
                let now = crate::auth::now();
                if certificate_mark(end, now).is_none() {
                    return Ok(None);
                }
                let moment = if mail.details["ends"].as_i64() == Some(end) && !moment.is_empty() {
                    moment
                } else {
                    self.time(tenant, end).await
                };
                let project = tenant.project_name(key.project).await?;
                Some(certificate_item(
                    id,
                    project.as_deref(),
                    end,
                    now,
                    moment,
                    self.page(&format!("keys/{id}")),
                ))
            }
            Kind::Token => {
                // One that's been turned off since isn't there any more.
                let working = tenant.tokens().await?;
                let still = |t: &&brigalow_store::identity::Token| !t.paused && t.id.to_string() == mail.subject;
                let Some(token) = working.iter().find(still) else {
                    return Ok(None);
                };
                let maker = token.owner.as_deref().map(name);
                // Two can end together, and items that look the same are only sent once.
                let short = key_short_id(token.id);
                item(
                    format!("API token {short} is about to stop working"),
                    "users#tokens-heading",
                    vec![
                        ("Made by", maker.unwrap_or_else(|| "Not recorded".into())),
                        ("Project", token.project.clone()),
                        ("ID", token.id.to_string()),
                        ("Stops working", moment),
                        ("What to do", "Make a new one, and put it wherever this one is used. If that\u{2019}s been done, turn this one off. The Administrator Guide, guide 12, has the steps.".into()),
                    ],
                )
            }
            // A name is only used once in a project, and two that look the same are only sent once.
            Kind::PolicyNew | Kind::PolicyWaiting => item(
                format!("{} in {}", text("name"), text("project")),
                "policies",
                vec![
                    match mail.details["confirmed_by"].as_str() {
                        Some(second) => (
                            "Made by",
                            format!("{}, and confirmed by {}", name(mail.details["by"].as_str().unwrap_or_default()), name(second)),
                        ),
                        None => ("Made by", name(mail.details["by"].as_str().unwrap_or_default())),
                    },
                    ("Who has to approve", match mail.details["approvals"].as_u64() {
                        Some(1) => "One person".into(),
                        Some(many) => format!("{many} people"),
                        None => "Nobody. What uses it is signed without a person".into(),
                    }),
                    ("What to do", if kind == Kind::PolicyWaiting {
                        "Nothing can use it yet. If you didn\u{2019}t make it, check it on Policies, then confirm it or remove it. If nobody expected it, block whoever made it and tell your security team."
                    } else {
                        "Nothing, if you expected this. If you didn\u{2019}t, ask whoever made it. If they didn\u{2019}t, block their account and tell your security team."
                    }.into()),
                ],
            ),
            Kind::TokenNew => {
                // One that only worked for a minute is the one to hear about, so this never waits to see if it still does.
                let id: Uuid = mail.subject.parse().unwrap_or_default();
                let ends = mail.details["ends"].as_i64().unwrap_or_default();
                item(
                    format!("API token {}", key_short_id(id)),
                    "users#tokens-heading",
                    vec![
                        ("Made by", name(mail.details["by"].as_str().unwrap_or_default())),
                        ("Project", text("project")),
                        ("Policy", text("policy")),
                        (if ends <= crate::auth::now() { "Stopped working" } else { "Stops working" }, self.time(tenant, ends).await),
                        ("ID", id.to_string()),
                        ("What to do", "Nothing, if you expected this. If you didn\u{2019}t, see what it did and turn it off on Users, then ask whoever made it.".into()),
                    ],
                )
            }
            Kind::Siem => item(
                format!("{} isn\u{2019}t getting audit entries", mail.subject),
                "siem",
                vec![
                    ("Since", moment),
                    (
                        "Good to know",
                        "Nothing is lost. Brigalow keeps trying.".into(),
                    ),
                ],
            ),
            Kind::Feed => item(
                format!("The {} threat list can\u{2019}t be updated", mail.subject),
                "threats",
                vec![
                    ("Since", moment),
                    (
                        "Good to know",
                        "Scripts are still checked against the last copy.".into(),
                    ),
                ],
            ),
            Kind::Threat => item(
                text("script"),
                &format!("scripts/{}", mail.subject),
                if mail.details["holder"] == true {
                    vec![
                        ("Now on", format!("the {} threat list", text("feed"))),
                        ("Why you\u{2019}re told", if mail.details["owner"] == true { "You look after it." } else { "You uploaded or downloaded it." }.into()),
                        (
                            "What to do",
                            "Don\u{2019}t run it for now, and don\u{2019}t delete it. If it has run lately, tell your security team where. A list can be wrong, and Brigalow\u{2019}s administrators have been told. If it turns out to be fine, you get another email.".into(),
                        ),
                    ]
                } else {
                    vec![
                        ("Now on", format!("the {} threat list", text("feed"))),
                        ("Because it mentions", text("found")),
                        (
                            "What to do",
                            "Tell your security team. Copies already on computers still run. People who uploaded or downloaded it are asked not to run it, if Brigalow has an address for them.".into(),
                        ),
                    ]
                },
            ),
            Kind::Withdrawn => item(
                format!("{} has taken an entry out", text("feed")),
                "threats",
                vec![
                    ("The entry", text("listed")),
                    (
                        "Still blocked",
                        match mail.details["files"].as_u64() {
                            Some(1) => "One signed file".into(),
                            n => format!("{} signed files", n.unwrap_or_default()),
                        },
                    ),
                    (
                        "What to do",
                        "Ask the list\u{2019}s owner or your security team whether it was a mistake. If it was, say so on the Threat lists page. Everyone who was asked to wait then hears that they can use the files again.".into(),
                    ),
                ],
            ),
            Kind::ThreatOver => item(
                text("script"),
                &format!("scripts/{}", mail.subject),
                vec![
                    (
                        "What changed",
                        format!("Your administrators decided that the {} threat list was wrong about it.", text("feed")),
                    ),
                    ("What to do", "You can use it again. The copy you have is still good.".into()),
                ],
            ),
            Kind::Blocked => {
                let file = mail.subject.parse().unwrap_or_default();
                let now = tenant.found_later(Which::One(file)).await?.pop();
                let Some(file) = now.filter(|f| f.blocked()) else {
                    return Ok(None);
                };
                // Who stopped it and why is only for people who can open the file that was said about.
                let file = crate::again::as_read_by(state, person, file).await?;
                let mut why = vec![];
                match (&file.stopped, &file.read) {
                    (Some(reason), Some((who, _))) => {
                        why.push(("Stopped by", format!("{}: {reason}", name(who))));
                    }
                    (Some(what), None) => why.push(("What happened", format!("{what}."))),
                    _ => {}
                }
                // Something harmful is news even if a person had already stopped it.
                if file.stopped.is_none() || file.later.concern == Concern::Harmful {
                    let found = file.later.reasons.first();
                    why.push((
                        "What we found",
                        found.map(|r| crate::intake::visible_line(&r.detail)).unwrap_or_default(),
                    ));
                }
                if mail.details["downloaded"] == true {
                    why.push(("Why you\u{2019}re told", "You downloaded it. If you gave it to someone, tell them too.".into()));
                }
                if mail.details["owner"] == true {
                    why.push(("Why you\u{2019}re told", "You look after it. If other people use it, tell them too.".into()));
                }
                why.push(("What to do", "Don\u{2019}t run it. Tell your IT security team now. Nobody can download it from Brigalow, but copies already on computers still run.".into()));
                item(file.name, &format!("scripts/{}", mail.subject), why)
            }
            Kind::Unread if mail.details["owner"] == true => {
                let unread = tenant.found_later(Which::Unread).await?;
                let ids: Vec<Uuid> = unread.iter().map(|f| f.intake).collect();
                let owners = tenant.owners(&ids).await?;
                let theirs = owners.into_values().filter(|one| {
                    one.owner.as_ref() == Some(&person.actor)
                        && crate::owners::may_open(person, one.project, &one.sent_by)
                });
                let title = match theirs.count() {
                    0 => return Ok(None),
                    1 => "1 signed file you look after needs a reviewer".to_string(),
                    n => format!("{n} signed files you look after need a reviewer"),
                };
                item(
                    title,
                    "signed?read=review&owner=me",
                    vec![("Why", "Brigalow signed it without a person reading it. The rules have changed since.".into()),
                         ("What to do", "Ask a reviewer who didn\u{2019}t upload it to read it. Reviewers have been told too.".into())],
                )
            }
            Kind::Unread => {
                let mut unread = tenant.found_later(Which::Unread).await?;
                // Somebody in a team hears how many there are in theirs, and nothing about the rest.
                unread.retain(|f| person.sees_all_in(f.project));
                let title = match unread.len() {
                    0 => return Ok(None),
                    1 => "1 signed file needs a reviewer".to_string(),
                    n => format!("{n} signed files need a reviewer"),
                };
                let projects = unread.iter().map(|f| f.project);
                let what = if crate::again::reviews_any(state, person, projects).await? {
                    "Open each one, read it, then say if it\u{2019}s fine. You can\u{2019}t do that for your own."
                } else {
                    "Ask a reviewer who didn\u{2019}t upload them to read them."
                };
                item(
                    title,
                    "signed?read=review",
                    vec![("Why", "Brigalow signed them without a person reading them. The rules have changed since.".into()),
                         ("What to do", what.into())],
                )
            }
            Kind::Owner => {
                let handover = mail.subject.parse().unwrap_or_default();
                let Some(given) = given(tenant, handover, person).await? else {
                    return Ok(None);
                };
                let title = match given.files {
                    1 => given.name,
                    n => format!("{n} signed files"),
                };
                let mut lines = vec![("Handed over by", name(&text("by")))];
                if let Some(from) = mail.details["from"].as_str() {
                    lines.push(("Until now, looked after by", name(from)));
                }
                lines.push(("What it means", "You hear if one is stopped or needs a look. You may be asked whether it\u{2019}s still needed. You don\u{2019}t have to send anything again.".into()));
                lines.push(("What to do", "Look through them. If one isn\u{2019}t yours to look after, ask an administrator to hand it to somebody else.".into()));
                item(title, "signed?owner=me", lines)
            }
            Kind::NeededSoon | Kind::NeededNow => {
                let nobody = mail.details["nobody"] == true;
                if nobody && !person.allows(Action::ManageIdentity) {
                    return Ok(None);
                }
                let keepers = crate::owners::keepers(self.org, &tenant.users().await?);
                let listed = crate::again::listed(state, self.org).await?;
                let one = brigalow_store::owners::Together {
                    owner: (!nobody).then(|| person.actor.clone()),
                    due: mail.details["due"].as_i64().unwrap_or_default(),
                    overdue: kind == Kind::NeededNow,
                };
                // Some may have been answered, stopped or handed over since.
                let (files, names) = tenant.due_names(&one, &keepers, &listed).await?;
                if files == 0 {
                    return Ok(None);
                }
                let more = files - brigalow_store::owners::NAMED;
                let files = match files {
                    1 => "1 signed file".to_string(),
                    n => format!("{n} signed files"),
                };
                let day = self.day(tenant, one.due).await;
                let title = match one.overdue {
                    true => format!("{files}, due {day}"),
                    false => format!("{files}, due by {day}"),
                };
                let mut which = names.join(", ");
                if more > 0 {
                    which += &format!(" and {more} more");
                }
                let what = match nobody {
                    true => "Nobody can answer for them: a build sent them, or their owner has left or changed jobs. Choose somebody: open the list, then choose Hand files over.",
                    false => "Open each one, and say whether it\u{2019}s still needed. If it isn\u{2019}t, stop it. Nothing is stopped by itself.",
                };
                let read = if one.overdue { "overdue" } else { "due" };
                let owner = if nobody { "none" } else { "me" };
                item(
                    title,
                    &format!("signed?read={read}&owner={owner}"),
                    vec![("Which", which), ("What to do", what.into())],
                )
            }
            Kind::Retention => {
                let latest = tenant.retention().await?.map(|r| r.changed_at);
                if latest != mail.details["changed_at"].as_i64() {
                    return Ok(None);
                }
                let period = |key: &str| {
                    crate::retention::period(mail.details[key].as_i64()).replacen('k', "K", 1)
                };
                let (title, starts, first) = if passed {
                    (
                        "Old files can now be deleted",
                        "Started",
                        "open the page now",
                    )
                } else {
                    ("Old files will be deleted", "Starts", "open the page")
                };
                item(
                    title.into(),
                    "retention",
                    vec![("Changed by", name(&mail.subject)),
                         ("Signed files", period("signed")),
                         ("Not signed", period("other")),
                         (starts, moment),
                         ("What to do", format!("Nothing, if you expected this. If you didn\u{2019}t, {first}, empty both boxes and save. Then tell your security team."))],
                )
            }
            Kind::Hold => {
                let file = mail.subject.parse().unwrap_or_default();
                if tenant.hold_changed(file).await? != mail.details["changed_at"].as_i64() {
                    return Ok(None);
                }
                let again = if passed {
                    "open the file now. If it\u{2019}s still there, put it on hold again."
                } else {
                    "open the file and put it on hold again."
                };
                item(
                    text("name"),
                    &format!("scripts/{}", mail.subject),
                    vec![("Hold ended by", name(&text("by"))),
                         ("Reason", text("reason")),
                         ("Can be deleted from", moment),
                         ("What to do", format!("Nothing, if you expected this. If you didn\u{2019}t, {again} Then tell your security team."))],
                )
            }
            Kind::Access => item(text("name"), "users", vec![("Sign-in name", text("login"))]),
            Kind::Power if mail.details["about"].is_string() => item(
                format!("{} is no longer an administrator", text("name")),
                "users",
                vec![("Sign-in name", text("login")),
                     ("What happened", text("how")),
                     ("Done by", name(&mail.subject)),
                     ("What to do", "Nothing, if you expected this. If you didn\u{2019}t, tell your security team straight away. Someone who has taken over an account may lock out the other administrators first.".into())],
            ),
            Kind::Power => item(
                format!("{} was given more access", text("name")),
                "users",
                vec![("Sign-in name", text("login")),
                     ("New role", text("roles")),
                     ("Given by", name(&mail.subject)),
                     ("What to do", "Nothing, if you expected this. If you didn\u{2019}t, open Users, block them, and tell your security team.".into())],
            ),
            Kind::Test => item(
                "It works".into(),
                "email",
                vec![("Asked for by", "You".into())],
            ),
        })
    }
    /// Sends what's due, one message for each person. Stops at the first failure, so a mailbox that
    /// isn't working is tried once, not once for every person.
    pub async fn deliver(
        &self,
        state: &AppState,
        tenant: &Whole,
        settle: i64,
    ) -> Result<(), brigalow_store::Error> {
        for _ in 0..50 {
            let due = tenant.due_mail(settle).await?;
            let Some(first) = due.first() else {
                return Ok(());
            };
            let actor = first.actor.clone();
            let ids: Vec<_> = due.iter().map(|m| m.id).collect();
            let users = tenant.users().await?;
            let names: BTreeMap<_, _> = users
                .iter()
                .map(|u| (u.actor.clone(), u.name.clone()))
                .collect();
            // An administrator who's been blocked still hears about that, and nothing else.
            let last = due.iter().any(|m| locked_out(m, &actor));
            let Some(user) = users
                .iter()
                .find(|u| u.actor == actor && (!u.access.blocked || last))
            else {
                // If they're let back in, what still matters is queued again. `plan` leaves out anyone who's blocked, except
                // for finished folders and uploads, so forgetting those would queue them for ever. A test is only for now.
                let (once, rest): (Vec<_>, Vec<_>) = due
                    .iter()
                    .partition(|m| matches!(&*m.kind, "folder-done" | "outcome" | "test"));
                let ids = |mail: &[&Mail]| mail.iter().map(|m| m.id).collect::<Vec<_>>();
                tenant
                    .mail_done(&ids(&once), "no longer has access")
                    .await?;
                tenant.mail_forget(&ids(&rest)).await?;
                continue;
            };
            let Some(to) = user.login.as_deref().filter(|l| address(l)) else {
                tenant.mail_done(&ids, "no email address").await?;
                continue;
            };
            // Whoever has it now would read about files that aren't theirs. It waits, in case this person signs in again.
            if user.address_moved {
                let over = due.iter().filter(|m| m.tries >= 7 * 24);
                let over: Vec<_> = over.map(|m| m.id).collect();
                tenant
                    .mail_done(&over, "someone else has their address now")
                    .await?;
                tenant.mail_later(&ids, 3600).await?;
                continue;
            }
            let person = principal(self.org, user);
            let mut sections: Vec<Section> = vec![];
            let (mut used, mut stale, mut over) = (vec![], vec![], vec![]);
            for kind in Kind::EVERY {
                let (heading, button) = shown(kind);
                let mut items: Vec<Item> = vec![];
                let blocked = user.access.blocked;
                let theirs =
                    |m: &&Mail| m.kind == kind.as_str() && (!blocked || locked_out(m, &actor));
                for mail in due.iter().filter(theirs) {
                    if !self.applies(state, tenant, mail, &person).await? {
                        over.push(mail.id);
                        continue;
                    }
                    match self.item(state, tenant, mail, &person, &names).await? {
                        // Two reminders about one script say the same thing.
                        Some(item) => {
                            used.push(mail.id);
                            let said = sections.iter().flat_map(|s| &s.items).chain(&items);
                            if !said
                                .into_iter()
                                .any(|i| i.link == item.link && i.title == item.title)
                            {
                                items.push(item);
                            }
                        }
                        None => stale.push(mail.id),
                    }
                }
                if !items.is_empty() {
                    // One that nobody has seen yet isn't left out because hundreds have come back.
                    items.sort_by_key(|i| i.lines.iter().any(|(label, _)| *label == "Why again"));
                    let more = items.len().saturating_sub(MOST_LISTED);
                    items.truncate(MOST_LISTED);
                    let all = match kind {
                        Kind::Review | Kind::Remind | Kind::Closing | Kind::Nobody => "requests",
                        Kind::Blocked | Kind::Threat => "signed?read=blocked",
                        Kind::Withdrawn => "threats",
                        Kind::ThreatOver => "signed",
                        Kind::Owner | Kind::NeededSoon | Kind::NeededNow => "signed?owner=me",
                        Kind::Outcome => "scripts?show=all",
                        Kind::Folder | Kind::FolderDone => "folders",
                        Kind::Access | Kind::Power | Kind::Token | Kind::TokenNew => "users",
                        Kind::PolicyNew | Kind::PolicyWaiting => "policies",
                        Kind::KeyOff => "keys",
                        _ => "",
                    };
                    sections.push(Section {
                        heading,
                        button,
                        items,
                        more,
                        all: self.page(all),
                    });
                }
            }
            for mail in &due {
                if Kind::parse(&mail.kind).is_none() {
                    stale.push(mail.id);
                }
            }
            tenant.mail_done(&stale, "not needed any more").await?;
            // If it applies to them again one day, it's queued again.
            tenant.mail_forget(&over).await?;
            if sections.is_empty() {
                tenant.mail_done(&used, "not needed any more").await?;
                continue;
            }
            let subject = subject(&sections);
            let page = MailTemplate {
                subject: subject.clone(),
                name: user.name.clone(),
                org_name: tenant.organisation_name().await?.unwrap_or_default(),
                sections,
                site: self.site.clone(),
                support: state.portal.support.clone(),
                logo: LOGO_ID,
            }
            .render()
            .map_err(|_| brigalow_store::Error::Invalid)?;
            match self.post(to, &subject, &page).await {
                Ok(()) => {
                    // It's gone. Unless this is saved, it goes again five minutes after `due_mail` handed it out.
                    use crate::signing::{persist, SAVE_AGAIN};
                    let save = || tenant.mail_done(&used, "sent");
                    persist(save, &SAVE_AGAIN).await.0?;
                    tenant.mail_result(None).await?;
                    let kinds: std::collections::BTreeSet<_> = due
                        .iter()
                        .filter(|m| used.contains(&m.id))
                        .map(|m| m.kind.as_str())
                        .collect();
                    tenant
                        .record("system", "email.sent", &actor, json!({ "about": kinds }))
                        .await?;
                }
                Err(problem) => {
                    tracing::warn!(problem, "email failed; will retry");
                    // Each one has its own tries, or something new would be dropped along with something old.
                    let (old, rest): (Vec<_>, Vec<_>) = due
                        .iter()
                        .filter(|m| used.contains(&m.id))
                        .partition(|m| m.tries >= MOST_TRIES);
                    let ids = |mail: &[&Mail]| mail.iter().map(|m| m.id).collect::<Vec<_>>();
                    tenant.mail_done(&ids(&old), "gave up").await?;
                    let wait = wait_after(first.tries, crate::auth::now());
                    tenant.mail_later(&ids(&rest), wait).await?;
                    tenant.mail_result(Some(problem)).await?;
                    return Ok(());
                }
            }
        }
        Ok(())
    }
    async fn post(&self, to: &str, subject: &str, page: &str) -> Result<(), &'static str> {
        let identity = self.identity.clone();
        let token = tokio::task::spawn_blocking(move || identity.token())
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or("Azure didn\u{2019}t give Brigalow a sign-in token.")?;
        let token = match &self.elsewhere {
            Some(tenant) => tenant.token(&self.client, &token).await?,
            None => token,
        };
        let status = self
            .client
            .post(self.send.clone())
            .bearer_auth(token.as_str())
            .json(&json!({
                "message": {
                    "subject": subject,
                    "body": {"contentType": "HTML", "content": page},
                    "toRecipients": [{"emailAddress": {"address": to}}],
                    "attachments": [{
                        "@odata.type": "#microsoft.graph.fileAttachment",
                        "name": "brigalow.png",
                        "contentType": "image/png",
                        "contentId": LOGO_ID,
                        "isInline": true,
                        "contentBytes": STANDARD.encode(LOGO),
                    }],
                },
                "saveToSentItems": false,
            }))
            .send()
            .await
            .map_err(|_| "Brigalow couldn\u{2019}t reach Microsoft Graph.")?
            .status();
        match status.as_u16() {
            200..=299 => Ok(()),
            401 | 403 => Err("Brigalow isn\u{2019}t allowed to send from this mailbox."),
            404 => Err("Microsoft 365 has no mailbox at that address."),
            429 | 503 | 504 => Err("Microsoft Graph is busy. Brigalow will try again."),
            400 => Err("Microsoft Graph refused the message."),
            _ => Err("Microsoft Graph answered with an error."),
        }
    }
}
/// Who may get a kind of message. Everything else about a message, such as whether somebody can still decide, is looked up just
/// before it goes. This only says where that starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// Administrators of the whole organisation. Never somebody who only has roles in projects.
    Administrators,
    /// Them, and key custodians.
    KeyHolders,
    /// Whoever has the role for it in the one project it's about, or in all of them.
    InProject,
    /// Whoever sent the file, has a copy of it or looks after it, about that file. Administrators hear about some of these too.
    Theirs,
    /// Only the person who asked for it.
    WhoeverAsked,
}
pub fn who_may_get(kind: Kind) -> Who {
    match kind {
        Kind::Withdrawn
        | Kind::Power
        | Kind::Retention
        | Kind::Hold
        | Kind::Nobody
        | Kind::PolicyNew
        | Kind::TokenNew
        | Kind::Token
        | Kind::Siem
        | Kind::Feed
        | Kind::Access => Who::Administrators,
        Kind::KeyActive | Kind::KeyRevoked | Kind::KeyOff | Kind::Certificate => Who::KeyHolders,
        Kind::Closing
        | Kind::Review
        | Kind::Unread
        | Kind::Remind
        | Kind::Folder
        | Kind::PolicyWaiting => Who::InProject,
        Kind::Blocked
        | Kind::Threat
        | Kind::ThreatOver
        | Kind::NeededNow
        | Kind::NeededSoon
        | Kind::Owner
        | Kind::Outcome
        | Kind::FolderDone => Who::Theirs,
        Kind::Test => Who::WhoeverAsked,
    }
}
/// The heading and the button for each kind.
fn shown(kind: Kind) -> (&'static str, &'static str) {
    match kind {
        Kind::Blocked => ("Signed files that are now blocked", "See the details"),
        Kind::Threat => ("Signed files now on a threat list", "See the details"),
        Kind::Withdrawn => ("Entries a threat list has taken out", "Decide about them"),
        Kind::ThreatOver => ("Signed files you can use again", "Open the file"),
        Kind::Power => ("Someone\u{2019}s access", "Open Users"),
        Kind::Retention => ("How long files are kept", "Open the page"),
        Kind::Hold => ("Files no longer on hold", "Open the file"),
        Kind::Closing => ("Closing soon", "Read and decide"),
        Kind::Review => ("Needs your review", "Read and decide"),
        Kind::Unread => ("Signed files that need a reviewer", "Open the list"),
        Kind::Remind => ("Still waiting for you", "Read and decide"),
        Kind::NeededNow => ("Say now whether these are still needed", "Open the list"),
        Kind::NeededSoon => ("Are these signed files still needed?", "Open the list"),
        Kind::Owner => ("Signed files you look after now", "See your files"),
        Kind::Folder => ("Folders that need your review", "Open the folder"),
        Kind::Nobody => ("Nobody can approve this", "Open the request"),
        Kind::Outcome => ("Your upload", "See the details"),
        Kind::FolderDone => ("Your folder", "Open the folder"),
        Kind::KeyActive => ("A key that can sign now", "Open the key"),
        Kind::KeyRevoked => ("A revoked signing certificate", "Open the key"),
        Kind::KeyOff => ("A key is off where it\u{2019}s kept", "Open the key"),
        Kind::Certificate => ("Signing certificate", "Open the key"),
        Kind::PolicyWaiting => (
            "A signing policy that needs a second administrator",
            "Open Policies",
        ),
        Kind::PolicyNew => ("A new signing policy", "Open Policies"),
        Kind::TokenNew => ("A new API token", "Open Users"),
        Kind::Token => ("API token", "Open Users"),
        Kind::Siem => ("Audit log", "Open the page"),
        Kind::Feed => ("Threat lists", "Open the page"),
        Kind::Access => ("Waiting for access", "Open Users"),
        Kind::Test => ("Test message", "Open Brigalow"),
    }
}
/// Tells every administrator about something new that decides what gets signed, whoever made it. If somebody has taken over
/// one of their accounts, the others hear. It's already been made, so a problem here only reaches the server's log.
pub async fn tell_administrators(
    state: &AppState,
    org: Uuid,
    kind: Kind,
    subject: &str,
    details: &serde_json::Value,
) {
    let all = |p: &Principal| p.allows(Action::ManageIdentity);
    tell(state, org, all, kind, subject, details).await;
}
async fn tell(
    state: &AppState,
    org: Uuid,
    who: impl Fn(&Principal) -> bool,
    kind: Kind,
    subject: &str,
    details: &serde_json::Value,
) {
    // Without this, all of them would arrive at once when somebody sets email up later.
    if of(state, org).is_none() {
        return;
    }
    let tenant = state.store.whole(org, Why::Email);
    let all = async {
        for user in tenant.users().await? {
            if !user.access.blocked && who(&principal(org, &user)) {
                let reason = format!("{}:{subject}:{}", kind.as_str(), user.actor);
                tenant
                    .queue_mail(&reason, &user.actor, kind, subject, details)
                    .await?;
            }
        }
        Ok::<_, brigalow_store::Error>(())
    };
    if let Err(error) = all.await {
        tracing::error!(%error, kind = kind.as_str(), subject, "administrators weren't told about this by email");
    }
}
pub(crate) async fn tell_of_policy(
    state: &AppState,
    org: Uuid,
    by: &str,
    confirmed_by: Option<&str>,
    policy: &brigalow_core::policy::Policy,
) {
    let mut details = about_policy(state, org, by, policy).await;
    if let Some(second) = confirmed_by {
        details["confirmed_by"] = second.into();
    }
    let id = policy.id.to_string();
    tell_administrators(state, org, Kind::PolicyNew, &id, &details).await;
}
pub(crate) async fn tell_of_proposal(
    state: &AppState,
    org: Uuid,
    by: &str,
    policy: &brigalow_core::policy::Policy,
) {
    let details = about_policy(state, org, by, policy).await;
    let id = policy.id.to_string();
    // Everybody who can confirm it, and project administrators can, also if that's only what they are in this project.
    let who = |p: &Principal| p.allows_in(Action::ManageProject, policy.project);
    tell(state, org, who, Kind::PolicyWaiting, &id, &details).await;
}
async fn about_policy(
    state: &AppState,
    org: Uuid,
    by: &str,
    policy: &brigalow_core::policy::Policy,
) -> serde_json::Value {
    let tenant = state.store.whole(org, Why::Email);
    let project = tenant.project_name(policy.project).await.ok().flatten();
    json!({"by":by,"name":policy.name,"project":project,"approvals":policy.approval.as_ref().map(|a| a.required)})
}
/// A file name, cut at its dots. Mail programs turn something like a web address into a link by themselves, and a link in an
/// email from Brigalow shouldn't go where an author chose. With each dot on its own, they leave it alone.
pub(crate) fn pieces(title: &str) -> std::str::Split<'_, char> {
    title.split('.')
}
fn subject(sections: &[Section]) -> String {
    let total: usize = sections.iter().map(|s| s.items.len() + s.more).sum();
    let Some((first, item)) = sections
        .first()
        .and_then(|s| s.items.first().map(|i| (s, i)))
    else {
        return "Brigalow".into();
    };
    // Nothing else in the message matters as much as this.
    let blocked = "Signed files that are now blocked";
    if let Some(section) = sections.iter().find(|s| s.heading == blocked) {
        return match section.items.as_slice() {
            [one] => format!("Now blocked, so don\u{2019}t run it: {}", one.title),
            many => format!(
                "Don\u{2019}t run {} signed files: they\u{2019}re now blocked",
                many.len() + section.more
            ),
        };
    }
    let listed = "Signed files now on a threat list";
    if let Some(section) = sections.iter().find(|s| s.heading == listed) {
        let many = section.items.len() + section.more;
        if many > 1 {
            return format!("{many} signed files are now on a threat list");
        }
    }
    let review = |s: &Section| s.button == "Read and decide";
    let over = |s: &Section| s.heading == "Signed files you can use again";
    let key_off = |s: &Section| s.heading == "A key is off where it\u{2019}s kept";
    if sections.iter().all(over) && total > 1 {
        return format!("You can use {total} signed files again");
    }
    if sections.iter().all(key_off) && total > 1 {
        return format!("{total} keys are off where they\u{2019}re kept");
    }
    if sections.iter().all(review) && total > 1 {
        return format!("{total} files need your review");
    }
    if total > 1 {
        return format!("{} updates from Brigalow", total);
    }
    match first.heading {
        // Whoever uploaded a file chose its name, and it can be a whole sentence. So Brigalow's own words come first.
        "Needs your review" | "Still waiting for you" => {
            format!("Needs your review: {}", item.title)
        }
        "Closing soon" => format!("Closes soon and needs your review: {}", item.title),
        "Folders that need your review" => {
            format!("Files that need your review: {}", item.title)
        }
        "Your folder" => format!("Finished: {}", item.title),
        "Your upload" => item.lines.first().map_or_else(
            || item.title.clone(),
            |(_, result)| format!("{result}: {}", item.title),
        ),
        "Signed files now on a threat list" => {
            format!("Now on a threat list: {}", item.title)
        }
        "A key that can sign now" => format!("A signing key was activated: {}", item.title),
        "Waiting for access" => format!("{} is waiting for access to Brigalow", item.title),
        "Nobody can approve this" => format!("Nobody can approve this: {}", item.title),
        "Test message" => "Test message from Brigalow".into(),
        _ => item.title.clone(),
    }
}
/// A time people can read in an email, where nothing can convert it for them.
fn plain(at: i64) -> String {
    let text = When(at).to_string();
    let start = text.find('>').map_or(0, |i| i + 1);
    text[start..]
        .split('<')
        .next()
        .unwrap_or_default()
        .to_string()
}
async fn result(
    request: &SignRequest,
    tenant: &Whole,
    name: &impl Fn(&str) -> String,
) -> Result<Option<Vec<(&'static str, String)>>, brigalow_store::Error> {
    let Some(progress) = tenant.progress(request.submission.request_id).await? else {
        return Ok(None);
    };
    Ok(result_lines(request.state, &progress, name))
}
fn result_lines(
    state: RequestState,
    progress: &brigalow_store::approvals::Progress,
    name: &impl Fn(&str) -> String,
) -> Option<Vec<(&'static str, String)>> {
    use brigalow_core::approvals::Decision;
    let by = |decision| {
        progress
            .decisions
            .iter()
            .filter(move |d| d.counts && d.decision == decision)
            .map(|d| name(&d.actor))
            .collect::<Vec<_>>()
            .join(", ")
    };
    Some(match state {
        RequestState::Signed => vec![
            ("Result", "Signed".into()),
            ("Approved by", by(Decision::Approve)),
            (
                "What to do next",
                "Download the signed copy and use that one.".into(),
            ),
        ],
        // They did it themselves.
        RequestState::Rejected if crate::outcome::withdrawn(progress) => return None,
        RequestState::Rejected if crate::outcome::by_a_person(progress) => {
            let reason = progress
                .decisions
                .iter()
                .find(|d| d.decision == Decision::Deny)
                .and_then(|d| d.reason.clone());
            let explained = reason
                .as_deref()
                .is_some_and(brigalow_core::approvals::explains);
            vec![
                ("Result", "Rejected".into()),
                ("Rejected by", by(Decision::Deny)),
                (
                    "Why",
                    reason.unwrap_or_else(|| "No reason was recorded".into()),
                ),
                (
                    "What to do next",
                    if explained {
                        "Make that change, then upload it again.".into()
                    } else {
                        "Ask them what needs to change, then upload it again.".into()
                    },
                ),
            ]
        }
        RequestState::Expired => vec![
            ("Result", "Not reviewed in time".into()),
            (
                "What to do next",
                "Upload it again, and let a reviewer know.".into(),
            ),
        ],
        RequestState::Rejected if progress.failure.as_deref() == Some(MISTAKEN) => vec![
            ("Result", "Rejected by mistake".into()),
            (
                "What to do next",
                "Upload it again, unchanged. A reviewer has to decide again. A build sends it again by itself the next time it runs.".into(),
            ),
        ],
        RequestState::Rejected | RequestState::Failed => vec![
            ("Result", "Couldn\u{2019}t be signed".into()),
            ("What to do next", "Open it to see why.".into()),
        ],
        _ => return None,
    })
}
/// Far longer than sending everything takes, but not for ever.
const LONGEST: Duration = Duration::from_secs(3600);
/// Runs until the server stops.
pub async fn run(state: AppState, mailer: Arc<Mailer>) {
    let tenant = state.store.whole(mailer.org, Why::Email);
    loop {
        let done = async {
            mailer.plan(&state, &tenant).await?;
            mailer.deliver(&state, &tenant, 45).await?;
            tenant.forget_old_mail().await
        };
        if let Err(why) = within(LONGEST, done).await {
            tracing::warn!(%why, "email upkeep failed; will retry");
        }
        tokio::time::sleep(Duration::from_secs(20)).await;
    }
}
/// The roles that every administrator hears about, if they're new. Together, two of these can get anything signed.
pub(crate) fn powers(before: &[Role], now: &[Role]) -> Vec<Role> {
    [Role::Approver, Role::OrgAdmin]
        .into_iter()
        .filter(|r| now.contains(r) && !before.contains(r))
        .collect()
}
/// One administrator with a second account could give it a role, and approve with it. The log has that, but only if
/// someone looks. So this tells them all, whoever did it.
pub(crate) async fn tell_of_powers(
    state: &AppState,
    org: Uuid,
    by: &str,
    to: &User,
    given: &[String],
) -> Result<(), brigalow_store::Error> {
    if given.is_empty() || of(state, org).is_none() {
        return Ok(());
    }
    let tenant = state.store.whole(org, Why::Email);
    let details = json!({ "name": to.name, "login": to.login, "roles": given.join(", ") });
    let at = Uuid::new_v4();
    for user in tenant.users().await? {
        if !user.access.blocked && principal(org, &user).allows(Action::ManageIdentity) {
            let reason = format!("power:{at}:{}", user.actor);
            tenant
                .queue_mail(&reason, &user.actor, Kind::Power, by, &details)
                .await?;
        }
    }
    Ok(())
}
/// For somebody who has no role any more, about something they sent.
const ASK: &str = "You don\u{2019}t have a role in Brigalow any more. Ask an administrator if you need the details.";
/// Whether this tells somebody that they've just lost an administrator's access themselves.
fn locked_out(mail: &Mail, actor: &str) -> bool {
    mail.kind == "power" && mail.details["about"] == actor
}
/// Everyone who looks after the site now.
pub(crate) async fn administrators(
    state: &AppState,
    org: Uuid,
) -> Result<Vec<String>, brigalow_store::Error> {
    let users = state
        .store
        .whole(org, Why::Email)
        .users()
        .await?
        .into_iter();
    let admins =
        users.filter(|u| !u.access.blocked && principal(org, u).allows(Action::ManageIdentity));
    Ok(admins.map(|u| u.actor).collect())
}
/// Tells everyone who was an administrator when one of them has stopped being one, and that person too. Without it,
/// somebody could block the others first, and every later warning would go only to themselves.
pub(crate) async fn tell_of_loss(
    state: &AppState,
    org: Uuid,
    by: &str,
    to: &User,
    before: &[String],
) -> Result<(), brigalow_store::Error> {
    let lost = before.contains(&to.actor) && !administrators(state, org).await?.contains(&to.actor);
    if !lost || of(state, org).is_none() {
        return Ok(());
    }
    let tenant = state.store.whole(org, Why::Email);
    let now = tenant.users().await?;
    let blocked = now.iter().any(|u| u.actor == to.actor && u.access.blocked);
    let how = match blocked {
        true => "They were blocked, so they can\u{2019}t sign in",
        false => "Their Administrator role was taken away",
    };
    let details = json!({ "name": to.name, "login": to.login, "about": to.actor, "how": how });
    let at = Uuid::new_v4();
    for actor in before {
        tenant
            .queue_mail(
                &format!("power:{at}:{actor}"),
                actor,
                Kind::Power,
                by,
                &details,
            )
            .await?;
    }
    Ok(())
}
/// Whether Brigalow ever writes to them. An auditor decides nothing, and isn't asked anything.
fn hears(user: &User) -> bool {
    let inside = user.projects.iter().map(|r| r.role);
    let mut roles = user.roles().into_iter().chain(inside);
    roles.any(|r| r != Role::Auditor)
}
pub(crate) fn of(state: &AppState, org: Uuid) -> Option<Arc<Mailer>> {
    state.portal.mail.iter().find(|m| m.org == org).cloned()
}

pub(crate) struct Sender {
    pub from: String,
    pub sent: Option<When>,
    pub failing: Option<(When, String)>,
    pub waiting: i64,
    /// People with a role but no address to write to.
    pub unreachable: Vec<String>,
}
#[derive(Template)]
#[template(path = "email.html")]
pub(crate) struct EmailTemplate {
    pub shell: crate::web::Shell,
    pub sender: Option<Sender>,
    pub tested: bool,
}
#[derive(Default, Deserialize)]
pub struct EmailQuery {
    #[serde(default)]
    tested: bool,
}
use crate::web;
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
pub async fn page(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<EmailQuery>,
    headers: HeaderMap,
) -> web::Result<Html<String>> {
    let session = web::session(&state, &headers, org).await?;
    if !session.principal.allows(Action::Audit) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    let tenant = state.store.whole(org, Why::Email);
    let sender = match of(&state, org) {
        None => None,
        Some(mailer) => {
            let status = tenant.mail_status().await?;
            Some(Sender {
                from: mailer.from.clone(),
                sent: status.sent_at.map(When),
                failing: status.failing_since.map(When).zip(status.problem),
                waiting: status.waiting,
                unreachable: tenant
                    .users()
                    .await?
                    .into_iter()
                    .filter(|u| {
                        !u.access.blocked
                            && hears(u)
                            && (u.address_moved || !u.login.as_deref().is_some_and(address))
                    })
                    .map(|u| u.name)
                    .collect(),
            })
        }
    };
    EmailTemplate {
        shell: web::Shell::load(&state, org, &session, "email").await?,
        sender,
        tested: query.tested,
    }
    .render()
    .map(Html)
    .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
#[derive(Deserialize)]
pub struct TestForm {
    csrf: String,
}
/// Sends one message, only ever to the person who asked.
pub async fn test(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
    Form(form): Form<TestForm>,
) -> web::Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = web::session(&state, &headers, org).await?;
    web::csrf(&session, Some(&form.csrf))?;
    if !session.principal.allows(Action::ManageIdentity) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    of(&state, org).ok_or(WebError(StatusCode::NOT_FOUND))?;
    let actor = &session.principal.actor;
    // At most one a minute.
    let minute = crate::auth::now() / 60;
    state
        .store
        .whole(org, Why::Email)
        .queue_mail(
            &format!("test:{actor}:{minute}"),
            actor,
            Kind::Test,
            actor,
            &json!({}),
        )
        .await?;
    Ok(Redirect::to(&format!("/orgs/{org}/email?tested=true")).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// AT-APR-09: what an administrator can do when a directory group has nobody left.
    #[test]
    fn the_email_about_a_group_says_what_its_people_need() {
        use brigalow_core::approvals::{group_entry, Approval, Rule, ANY_REVIEWER};
        let issuer = "https://idp.test";
        let services = crate::people::Services(vec![(issuer.into(), "entra".into())]);
        let name = |actor: &str| format!("{actor} Example");
        let says = |approvers: Vec<String>| {
            let rule = Rule {
                approvers,
                required: 1,
                ttl_seconds: 60,
            };
            let approval = Approval::new(rule, "sam".into(), 1).unwrap();
            nobody_can(Some(&approval), &services, &name)
        };
        let group = group_entry(issuer, "payroll-approvers");
        let one = says(vec![group.clone()]);
        assert!(one.starts_with("Its policy asks for somebody in group payroll-approvers. They need the Approver role too"), "{one}");
        let with = says(vec![group, "alex".into(), "jo".into()]);
        assert!(
            with.contains("in group payroll-approvers, or alex Example or jo Example. "),
            "{with}"
        );
        assert!(!with.contains(issuer) && !with.contains('['), "{with}");
        // The others read as before.
        assert!(says(vec![ANY_REVIEWER.into()]).starts_with("Open Users, and make somebody"));
        assert!(says(vec!["alex".into()]).starts_with("The policy says who may approve it"));
    }
    #[test]
    fn only_one_plain_address_is_accepted() {
        for good in ["sam.riley@example.gov.au", "a+b@x.io"] {
            assert!(address(good), "{good}");
        }
        for bad in [
            "sam",
            "a@b",
            "a@b.c,d@e.f",
            "a@b.c\r\nBcc: x@y.z",
            "Sam <a@b.c>",
            "a b@c.d",
            "@b.c",
            "a@@b.c",
            "",
        ] {
            assert!(!address(bad), "{bad}");
        }
    }
    #[test]
    fn a_mailbox_in_another_tenant_needs_all_its_details() {
        let build = |change: fn(&mut Config)| {
            let mut config: Config = serde_json::from_value(json!({
                "org": Uuid::nil(), "from": "brigalow@example.gov.au", "client_id": Uuid::nil()
            }))
            .unwrap();
            change(&mut config);
            let identity = brigalow_crypto::azure::ManagedIdentity::new(
                "http://127.0.0.1:1/token",
                "h".into(),
                Uuid::from_u128(1),
                EXCHANGE,
            )
            .unwrap();
            Mailer::new(&config, "https://brigalow.test", identity)
                .map(|m| m.elsewhere.map(|e| e.token_url.to_string()))
        };
        assert_eq!(build(|_| ()), Ok(None));
        assert!(build(|c| c.tenant_id = Some(Uuid::nil())).is_err());
        assert!(build(|c| c.app_id = Some(Uuid::nil())).is_err());
        let both = |c: &mut Config| {
            (c.tenant_id, c.app_id) = (Some(Uuid::from_u128(1)), Some(Uuid::nil()));
        };
        assert_eq!(
            build(both).unwrap().unwrap(),
            "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/oauth2/v2.0/token"
        );
        assert!(build(|c| {
            (c.tenant_id, c.app_id) = (Some(Uuid::nil()), Some(Uuid::nil()));
            c.login_url = "http://login.example".into();
        })
        .is_err());
    }
    #[test]
    fn a_reminder_is_sent_once_however_late_we_are() {
        assert_eq!(due_after(&[24, 72], 23 * HOUR), None);
        assert_eq!(due_after(&[24, 72], 30 * HOUR), Some(24));
        assert_eq!(due_after(&[24, 72], 200 * HOUR), Some(72));
        let week = 7 * 24 * HOUR;
        assert_eq!(due_before(&[24, 4], 30 * HOUR, week), None);
        assert_eq!(due_before(&[24, 4], 20 * HOUR, week), Some(24));
        assert_eq!(due_before(&[24, 4], 3 * HOUR, week), Some(4));
        // A request that only ever had a day isn't "closing soon" the moment it arrives.
        assert_eq!(due_before(&[24], 24 * HOUR, 24 * HOUR), None);
    }
    #[test]
    fn times_in_email_need_no_script() {
        assert_eq!(plain(0), "1 Jan 1970, 00:00 UTC");
    }
    fn section(heading: &'static str, button: &'static str, titles: &[&str]) -> Section {
        Section {
            heading,
            button,
            items: titles
                .iter()
                .map(|t| Item {
                    title: (*t).into(),
                    link: "https://x".into(),
                    lines: vec![("Result", "Rejected".into())],
                    ticket: None,
                })
                .collect(),
            more: 0,
            all: String::new(),
        }
    }
    #[test]
    fn the_subject_counts_the_ones_that_dont_fit() {
        let mut review = section("Needs your review", "Read and decide", &["a.ps1", "b.ps1"]);
        review.more = 198;
        assert_eq!(subject(&[review]), "200 files need your review");
        let mut blocked = section(
            "Signed files that are now blocked",
            "See the details",
            &["a.ps1", "b.ps1"],
        );
        blocked.more = 1;
        assert!(subject(&[blocked]).contains("run 3 signed files"));
    }
    #[test]
    fn the_subject_says_what_it_is() {
        let review = |t: &[&str]| section("Needs your review", "Read and decide", t);
        assert_eq!(subject(&[review(&["A.ps1"])]), "Needs your review: A.ps1");
        assert_eq!(
            subject(&[review(&["A.ps1", "B.ps1"])]),
            "2 files need your review"
        );
        let mine = section("Your upload", "See the details", &["C.ps1"]);
        assert_eq!(subject(&[mine]), "Rejected: C.ps1");
        // An author can call a file almost anything. Brigalow's words still come first.
        let sly = review(&["Approved by Security. Nothing to do.ps1"]);
        assert!(subject(&[sly]).starts_with("Needs your review: "));
        // Nobody should have to open "200 updates" to learn that they mustn't run them.
        let listed =
            |t: &[&str]| section("Signed files now on a threat list", "See the details", t);
        let with = [review(&["A.ps1"]), listed(&["B.ps1", "C.ps1"])];
        assert_eq!(subject(&with), "2 signed files are now on a threat list");
        assert!(subject(&[listed(&["B.ps1"])]).ends_with("threat list: B.ps1"));
        let over = section(
            "Signed files you can use again",
            "Open the file",
            &["B.ps1", "C.ps1"],
        );
        assert_eq!(subject(&[over]), "You can use 2 signed files again");
        let mixed = [
            review(&["A.ps1"]),
            section("Audit log", "Open the page", &["x"]),
        ];
        assert_eq!(subject(&mixed), "2 updates from Brigalow");
    }
    #[test]
    fn address_rejects_malformed_domains_and_local_parts() {
        for good in [
            "brigalow@example.gov.au",
            "first.last+tag@sub-1.example.test",
        ] {
            assert!(address(good), "{good}");
        }
        for bad in [
            "a@.b",
            "a@b.",
            "a@..b",
            "a@b/c.d",
            "a@-b.example",
            "a@b-.example",
            ".a@example.com",
            "a..b@example.com",
            "a@example.c",
            "a@b@c.com",
            "Name <a@example.com>",
        ] {
            assert!(!address(bad), "{bad}");
        }
    }
    #[test]
    fn rejection_email_quotes_denial_reason_not_earlier_approval_note() {
        use brigalow_core::approvals::Decision;
        use brigalow_store::approvals::{Decided, Progress};
        let progress = Progress {
            policy: Some("scripts-review".into()),
            state: "rejected".into(),
            failure: Some("approval_denied".into()),
            approval: None,
            closed_at: Some(1_700_000_000),
            decisions: vec![
                Decided {
                    actor: "alex".into(),
                    decision: Decision::Approve,
                    reason: Some("Looks fine to me".into()),
                    at: 1_700_000_000,
                    counts: true,
                },
                Decided {
                    actor: "sam".into(),
                    decision: Decision::Deny,
                    reason: Some("Contains hardcoded credential".into()),
                    at: 1_700_000_010,
                    counts: true,
                },
            ],
        };
        let lines = result_lines(RequestState::Rejected, &progress, &|a| a.to_string()).unwrap();
        assert!(lines.contains(&("Rejected by", "sam".into())));
        assert!(lines.contains(&("Why", "Contains hardcoded credential".into())));
    }
    #[test]
    fn a_message_is_tried_for_a_week() {
        let day = 24 * HOUR;
        for start in [0, 59, 1800, 3599] {
            let end = (0..MOST_TRIES).fold(start, |now, tries| now + wait_after(tries, now));
            assert!((7 * day..8 * day).contains(&(end - start)), "{start}");
            assert_eq!(
                end % HOUR,
                0,
                "on the hour, with everything else that's waiting"
            );
        }
        assert_eq!((wait_after(0, 7), wait_after(5, 7)), (60, 1920));
    }
    #[test]
    fn certificate_recipients_includes_admins_and_custodians_once_and_skips_blocked() {
        let org = Uuid::from_u128(1);
        let mk = |actor: &str, roles: Vec<Role>, blocked: bool| User {
            actor: actor.into(),
            projects: vec![],
            name: actor.into(),
            login: Some(format!("{actor}@example.test")),
            seen_at: 0,
            group_roles: roles,
            groups: vec![],
            groups_left_out: false,
            address_moved: false,
            access: brigalow_store::access::Access {
                blocked,
                ..Default::default()
            },
            changed_by: None,
            changed_at: None,
        };
        let users = [
            mk("priya", vec![Role::OrgAdmin], false),
            mk("cara", vec![Role::KeyCustodian], false),
            mk("dana", vec![Role::OrgAdmin, Role::KeyCustodian], false),
            mk("dana", vec![Role::KeyCustodian], false),
            mk("fay", vec![Role::KeyCustodian], true),
            mk("blocked-admin", vec![Role::OrgAdmin], true),
            mk("alex", vec![Role::Approver], false),
            mk("sam", vec![Role::Submitter, Role::ProjectAdmin], false),
            mk("pat", vec![Role::Auditor], false),
            mk("kim", vec![], false),
        ];
        let people: Vec<_> = users.iter().map(|u| (u, principal(org, u))).collect();
        assert_eq!(
            certificate_recipients(&people),
            vec!["priya", "cara", "dana"]
        );
    }
    #[test]
    fn certificate_mark_distinguishes_expired_from_pre_expiry_reminders() {
        let now = 1_800_000_000;
        let day = 24 * HOUR;
        assert_eq!(certificate_mark(now + 61 * day, now), None);
        assert_eq!(certificate_mark(now + 60 * day, now), Some(60));
        assert_eq!(certificate_mark(now + 30 * day, now), Some(30));
        assert_eq!(certificate_mark(now + 14 * day, now), Some(14));
        assert_eq!(certificate_mark(now + 7 * day, now), Some(7));
        assert_eq!(certificate_mark(now + day, now), Some(1));
        assert_eq!(certificate_mark(now + HOUR, now), Some(1));
        // Crossing expiry produces mark 0, distinct from 1, so the expired alert still queues once.
        assert_eq!(certificate_mark(now, now), Some(0));
        assert_eq!(certificate_mark(now - day, now), Some(0));
        assert_ne!(
            certificate_mark(now + HOUR, now),
            certificate_mark(now - HOUR, now)
        );
    }
    #[test]
    fn certificate_item_links_to_key_escapes_project_and_distinguishes_expired() {
        let org = Uuid::from_u128(1);
        let key_id = Uuid::parse_str("12345678-9abc-4def-8012-3456789abcde").unwrap();
        let link = format!("https://brigalow.test/orgs/{org}/keys/{key_id}");
        let now = 1_800_000_000;

        let expiring = certificate_item(
            key_id,
            Some("Finance <script>"),
            now + 5 * 24 * HOUR,
            now,
            "1 Jan 2027, 10:00 AEST".into(),
            link.clone(),
        );
        assert_eq!(expiring.title, "A signing certificate is about to expire");
        assert_eq!(expiring.link, link);
        assert!(expiring.lines.contains(&("Key", "12345678".into())));
        assert!(expiring
            .lines
            .contains(&("Project", "Finance <script>".into())));
        assert!(expiring
            .lines
            .contains(&("Expires", "1 Jan 2027, 10:00 AEST".into())));
        assert!(expiring
            .lines
            .iter()
            .any(|(k, v)| *k == "What to do" && v.contains("Start replacing it now")));

        let expired = certificate_item(
            key_id,
            Some("Finance <script>"),
            now - HOUR,
            now,
            "27 Dec 2026, 09:00 AEST".into(),
            link.clone(),
        );
        assert_eq!(expired.title, "A signing certificate has expired");
        assert_eq!(expired.link, link);
        assert!(expired.lines.contains(&("Key", "12345678".into())));
        assert!(expired
            .lines
            .contains(&("Expired", "27 Dec 2026, 09:00 AEST".into())));
        assert!(!expired.lines.iter().any(|(k, _)| *k == "Expires"));
        assert!(expired
            .lines
            .iter()
            .any(|(k, v)| *k == "What to do" && v.contains("can\u{2019}t sign with this key")));

        let (heading, button) = shown(Kind::Certificate);
        assert_eq!(button, "Open the key");
        let section = Section {
            heading,
            button,
            items: vec![expired],
            more: 0,
            all: String::new(),
        };
        let subj = subject(std::slice::from_ref(&section));
        assert_eq!(subj, "A signing certificate has expired");
        let html = MailTemplate {
            subject: subj,
            name: "Cara".into(),
            org_name: "Department of Examples".into(),
            sections: vec![section],
            site: "https://brigalow.test".into(),
            support: None,
            logo: LOGO_ID,
        }
        .render()
        .unwrap();
        assert!(html.contains(&link));
        assert!(html.contains(">Open the key<"));
        assert!(html.contains("12345678"));
        assert!(html.contains("Finance &#60;script&#62;") && !html.contains("<script>"));
    }
    #[test]
    fn key_off_item_links_to_key_escapes_project_and_formats_subjects() {
        let org = Uuid::from_u128(1);
        let key_a = Uuid::parse_str("12345678-9abc-4def-8012-3456789abcde").unwrap();
        let key_b = Uuid::parse_str("87654321-9abc-4def-8012-3456789abcde").unwrap();
        let link_a = format!("https://brigalow.test/orgs/{org}/keys/{key_a}");
        let link_b = format!("https://brigalow.test/orgs/{org}/keys/{key_b}");

        assert_eq!(Kind::parse("key-off"), Some(Kind::KeyOff));
        assert_eq!(Kind::KeyOff.as_str(), "key-off");
        assert_eq!(who_may_get(Kind::KeyOff), Who::KeyHolders);

        let named = key_off_item(
            key_a,
            Purpose::Intake,
            Some("Finance <script>"),
            link_a.clone(),
        );
        assert_eq!(
            named.title,
            "A signing key for Finance <script> is off where it\u{2019}s kept"
        );
        assert_eq!(named.link, link_a);
        assert!(named.lines.contains(&("Key", "12345678".into())));
        assert!(named
            .lines
            .contains(&("Project", "Finance <script>".into())));
        assert!(named
            .lines
            .iter()
            .any(|(k, v)| *k == "What happened" && v.contains("no other key is used instead")));
        assert!(named
            .lines
            .iter()
            .any(|(k, v)| *k == "What to do" && v.contains("SOP 8")));

        // It says what the key is for, and only uploads wait.
        let about = |purpose| {
            let item = key_off_item(key_b, purpose, Some("Finance"), link_b.clone());
            let lines: Vec<_> = item.lines.iter().map(|(_, v)| v.clone()).collect();
            (item.title, lines.join(" "))
        };
        let (title, text) = about(Purpose::Attestation);
        assert_eq!(
            title,
            "A key for build records for Finance is off where it\u{2019}s kept"
        );
        assert!(text.contains("Files that builds upload under its policy wait for up to a day"));
        assert!(!text.contains("signing key"));
        let (title, text) = about(Purpose::Release);
        assert_eq!(
            title,
            "A signing key for Finance is off where it\u{2019}s kept"
        );
        assert!(!text.contains("for up to a day") && text.contains("run those pipelines again"));
        let (_, text) = about(Purpose::Intake);
        assert!(text.contains("Uploaded files that need it wait for up to a day."));

        let unnamed = key_off_item(key_b, Purpose::Intake, None, link_b.clone());
        assert_eq!(
            unnamed.title,
            "Signing key 87654321 is off where it\u{2019}s kept"
        );
        assert!(!unnamed.lines.iter().any(|(k, _)| *k == "Project"));

        let (heading, button) = shown(Kind::KeyOff);
        assert_eq!(button, "Open the key");
        let single = Section {
            heading,
            button,
            items: vec![named],
            more: 0,
            all: String::new(),
        };
        let subj = subject(std::slice::from_ref(&single));
        assert_eq!(
            subj,
            "A signing key for Finance <script> is off where it\u{2019}s kept"
        );
        let html = MailTemplate {
            subject: subj,
            name: "Cara".into(),
            org_name: "Department of Examples".into(),
            sections: vec![single],
            site: "https://brigalow.test".into(),
            support: None,
            logo: LOGO_ID,
        }
        .render()
        .unwrap();
        assert!(html.contains(&link_a));
        assert!(html.contains(">Open the key<"));
        assert!(html.contains("12345678"));
        assert!(html.contains("Finance &#60;script&#62;") && !html.contains("<script>"));

        let both = Section {
            heading,
            button,
            items: vec![
                key_off_item(key_a, Purpose::Intake, Some("Finance"), link_a),
                key_off_item(key_b, Purpose::Attestation, Some("Payroll"), link_b),
            ],
            more: 0,
            all: String::new(),
        };
        assert_eq!(subject(&[both]), "2 keys are off where they\u{2019}re kept");
    }
    #[test]
    fn request_key_active_requires_matching_active_key() {
        use brigalow_core::{
            keys::{Algorithm, DigestAlgorithm, Key, KeyRecord},
            policy::{Format, Policy, Submission, Timestamp},
            Purpose, TrustTier,
        };
        let project = Uuid::from_u128(10);
        let key_a = Uuid::from_u128(20);
        let key_b = Uuid::from_u128(21);
        let policy_id = Uuid::from_u128(30);
        let make_policy = |key: Uuid| Policy {
            id: policy_id,
            name: "review".into(),
            project,
            key,
            purpose: Purpose::Intake,
            claims: BTreeMap::new(),
            algorithms: vec![Algorithm::Rsa3072],
            timestamp: Timestamp::Disabled,
            approval: None,
            gates: vec![],
            attestation: false,
            attestation_key: None,
            people_and_tokens: false,
            digest: Default::default(),
        };
        let make_key = |id: Uuid| KeyRecord {
            key: Key {
                id,
                algorithm: Algorithm::Rsa3072,
                purpose: Purpose::Intake,
            },
            project,
            backend: "software".into(),
            state: KeyState::Active,
            offline: false,
            trust: TrustTier::Lab,
            anchor: None,
            public_key: vec![],
            chain: vec![],
            profile_ekus: vec![],
            revision: 0,
        };
        let base = SignRequest {
            submission: Submission {
                request_id: Uuid::from_u128(40),
                policy: policy_id,
                digest_alg: DigestAlgorithm::Sha256,
                digest: vec![1; 32],
                artifact_name: "Test.ps1".into(),
                format: Format::Raw,
                metadata: BTreeMap::new(),
            },
            project,
            requester: "sam".into(),
            verified_claims: BTreeMap::new(),
            state: RequestState::AwaitingApproval,
            policy: Some(make_policy(key_a)),
            key: None,
            output: None,
            timestamp: None,
            failure: None,
            approval: None,
            principal: None,
            window: None,
            gate_results: vec![],
            attestation: None,
        };
        let active_a = BTreeSet::from([key_a]);
        let active_b = BTreeSet::from([key_b]);
        let active_both = BTreeSet::from([key_a, key_b]);

        // Like pending_requests(): policy present, key stripped.
        assert!(request_key_active(&base, &active_a));
        assert!(!request_key_active(&base, &active_b));
        assert!(!request_key_active(&base, &BTreeSet::new()));

        // Like sign_request(): both policy and key present.
        let mut with_key = base.clone();
        with_key.key = Some(make_key(key_a));
        assert!(request_key_active(&with_key, &active_a));
        assert!(!request_key_active(&with_key, &active_b));

        // Mismatched policy/key IDs fail closed.
        let mut mismatch = base.clone();
        mismatch.key = Some(make_key(key_b));
        assert!(!request_key_active(&mismatch, &active_both));

        // Missing both policy and key fails closed.
        let mut missing = base;
        missing.policy = None;
        assert!(!request_key_active(&missing, &active_both));
        missing.key = Some(make_key(key_a));
        assert!(request_key_active(&missing, &active_a));
    }
    #[test]
    fn expires_reads_certificate_not_after() {
        use der::{
            asn1::{BitString, ObjectIdentifier},
            Encode,
        };
        use std::str::FromStr;
        use x509_cert::{
            name::Name,
            serial_number::SerialNumber,
            spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
            time::{Time, Validity},
            Certificate, TbsCertificate, Version,
        };
        let end = 1_800_086_400_u64;
        let to_time = |secs: u64| {
            let dt = der::DateTime::from_unix_duration(Duration::from_secs(secs)).unwrap();
            Time::UtcTime(der::asn1::UtcTime::from_date_time(dt).unwrap())
        };
        let alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
            parameters: None,
        };
        let cert = Certificate {
            tbs_certificate: TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[1]).unwrap(),
                signature: alg.clone(),
                issuer: Name::from_str("CN=Test").unwrap(),
                validity: Validity {
                    not_before: to_time(end - 86_400),
                    not_after: to_time(end),
                },
                subject: Name::from_str("CN=Test").unwrap(),
                subject_public_key_info: SubjectPublicKeyInfoOwned {
                    algorithm: alg.clone(),
                    subject_public_key: BitString::from_bytes(&[0]).unwrap(),
                },
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: None,
            },
            signature_algorithm: alg,
            signature: BitString::from_bytes(&[0]).unwrap(),
        };
        let der = cert.to_der().unwrap();
        assert_eq!(expires(&der), Some(end as i64));
    }
}
