//! Asks the certificate authority's own lists whether a signing certificate was revoked. It's off unless an operator says
//! where the lists are. Then a revoked certificate isn't activated or used, and files wait if nobody can say.
use crate::AppState;
use brigalow_core::{
    keys::{KeyRecord, KeyState},
    rbac::Role,
};
use brigalow_crypto::revocation::{standing, List, Standing, LARGEST};
use brigalow_store::Whole;
use futures_util::{future::join_all, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// How old Brigalow's copy of a list can be. An authority usually publishes one each day or each week. It's a little less
/// than an hour, so that `watch` finds it old enough at every second look.
const FRESH: Duration = Duration::from_secs(55 * 60);
/// How long until it asks again, if it couldn't get a list or couldn't say last time.
const SOON: Duration = Duration::from_secs(60);
const MOST_LISTS: usize = 8;

#[derive(Debug, Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Addresses that start with `http://` or `https://`, or files. Each list is signed by its authority, so `http` is fine.
    #[serde(default)]
    pub lists: Vec<String>,
}
#[derive(Debug, Clone)]
enum Source {
    Web(reqwest::Url),
    File(PathBuf),
}
impl Source {
    fn read(text: &str) -> Option<Self> {
        if text.starts_with('/') {
            return Some(Self::File(text.into()));
        }
        let url = reqwest::Url::parse(text).ok()?;
        let plain = url.username().is_empty() && url.password().is_none();
        let plain = plain && url.fragment().is_none() && url.host_str().is_some();
        (matches!(url.scheme(), "http" | "https") && plain).then_some(Self::Web(url))
    }
    /// For people, without what comes after a question mark.
    fn name(&self) -> String {
        match self {
            Self::Web(url) => {
                let mut url = url.clone();
                url.set_query(None);
                url.into()
            }
            Self::File(path) => path.display().to_string(),
        }
    }
    async fn fetch(&self, http: &reqwest::Client) -> Result<List, String> {
        let bytes = match self {
            Self::File(path) => {
                use tokio::io::AsyncReadExt;
                let file = tokio::fs::File::open(path).await;
                let file = file.map_err(|e| format!("it can\u{2019}t be opened: {}", e.kind()))?;
                let mut bytes = vec![];
                let most = LARGEST as u64 + 1;
                let read = file.take(most).read_to_end(&mut bytes).await;
                read.map_err(|e| format!("it can\u{2019}t be read: {}", e.kind()))?;
                bytes
            }
            Self::Web(url) => {
                let answer = http.get(url.clone()).send().await;
                let answer = answer.map_err(|_| "it didn\u{2019}t answer".to_string())?;
                if answer.status() != reqwest::StatusCode::OK {
                    return Err(format!("it answered {}", answer.status().as_u16()));
                }
                let mut bytes = vec![];
                let mut parts = answer.bytes_stream();
                while let Some(part) = parts.next().await {
                    let part = part.map_err(|_| "its answer was cut off".to_string())?;
                    if bytes.len() + part.len() > LARGEST {
                        return Err("it\u{2019}s larger than 10 MB".into());
                    }
                    bytes.extend_from_slice(&part);
                }
                bytes
            }
        };
        let read = tokio::task::spawn_blocking(move || List::read(&bytes)).await;
        let not_one = || "what\u{2019}s there isn\u{2019}t a complete list of revoked certificates";
        read.map_err(|_| not_one())?.map_err(|_| not_one().into())
    }
}
#[derive(Default)]
struct Held {
    /// In the order of the sources. The last good copy stays if a new one can't be had, until it's too old.
    lists: Vec<Option<Arc<List>>>,
    asked: Option<Instant>,
    /// Whether any of them couldn't be had then.
    missed: bool,
}
/// Every list, and what it said about each key last time.
pub struct Lists {
    sources: Vec<Source>,
    http: reqwest::Client,
    held: tokio::sync::Mutex<Held>,
    /// By key, with the fingerprint of the certificate that the answer is about. Somebody can load another one.
    said: std::sync::Mutex<HashMap<Uuid, (String, Standing)>>,
}
impl Lists {
    /// `None` if there aren't any.
    pub fn new(config: &Config) -> Result<Option<Arc<Self>>, &'static str> {
        if config.lists.is_empty() {
            return Ok(None);
        }
        if config.lists.len() > MOST_LISTS {
            return Err("there can be 8 revocation lists at most");
        }
        let sources: Option<Vec<_>> = config.lists.iter().map(|l| Source::read(l)).collect();
        let sources = sources.ok_or(
            "a revocation list needs an address that starts with http:// or https://, or a full path to a file. An ldap address doesn't work",
        )?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "can't prepare to fetch revocation lists")?;
        Ok(Some(Arc::new(Self {
            sources,
            http,
            held: Default::default(),
            said: Default::default(),
        })))
    }
    /// Where they are, for people.
    pub fn names(&self) -> Vec<String> {
        self.sources.iter().map(Source::name).collect()
    }
    async fn refresh(&self, held: &mut Held) {
        held.lists.resize(self.sources.len(), None);
        held.missed = false;
        let all = self.sources.iter().map(|s| s.fetch(&self.http));
        for (at, answer) in join_all(all).await.into_iter().enumerate() {
            match answer {
                Ok(list) => held.lists[at] = Some(Arc::new(list)),
                Err(why) => {
                    held.missed = true;
                    tracing::warn!(list = self.sources[at].name(), why, "couldn't get a list of revoked certificates; keeping the last one until it's too old");
                }
            }
        }
        held.asked = Some(Instant::now());
    }
    /// What the lists say about a key's certificate now. This can take ten seconds if a list has to be fetched.
    async fn about(&self, key: &KeyRecord, anchors: &[Vec<u8>]) -> Standing {
        let mut held = self.held.lock().await;
        let after = if held.missed { SOON } else { FRESH };
        if held.asked.is_none_or(|at| at.elapsed() >= after) {
            self.refresh(&mut held).await;
        }
        let said = look(&held, key, anchors).await;
        if said != Standing::Unknown || held.asked.is_some_and(|at| at.elapsed() < SOON) {
            return said;
        }
        self.refresh(&mut held).await;
        look(&held, key, anchors).await
    }
    fn remember(&self, key: &KeyRecord, said: Standing) {
        let mut all = self.said.lock().unwrap_or_else(|e| e.into_inner());
        all.insert(key.key.id, (fingerprint(key), said));
    }
    /// What they said last time. Pages use this, so that opening one never waits for another server.
    pub fn last(&self, key: &KeyRecord) -> Option<Standing> {
        let all = self.said.lock().unwrap_or_else(|e| e.into_inner());
        let (about, said) = all.get(&key.key.id)?;
        (*about == fingerprint(key)).then_some(*said)
    }
}
fn fingerprint(key: &KeyRecord) -> String {
    let print = crate::manage::certificate_details(&key.chain)["sha256"].clone();
    print.as_str().unwrap_or_default().to_string()
}
async fn look(held: &Held, key: &KeyRecord, anchors: &[Vec<u8>]) -> Standing {
    let lists: Vec<_> = held.lists.iter().flatten().cloned().collect();
    let (chain, anchors) = (key.chain.clone(), anchors.to_vec());
    let now = u64::try_from(crate::auth::now()).unwrap_or_default();
    let look = move || {
        let lists: Vec<_> = lists.iter().map(Arc::as_ref).collect();
        standing(&chain, &anchors, &lists, now, now)
    };
    match tokio::task::spawn_blocking(look).await {
        Ok(Ok(said)) => said,
        _ => Standing::Unknown,
    }
}
/// What the lists say about this key, if they're used for it. A key without a certificate has nothing to revoke, and
/// Microsoft looks after the ones from Artifact Signing, which change each day. One that has ended can't sign anyway, and
/// whoever asks says so.
///
/// Once a list has named a certificate, it's never used again. The audit log keeps that, so an older list that somebody
/// puts in the way can't bring it back, even after a restart. A key that could sign with it is turned off for good.
pub(crate) async fn about(state: &AppState, tenant: &Whole, key: &KeyRecord) -> Option<Standing> {
    let lists = state.portal.revocation.as_ref()?;
    let service = state.keys.as_ref()?;
    let ended = crate::manage::has_ended(key, crate::auth::now());
    if key.chain.is_empty() || ended || service.backend.managed(&key.key) {
        return None;
    }
    let id = key.key.id;
    let certificate = crate::manage::certificate_details(&key.chain);
    // That means reading the log, so it's only done once for each certificate after a start.
    let known = match lists.last(key) {
        Some(said) => said == Standing::Revoked,
        None => match tenant.key_events(id).await {
            Ok(events) => events.iter().any(|e| names(e, &certificate)),
            // Nobody can say whether it was revoked before.
            Err(_) => return Some(Standing::Unknown),
        },
    };
    let said = match known {
        true => Standing::Revoked,
        false => {
            let anchors: Vec<_> = service.anchors.iter().map(|a| a.der.clone()).collect();
            lists.about(key, &anchors).await
        }
    };
    lists.remember(key, said);
    if said == Standing::Revoked {
        let answer = Answer {
            revoked: true,
            off: false,
            at: Instant::now(),
        };
        let which = (tenant.org(), id, fingerprint(key));
        let mut pages = state.portal.known.revoked.lock().await;
        pages.insert(which, answer);
        drop(pages);
        if let Err(why) = stop(service, tenant, id, certificate, known).await {
            // It still isn't used, and this is tried again the next time somebody asks.
            tracing::warn!(%why, key = %id, "couldn't turn off a key whose certificate was revoked");
        }
    }
    Some(said)
}
/// Writes it down, tells whoever looks after keys, and turns the key off. Each step can be done again.
async fn stop(
    service: &crate::keys::KeyService,
    tenant: &Whole,
    id: Uuid,
    certificate: serde_json::Value,
    known: bool,
) -> Result<(), brigalow_store::Error> {
    let subject = id.to_string();
    if !known {
        tracing::error!(key = %id, "the authority has revoked this key's certificate, so the key is turned off");
        let details = serde_json::json!({ "certificate": certificate });
        tenant.record("system", REVOKED, &subject, details).await?;
    }
    let Some(mut key) = tenant.key(id).await? else {
        return Ok(());
    };
    if key.state != KeyState::Active {
        return Ok(());
    }
    for user in tenant.users().await? {
        let looks_after = [Role::OrgAdmin, Role::KeyCustodian];
        if !user.access.blocked && user.roles().iter().any(|r| looks_after.contains(r)) {
            let reason = format!("key-revoked:{id}:{}", user.actor);
            let none = serde_json::json!({});
            tenant
                .queue_mail(
                    &reason,
                    &user.actor,
                    brigalow_store::mail::Kind::KeyRevoked,
                    &subject,
                    &none,
                )
                .await?;
        }
    }
    key.state = KeyState::Disabled;
    tenant.update_key("system", "key.disabled", &key).await?;
    // Brigalow has stopped using it by now, whatever the vault or HSM says.
    let (backend, key) = (service.backend.clone(), key.key);
    let off = tokio::task::spawn_blocking(move || backend.disable(&key)).await;
    if !matches!(off, Ok(Ok(()))) {
        tracing::warn!(key = %id, "the key's vault or HSM didn't confirm that it's off there too");
    }
    Ok(())
}
const REVOKED: &str = "key.certificate_revoked";

/// How long a page believes that a certificate nobody uses yet wasn't revoked. Another server may have heard since.
const BELIEVED: Duration = Duration::from_secs(3_600);
/// An organisation, a key, and the fingerprint of one of its certificates.
type Which = (Uuid, Uuid, String);
/// The revision of a key that the answer is for, and who got that one ready.
type Prepared = (i64, Option<String>);
/// What the audit log said about a certificate.
#[derive(Clone, Copy)]
struct Answer {
    revoked: bool,
    /// Whether the key was off by then. Only after that can't the answer change.
    off: bool,
    at: Instant,
}
impl Answer {
    fn holds(&self, off: bool) -> bool {
        self.revoked || self.off || (!off && self.at.elapsed() < BELIEVED)
    }
}
/// What the audit log says about keys. Nothing there is ever changed, so each server remembers it.
#[derive(Default)]
pub struct Known {
    revoked: tokio::sync::Mutex<HashMap<Which, Answer>>,
    /// By organisation and key.
    prepared: tokio::sync::Mutex<HashMap<(Uuid, Uuid), Prepared>>,
}
/// What the authority said about keys, as far as this server knows without asking it again.
#[derive(Default)]
pub(crate) struct Said {
    pub revoked: HashSet<Uuid>,
    /// In use, but nobody can say whether its certificate was revoked. Files wait.
    pub unknown: HashSet<Uuid>,
    /// In use, but somebody turned the key off where it's kept. Files wait. That isn't the authority's doing, and pages need to know it
    /// in the same places.
    pub kept_off: HashSet<Uuid>,
}
/// For pages that show several keys. An active key's answer is in memory. A key that's off stays off, and its revocation is
/// written down before it's turned off. So what the log says after that never changes, and it's read once.
pub(crate) async fn said(
    state: &AppState,
    tenant: &Whole,
    org: Uuid,
    keys: &[KeyRecord],
) -> Result<Said, brigalow_store::Error> {
    let lists = state.portal.revocation.as_ref();
    let mut said = Said::default();
    if let Some(service) = &state.keys {
        let off = service.backend.off_where_kept();
        let active = |k: &&KeyRecord| k.state == KeyState::Active && k.backend == service.id;
        let active = keys.iter().filter(active).map(|k| k.key.id);
        said.kept_off = active.filter(|id| off.contains(id)).collect();
    }
    let mut others = vec![];
    for key in keys.iter().filter(|k| !k.chain.is_empty()) {
        let id = key.key.id;
        if key.state != KeyState::Active {
            others.push(((org, id, fingerprint(key)), key.state));
            continue;
        }
        match lists.and_then(|l| l.last(key)) {
            Some(Standing::Revoked) => said.revoked.insert(id),
            Some(Standing::Unknown) if !crate::manage::has_ended(key, crate::auth::now()) => {
                said.unknown.insert(id)
            }
            _ => false,
        };
    }
    if others.is_empty() {
        return Ok(said);
    }
    let off = |state| matches!(state, KeyState::Disabled | KeyState::Retired);
    let mut known = state.portal.known.revoked.lock().await;
    let holds = |(which, state): &(Which, KeyState)| {
        known
            .get(which)
            .is_some_and(|answer| answer.holds(off(*state)))
    };
    if !others.iter().all(holds) {
        // Nobody else waits while the log is read. It can be long, and it may be another organisation's page.
        drop(known);
        let all = tenant.revoked_certificates().await?;
        known = state.portal.known.revoked.lock().await;
        for (which, state) in &others {
            let (_, id, print) = which;
            let named = |(key, one): &(String, String)| *key == id.to_string() && one == print;
            // Somebody may have heard of it in the meantime.
            let before = known.get(which).is_some_and(|answer| answer.revoked);
            let answer = Answer {
                revoked: before || all.iter().any(named),
                off: off(*state),
                at: Instant::now(),
            };
            known.insert(which.clone(), answer);
        }
    }
    let revoked = others
        .iter()
        .filter(|(w, _)| known.get(w).is_some_and(|k| k.revoked));
    said.revoked.extend(revoked.map(|((_, id, _), _)| *id));
    Ok(said)
}
/// Who got this key ready, for pages that only count what waits. Loading another certificate makes a new revision.
pub(crate) async fn prepared_by(
    state: &AppState,
    tenant: &Whole,
    org: Uuid,
    key: &KeyRecord,
) -> crate::web::Result<Option<String>> {
    let (known, which) = (&state.portal.known.prepared, (org, key.key.id));
    if let Some((revision, by)) = known.lock().await.get(&which) {
        if *revision == key.revision {
            return Ok(by.clone());
        }
    }
    let by = crate::second::prepared_by(tenant, key.key.id).await?;
    known.lock().await.insert(which, (key.revision, by.clone()));
    Ok(by)
}
fn names(event: &brigalow_store::keys::KeyEvent, certificate: &serde_json::Value) -> bool {
    event.action == REVOKED && event.details["certificate"]["sha256"] == certificate["sha256"]
}
/// What a key's page says about its certificate, if something's wrong. This never waits for another server.
pub(crate) async fn on_page(
    state: &AppState,
    tenant: &Whole,
    key: &KeyRecord,
) -> Result<Option<crate::manage::Revoked>, brigalow_store::Error> {
    let certificate = crate::manage::certificate_details(&key.chain);
    let events = tenant.key_events(key.key.id).await?;
    if !key.chain.is_empty() && events.iter().any(|e| names(e, &certificate)) {
        return Ok(crate::manage::Revoked::of(Some(Standing::Revoked), &[]));
    }
    let lists = state.portal.revocation.as_ref();
    let lists = lists.filter(|_| key.state == KeyState::Active);
    Ok(lists.and_then(|l| crate::manage::Revoked::of(l.last(key), &l.names())))
}
/// Why a key can't be activated, if its certificate was revoked or nobody can say.
pub(crate) async fn refusal(
    state: &AppState,
    tenant: &Whole,
    key: &KeyRecord,
) -> Option<&'static str> {
    match about(state, tenant, key).await? {
        Standing::Good => None,
        Standing::Revoked => Some("Nothing was activated, because the authority has revoked this certificate. Ask them why. Then make a new key and ask for a new certificate."),
        Standing::Unknown => Some("Nothing was activated, because Brigalow can\u{2019}t tell whether this certificate was revoked. It has no current list from the authority that issued it. Whoever runs Brigalow can see why in the server\u{2019}s log. Try again once that\u{2019}s fixed."),
    }
}
/// Asks about every active key each half hour, so that people hear even when nothing is being signed.
pub async fn watch(state: AppState, orgs: Vec<Uuid>) {
    let mut every = tokio::time::interval(Duration::from_secs(1_800));
    loop {
        every.tick().await;
        for org in &orgs {
            let tenant = state.store.whole(*org, brigalow_store::Why::Certificates);
            let Ok(keys) = tenant.active_keys().await else {
                continue;
            };
            for key in keys {
                about(&state, &tenant, &key).await;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_cert_04_not_revoked_counts_for_good_only_once_the_key_is_off() {
        let answer = |revoked, off| Answer {
            revoked,
            off,
            at: Instant::now(),
        };
        // Read while the key waited to be activated. It may have been used and revoked since.
        assert!(answer(false, false).holds(false) && !answer(false, false).holds(true));
        assert!(answer(false, true).holds(true) && answer(true, false).holds(true));
    }
    #[test]
    fn at_cert_04_only_addresses_and_files_can_be_lists() {
        let lists = |all: &[&str]| {
            let lists = all.iter().map(|l| l.to_string()).collect();
            Lists::new(&Config { lists })
        };
        assert!(matches!(lists(&[]), Ok(None)));
        let fine = ["http://pki.example/ca.crl", "/run/brigalow/ca.crl"];
        let both = lists(&fine).unwrap().unwrap();
        assert_eq!(
            both.names(),
            ["http://pki.example/ca.crl", "/run/brigalow/ca.crl"]
        );
        let secret = lists(&["https://pki.example/ca.crl?key=1"])
            .unwrap()
            .unwrap();
        assert_eq!(secret.names(), ["https://pki.example/ca.crl"]);
        for bad in [
            "ldap:///CN=CA",
            "ca.crl",
            "file:///etc/passwd",
            "http://a:b@pki.example/ca.crl",
            "https://pki.example/ca.crl#a",
            "",
        ] {
            assert!(lists(&[bad]).is_err(), "{bad}");
        }
        assert!(lists(&["/a"; 9]).is_err());
    }
}
