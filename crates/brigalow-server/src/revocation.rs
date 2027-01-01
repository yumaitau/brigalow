//! Asks the certificate authority's own lists whether a signing certificate was revoked. It's off unless an operator says
//! where the lists are. Then a revoked certificate isn't activated or used, and files wait if nobody can say.
use crate::AppState;
use brigalow_core::keys::KeyRecord;
use brigalow_crypto::revocation::{standing, List, Standing, LARGEST};
use futures_util::{future::join_all, StreamExt};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
use uuid::Uuid;

/// How old Brigalow's copy of a list can be. An authority usually publishes one each day or each week.
const FRESH: Duration = Duration::from_secs(3_600);
/// How long until it asks again when it couldn't say last time.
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
    /// For people, so without anything else that's in the address.
    fn name(&self) -> String {
        match self {
            Self::Web(url) => url.host_str().unwrap_or_default().into(),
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
}
/// Every list, and what it said about each key last time.
pub struct Lists {
    sources: Vec<Source>,
    http: reqwest::Client,
    held: tokio::sync::Mutex<Held>,
    said: std::sync::Mutex<HashMap<Uuid, Standing>>,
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
        let all = self.sources.iter().map(|s| s.fetch(&self.http));
        for (at, answer) in join_all(all).await.into_iter().enumerate() {
            match answer {
                Ok(list) => held.lists[at] = Some(Arc::new(list)),
                Err(why) => {
                    tracing::warn!(list = self.sources[at].name(), why, "couldn't get a list of revoked certificates; keeping the last one until it's too old");
                }
            }
        }
        held.asked = Some(Instant::now());
    }
    /// What the lists say about a key's certificate now. This can take ten seconds if a list has to be fetched.
    pub async fn about(&self, key: &KeyRecord, anchors: &[Vec<u8>]) -> Standing {
        let mut held = self.held.lock().await;
        if held.asked.is_none_or(|at| at.elapsed() >= FRESH) {
            self.refresh(&mut held).await;
        }
        let mut said = look(&held, key, anchors).await;
        if said == Standing::Unknown && held.asked.is_some_and(|at| at.elapsed() >= SOON) {
            self.refresh(&mut held).await;
            said = look(&held, key, anchors).await;
        }
        drop(held);
        let mut all = self.said.lock().unwrap_or_else(|e| e.into_inner());
        all.insert(key.key.id, said);
        said
    }
    /// What they said last time. Pages use this, so that opening one never waits for another server.
    pub fn last(&self, key: Uuid) -> Option<Standing> {
        let all = self.said.lock().unwrap_or_else(|e| e.into_inner());
        all.get(&key).copied()
    }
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
/// Microsoft looks after the ones from Artifact Signing, which change each day.
pub(crate) async fn about(state: &AppState, key: &KeyRecord) -> Option<Standing> {
    let lists = state.portal.revocation.as_ref()?;
    let service = state.keys.as_ref()?;
    if key.chain.is_empty() || service.backend.managed(&key.key) {
        return None;
    }
    let anchors: Vec<_> = service.anchors.iter().map(|a| a.der.clone()).collect();
    Some(lists.about(key, &anchors).await)
}
/// Why a key can't be activated, if its certificate was revoked or nobody can say.
pub(crate) async fn refusal(state: &AppState, key: &KeyRecord) -> Option<&'static str> {
    match about(state, key).await? {
        Standing::Good => None,
        Standing::Revoked => Some("Nothing was activated, because the authority has revoked this certificate. Ask them why. Then make a new key and ask for a new certificate."),
        Standing::Unknown => Some("Nothing was activated, because Brigalow can\u{2019}t tell whether this certificate was revoked. It has no current list from the authority that issued it. Whoever runs Brigalow can see why in the server\u{2019}s log. Try again once that\u{2019}s fixed."),
    }
}
/// Whether the lists said last time that this key's certificate was revoked.
pub(crate) fn was_revoked(state: &AppState, key: Uuid) -> bool {
    let lists = state.portal.revocation.as_ref();
    lists.is_some_and(|l| l.last(key) == Some(Standing::Revoked))
}
/// Asks about every active key each half hour, so that people hear even when nothing is being signed.
pub async fn watch(state: AppState, orgs: Vec<Uuid>) {
    let mut every = tokio::time::interval(Duration::from_secs(1_800));
    loop {
        every.tick().await;
        for org in &orgs {
            let Ok(keys) = state.store.tenant(*org).active_keys().await else {
                continue;
            };
            for key in keys {
                let before = was_revoked(&state, key.key.id);
                let said = about(&state, &key).await;
                if said == Some(Standing::Revoked) && !before {
                    tracing::error!(%org, key = %key.key.id, "the authority has revoked this key's certificate, so nothing is signed with it");
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_cert_04_only_addresses_and_files_can_be_lists() {
        let lists = |all: &[&str]| {
            let lists = all.iter().map(|l| l.to_string()).collect();
            Lists::new(&Config { lists })
        };
        assert!(matches!(lists(&[]), Ok(None)));
        let fine = ["http://pki.example/ca.crl", "/run/brigalow/ca.crl"];
        let both = lists(&fine).unwrap().unwrap();
        assert_eq!(both.names(), ["pki.example", "/run/brigalow/ca.crl"]);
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
