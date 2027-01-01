//! Managed-identity tokens and an Azure Key Vault HSM backend. No client secrets, no key import
//! or export, no software-key fallback. Every returned signature is verified before use.
use crate::{Algorithm, DigestAlgorithm, Error, Key, KeyBackend, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use brigalow_core::Purpose;
use rsa::{
    pkcs8::{DecodePublicKey, EncodePublicKey},
    traits::PublicKeyParts,
    BoxedUint, PublicKey,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const API: &str = "api-version=7.4";

/// Bounded JSON response. Never surfaces provider bodies, which can carry identifiers.
pub fn json_body(response: reqwest::blocking::Response) -> Result<Value> {
    if !response.status().is_success() {
        return Err(Error::Backend);
    }
    let mut bytes = Vec::new();
    response
        .take(4_194_305)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Backend)?;
    if bytes.len() > 4_194_304 {
        return Err(Error::Backend);
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::Backend)
}
struct Cached {
    token: Zeroizing<String>,
    refresh_at: u64,
}
/// Container Apps / App Service identity endpoint, reached only over loopback or link-local.
pub struct ManagedIdentity {
    endpoint: reqwest::Url,
    header: Zeroizing<String>,
    client_id: Uuid,
    resource: String,
    client: reqwest::blocking::Client,
    cached: Mutex<Option<Cached>>,
}
impl ManagedIdentity {
    pub fn new(endpoint: &str, header: String, client_id: Uuid, resource: &str) -> Result<Self> {
        let endpoint = reqwest::Url::parse(endpoint).map_err(|_| Error::Backend)?;
        let local = endpoint.host_str().is_some_and(|h| {
            let raw = h
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h);
            h == "localhost"
                || raw
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok_and(|a| a.is_loopback() || a.is_link_local())
                || raw
                    .parse::<std::net::Ipv6Addr>()
                    .is_ok_and(|a| a.is_loopback())
        });
        if endpoint.scheme() != "http"
            || !local
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || client_id.is_nil()
            || resource.is_empty()
            || header.is_empty()
            || header.chars().any(char::is_control)
        {
            return Err(Error::Backend);
        }
        Ok(Self {
            endpoint,
            header: Zeroizing::new(header),
            client_id,
            resource: resource.into(),
            client: reqwest::blocking::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|_| Error::Backend)?,
            cached: Mutex::new(None),
        })
    }
    pub fn token(&self) -> Result<Zeroizing<String>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Backend)?
            .as_secs();
        let mut cached = self.cached.lock().map_err(|_| Error::Backend)?;
        if let Some(c) = cached.as_ref().filter(|c| c.refresh_at > now) {
            return Ok(c.token.clone());
        }
        let mut url = self.endpoint.clone();
        url.query_pairs_mut()
            .append_pair("resource", &self.resource)
            .append_pair("api-version", "2019-08-01")
            .append_pair("client_id", &self.client_id.to_string());
        let mut body = json_body(
            self.client
                .get(url)
                .header("x-identity-header", self.header.as_str())
                .send()
                .map_err(|_| Error::Backend)?,
        )?;
        let token = match body["access_token"].take() {
            Value::String(s) if !s.is_empty() && !s.chars().any(char::is_control) => {
                Zeroizing::new(s)
            }
            _ => return Err(Error::Backend),
        };
        let expires: u64 = match &body["expires_on"] {
            Value::String(s) => s.parse().map_err(|_| Error::Backend)?,
            Value::Number(n) => n.as_u64().ok_or(Error::Backend)?,
            _ => return Err(Error::Backend),
        };
        if expires <= now {
            return Err(Error::Backend);
        }
        *cached = Some(Cached {
            token: token.clone(),
            refresh_at: expires.saturating_sub(300),
        });
        Ok(token)
    }
}
pub struct Binding {
    pub id: Uuid,
    pub org: Uuid,
    pub project: Uuid,
    pub purpose: Purpose,
    pub key_name: String,
    pub key_version: String,
}
struct Record {
    binding: Binding,
    kept: Mutex<Kept>,
}
/// How the vault has one key.
#[derive(Clone)]
enum Kept {
    /// On, with every check passed. This is its public key.
    On(Vec<u8>),
    /// Somebody turned it off there, or deleted it. Nothing is signed with it until the vault says that it's on and every check
    /// passes. This is when we last asked.
    Off(Instant),
}
/// What the vault says about a key, before anything is done about it.
enum Seen {
    On(Vec<u8>),
    Off,
}
/// How long to go by what the vault said about a key that's off. A team can have hundreds of files waiting for it.
const ASK_AGAIN: Duration = Duration::from_secs(60);
/// How many keys one health check asks about, if the first ones are off. It has two seconds for everything.
const LOOKS: usize = 4;
pub struct KeyVault {
    origin: String,
    identity: ManagedIdentity,
    client: reqwest::blocking::Client,
    records: BTreeMap<Uuid, Record>,
    disabled: Mutex<BTreeSet<Uuid>>,
    health: Mutex<Option<(Instant, bool)>>,
    probing: AtomicBool,
    /// Which key the next health check asks about first, so that each gets its turn.
    turn: AtomicUsize,
}
/// The same checks as for any key, when it's off. Only a key that would be fine if somebody turned it on counts as off. Anything else
/// that's wrong with it is a mistake in the settings, and that stops the server from starting.
fn only_off(value: &Value) -> bool {
    if value["attributes"]["enabled"] != false {
        return false;
    }
    let mut on = value.clone();
    on["attributes"]["enabled"] = true.into();
    hsm_public_key(&on).is_ok()
}
/// Accepts only an enabled, non-exportable, HSM-protected RSA-3072 signing key.
fn hsm_public_key(value: &Value) -> Result<Vec<u8>> {
    let key = &value["key"];
    if key["kty"] != "RSA-HSM"
        || value["attributes"]["enabled"] != true
        || value["attributes"]["exportable"] == true
        || !key["key_ops"]
            .as_array()
            .is_some_and(|ops| ops.iter().any(|o| o == "sign"))
    {
        return Err(Error::Unavailable);
    }
    let number = |name: &str| -> Result<BoxedUint> {
        let bytes = URL_SAFE_NO_PAD
            .decode(key[name].as_str().ok_or(Error::Backend)?)
            .map_err(|_| Error::Backend)?;
        if bytes.is_empty() || bytes.len() > 512 {
            return Err(Error::Backend);
        }
        BoxedUint::from_be_slice(&bytes, bytes.len() as u32 * 8).map_err(|_| Error::Backend)
    };
    let public = PublicKey::new(number("n")?, number("e")?).map_err(|_| Error::Backend)?;
    if public.n().bit_width() != 3072 {
        return Err(Error::Algorithm);
    }
    public
        .to_public_key_der()
        .map(|d| d.as_bytes().to_vec())
        .map_err(|_| Error::Backend)
}
fn told_off(b: &Binding) {
    tracing::error!(key = %b.key_name, version = %b.key_version, project = %b.project, "this key is off in the vault, or gone; nothing can be signed for its project until somebody turns it on there");
}
/// Whether this answer can mean that the key is off or gone. Its body says which.
fn says_off(status: &reqwest::StatusCode) -> bool {
    matches!(
        *status,
        reqwest::StatusCode::FORBIDDEN | reqwest::StatusCode::NOT_FOUND
    )
}
/// The vault refuses for other reasons too, such as a role that Brigalow doesn't have. That's about the whole vault, and never counts
/// as one key being off. Only the code is read, and it goes nowhere else.
fn is_off(response: reqwest::blocking::Response) -> bool {
    let mut bytes = Vec::new();
    if response.take(65_536).read_to_end(&mut bytes).is_err() {
        return false;
    }
    let value: Value = serde_json::from_slice(&bytes).unwrap_or_default();
    let error = &value["error"];
    [&error["code"], &error["innererror"]["code"]]
        .iter()
        .any(|code| *code == "KeyDisabled" || *code == "KeyNotFound")
}
fn segment(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 127
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
impl KeyVault {
    pub fn new(origin: &str, identity: ManagedIdentity, bindings: Vec<Binding>) -> Result<Self> {
        let url = reqwest::Url::parse(origin).map_err(|_| Error::Backend)?;
        if url.scheme() != "https"
            || !url
                .host_str()
                .and_then(|h| h.strip_suffix(".vault.azure.net"))
                .is_some_and(segment)
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || bindings.is_empty()
            || bindings.len() > 100
        {
            return Err(Error::Backend);
        }
        let mut vault = Self {
            origin: origin.trim_end_matches('/').into(),
            identity,
            client: reqwest::blocking::Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(20))
                .build()
                .map_err(|_| Error::Backend)?,
            records: BTreeMap::new(),
            disabled: Mutex::new(BTreeSet::new()),
            health: Mutex::new(None),
            probing: AtomicBool::new(false),
            turn: AtomicUsize::new(0),
        };
        vault.connect(bindings)?;
        Ok(vault)
    }
    /// Asks the vault about each key. One that's off there, or gone, only stops its own project, as long as another project has one that
    /// works. Otherwise there's nothing to open for, and the server doesn't start. It never starts with a key that fails any other check,
    /// or when the vault doesn't answer.
    fn connect(&mut self, bindings: Vec<Binding>) -> Result<()> {
        let mut names = BTreeSet::new();
        for binding in bindings {
            // Exact versions only: a rotated key must be a deliberate new registration.
            if binding.id.is_nil()
                || binding.org.is_nil()
                || binding.project.is_nil()
                || !segment(&binding.key_name)
                || !segment(&binding.key_version)
                || !names.insert((
                    binding.key_name.to_ascii_lowercase(),
                    binding.key_version.to_ascii_lowercase(),
                ))
                || self.records.contains_key(&binding.id)
            {
                return Err(Error::Backend);
            }
            let kept = Mutex::new(match self.ask(&binding)? {
                Seen::On(public) => Kept::On(public),
                Seen::Off => Kept::Off(Instant::now()),
            });
            self.records.insert(binding.id, Record { binding, kept });
        }
        let off = self.off_where_kept();
        let works = |r: &&Record| !off.contains(&r.binding.id);
        let works: BTreeSet<Uuid> = self
            .records
            .values()
            .filter(works)
            .map(|r| r.binding.project)
            .collect();
        for id in &off {
            let b = &self.records[id].binding;
            if !works.iter().any(|project| *project != b.project) {
                tracing::error!(key = %b.key_name, version = %b.key_version, "this key is off in the vault, or gone, and no other project has one that works; turn it on there, or take it out of the settings");
                return Err(Error::Unavailable);
            }
            told_off(b);
        }
        Ok(())
    }
    /// Whether more than one project has keys here. With only one, every key has to work, as it always did.
    fn several_projects(&self) -> bool {
        let projects: BTreeSet<Uuid> = self.records.values().map(|r| r.binding.project).collect();
        projects.len() > 1
    }
    fn kept(&self, r: &Record) -> Result<Kept> {
        Ok(r.kept.lock().map_err(|_| Error::Backend)?.clone())
    }
    /// Writes down how the vault has a key now, and says so in the log if that's news.
    fn note(&self, r: &Record, now: Kept) -> Result<()> {
        let mut kept = r.kept.lock().map_err(|_| Error::Backend)?;
        let b = &r.binding;
        match (&*kept, &now) {
            (Kept::On(_), Kept::Off(_)) => told_off(b),
            (Kept::Off(_), Kept::On(_)) => {
                tracing::info!(key = %b.key_name, version = %b.key_version, project = %b.project, "this key is on again in the vault");
            }
            _ => {}
        }
        *kept = now;
        Ok(())
    }
    /// The public key, if the vault has the key on. One that was off is asked about again, and only counts after every check.
    fn works(&self, r: &Record) -> Result<Vec<u8>> {
        match self.kept(r)? {
            Kept::On(public) => return Ok(public),
            Kept::Off(at) if at.elapsed() < ASK_AGAIN => return Err(Error::Backend),
            Kept::Off(_) => {}
        }
        match self.ask(&r.binding)? {
            Seen::On(public) => {
                self.note(r, Kept::On(public.clone()))?;
                Ok(public)
            }
            Seen::Off => {
                self.note(r, Kept::Off(Instant::now()))?;
                Err(Error::Backend)
            }
        }
    }
    pub(crate) fn contains(&self, id: &Uuid) -> bool {
        self.records.contains_key(id)
    }
    /// What the vault says about one key now. An error means that it didn't answer, or that the key fails a check.
    fn ask(&self, b: &Binding) -> Result<Seen> {
        let response = self
            .client
            .get(format!(
                "{}/keys/{}/{}?{API}",
                self.origin, b.key_name, b.key_version
            ))
            .bearer_auth(self.identity.token()?.as_str())
            .send()
            .map_err(|_| Error::Backend)?;
        if says_off(&response.status()) {
            return match is_off(response) {
                true => Ok(Seen::Off),
                false => Err(Error::Backend),
            };
        }
        let value = json_body(response)?;
        match only_off(&value) {
            true => Ok(Seen::Off),
            false => hsm_public_key(&value).map(Seen::On),
        }
    }
    fn record(&self, key: &Key) -> Result<&Record> {
        if self
            .disabled
            .lock()
            .map_err(|_| Error::Backend)?
            .contains(&key.id)
        {
            return Err(Error::Unavailable);
        }
        self.records
            .get(&key.id)
            .filter(|r| r.binding.purpose == key.purpose && key.algorithm == Algorithm::Rsa3072)
            .ok_or(Error::Unavailable)
    }
}
impl KeyVault {
    /// Asks the vault about the next key. If that one is off, it's written down, and another one shows whether the vault itself works.
    /// With one project, a key that's off means that nothing works, as always.
    fn look(&self) -> bool {
        let all: Vec<&Record> = self.records.values().collect();
        let start = self.turn.fetch_add(1, Ordering::Relaxed);
        for n in 0..all.len().min(LOOKS) {
            let r = all[(start + n) % all.len()];
            let Ok(seen) = self.ask(&r.binding) else {
                return false;
            };
            let public = match seen {
                Seen::Off => {
                    let _ = self.note(r, Kept::Off(Instant::now()));
                    continue;
                }
                Seen::On(public) => public,
            };
            // An exact version never changes, so another public key is never the same key.
            if matches!(self.kept(r), Ok(Kept::On(before)) if before != public) {
                return false;
            }
            return self.note(r, Kept::On(public)).is_ok()
                && (self.several_projects() || self.off_where_kept().is_empty());
        }
        false
    }
}
impl KeyBackend for KeyVault {
    fn makes(&self) -> &'static [Algorithm] {
        &[]
    }
    fn healthy(&self) -> bool {
        // Probes are frequent; cache healthy results for 60s, retry unhealthy results after 5s,
        // and never block or flap concurrent probes while one refresh is in flight.
        let cached = self.health.lock().ok().and_then(|g| *g);
        if let Some((at, healthy)) = cached {
            let ttl = if healthy {
                Duration::from_secs(60)
            } else {
                Duration::from_secs(5)
            };
            if at.elapsed() < ttl {
                return healthy;
            }
        }
        if self
            .probing
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return cached.is_some_and(|(at, ok)| ok && at.elapsed() < Duration::from_secs(90));
        }
        struct Reset<'a>(&'a AtomicBool);
        impl Drop for Reset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let _reset = Reset(&self.probing);
        let healthy = self.look();
        if let Ok(mut guard) = self.health.lock() {
            *guard = Some((Instant::now(), healthy));
        }
        healthy
    }
    fn generate(&self, _: Algorithm, _: Purpose) -> Result<Key> {
        Err(Error::Unavailable)
    }
    fn remote_key(&self, id: Uuid, org: Uuid, project: Uuid) -> Result<Key> {
        let b = &self.records.get(&id).ok_or(Error::Unavailable)?.binding;
        if b.org != org || b.project != project {
            return Err(Error::Unavailable);
        }
        Ok(Key {
            id,
            algorithm: Algorithm::Rsa3072,
            purpose: b.purpose,
        })
    }
    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        self.works(self.record(key)?)
    }
    fn off_where_kept(&self) -> BTreeSet<Uuid> {
        let off = self.records.values().filter(|r| {
            // If nobody can tell, it doesn't count as working.
            self.kept(r).map_or(true, |k| matches!(k, Kept::Off(_)))
        });
        off.map(|r| r.binding.id).collect()
    }
    fn sign_digest(&self, key: &Key, hash: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        crate::check_digest(hash, digest)?;
        let algorithm = match hash {
            DigestAlgorithm::Sha256 => "RS256",
            DigestAlgorithm::Sha384 => "RS384",
            DigestAlgorithm::Sha512 => "RS512",
        };
        let record = self.record(key)?;
        let public = self.works(record)?;
        let response = self
            .client
            .post(format!(
                "{}/keys/{}/{}/sign?{API}",
                self.origin, record.binding.key_name, record.binding.key_version
            ))
            .bearer_auth(self.identity.token()?.as_str())
            .json(&json!({"alg":algorithm,"value":URL_SAFE_NO_PAD.encode(digest)}))
            .send()
            .map_err(|_| Error::Backend)?;
        if says_off(&response.status()) {
            if is_off(response) {
                self.note(record, Kept::Off(Instant::now()))?;
            }
            return Err(Error::Backend);
        }
        let body = json_body(response)?;
        let signature = URL_SAFE_NO_PAD
            .decode(body["value"].as_str().ok_or(Error::Backend)?)
            .map_err(|_| Error::Backend)?;
        let public = PublicKey::from_public_key_der(&public).map_err(|_| Error::Backend)?;
        match crate::audit::rsa_matches(&public, hash, digest, &signature) {
            true => Ok(signature),
            false => Err(Error::Backend),
        }
    }
    /// With one project, `connect` refuses a key that's turned off, so Brigalow has to be disconnected from it first. With several, its
    /// project would only look broken until then.
    fn stays_on(&self, key: &Key) -> Option<String> {
        let b = &self.records.get(&key.id)?.binding;
        let why = match self.several_projects() {
            true => "Brigalow would go on asking for it, and say that it\u{2019}s off",
            false => {
                "Brigalow can\u{2019}t start while it\u{2019}s connected to a key that\u{2019}s off"
            }
        };
        Some(format!(
            "Brigalow stopped using this key, but isn\u{2019}t allowed to turn it off in Azure Key Vault. It\u{2019}s still on there, as {}, version {}. Don\u{2019}t turn that off yet: {why}. First switch to a new key and disconnect this one. SOP 9 in the Standard Operating Procedures has the steps.",
            b.key_name, b.key_version
        ))
    }
    fn disable(&self, key: &Key) -> Result<()> {
        // Database authority is revoked first. The vault key itself stays under operator control.
        self.records
            .get(&key.id)
            .filter(|r| r.binding.purpose == key.purpose && key.algorithm == Algorithm::Rsa3072)
            .ok_or(Error::Unavailable)?;
        self.disabled
            .lock()
            .map_err(|_| Error::Backend)?
            .insert(key.id);
        Ok(())
    }
    fn is_lab(&self) -> bool {
        false
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::HashMap,
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        sync::Arc,
    };

    fn empty(origin: &str, identity: ManagedIdentity) -> KeyVault {
        KeyVault {
            origin: origin.into(),
            identity,
            client: reqwest::blocking::Client::new(),
            records: BTreeMap::new(),
            disabled: Mutex::new(BTreeSet::new()),
            health: Mutex::new(None),
            probing: AtomicBool::new(false),
            turn: AtomicUsize::new(0),
        }
    }
    /// How the stand-in has a key.
    #[derive(Clone, Copy, PartialEq)]
    enum In {
        On,
        /// The key comes back, and says that it's off.
        Off,
        /// The vault refuses, and says why. Its documents don't say which of these two it does.
        Refused(&'static str),
        Gone,
        Software,
        OffAndSoftware,
        Away,
    }
    type Keys = Arc<Mutex<HashMap<String, In>>>;
    /// A vault and the identity service on this computer. It signs nothing: an answer to `sign` only shows that somebody asked.
    fn stand_in(keys: &Keys) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        let (keys, asked) = (keys.clone(), Arc::new(Mutex::new(vec![])));
        let heard = asked.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap());
                let (mut first, mut length) = (String::new(), 0);
                lines.read_line(&mut first).unwrap();
                loop {
                    let mut line = String::new();
                    lines.read_line(&mut line).unwrap();
                    if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                        length = n.trim().parse().unwrap();
                    }
                    if line.trim().is_empty() {
                        break;
                    }
                }
                lines.read_exact(&mut vec![0; length]).unwrap();
                let path = first.split_whitespace().nth(1).unwrap();
                let (status, body) = answer(path, &keys.lock().unwrap());
                if path.starts_with("/keys/") {
                    heard.lock().unwrap().push(path.to_string());
                }
                let body = body.to_string();
                let head = format!(
                    "HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all((head + &body).as_bytes()).unwrap();
            }
        });
        (at, asked)
    }
    fn answer(path: &str, keys: &HashMap<String, In>) -> (u16, Value) {
        if path.starts_with("/token") {
            let end = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600;
            return (
                200,
                json!({"access_token":"t","expires_on":end.to_string(),"token_type":"Bearer","resource":"r"}),
            );
        }
        let name = path.split('/').nth(2).unwrap();
        let n = URL_SAFE_NO_PAD.encode([0xffu8; 384]);
        let key = |kty: &str, enabled: bool| {
            (
                200,
                json!({"key":{"kty":kty,"key_ops":["sign"],"n":n,"e":"AQAB"},"attributes":{"enabled":enabled}}),
            )
        };
        let refused = |code: &str| {
            (
                403,
                json!({"error":{"code":"Forbidden","innererror":{"code":code}}}),
            )
        };
        match keys[name] {
            In::On => key("RSA-HSM", true),
            In::Off if path.contains("/sign?") => refused("KeyDisabled"),
            In::Off => key("RSA-HSM", false),
            In::Refused(code) => refused(code),
            In::Gone => (404, json!({"error":{"code":"KeyNotFound"}})),
            In::Software => key("RSA", true),
            In::OffAndSoftware => key("RSA", false),
            In::Away => (503, json!({})),
        }
    }
    /// A key of each project, by its name and the project's number.
    fn connect(at: &str, all: &[(&str, u128)]) -> Result<KeyVault> {
        let id = Uuid::from_u128(1);
        let identity = ManagedIdentity::new(&format!("{at}/token"), "h".into(), id, "r")?;
        let mut vault = empty(at, identity);
        let bindings = (1..).zip(all).map(|(n, (name, project))| Binding {
            id: Uuid::from_u128(n),
            org: id,
            project: Uuid::from_u128(*project),
            purpose: Purpose::Intake,
            key_name: (*name).into(),
            key_version: "1".into(),
        });
        vault.connect(bindings.collect())?;
        Ok(vault)
    }
    fn key(id: u128) -> Key {
        Key {
            id: Uuid::from_u128(id),
            algorithm: Algorithm::Rsa3072,
            purpose: Purpose::Intake,
        }
    }
    fn sign(vault: &KeyVault, id: u128) -> Result<Vec<u8>> {
        vault.sign_digest(&key(id), DigestAlgorithm::Sha256, &[1; 32])
    }
    /// AT-KEY-13: one team's key can't keep everybody else from signing in, and nothing is signed with another key instead.
    #[test]
    fn a_key_that_is_off_in_the_vault_only_stops_its_own_project() {
        const PROJECTS: [(&str, u128); 3] = [("first", 1), ("payroll", 2), ("finance", 3)];
        let keys: Keys = Keys::default();
        let (at, asked) = stand_in(&keys);
        let set = |all: [In; 3]| {
            let mut keys = keys.lock().unwrap();
            for ((name, _), how) in PROJECTS.iter().zip(all) {
                keys.insert((*name).into(), how);
            }
        };
        let start = || connect(&at, &PROJECTS);
        for off in [In::Off, In::Refused("KeyDisabled"), In::Gone] {
            set([In::On, off, In::On]);
            let vault = start().unwrap();
            assert_eq!(vault.off_where_kept(), [Uuid::from_u128(2)].into());
            // Files wait for that answer. With "unavailable" they'd fail for good.
            assert!(matches!(vault.public_key(&key(2)), Err(Error::Backend)));
            asked.lock().unwrap().clear();
            assert!(matches!(sign(&vault, 2), Err(Error::Backend)));
            assert!(
                asked.lock().unwrap().is_empty(),
                "nobody asks any key to sign"
            );
            // The others work, and only they are asked.
            assert!(vault.public_key(&key(1)).is_ok() && vault.public_key(&key(3)).is_ok());
            let _ = sign(&vault, 3);
            assert!(asked
                .lock()
                .unwrap()
                .iter()
                .all(|p| p.starts_with("/keys/finance/")));
            // Every check says the same, whichever key's turn it is.
            for _ in 0..4 {
                assert!(vault.look());
            }
            assert_eq!(vault.off_where_kept().len(), 1);
            // Somebody turns it on. It counts once it has passed every check, without a restart.
            set([In::On, In::On, In::On]);
            let past = Instant::now().checked_sub(ASK_AGAIN * 2).unwrap();
            *vault.records[&Uuid::from_u128(2)].kept.lock().unwrap() = Kept::Off(past);
            assert!(vault.public_key(&key(2)).is_ok() && vault.off_where_kept().is_empty());
        }
        // Turned off while the server runs: the first file that needs it finds out, and so does a health check.
        set([In::On, In::On, In::On]);
        let vault = start().unwrap();
        set([In::On, In::On, In::Off]);
        assert!(matches!(sign(&vault, 3), Err(Error::Backend)));
        assert_eq!(vault.off_where_kept(), [Uuid::from_u128(3)].into());
        set([In::Off, In::On, In::On]);
        for _ in 0..3 {
            vault.look();
        }
        assert_eq!(vault.off_where_kept(), [Uuid::from_u128(1)].into());
        // Turned on again as something else. It stays off, and nothing signs with it.
        set([In::Software, In::On, In::On]);
        let past = Instant::now().checked_sub(ASK_AGAIN * 2).unwrap();
        *vault.records[&Uuid::from_u128(1)].kept.lock().unwrap() = Kept::Off(past);
        assert!(sign(&vault, 1).is_err() && vault.off_where_kept().len() == 1);

        // What still stops the server: a wrong kind of key, also one that's off, a vault that refuses for another reason or doesn't
        // answer, and nobody with a key that works.
        for wrong in [
            In::Software,
            In::OffAndSoftware,
            In::Refused("ForbiddenByRbac"),
            In::Refused(""),
            In::Away,
        ] {
            set([In::On, wrong, In::On]);
            assert!(start().is_err());
        }
        set([In::Off, In::Off, In::Gone]);
        assert!(start().is_err());
    }
    #[test]
    fn a_site_with_one_project_is_as_strict_as_it_was() {
        let keys: Keys = Keys::default();
        let (at, _) = stand_in(&keys);
        let set = |name: &str, how: In| keys.lock().unwrap().insert(name.into(), how);
        set("scripts", In::On);
        set("files", In::On);
        let one = [("scripts", 1), ("files", 1)];
        let vault = connect(&at, &one).unwrap();
        assert!(vault.look() && vault.look());
        // Running, it isn't healthy with either key off, whichever one is asked about.
        set("files", In::Off);
        vault.look();
        assert!(!vault.look() && !vault.look());
        assert!(connect(&at, &one).is_err());
        set("files", In::On);
        set("scripts", In::Gone);
        assert!(connect(&at, &one).is_err());
        // Two keys of one project don't make up for each other when another project has none that works.
        set("other", In::Off);
        set("scripts", In::On);
        assert!(connect(&at, &[("scripts", 1), ("other", 2)]).is_ok());
        set("scripts", In::Off);
        set("other", In::On);
        assert!(connect(&at, &[("scripts", 1), ("files", 1), ("other", 2)]).is_ok());
        set("other", In::Off);
        assert!(connect(&at, &[("scripts", 1), ("files", 1), ("other", 2)]).is_err());
    }
    #[test]
    fn identity_header_only_leaves_for_a_local_endpoint() {
        let make = |url| ManagedIdentity::new(url, "h".into(), Uuid::from_u128(1), "r").is_ok();
        assert!(make("http://localhost:42356/msi/token"));
        assert!(make("http://169.254.169.254/token"));
        assert!(make("http://[::1]:42356/msi/token"));
        assert!(!make("http://example.com/token"));
        assert!(!make("https://localhost.example.com/token"));
        assert!(!make("http://user:pass@127.0.0.1/token"));
        assert!(!make("http://127.0.0.1/token?resource=evil"));
        assert!(ManagedIdentity::new(
            "http://127.0.0.1/token",
            "h\r\n".into(),
            Uuid::from_u128(1),
            "r"
        )
        .is_err());
        assert!(
            ManagedIdentity::new("http://127.0.0.1/token", "h".into(), Uuid::nil(), "r").is_err()
        );
    }
    #[test]
    fn a_key_that_is_off_here_says_which_one_is_still_on_in_the_vault() {
        let binding = Binding {
            id: Uuid::from_u128(7),
            org: Uuid::from_u128(1),
            project: Uuid::from_u128(2),
            purpose: Purpose::Intake,
            key_name: "script-signing".into(),
            key_version: "4f1c8a7e".into(),
        };
        let identity = ManagedIdentity::new(
            "http://127.0.0.1/token",
            "h".into(),
            Uuid::from_u128(1),
            "r",
        );
        let record = Record {
            binding,
            kept: Mutex::new(Kept::On(vec![])),
        };
        let mut vault = empty("https://example.vault.azure.net", identity.unwrap());
        vault.records.insert(Uuid::from_u128(7), record);
        let said = vault.stays_on(&key(7)).unwrap();
        assert!(said.contains("script-signing, version 4f1c8a7e") && said.contains("SOP 9"));
        // One that Brigalow isn't connected to can be turned off, and it doesn't know what that's called.
        assert!(vault.stays_on(&key(8)).is_none());
    }
    #[test]
    fn software_exportable_disabled_or_small_keys_are_refused() {
        let n = URL_SAFE_NO_PAD.encode([0xffu8; 384]);
        let good = json!({"key":{"kty":"RSA-HSM","key_ops":["sign"],"n":n,"e":"AQAB"},"attributes":{"enabled":true}});
        assert!(hsm_public_key(&good).is_ok());
        for (path, value) in [
            ("/key/kty", json!("RSA")),
            ("/key/key_ops/0", json!("verify")),
            ("/attributes/enabled", json!(false)),
            ("/key/n", json!(URL_SAFE_NO_PAD.encode([0xffu8; 256]))),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(path).unwrap() = value;
            assert!(hsm_public_key(&bad).is_err(), "{path}");
        }
        let mut exportable = good;
        exportable["attributes"]["exportable"] = json!(true);
        assert!(hsm_public_key(&exportable).is_err());
    }
}
