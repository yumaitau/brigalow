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
        atomic::{AtomicBool, Ordering},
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
    public: Vec<u8>,
}
pub struct KeyVault {
    origin: String,
    identity: ManagedIdentity,
    client: reqwest::blocking::Client,
    records: BTreeMap<Uuid, Record>,
    disabled: Mutex<BTreeSet<Uuid>>,
    health: Mutex<Option<(Instant, bool)>>,
    probing: AtomicBool,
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
        };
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
                || vault.records.contains_key(&binding.id)
            {
                return Err(Error::Backend);
            }
            let public = hsm_public_key(&vault.describe(&binding)?)?;
            vault.records.insert(binding.id, Record { binding, public });
        }
        Ok(vault)
    }
    pub(crate) fn contains(&self, id: &Uuid) -> bool {
        self.records.contains_key(id)
    }
    fn describe(&self, b: &Binding) -> Result<Value> {
        json_body(
            self.client
                .get(format!(
                    "{}/keys/{}/{}?{API}",
                    self.origin, b.key_name, b.key_version
                ))
                .bearer_auth(self.identity.token()?.as_str())
                .send()
                .map_err(|_| Error::Backend)?,
        )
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
        let healthy = self.records.values().next().is_some_and(|r| {
            self.describe(&r.binding)
                .and_then(|v| hsm_public_key(&v))
                .is_ok_and(|p| p == r.public)
        });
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
        Ok(self.record(key)?.public.clone())
    }
    fn sign_digest(&self, key: &Key, hash: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        crate::check_digest(hash, digest)?;
        let algorithm = match hash {
            DigestAlgorithm::Sha256 => "RS256",
            DigestAlgorithm::Sha384 => "RS384",
            DigestAlgorithm::Sha512 => "RS512",
        };
        let record = self.record(key)?;
        let body = json_body(
            self.client
                .post(format!(
                    "{}/keys/{}/{}/sign?{API}",
                    self.origin, record.binding.key_name, record.binding.key_version
                ))
                .bearer_auth(self.identity.token()?.as_str())
                .json(&json!({"alg":algorithm,"value":URL_SAFE_NO_PAD.encode(digest)}))
                .send()
                .map_err(|_| Error::Backend)?,
        )?;
        let signature = URL_SAFE_NO_PAD
            .decode(body["value"].as_str().ok_or(Error::Backend)?)
            .map_err(|_| Error::Backend)?;
        let public = PublicKey::from_public_key_der(&record.public).map_err(|_| Error::Backend)?;
        match crate::audit::rsa_matches(&public, hash, digest, &signature) {
            true => Ok(signature),
            false => Err(Error::Backend),
        }
    }
    /// `new` refuses a key that's turned off, so Brigalow has to be disconnected from it first.
    fn stays_on(&self, key: &Key) -> Option<String> {
        let b = &self.records.get(&key.id)?.binding;
        Some(format!(
            "Brigalow stopped using this key, but isn\u{2019}t allowed to turn it off in Azure Key Vault. It\u{2019}s still on there, as {}, version {}. Don\u{2019}t turn that off yet: Brigalow can\u{2019}t start while it\u{2019}s connected to a key that\u{2019}s off. First switch to a new key and disconnect this one. SOP 9 in the Standard Operating Procedures has the steps.",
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
            public: vec![],
        };
        let vault = KeyVault {
            origin: "https://example.vault.azure.net".into(),
            identity: identity.unwrap(),
            client: reqwest::blocking::Client::new(),
            records: BTreeMap::from([(Uuid::from_u128(7), record)]),
            disabled: Mutex::new(BTreeSet::new()),
            health: Mutex::new(None),
            probing: AtomicBool::new(false),
        };
        let key = |id| Key {
            id: Uuid::from_u128(id),
            algorithm: Algorithm::Rsa3072,
            purpose: Purpose::Intake,
        };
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
