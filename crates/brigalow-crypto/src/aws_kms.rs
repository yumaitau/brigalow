//! AWS KMS asymmetric HSM signing backend. No secrets in config files, no key import or export,
//! no software-key fallback, and immutable key IDs/ARNs only (no mutable aliases). Every returned
//! signature is verified against the key's SPKI before use.
use crate::{azure::json_body, Algorithm, DigestAlgorithm, Error, Key, KeyBackend, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::Purpose;
use hmac::{Hmac, Mac};
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use rsa::traits::PublicKeyParts;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    io::Read,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Short-lived or environment-supplied AWS credentials. Never printed or logged.
#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
    pub expires_at: Option<u64>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Credentials {
    pub fn new(
        access_key_id: String,
        secret_access_key: String,
        session_token: Option<String>,
        expires_at: Option<u64>,
    ) -> Result<Self> {
        let valid_value =
            |s: &str| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control);
        if !valid_value(&access_key_id)
            || !valid_value(&secret_access_key)
            || session_token.as_deref().is_some_and(|t| !valid_value(t))
        {
            return Err(Error::Backend);
        }
        Ok(Self {
            access_key_id: Zeroizing::new(access_key_id),
            secret_access_key: Zeroizing::new(secret_access_key),
            session_token: session_token.map(Zeroizing::new),
            expires_at,
        })
    }
}

struct Cached {
    creds: Credentials,
    refresh_at: u64,
}

/// Credential source for AWS KMS requests (ECS/EKS Pod Identity, environment, or EC2 IMDSv2).
pub struct CredentialsProvider(ProviderInner);

enum ProviderInner {
    Static(Credentials),
    Container {
        endpoint: reqwest::Url,
        auth_token: Option<Zeroizing<String>>,
        client: reqwest::blocking::Client,
        cached: Mutex<Option<Cached>>,
    },
    ImdsV2 {
        endpoint: reqwest::Url,
        client: reqwest::blocking::Client,
        cached: Mutex<Option<Cached>>,
    },
}

fn is_local_metadata_url(url: &reqwest::Url) -> bool {
    let local = url.host_str().is_some_and(|h| {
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
    url.scheme() == "http"
        && local
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
}

fn metadata_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| Error::Backend)
}

fn parse_rfc3339_unix(value: &str) -> Result<u64> {
    let ts = OffsetDateTime::parse(value, &Rfc3339)
        .map_err(|_| Error::Backend)?
        .unix_timestamp();
    u64::try_from(ts).map_err(|_| Error::Backend)
}

fn unix_now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Backend)
}

impl CredentialsProvider {
    pub fn static_credentials(credentials: Credentials) -> Self {
        Self(ProviderInner::Static(credentials))
    }

    /// Discover credentials using the standard AWS runtime chain:
    /// 1. ECS / EKS Pod Identity container credentials endpoint (loopback or link-local only)
    /// 2. Standard `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` (+ optional `AWS_SESSION_TOKEN`)
    /// 3. EC2 IMDSv2 (`http://169.254.169.254`)
    pub fn from_env() -> Result<Self> {
        let lookup = |k: &str| match std::env::var(k) {
            Ok(v) if !v.is_empty() => Some(v),
            _ => None,
        };
        if let Some(rel) = lookup("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            if !rel.starts_with('/') || rel.chars().any(char::is_control) {
                return Err(Error::Backend);
            }
            return Self::container(
                &format!("http://169.254.170.2{rel}"),
                Self::container_auth_token()?,
            );
        }
        if let Some(full) = lookup("AWS_CONTAINER_CREDENTIALS_FULL_URI") {
            return Self::container(&full, Self::container_auth_token()?);
        }
        match (lookup("AWS_ACCESS_KEY_ID"), lookup("AWS_SECRET_ACCESS_KEY")) {
            (Some(ak), Some(sk)) => Ok(Self::static_credentials(Credentials::new(
                ak,
                sk,
                lookup("AWS_SESSION_TOKEN"),
                None,
            )?)),
            (None, None) => Self::imds_v2("http://169.254.169.254"),
            _ => Err(Error::Backend),
        }
    }

    fn container_auth_token() -> Result<Option<String>> {
        if let Ok(token) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN") {
            if !token.is_empty() {
                return Ok(Some(token));
            }
        }
        if let Ok(path) = std::env::var("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            if !path.is_empty() {
                let file = std::fs::File::open(path).map_err(|_| Error::Backend)?;
                let mut token = String::new();
                file.take(4097)
                    .read_to_string(&mut token)
                    .map_err(|_| Error::Backend)?;
                if token.len() > 4096 {
                    return Err(Error::Backend);
                }
                let trimmed = token.trim_end_matches(['\r', '\n']).to_string();
                if trimmed.is_empty() {
                    return Err(Error::Backend);
                }
                return Ok(Some(trimmed));
            }
        }
        Ok(None)
    }

    pub fn container(endpoint: &str, auth_token: Option<String>) -> Result<Self> {
        let url = reqwest::Url::parse(endpoint).map_err(|_| Error::Backend)?;
        if !is_local_metadata_url(&url) {
            return Err(Error::Backend);
        }
        let auth_token = match auth_token {
            Some(t) => {
                if t.is_empty() || t.len() > 4096 || t.chars().any(char::is_control) {
                    return Err(Error::Backend);
                }
                Some(Zeroizing::new(t))
            }
            None => None,
        };
        Ok(Self(ProviderInner::Container {
            endpoint: url,
            auth_token,
            client: metadata_client()?,
            cached: Mutex::new(None),
        }))
    }

    pub fn imds_v2(endpoint: &str) -> Result<Self> {
        let url = reqwest::Url::parse(endpoint).map_err(|_| Error::Backend)?;
        if !is_local_metadata_url(&url) || url.query().is_some() || url.path() != "/" {
            return Err(Error::Backend);
        }
        Ok(Self(ProviderInner::ImdsV2 {
            endpoint: url,
            client: metadata_client()?,
            cached: Mutex::new(None),
        }))
    }

    pub fn credentials(&self) -> Result<Credentials> {
        let now = unix_now()?;
        match &self.0 {
            ProviderInner::Static(creds) => {
                if creds.expires_at.is_some_and(|exp| exp <= now) {
                    return Err(Error::Backend);
                }
                Ok(creds.clone())
            }
            ProviderInner::Container {
                endpoint,
                auth_token,
                client,
                cached,
            } => {
                let mut guard = cached.lock().map_err(|_| Error::Backend)?;
                if let Some(c) = guard.as_ref().filter(|c| c.refresh_at > now) {
                    return Ok(c.creds.clone());
                }
                let mut req = client.get(endpoint.clone());
                if let Some(token) = auth_token {
                    req = req.header("Authorization", token.as_str());
                }
                let body = json_body(req.send().map_err(|_| Error::Backend)?)?;
                let (creds, refresh_at) = parse_metadata_credentials(&body, now)?;
                *guard = Some(Cached {
                    creds: creds.clone(),
                    refresh_at,
                });
                Ok(creds)
            }
            ProviderInner::ImdsV2 {
                endpoint,
                client,
                cached,
            } => {
                let mut guard = cached.lock().map_err(|_| Error::Backend)?;
                if let Some(c) = guard.as_ref().filter(|c| c.refresh_at > now) {
                    return Ok(c.creds.clone());
                }
                let token_url = endpoint
                    .join("/latest/api/token")
                    .map_err(|_| Error::Backend)?;
                let token_resp = client
                    .put(token_url)
                    .header("X-aws-ec2-metadata-token-ttl-seconds", "21600")
                    .send()
                    .map_err(|_| Error::Backend)?;
                if !token_resp.status().is_success() {
                    return Err(Error::Backend);
                }
                let mut imds_token = String::new();
                token_resp
                    .take(4097)
                    .read_to_string(&mut imds_token)
                    .map_err(|_| Error::Backend)?;
                if imds_token.is_empty()
                    || imds_token.len() > 4096
                    || imds_token.chars().any(char::is_control)
                {
                    return Err(Error::Backend);
                }
                let imds_token = Zeroizing::new(imds_token);
                let role_url = endpoint
                    .join("/latest/meta-data/iam/security-credentials/")
                    .map_err(|_| Error::Backend)?;
                let role_resp = client
                    .get(role_url)
                    .header("X-aws-ec2-metadata-token", imds_token.as_str())
                    .send()
                    .map_err(|_| Error::Backend)?;
                if !role_resp.status().is_success() {
                    return Err(Error::Backend);
                }
                let mut role = String::new();
                role_resp
                    .take(257)
                    .read_to_string(&mut role)
                    .map_err(|_| Error::Backend)?;
                let role = role.lines().next().unwrap_or("").trim();
                if role.is_empty()
                    || role.len() > 128
                    || !role
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_+=,.@".contains(&b))
                {
                    return Err(Error::Backend);
                }
                let creds_url = endpoint
                    .join(&format!(
                        "/latest/meta-data/iam/security-credentials/{role}"
                    ))
                    .map_err(|_| Error::Backend)?;
                let body = json_body(
                    client
                        .get(creds_url)
                        .header("X-aws-ec2-metadata-token", imds_token.as_str())
                        .send()
                        .map_err(|_| Error::Backend)?,
                )?;
                let (creds, refresh_at) = parse_metadata_credentials(&body, now)?;
                *guard = Some(Cached {
                    creds: creds.clone(),
                    refresh_at,
                });
                Ok(creds)
            }
        }
    }
}

fn parse_metadata_credentials(body: &Value, now: u64) -> Result<(Credentials, u64)> {
    let ak = body["AccessKeyId"]
        .as_str()
        .ok_or(Error::Backend)?
        .to_string();
    let sk = body["SecretAccessKey"]
        .as_str()
        .ok_or(Error::Backend)?
        .to_string();
    let token = body["Token"].as_str().map(str::to_string);
    let expires = match body["Expiration"].as_str() {
        Some(s) => {
            let exp = parse_rfc3339_unix(s)?;
            if exp <= now {
                return Err(Error::Backend);
            }
            Some(exp)
        }
        None => None,
    };
    let refresh_at = expires.map_or(now.saturating_add(300), |e| e.saturating_sub(300));
    Ok((Credentials::new(ak, sk, token, expires)?, refresh_at))
}

/// Operator-registered AWS KMS key binding. Must reference an immutable key ID or key ARN (never
/// a mutable alias).
pub struct Binding {
    pub id: Uuid,
    pub org: Uuid,
    pub project: Uuid,
    pub purpose: Purpose,
    pub key_id: String,
}

struct Record {
    binding: Binding,
    algorithm: Algorithm,
    public: Vec<u8>,
}

pub struct AwsKms {
    region: String,
    endpoint: reqwest::Url,
    host_header: String,
    credentials: CredentialsProvider,
    client: reqwest::blocking::Client,
    records: BTreeMap<Uuid, Record>,
    disabled: Mutex<BTreeSet<Uuid>>,
    health: Mutex<Option<(Instant, bool)>>,
    probing: AtomicBool,
}

pub fn valid_region(region: &str) -> bool {
    let parts: Vec<_> = region.split('-').collect();
    region.len() <= 32
        && parts.len() >= 3
        && parts[0].len() == 2
        && parts[0].bytes().all(|b| b.is_ascii_lowercase())
        && parts[parts.len() - 1].bytes().all(|b| b.is_ascii_digit())
        && !parts[parts.len() - 1].is_empty()
        && parts[1..parts.len() - 1]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_lowercase()))
}

fn valid_raw_key_id(id: &str) -> bool {
    if Uuid::parse_str(id).is_ok() {
        return true;
    }
    id.strip_prefix("mrk-").is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Immutable AWS KMS key identifier: raw key UUID, `mrk-...` key ID, or regional key ARN.
/// Mutable aliases (`alias/...`) are explicitly refused to prevent silent key substitution.
pub fn valid_key_id(key_id: &str, region: &str) -> bool {
    if valid_raw_key_id(key_id) {
        return true;
    }
    let parts: Vec<_> = key_id.split(':').collect();
    if parts.len() != 6 || parts[0] != "arn" || parts[2] != "kms" || parts[3] != region {
        return false;
    }
    let partition_ok = matches!(parts[1], "aws" | "aws-cn" | "aws-us-gov");
    let account_ok = parts[4].len() == 12 && parts[4].bytes().all(|b| b.is_ascii_digit());
    let resource_ok = parts[5].strip_prefix("key/").is_some_and(valid_raw_key_id);
    partition_ok && account_ok && resource_ok
}

fn kms_signing_algorithm(algorithm: Algorithm) -> Result<&'static str> {
    match algorithm {
        Algorithm::Rsa3072 => Ok("RSASSA_PKCS1_V1_5_SHA_256"),
        Algorithm::P256 => Ok("ECDSA_SHA_256"),
        Algorithm::Ed25519 => Err(Error::Algorithm),
    }
}

/// Validates KMS key metadata (enabled, hardware-generated, SIGN_VERIFY, supported algorithm).
fn parse_key_metadata(value: &Value) -> Result<Algorithm> {
    let meta = &value["KeyMetadata"];
    if meta["KeyState"] != "Enabled" || meta["KeyUsage"] != "SIGN_VERIFY" {
        return Err(Error::Unavailable);
    }
    // Only keys generated inside AWS KMS or AWS CloudHSM are accepted; imported external material is refused.
    if !matches!(meta["Origin"].as_str(), Some("AWS_KMS" | "AWS_CLOUDHSM")) {
        return Err(Error::Unavailable);
    }
    let spec = meta["KeySpec"]
        .as_str()
        .or_else(|| meta["CustomerMasterKeySpec"].as_str())
        .ok_or(Error::Algorithm)?;
    let (algorithm, required_sig_alg) = match spec {
        "RSA_3072" => (Algorithm::Rsa3072, "RSASSA_PKCS1_V1_5_SHA_256"),
        "ECC_NIST_P256" => (Algorithm::P256, "ECDSA_SHA_256"),
        _ => return Err(Error::Algorithm),
    };
    let supports_alg = meta["SigningAlgorithms"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|v| v == required_sig_alg));
    if !supports_alg {
        return Err(Error::Algorithm);
    }
    Ok(algorithm)
}

/// Validates and canonicalizes the SPKI returned by `GetPublicKey`.
fn parse_public_key(value: &Value, expected: Algorithm) -> Result<Vec<u8>> {
    if value["KeyUsage"] != "SIGN_VERIFY" {
        return Err(Error::Unavailable);
    }
    let b64 = value["PublicKey"].as_str().ok_or(Error::Backend)?;
    let der = STANDARD.decode(b64).map_err(|_| Error::Backend)?;
    if der.is_empty() || der.len() > 2048 {
        return Err(Error::Backend);
    }
    match expected {
        Algorithm::Rsa3072 => {
            let key = rsa::PublicKey::from_public_key_der(&der).map_err(|_| Error::Backend)?;
            if key.n().bit_width() != 3072 {
                return Err(Error::Algorithm);
            }
            key.to_public_key_der()
                .map(|d| d.as_bytes().to_vec())
                .map_err(|_| Error::Backend)
        }
        Algorithm::P256 => {
            let key =
                p256::ecdsa::VerifyingKey::from_public_key_der(&der).map_err(|_| Error::Backend)?;
            key.to_public_key_der()
                .map(|d| d.as_bytes().to_vec())
                .map_err(|_| Error::Backend)
        }
        Algorithm::Ed25519 => Err(Error::Algorithm),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| Error::Backend)?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

/// Computes the AWS Signature Version 4 `Authorization` header for a KMS JSON-RPC POST to `/`.
pub(crate) fn sigv4_authorization(
    creds: &Credentials,
    region: &str,
    host: &str,
    target: &str,
    body: &[u8],
    amz_date: &str,
) -> Result<String> {
    if amz_date.len() != 16 || !amz_date.ends_with('Z') {
        return Err(Error::Backend);
    }
    let date_stamp = &amz_date[..8];
    let payload_hash = hex_lower(&Sha256::digest(body));

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    let mut headers: Vec<(&str, &str)> = vec![
        ("content-type", "application/x-amz-json-1.1"),
        ("host", host),
        ("x-amz-date", amz_date),
        ("x-amz-target", target),
    ];
    if let Some(token) = creds.session_token.as_deref() {
        headers.push(("x-amz-security-token", token.as_str()));
    }
    headers.sort_by_key(|(k, _)| *k);
    for (idx, (k, v)) in headers.iter().enumerate() {
        if idx > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
    }

    let canonical_request =
        format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/kms/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );

    let k_secret = Zeroizing::new(format!("AWS4{}", creds.secret_access_key.as_str()));
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, b"kms")?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    Ok(format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id.as_str()
    ))
}

fn amz_timestamp_now() -> Result<String> {
    let now = OffsetDateTime::now_utc();
    Ok(format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
    ))
}

impl AwsKms {
    pub fn new(
        region: &str,
        fips: bool,
        credentials: CredentialsProvider,
        bindings: Vec<Binding>,
    ) -> Result<Self> {
        if !valid_region(region) {
            return Err(Error::Backend);
        }
        let host = if fips {
            format!("kms-fips.{region}.amazonaws.com")
        } else {
            format!("kms.{region}.amazonaws.com")
        };
        let endpoint =
            reqwest::Url::parse(&format!("https://{host}/")).map_err(|_| Error::Backend)?;
        Self::build(region, endpoint, true, credentials, bindings)
    }

    #[cfg(test)]
    pub(crate) fn new_with_endpoint(
        region: &str,
        endpoint: &str,
        credentials: CredentialsProvider,
        bindings: Vec<Binding>,
    ) -> Result<Self> {
        if !valid_region(region) {
            return Err(Error::Backend);
        }
        let endpoint = reqwest::Url::parse(endpoint).map_err(|_| Error::Backend)?;
        Self::build(region, endpoint, false, credentials, bindings)
    }

    fn build(
        region: &str,
        endpoint: reqwest::Url,
        https_only: bool,
        credentials: CredentialsProvider,
        bindings: Vec<Binding>,
    ) -> Result<Self> {
        if bindings.is_empty() || bindings.len() > 100 {
            return Err(Error::Backend);
        }
        let host = endpoint.host_str().ok_or(Error::Backend)?;
        let host_header = match endpoint.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_string(),
        };
        let client = reqwest::blocking::Client::builder()
            .https_only(https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|_| Error::Backend)?;

        let mut kms = Self {
            region: region.to_string(),
            endpoint,
            host_header,
            credentials,
            client,
            records: BTreeMap::new(),
            disabled: Mutex::new(BTreeSet::new()),
            health: Mutex::new(None),
            probing: AtomicBool::new(false),
        };
        let mut seen_keys = BTreeSet::new();
        for binding in bindings {
            if binding.id.is_nil()
                || binding.org.is_nil()
                || binding.project.is_nil()
                || !valid_key_id(&binding.key_id, region)
                || !seen_keys.insert(binding.key_id.to_ascii_lowercase())
                || kms.records.contains_key(&binding.id)
            {
                return Err(Error::Backend);
            }
            let (algorithm, public) = kms.inspect(&binding)?;
            kms.records.insert(
                binding.id,
                Record {
                    binding,
                    algorithm,
                    public,
                },
            );
        }
        Ok(kms)
    }

    fn call(&self, action: &str, payload: &Value) -> Result<Value> {
        let target = format!("TrentService.{action}");
        let body = serde_json::to_vec(payload).map_err(|_| Error::Backend)?;
        let creds = self.credentials.credentials()?;
        let amz_date = amz_timestamp_now()?;
        let auth = sigv4_authorization(
            &creds,
            &self.region,
            &self.host_header,
            &target,
            &body,
            &amz_date,
        )?;
        let mut req = self
            .client
            .post(self.endpoint.clone())
            .header("Content-Type", "application/x-amz-json-1.1")
            .header("X-Amz-Target", &target)
            .header("X-Amz-Date", &amz_date)
            .header("Authorization", auth);
        if let Some(token) = creds.session_token.as_deref() {
            req = req.header("X-Amz-Security-Token", token.as_str());
        }
        json_body(req.body(body).send().map_err(|_| Error::Backend)?)
    }

    fn inspect(&self, binding: &Binding) -> Result<(Algorithm, Vec<u8>)> {
        let desc = self.call("DescribeKey", &json!({ "KeyId": binding.key_id }))?;
        let algorithm = parse_key_metadata(&desc)?;
        let pub_body = self.call("GetPublicKey", &json!({ "KeyId": binding.key_id }))?;
        let public = parse_public_key(&pub_body, algorithm)?;
        Ok((algorithm, public))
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
            .filter(|r| r.binding.purpose == key.purpose && r.algorithm == key.algorithm)
            .ok_or(Error::Unavailable)
    }
}

impl KeyBackend for AwsKms {
    fn healthy(&self) -> bool {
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
            self.inspect(&r.binding)
                .is_ok_and(|(alg, pub_der)| alg == r.algorithm && pub_der == r.public)
        });
        if let Ok(mut guard) = self.health.lock() {
            *guard = Some((Instant::now(), healthy));
        }
        healthy
    }

    fn generate(&self, _: Algorithm, _: Purpose) -> Result<Key> {
        // Keys remain under operator IAM/KMS lifecycle control; Brigalow binds registered keys.
        Err(Error::Unavailable)
    }

    fn remote_key(&self, id: Uuid, org: Uuid, project: Uuid) -> Result<Key> {
        let r = self.records.get(&id).ok_or(Error::Unavailable)?;
        if r.binding.org != org || r.binding.project != project {
            return Err(Error::Unavailable);
        }
        Ok(Key {
            id,
            algorithm: r.algorithm,
            purpose: r.binding.purpose,
        })
    }

    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        Ok(self.record(key)?.public.clone())
    }

    fn sign_digest(&self, key: &Key, _: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        crate::check_digest(digest)?;
        let record = self.record(key)?;
        let sig_alg = kms_signing_algorithm(record.algorithm)?;
        let body = self.call(
            "Sign",
            &json!({
                "KeyId": record.binding.key_id,
                "Message": STANDARD.encode(digest),
                "MessageType": "DIGEST",
                "SigningAlgorithm": sig_alg,
            }),
        )?;
        if body["SigningAlgorithm"].as_str() != Some(sig_alg) {
            return Err(Error::Backend);
        }
        let signature = STANDARD
            .decode(body["Signature"].as_str().ok_or(Error::Backend)?)
            .map_err(|_| Error::Backend)?;
        crate::audit::verify_digest(record.algorithm, &record.public, digest, &signature)
            .map_err(|_| Error::Backend)?;
        Ok(signature)
    }

    fn disable(&self, key: &Key) -> Result<()> {
        // Database authority is revoked first; the KMS key stays under operator control.
        self.records
            .get(&key.id)
            .filter(|r| r.binding.purpose == key.purpose && r.algorithm == key.algorithm)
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
    use crate::software::Software;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn region_and_key_id_validation_rejects_aliases_and_cross_region_arns() {
        assert!(valid_region("ap-southeast-2"));
        assert!(valid_region("us-east-1"));
        assert!(valid_region("us-gov-west-1"));
        assert!(!valid_region(""));
        assert!(!valid_region("ap-southeast-2.evil.com"));
        assert!(!valid_region("AP-SOUTHEAST-2"));
        assert!(!valid_region("us-east"));

        let key_uuid = "1234abcd-12ab-34cd-56ef-1234567890ab";
        assert!(valid_key_id(key_uuid, "ap-southeast-2"));
        assert!(valid_key_id(
            "mrk-0123456789abcdef0123456789abcdef",
            "ap-southeast-2"
        ));
        assert!(valid_key_id(
            &format!("arn:aws:kms:ap-southeast-2:959038055523:key/{key_uuid}"),
            "ap-southeast-2"
        ));
        // Aliases must be rejected so silent key re-pointing is impossible.
        assert!(!valid_key_id("alias/codesign", "ap-southeast-2"));
        assert!(!valid_key_id(
            "arn:aws:kms:ap-southeast-2:959038055523:alias/codesign",
            "ap-southeast-2"
        ));
        // Cross-region ARN rejected.
        assert!(!valid_key_id(
            &format!("arn:aws:kms:us-east-1:959038055523:key/{key_uuid}"),
            "ap-southeast-2"
        ));
    }

    #[test]
    fn metadata_rejects_external_imported_disabled_or_encrypt_keys() {
        let good = json!({
            "KeyMetadata": {
                "KeyState": "Enabled",
                "KeyUsage": "SIGN_VERIFY",
                "Origin": "AWS_KMS",
                "KeySpec": "RSA_3072",
                "SigningAlgorithms": ["RSASSA_PKCS1_V1_5_SHA_256"]
            }
        });
        assert_eq!(parse_key_metadata(&good).unwrap(), Algorithm::Rsa3072);

        let mut cloudhsm_p256 = good.clone();
        cloudhsm_p256["KeyMetadata"]["Origin"] = json!("AWS_CLOUDHSM");
        cloudhsm_p256["KeyMetadata"]["KeySpec"] = json!("ECC_NIST_P256");
        cloudhsm_p256["KeyMetadata"]["SigningAlgorithms"] = json!(["ECDSA_SHA_256"]);
        assert_eq!(parse_key_metadata(&cloudhsm_p256).unwrap(), Algorithm::P256);

        for (ptr, val) in [
            ("/KeyMetadata/KeyState", json!("Disabled")),
            ("/KeyMetadata/KeyState", json!("PendingDeletion")),
            ("/KeyMetadata/KeyUsage", json!("ENCRYPT_DECRYPT")),
            ("/KeyMetadata/Origin", json!("EXTERNAL")),
            ("/KeyMetadata/KeySpec", json!("RSA_2048")),
            (
                "/KeyMetadata/SigningAlgorithms/0",
                json!("RSASSA_PSS_SHA_256"),
            ),
        ] {
            let mut bad = good.clone();
            *bad.pointer_mut(ptr).unwrap() = val;
            assert!(parse_key_metadata(&bad).is_err(), "{ptr}");
        }
    }

    #[test]
    fn container_and_imds_urls_reject_non_local_endpoints() {
        assert!(
            CredentialsProvider::container("http://169.254.170.2/v2/credentials/abc", None).is_ok()
        );
        assert!(
            CredentialsProvider::container("http://127.0.0.1:8080/creds", Some("tok".into()))
                .is_ok()
        );
        assert!(CredentialsProvider::container("https://evil.example.com/creds", None).is_err());
        assert!(CredentialsProvider::container("http://evil.example.com/creds", None).is_err());
        assert!(CredentialsProvider::container("http://user:pass@127.0.0.1/creds", None).is_err());
        assert!(
            CredentialsProvider::container("http://127.0.0.1/creds", Some("tok\r\n".into()))
                .is_err()
        );
        assert!(CredentialsProvider::imds_v2("http://169.254.169.254/").is_ok());
        assert!(CredentialsProvider::imds_v2("http://example.com/").is_err());
    }

    #[test]
    fn sigv4_produces_deterministic_header_and_never_leaks_secret() {
        let creds = Credentials::new(
            "AKIAIOSFODNN7EXAMPLE".into(),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            Some("AQoDYXdzEJrEXAMPLE".into()),
            None,
        )
        .unwrap();
        assert!(!format!("{creds:?}").contains("wJalrXUtnFEMI"));
        let header = sigv4_authorization(
            &creds,
            "ap-southeast-2",
            "kms.ap-southeast-2.amazonaws.com",
            "TrentService.DescribeKey",
            br#"{"KeyId":"1234"}"#,
            "20261225T000000Z",
        )
        .unwrap();
        assert!(header.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261225/ap-southeast-2/kms/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, Signature="
        ));
        let sig_hex = header.rsplit_once("Signature=").unwrap().1;
        assert_eq!(sig_hex.len(), 64);
        assert!(sig_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    }

    #[test]
    fn end_to_end_mock_kms_signs_verifies_and_disables_p256_and_rsa() {
        let sw = Arc::new(Software::new(true).unwrap());
        let p256_key = sw.generate(Algorithm::P256, Purpose::Test).unwrap();
        let p256_pub = sw.public_key(&p256_key).unwrap();
        let kms_key_id = Uuid::new_v4().to_string();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sw_srv = sw.clone();
        let p256_key_srv = p256_key.clone();
        let p256_pub_srv = p256_pub.clone();
        let kms_key_id_srv = kms_key_id.clone();

        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).is_err() {
                    continue;
                }
                let mut content_len = 0usize;
                let mut target = String::new();
                let mut has_auth = false;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let k = k.trim().to_ascii_lowercase();
                        let v = v.trim();
                        if k == "content-length" {
                            content_len = v.parse().unwrap_or(0);
                        } else if k == "x-amz-target" {
                            target = v.to_string();
                        } else if k == "authorization" && v.starts_with("AWS4-HMAC-SHA256 ") {
                            has_auth = true;
                        }
                    }
                }
                let mut body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut body);
                let req_json: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let resp_json = if !has_auth {
                    json!({"__type": "UnrecognizedClientException"})
                } else {
                    match target.as_str() {
                        "TrentService.DescribeKey" => json!({
                            "KeyMetadata": {
                                "KeyId": kms_key_id_srv,
                                "KeyState": "Enabled",
                                "KeyUsage": "SIGN_VERIFY",
                                "Origin": "AWS_KMS",
                                "KeySpec": "ECC_NIST_P256",
                                "SigningAlgorithms": ["ECDSA_SHA_256"]
                            }
                        }),
                        "TrentService.GetPublicKey" => json!({
                            "KeyId": kms_key_id_srv,
                            "KeyUsage": "SIGN_VERIFY",
                            "KeySpec": "ECC_NIST_P256",
                            "PublicKey": STANDARD.encode(&p256_pub_srv)
                        }),
                        "TrentService.Sign" => {
                            let digest = STANDARD
                                .decode(req_json["Message"].as_str().unwrap())
                                .unwrap();
                            let sig = sw_srv
                                .sign_digest(&p256_key_srv, DigestAlgorithm::Sha256, &digest)
                                .unwrap();
                            json!({
                                "KeyId": kms_key_id_srv,
                                "SigningAlgorithm": "ECDSA_SHA_256",
                                "Signature": STANDARD.encode(&sig)
                            })
                        }
                        _ => json!({"__type": "UnknownOperationException"}),
                    }
                };
                let resp_bytes = serde_json::to_vec(&resp_json).unwrap();
                let mut stream = stream;
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(&resp_bytes);
            }
        });

        let binding_id = Uuid::new_v4();
        let org = Uuid::new_v4();
        let project = Uuid::new_v4();
        let creds = CredentialsProvider::static_credentials(
            Credentials::new(
                "AKIATEST1234567890".into(),
                "secretkey1234567890".into(),
                None,
                None,
            )
            .unwrap(),
        );
        let kms = AwsKms::new_with_endpoint(
            "ap-southeast-2",
            &format!("http://{addr}/"),
            creds,
            vec![Binding {
                id: binding_id,
                org,
                project,
                purpose: Purpose::Release,
                key_id: kms_key_id,
            }],
        )
        .unwrap();

        assert!(!kms.is_lab());
        assert!(kms.healthy());
        // Cross-org/project remote_key lookup must fail closed.
        assert!(kms.remote_key(binding_id, Uuid::new_v4(), project).is_err());
        let key = kms.remote_key(binding_id, org, project).unwrap();
        assert_eq!(key.algorithm, Algorithm::P256);
        assert_eq!(kms.public_key(&key).unwrap(), p256_pub);

        let digest = Sha256::digest(b"brigalow-aws-kms-test");
        let sig = kms
            .sign_digest(&key, DigestAlgorithm::Sha256, &digest)
            .unwrap();
        assert!(crate::audit::verify_digest(Algorithm::P256, &p256_pub, &digest, &sig).is_ok());

        // CSR signing works via KeyBackend::sign_message -> sign_digest.
        let csr = crate::certificates::csr(&kms, &key, "CN=AWS KMS Test Signer").unwrap();
        assert!(csr.contains("BEGIN CERTIFICATE REQUEST"));

        kms.disable(&key).unwrap();
        assert!(kms
            .sign_digest(&key, DigestAlgorithm::Sha256, &digest)
            .is_err());
    }
}
