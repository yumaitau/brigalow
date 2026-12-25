//! Digest-only remote client. Errors never include URLs, credentials or response bodies.
use brigalow_core::{
    keys::{Algorithm, KeyRecord},
    policy::{Format, Policy, RequestState, SignRequest, Submission},
    Purpose,
};
use der::{Decode, Encode};
use rsa::{pkcs8::DecodePublicKey, traits::PublicKeyParts};
use serde::{de::DeserializeOwned, Deserialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::Zeroizing;

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>, ()> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(|_| ())?
        .take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > max {
        return Err(());
    }
    Ok(bytes)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    server: String,
    org: Uuid,
    project: Uuid,
    policy: Uuid,
    ca_file: Option<PathBuf>,
}
pub struct Remote {
    config: Config,
    token: Zeroizing<String>,
    client: reqwest::blocking::Client,
    pub key: KeyRecord,
}
fn decode<T: DeserializeOwned>(response: reqwest::blocking::Response) -> Result<T, ()> {
    if !response.status().is_success() {
        return Err(());
    }
    let mut bytes = vec![];
    response
        .take(1048577)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() > 1048576 {
        return Err(());
    }
    serde_json::from_slice(&bytes).map_err(|_| ())
}
impl Remote {
    pub fn load() -> Result<Self, ()> {
        let config_path = std::env::var("BRIGALOW_PKCS11_CONFIG").map_err(|_| ())?;
        let config_text =
            String::from_utf8(read_bounded(Path::new(&config_path), 262_144)?).map_err(|_| ())?;
        let config: Config = toml::from_str(&config_text).map_err(|_| ())?;
        if config.org.is_nil() || config.project.is_nil() || config.policy.is_nil() {
            return Err(());
        }
        let url = reqwest::Url::parse(&config.server).map_err(|_| ())?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(());
        }
        let config = Config {
            server: url.to_string().trim_end_matches('/').to_string(),
            ..config
        };
        let token = Zeroizing::new(std::env::var("BRIGALOW_TOKEN").map_err(|_| ())?);
        if token.is_empty() || token.chars().any(char::is_control) {
            return Err(());
        }
        let mut builder = reqwest::blocking::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60));
        if let Some(path) = &config.ca_file {
            let certs = reqwest::Certificate::from_pem_bundle(&read_bounded(path, 262_144)?)
                .map_err(|_| ())?;
            if certs.is_empty() {
                return Err(());
            }
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder.build().map_err(|_| ())?;
        let policy: Policy = decode(
            client
                .get(format!(
                    "{}/v1/orgs/{}/policies/{}",
                    config.server, config.org, config.policy
                ))
                .bearer_auth(token.as_str())
                .send()
                .map_err(|_| ())?,
        )?;
        if policy.id != config.policy
            || policy.project != config.project
            || policy.key.is_nil()
            || policy.purpose == Purpose::Intake
            || !policy.algorithms.contains(&Algorithm::Rsa3072)
        {
            return Err(());
        }
        let key: KeyRecord = decode(
            client
                .get(format!(
                    "{}/v1/orgs/{}/keys/{}",
                    config.server, config.org, policy.key
                ))
                .bearer_auth(token.as_str())
                .send()
                .map_err(|_| ())?,
        )?;
        if key.key.id != policy.key
            || key.project != policy.project
            || key.key.algorithm != Algorithm::Rsa3072
            || key.chain.len() > 16
            || !rsa::PublicKey::from_public_key_der(&key.public_key)
                .is_ok_and(|k| k.n().bit_width() == 3072)
        {
            return Err(());
        }
        if let Some(leaf_der) = key.chain.first() {
            let cert = x509_cert::Certificate::from_der(leaf_der).map_err(|_| ())?;
            let cert_spki = cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .map_err(|_| ())?;
            if cert_spki != key.public_key {
                return Err(());
            }
        }
        Ok(Self {
            config,
            token,
            client,
            key,
        })
    }
    pub fn sign(&self, digest: [u8; 32]) -> Result<Vec<u8>, ()> {
        let input = Submission {
            request_id: Uuid::new_v4(),
            policy: self.config.policy,
            digest_alg: brigalow_core::keys::DigestAlgorithm::Sha256,
            digest,
            artifact_name: "PKCS11 digest".into(),
            format: Format::Raw,
            metadata: Default::default(),
            sbom: None,
        };
        let mut result: SignRequest = decode(
            self.client
                .post(format!(
                    "{}/v1/orgs/{}/projects/{}/sign-requests",
                    self.config.server, self.config.org, self.config.project
                ))
                .bearer_auth(self.token.as_str())
                .json(&input)
                .send()
                .map_err(|_| ())?,
        )?;
        let deadline = Instant::now() + Duration::from_secs(300);
        while matches!(
            result.state,
            RequestState::AwaitingApproval | RequestState::Gating | RequestState::Signing
        ) {
            if Instant::now() >= deadline {
                return Err(());
            }
            std::thread::sleep(Duration::from_secs(1));
            result = decode(
                self.client
                    .get(format!(
                        "{}/v1/orgs/{}/requests/{}",
                        self.config.server, self.config.org, input.request_id
                    ))
                    .bearer_auth(self.token.as_str())
                    .send()
                    .map_err(|_| ())?,
            )?;
        }
        if result.state != RequestState::Signed
            || result.submission.request_id != input.request_id
            || result.submission.digest != digest
            || result.submission.policy != input.policy
            || result.project != self.config.project
            || result.submission.format != Format::Raw
            || result
                .key
                .as_ref()
                .is_none_or(|k| k.key.id != self.key.key.id || k.public_key != self.key.public_key)
        {
            return Err(());
        }
        let signature = result.output.ok_or(())?;
        if signature.len() != 384 {
            return Err(());
        }
        rsa::PublicKey::from_public_key_der(&self.key.public_key)
            .map_err(|_| ())?
            .pkcs1v15_verify_prehash::<rsa::sha2::Sha256>(&digest, &signature)
            .map_err(|_| ())?;
        Ok(signature)
    }

    #[cfg(test)]
    pub(crate) fn for_test(key: KeyRecord) -> Self {
        Self {
            config: Config {
                server: "https://test.invalid".into(),
                org: Uuid::from_u128(1),
                project: key.project,
                policy: Uuid::from_u128(2),
                ca_file: None,
            },
            token: Zeroizing::new("test-token".into()),
            client: reqwest::blocking::Client::builder()
                .https_only(true)
                .no_proxy()
                .build()
                .expect("test client"),
            key,
        }
    }
}
