//! Digest-only remote client. Errors are sentences for whoever is signing. They never include URLs, credentials or response bodies.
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

/// What went wrong, and what to do about it.
type Why = String;

fn read_bounded(path: &Path, max: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(max + 1).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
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
/// Why Brigalow said no, going by the status alone.
fn refused(status: u16) -> Why {
    match status {
        300..=399 => "The server address in the settings file sent this somewhere else, so it stopped. Check the address, and that this network isn\u{2019}t asking you to sign in first.".into(),
        401 => "Brigalow didn\u{2019}t accept BRIGALOW_TOKEN. It may be wrong, expired or revoked.".into(),
        403 => "Brigalow doesn\u{2019}t allow this. BRIGALOW_TOKEN may be for another policy, or the policy\u{2019}s rules, its key or its release window may have refused it.".into(),
        404 => "Brigalow can\u{2019}t find that with this token. Check org, project and policy in the settings file.".into(),
        429 => "Brigalow is getting too many requests with this token. Wait a minute.".into(),
        502 => "Brigalow\u{2019}s signing key or timestamp service failed.".into(),
        500.. => format!("Brigalow isn\u{2019}t working properly at the moment (HTTP {status})."),
        _ => format!("Brigalow didn\u{2019}t accept the request (HTTP {status})."),
    }
}
const UNREACHABLE: &str = "Can\u{2019}t reach Brigalow, or make a secure connection to it. Check server and ca_file in the settings file, and the network.";
const ODD_ANSWER: &str =
    "Couldn\u{2019}t read the answer. It may have been cut short, or not have come from Brigalow.";
fn decode<T: DeserializeOwned>(
    response: reqwest::Result<reqwest::blocking::Response>,
) -> Result<T, Why> {
    let response = response.map_err(|_| UNREACHABLE)?;
    if !response.status().is_success() {
        return Err(refused(response.status().as_u16()));
    }
    let mut bytes = vec![];
    let read = response.take(1048577).read_to_end(&mut bytes);
    if read.is_err() || bytes.len() > 1048576 {
        return Err(ODD_ANSWER.into());
    }
    serde_json::from_slice(&bytes).map_err(|_| ODD_ANSWER.into())
}
const LOOK_FIRST: &str =
    "Look at it in Brigalow before you sign again, or there could be two signatures.";
/// Whether a request that got this answer may have been signed all the same: Brigalow, or something in front of it, can
/// fail after the key has been used. A plain refusal comes before that.
fn may_be_signed(status: u16) -> bool {
    status < 300 || status == 409 || status >= 500
}
/// Why a request that Brigalow accepted wasn't signed. Its failure codes are short words, and anything else isn't shown.
fn unsigned(state: RequestState, failure: Option<&str>, id: Uuid) -> Why {
    let why = match (state, failure) {
        (RequestState::AwaitingApproval, _) => return format!("Nobody approved request {id} within five minutes, so your tool has no signature. The request is still open, and can still be approved and signed. Have it rejected before you sign again. A new request needs its own approval, so have someone ready."),
        (_, Some("signing_outcome_unknown")) => return format!("Signing was interrupted, so request {id} may have been signed. {LOOK_FIRST}"),
        (RequestState::Gating | RequestState::Signing, _) => return format!("Request {id} isn\u{2019}t finished after five minutes, and may still be signed. {LOOK_FIRST}"),
        (RequestState::Expired, _) => "nobody approved it in time",
        (_, Some("approval_denied")) => "a reviewer said no",
        (_, Some("withdrawn")) => "whoever sent it withdrew it",
        (_, Some("either_key_off")) => "the signing key, or the key for its build record, has been turned off. Policies in Brigalow says which",
        (_, Some("key_off")) => "the signing key has been turned off",
        (_, Some("certificate_expired")) => "the signing certificate has expired",
        (_, Some("certificate_revoked")) => "the certificate authority has revoked the signing certificate",
        (_, Some("revocation_unknown")) => "Brigalow can\u{2019}t tell whether the signing certificate was revoked",
        (_, Some("timestamp_unavailable")) => "the timestamp service isn\u{2019}t available",
        (_, Some("timestamp_untrusted")) => "the timestamp service sent an answer that couldn\u{2019}t be trusted",
        (_, Some("gate_failed")) => "a required check failed",
        (_, Some("release_window_required_or_exhausted")) => "no release window was open",
        (_, Some("policy_changed")) => "the policy changed while it was waiting",
        (_, Some("signing_or_timestamp_failed")) => "the signing key or timestamp service failed",
        (_, Some(code)) if code.starts_with("claim:") || code.ends_with("_required") => "it doesn\u{2019}t meet the policy\u{2019}s rules",
        _ => "Brigalow couldn\u{2019}t sign it",
    };
    format!("Request {id} wasn\u{2019}t signed, because {why}. Its page in Brigalow says more.")
}
impl Remote {
    pub fn load() -> Result<Self, Why> {
        let config_path = std::env::var("BRIGALOW_PKCS11_CONFIG")
            .map_err(|_| "Set BRIGALOW_PKCS11_CONFIG to the path of the settings file.")?;
        let config_text = read_bounded(Path::new(&config_path), 262_144)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or("Can\u{2019}t read the settings file that BRIGALOW_PKCS11_CONFIG names.")?;
        // The parser's own message can repeat what's in the file.
        let config: Config = toml::from_str(&config_text).map_err(|_| "The settings file isn\u{2019}t in the right form. It needs server, org, project and policy, can have ca_file, and nothing else. The last three IDs have to be UUIDs, not names.")?;
        if config.org.is_nil() || config.project.is_nil() || config.policy.is_nil() {
            return Err("The settings file has an ID that\u{2019}s all zeros.".into());
        }
        let bad_server = "server in the settings file has to be just https:// and a name, such as https://signing.example.";
        let url = reqwest::Url::parse(&config.server).map_err(|_| bad_server)?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(bad_server.into());
        }
        let config = Config {
            server: url.to_string().trim_end_matches('/').to_string(),
            ..config
        };
        let token = Zeroizing::new(
            std::env::var("BRIGALOW_TOKEN").map_err(|_| "Set BRIGALOW_TOKEN to an API token.")?,
        );
        if token.is_empty() || token.chars().any(char::is_control) {
            return Err("BRIGALOW_TOKEN is empty, or has a line break in it.".into());
        }
        let mut builder = reqwest::blocking::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60));
        if let Some(path) = &config.ca_file {
            let certs = read_bounded(path, 262_144)
                .and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).ok())
                .filter(|certs| !certs.is_empty())
                .ok_or("Can\u{2019}t use ca_file from the settings file. It has to be a PEM file with at least one certificate.")?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }
        let client = builder
            .build()
            .map_err(|_| "Can\u{2019}t start a secure connection.")?;
        let policy: Policy = decode(
            client
                .get(format!(
                    "{}/v1/orgs/{}/policies/{}",
                    config.server, config.org, config.policy
                ))
                .bearer_auth(token.as_str())
                .send(),
        )?;
        if policy.id != config.policy
            || policy.project != config.project
            || policy.key.is_nil()
            || policy.purpose == Purpose::Intake
            || !policy.algorithms.contains(&Algorithm::Rsa3072)
        {
            return Err("That policy can\u{2019}t be used here. It has to belong to the project in the settings file, allow RSA 3072 keys, and not be the script portal\u{2019}s.".into());
        }
        let key: KeyRecord = decode(
            client
                .get(format!(
                    "{}/v1/orgs/{}/keys/{}",
                    config.server, config.org, policy.key
                ))
                .bearer_auth(token.as_str())
                .send(),
        )?;
        if key.key.id != policy.key
            || key.project != policy.project
            || key.key.algorithm != Algorithm::Rsa3072
            || key.chain.len() > 16
            || !rsa::PublicKey::from_public_key_der(&key.public_key)
                .is_ok_and(|k| k.n().bit_width() == 3072)
        {
            return Err(
                "The policy\u{2019}s key can\u{2019}t be used here. It has to be an RSA 3072 key."
                    .into(),
            );
        }
        if let Some(leaf) = key.chain.first() {
            let cert = x509_cert::Certificate::from_der(leaf).ok();
            let public = cert.and_then(|c| c.tbs_certificate.subject_public_key_info.to_der().ok());
            if public.as_ref() != Some(&key.public_key) {
                return Err(
                    "The key\u{2019}s certificate in Brigalow is for a different key.".into(),
                );
            }
        }
        Ok(Self {
            config,
            token,
            client,
            key,
        })
    }
    pub fn sign(&self, digest: [u8; 32]) -> Result<Vec<u8>, Why> {
        let input = Submission {
            request_id: Uuid::new_v4(),
            policy: self.config.policy,
            digest_alg: brigalow_core::keys::DigestAlgorithm::Sha256,
            digest: digest.to_vec(),
            artifact_name: "PKCS11 digest".into(),
            format: Format::Raw,
            metadata: Default::default(),
        };
        let id = input.request_id;
        let sent = self
            .client
            .post(format!(
                "{}/v1/orgs/{}/projects/{}/sign-requests",
                self.config.server, self.config.org, self.config.project
            ))
            .bearer_auth(self.token.as_str())
            .json(&input)
            .send();
        let unsure = match &sent {
            Ok(answer) => may_be_signed(answer.status().as_u16()),
            Err(_) => true,
        };
        let mut result: SignRequest = decode(sent).map_err(|why| match unsure {
            true => format!("{why} Request {id} may have been signed all the same. {LOOK_FIRST}"),
            false => format!("{why} This was request {id}, and it wasn\u{2019}t signed."),
        })?;
        let deadline = Instant::now() + Duration::from_secs(300);
        while matches!(
            result.state,
            RequestState::AwaitingApproval | RequestState::Gating | RequestState::Signing
        ) {
            if Instant::now() >= deadline {
                return Err(unsigned(result.state, None, id));
            }
            std::thread::sleep(Duration::from_secs(1));
            let status = format!(
                "{}/v1/orgs/{}/requests/{id}",
                self.config.server, self.config.org
            );
            let asked = self.client.get(status).bearer_auth(self.token.as_str());
            result = decode(asked.send())
                .map_err(|why| format!("{why} Request {id} may still be signed. {LOOK_FIRST}"))?;
        }
        if result.state != RequestState::Signed {
            let failure = match result.failure.as_deref() {
                Some("key_off") if result.record_key().is_some() => Some("either_key_off"),
                failure => failure,
            };
            return Err(unsigned(result.state, failure, id));
        }
        let odd = || {
            format!("Brigalow\u{2019}s signature for request {id} doesn\u{2019}t match what was sent, so it wasn\u{2019}t used. Tell your administrator.")
        };
        if result.submission.request_id != input.request_id
            || result.submission.digest != digest
            || result.submission.policy != input.policy
            || result.project != self.config.project
            || result.submission.format != Format::Raw
            || result
                .key
                .as_ref()
                .is_none_or(|k| k.key.id != self.key.key.id || k.public_key != self.key.public_key)
        {
            return Err(odd());
        }
        let signature = result.output.filter(|s| s.len() == 384).ok_or_else(odd)?;
        rsa::PublicKey::from_public_key_der(&self.key.public_key)
            .ok()
            .and_then(|key| {
                key.pkcs1v15_verify_prehash::<rsa::sha2::Sha256>(&digest, &signature)
                    .ok()
            })
            .ok_or_else(odd)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reason_is_different_and_says_only_what_is_safe() {
        let id = Uuid::from_u128(7);
        let mut seen = std::collections::BTreeSet::new();
        for status in [302, 401, 403, 404, 418, 429, 500, 502] {
            assert!(seen.insert(refused(status)), "{status}");
        }
        for failure in [
            "approval_denied",
            "key_off",
            "either_key_off",
            "certificate_expired",
            "timestamp_unavailable",
            "timestamp_untrusted",
            "gate_failed",
            "claim:ref",
            "policy_changed",
        ] {
            let why = unsigned(RequestState::Rejected, Some(failure), id);
            assert!(
                why.contains(&id.to_string()) && seen.insert(why),
                "{failure}"
            );
        }
        for state in [
            RequestState::AwaitingApproval,
            RequestState::Signing,
            RequestState::Expired,
        ] {
            assert!(seen.insert(unsigned(state, None, id)));
        }
        // A code this doesn't know could say anything, so it isn't repeated.
        let odd = unsigned(
            RequestState::Failed,
            Some("\u{1b}[2Jhttps://elsewhere.example"),
            id,
        );
        assert!(!odd.contains("elsewhere") && !odd.contains('\u{1b}'));
        // Signing again after a wait for approval starts another wait, so it must never just say to try again.
        let waiting = unsigned(RequestState::AwaitingApproval, None, id);
        assert!(
            waiting.contains("still open") && waiting.contains("rejected before you sign again")
        );
        // Nor may anything say it wasn't signed when it might have been.
        for status in [200, 201, 202, 409, 500, 502, 503, 504] {
            assert!(may_be_signed(status), "{status}");
        }
        for status in [302, 400, 401, 403, 404, 422, 429] {
            assert!(!may_be_signed(status), "{status}");
        }
        let unknown = unsigned(RequestState::Failed, Some("signing_outcome_unknown"), id);
        assert!(unknown.contains("may have been signed"));
    }
}
