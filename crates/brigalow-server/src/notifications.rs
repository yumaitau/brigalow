//! Informational lifecycle webhooks. Delivery never confers approval or signing authority.
use crate::secret::Secret;
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::policy::{RequestState, SignRequest};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    ApprovalRequested,
    ApprovalDecided,
    RequestSigned,
    RequestRejected,
    RequestFailed,
    RequestExpired,
}

impl Event {
    pub const ALL: [Event; 6] = [
        Event::ApprovalRequested,
        Event::ApprovalDecided,
        Event::RequestSigned,
        Event::RequestRejected,
        Event::RequestFailed,
        Event::RequestExpired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Event::ApprovalRequested => "approval.requested",
            Event::ApprovalDecided => "approval.decided",
            Event::RequestSigned => "request.signed",
            Event::RequestRejected => "request.rejected",
            Event::RequestFailed => "request.failed",
            Event::RequestExpired => "request.expired",
        }
    }

    pub fn parse(name: &str) -> Option<Event> {
        Self::ALL.into_iter().find(|e| e.as_str() == name)
    }
}

fn parse_events(configured: &[String]) -> Result<BTreeSet<Event>, &'static str> {
    if configured.is_empty() {
        // Default preserves backwards compatibility with receivers expecting only approval alerts.
        return Ok(BTreeSet::from([Event::ApprovalRequested]));
    }
    let mut set = BTreeSet::new();
    for raw in configured {
        let name = raw.trim();
        if name == "all" {
            set.extend(Event::ALL);
        } else if let Some(ev) = Event::parse(name) {
            set.insert(ev);
        } else {
            return Err("unknown notification event");
        }
    }
    Ok(set)
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub org: Uuid,
    pub url: String,
    /// The key both sides know. On Azure, a Key Vault secret's address, read as this managed identity.
    pub secret_url: Option<String>,
    pub client_id: Option<Uuid>,
    /// Anywhere else, a file only Brigalow can read.
    pub secret_file: Option<PathBuf>,
    pub tls_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub events: Vec<String>,
}
/// How many events for one organisation can wait while its receiver is slow. After that they're recorded as failed.
const WAITING: usize = 500;
struct Endpoint {
    /// One at a time, so a slow receiver holds up only its own organisation's events.
    sending: tokio::sync::Semaphore,
    room: Arc<tokio::sync::Semaphore>,
    url: url::Url,
    client: reqwest::Client,
    secret: Secret,
    events: BTreeSet<Event>,
}
/// Shorter keys could be guessed.
const SHORTEST_KEY: usize = 32;
#[derive(Clone, Default)]
pub struct Notifications(Arc<BTreeMap<Uuid, Endpoint>>);
impl Notifications {
    pub fn new(configs: &[Config]) -> Result<Self, &'static str> {
        let secret = |c: &Config| {
            Secret::new(
                c.secret_url.as_deref(),
                c.secret_file.as_deref(),
                c.client_id,
            )?
            .ok_or("notification requires a secret")
        };
        let ready = configs.iter().map(|c| Ok((c, secret(c)?)));
        Self::with(ready.collect::<Result<_, &'static str>>()?)
    }
    /// With secrets that have been found already.
    pub fn with(configs: Vec<(&Config, Secret)>) -> Result<Self, &'static str> {
        let mut endpoints = BTreeMap::new();
        for (config, secret) in configs {
            if config.org.is_nil() {
                return Err("notification requires a valid organisation");
            }
            let url = url::Url::parse(&config.url).map_err(|_| "invalid notification URL")?;
            if url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
                || url.query().is_some()
            {
                return Err(
                    "notification URL must be HTTPS without credentials, query or fragment",
                );
            }
            let events = parse_events(&config.events)?;
            // One in Key Vault can change, so it's checked each time it's used.
            if matches!(&secret, Secret::File(key) if key.len() < SHORTEST_KEY) {
                return Err("notification secret requires at least 32 bytes");
            }
            let mut builder = reqwest::Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(3));
            if let Some(path) = &config.tls_ca_file {
                builder = crate::config::add_ca_bundle(builder, path)
                    .map_err(|_| "invalid notification TLS CA")?;
            }
            let client = builder
                .build()
                .map_err(|_| "cannot build notification client")?;
            if endpoints
                .insert(
                    config.org,
                    Endpoint {
                        sending: tokio::sync::Semaphore::new(1),
                        room: Arc::new(tokio::sync::Semaphore::new(WAITING)),
                        url,
                        client,
                        secret,
                        events,
                    },
                )
                .is_some()
            {
                return Err("only one notification endpoint per organisation allowed");
            }
        }
        Ok(Self(Arc::new(endpoints)))
    }

    /// Sends in the background: whoever is signing never waits for a receiver.
    fn emit(&self, tenant: &brigalow_store::Tenant, request: &SignRequest, event: Event) {
        let Some(org) = request.principal.as_ref().map(|p| p.org_id) else {
            return;
        };
        if !self.0.get(&org).is_some_and(|e| e.events.contains(&event)) {
            return;
        }
        let (endpoints, tenant) = (self.0.clone(), tenant.clone());
        let (id, project) = (request.submission.request_id, request.project);
        tokio::spawn(async move {
            let Some(endpoint) = endpoints.get(&org) else {
                return;
            };
            let delivered = match endpoint.room.clone().try_acquire_owned() {
                Ok(_room) => endpoint.send(org, id, project, event).await,
                Err(_) => false,
            };
            let action = if delivered {
                "notification.delivered"
            } else {
                "notification.failed"
            };
            let details = serde_json::json!({"event":event.as_str()});
            if tenant
                .record("system", action, &id.to_string(), details)
                .await
                .is_err()
            {
                tracing::warn!(%org, %id, "couldn't record whether a webhook event was delivered");
            }
        });
    }

    pub fn requested(&self, tenant: &brigalow_store::Tenant, request: &SignRequest) {
        self.emit(tenant, request, Event::ApprovalRequested);
    }

    pub fn decided(&self, tenant: &brigalow_store::Tenant, request: &SignRequest) {
        self.emit(tenant, request, Event::ApprovalDecided);
    }

    pub fn finished(&self, tenant: &brigalow_store::Tenant, request: &SignRequest) {
        let event = match request.state {
            RequestState::Signed => Event::RequestSigned,
            RequestState::Rejected => Event::RequestRejected,
            RequestState::Failed => Event::RequestFailed,
            RequestState::Expired => Event::RequestExpired,
            _ => return,
        };
        self.emit(tenant, request, event);
    }
}
impl Endpoint {
    /// One attempt. The event says which request to look at and nothing about its contents.
    async fn send(&self, org: Uuid, id: Uuid, project: Uuid, event: Event) -> bool {
        let Ok(_turn) = self.sending.acquire().await else {
            return false;
        };
        let body = serde_json::json!({
            "version":1,"event":event.as_str(),"org":org,"request":id,"project":project,
            // When it was sent, not when it happened: receivers refuse old messages, and this may have waited.
            "event_id":Uuid::new_v4(),"at":crate::auth::now()
        })
        .to_string();
        let key = match self.secret.read().await {
            Ok(key) if key.len() >= SHORTEST_KEY => key,
            Ok(_) => {
                tracing::warn!(%org, "the webhook's secret is shorter than 32 characters, so nothing was sent");
                return false;
            }
            Err(why) => {
                tracing::warn!(%org, why, "couldn't read the webhook's secret, so nothing was sent");
                return false;
            }
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key.as_bytes()) else {
            return false;
        };
        mac.update(b"brigalow.notification.v1\n");
        mac.update(body.as_bytes());
        self.client
            .post(self.url.clone())
            .header("content-type", "application/json")
            .header(
                "x-brigalow-signature",
                STANDARD.encode(mac.finalize().into_bytes()),
            )
            .body(body)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What deploy/azure/deploy.py writes. A name it gets wrong would stop the site from starting.
    #[test]
    fn a_webhook_needs_one_place_for_its_key() {
        let azure = r#"
org = "00000000-0000-0000-0000-000000000001"
url = "https://hooks.example/brigalow"
secret_url = "https://kv.vault.azure.net/secrets/webhook-key"
client_id = "00000000-0000-0000-0000-000000000002"
events = ["request.signed", "all"]
"#;
        let config: Config = toml::from_str(azure).unwrap();
        assert_eq!(config.client_id, Some(Uuid::from_u128(2)));
        let key = |n: usize| Secret::File(zeroize::Zeroizing::new("k".repeat(n)));
        assert!(Notifications::with(vec![(&config, key(32))]).is_ok());
        assert!(Notifications::with(vec![(&config, key(31))]).is_err());
        let nowhere = Config {
            secret_url: None,
            ..config
        };
        assert!(Notifications::new(&[nowhere]).is_err());
    }

    #[test]
    fn event_filter_defaults_to_approval_requested_and_rejects_unknown_names() {
        let default = parse_events(&[]).unwrap();
        assert_eq!(default, BTreeSet::from([Event::ApprovalRequested]));

        let all = parse_events(&["all".into()]).unwrap();
        assert_eq!(all.len(), 6);
        assert!(all.contains(&Event::RequestSigned));
        assert!(all.contains(&Event::RequestRejected));
        assert!(all.contains(&Event::ApprovalDecided));

        let subset = parse_events(&["approval.decided".into(), "request.signed".into()]).unwrap();
        assert_eq!(
            subset,
            BTreeSet::from([Event::ApprovalDecided, Event::RequestSigned])
        );

        assert!(parse_events(&["request.unknown".into()]).is_err());
        assert!(parse_events(&["*".into()]).is_err());
    }
}
