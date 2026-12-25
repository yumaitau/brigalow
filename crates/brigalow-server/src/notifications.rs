//! Informational lifecycle webhooks. Delivery never confers approval or signing authority.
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
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Event {
    ApprovalRequested,
    ApprovalDecided,
    RequestSigned,
    RequestRejected,
    RequestFailed,
}

impl Event {
    pub const ALL: [Event; 5] = [
        Event::ApprovalRequested,
        Event::ApprovalDecided,
        Event::RequestSigned,
        Event::RequestRejected,
        Event::RequestFailed,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Event::ApprovalRequested => "approval.requested",
            Event::ApprovalDecided => "approval.decided",
            Event::RequestSigned => "request.signed",
            Event::RequestRejected => "request.rejected",
            Event::RequestFailed => "request.failed",
        }
    }

    pub fn parse(name: &str) -> Option<Event> {
        match name {
            "approval.requested" => Some(Event::ApprovalRequested),
            "approval.decided" => Some(Event::ApprovalDecided),
            "request.signed" => Some(Event::RequestSigned),
            "request.rejected" => Some(Event::RequestRejected),
            "request.failed" => Some(Event::RequestFailed),
            _ => None,
        }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub org: Uuid,
    pub url: String,
    pub secret_file: PathBuf,
    pub tls_ca_file: Option<PathBuf>,
    #[serde(default)]
    pub events: Vec<String>,
}
struct Endpoint {
    url: url::Url,
    client: reqwest::Client,
    secret: Zeroizing<String>,
    events: BTreeSet<Event>,
}
#[derive(Clone, Default)]
pub struct Notifications(Arc<BTreeMap<Uuid, Endpoint>>);
impl Notifications {
    pub fn new(configs: &[Config]) -> Result<Self, &'static str> {
        let mut endpoints = BTreeMap::new();
        for config in configs {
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
            let secret = Zeroizing::new(
                crate::config::secret_file(&config.secret_file)
                    .map_err(|_| "cannot read notification secret")?,
            );
            if secret.len() < 32 {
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

    async fn emit(
        &self,
        tenant: &brigalow_store::Tenant,
        request: &SignRequest,
        event: Event,
    ) -> Result<(), brigalow_store::Error> {
        let org = request
            .principal
            .as_ref()
            .ok_or(brigalow_store::Error::Invalid)?
            .org_id;
        let Some(endpoint) = self.0.get(&org) else {
            return Ok(());
        };
        if !endpoint.events.contains(&event) {
            return Ok(());
        }
        let event_name = event.as_str();
        // Minimal event: no identity claims, artifacts, credentials or output leave this boundary.
        let body = serde_json::to_vec(&serde_json::json!({
            "version":1,"event":event_name,"org":org,
            "request":request.submission.request_id,"project":request.project,
            "event_id":Uuid::new_v4(),"at":crate::auth::now()
        }))
        .map_err(|_| brigalow_store::Error::Invalid)?;
        let mut mac = Hmac::<Sha256>::new_from_slice(endpoint.secret.as_bytes())
            .map_err(|_| brigalow_store::Error::Invalid)?;
        mac.update(b"brigalow.notification.v1\n");
        mac.update(&body);
        let tag = STANDARD.encode(mac.finalize().into_bytes());
        // Best effort, one bounded attempt. Never retry the sign submission for delivery failures.
        let delivered = endpoint
            .client
            .post(endpoint.url.clone())
            .header("content-type", "application/json")
            .header("x-brigalow-signature", tag)
            .body(body)
            .send()
            .await
            .is_ok_and(|response| response.status().is_success());
        tenant
            .record(
                "system",
                if delivered {
                    "notification.delivered"
                } else {
                    "notification.failed"
                },
                &request.submission.request_id.to_string(),
                serde_json::json!({"event":event_name}),
            )
            .await?;
        Ok(())
    }

    pub async fn requested(
        &self,
        tenant: &brigalow_store::Tenant,
        request: &SignRequest,
    ) -> Result<(), brigalow_store::Error> {
        self.emit(tenant, request, Event::ApprovalRequested).await
    }

    pub async fn decided(
        &self,
        tenant: &brigalow_store::Tenant,
        request: &SignRequest,
    ) -> Result<(), brigalow_store::Error> {
        self.emit(tenant, request, Event::ApprovalDecided).await
    }

    pub async fn finished(
        &self,
        tenant: &brigalow_store::Tenant,
        request: &SignRequest,
    ) -> Result<(), brigalow_store::Error> {
        let event = match request.state {
            RequestState::Signed => Event::RequestSigned,
            RequestState::Rejected => Event::RequestRejected,
            RequestState::Failed => Event::RequestFailed,
            _ => return Ok(()),
        };
        self.emit(tenant, request, event).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_filter_defaults_to_approval_requested_and_rejects_unknown_names() {
        let default = parse_events(&[]).unwrap();
        assert_eq!(default, BTreeSet::from([Event::ApprovalRequested]));

        let all = parse_events(&["all".into()]).unwrap();
        assert_eq!(all.len(), 5);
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
