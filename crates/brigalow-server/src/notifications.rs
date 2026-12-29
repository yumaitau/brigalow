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
#[cfg(test)]
pub(crate) const FAILURE_REASONS: [&str; 12] = [
    "timeout",
    "connect_failed",
    "redirect_refused",
    "http_401",
    "http_403",
    "http_404",
    "http_429",
    "http_5xx",
    "http_error",
    "queue_full",
    "secret_unavailable",
    "secret_too_short",
];

fn classify_status(status: reqwest::StatusCode) -> Result<(), &'static str> {
    match status.as_u16() {
        200..=299 => Ok(()),
        300..=399 => Err("redirect_refused"),
        401 => Err("http_401"),
        403 => Err("http_403"),
        404 => Err("http_404"),
        429 => Err("http_429"),
        500..=599 => Err("http_5xx"),
        _ => Err("http_error"),
    }
}

fn classify_error(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        "timeout"
    } else if err.is_redirect() {
        "redirect_refused"
    } else {
        "connect_failed"
    }
}

fn audit_outcome(
    event: Event,
    outcome: Result<(), &'static str>,
) -> (&'static str, serde_json::Value) {
    match outcome {
        Ok(()) => (
            "notification.delivered",
            serde_json::json!({"event": event.as_str()}),
        ),
        Err(reason) => (
            "notification.failed",
            serde_json::json!({"event": event.as_str(), "reason": reason}),
        ),
    }
}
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
            let outcome = endpoint.deliver(org, id, project, event).await;
            let (action, details) = audit_outcome(event, outcome);
            let subject = id.to_string();
            let noted = tenant.record("system", action, &subject, details);
            if brigalow_store::within(brigalow_store::PATIENCE, noted)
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
    async fn deliver(
        &self,
        org: Uuid,
        id: Uuid,
        project: Uuid,
        event: Event,
    ) -> Result<(), &'static str> {
        let Ok(_room) = self.room.clone().try_acquire_owned() else {
            return Err("queue_full");
        };
        self.send(org, id, project, event).await
    }

    /// One attempt. The event says which request to look at and nothing about its contents.
    async fn send(
        &self,
        org: Uuid,
        id: Uuid,
        project: Uuid,
        event: Event,
    ) -> Result<(), &'static str> {
        let Ok(_turn) = self.sending.acquire().await else {
            return Err("queue_full");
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
                return Err("secret_too_short");
            }
            Err(why) => {
                tracing::warn!(%org, why, "couldn't read the webhook's secret, so nothing was sent");
                return Err("secret_unavailable");
            }
        };
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key.as_bytes()) else {
            return Err("secret_unavailable");
        };
        mac.update(b"brigalow.notification.v1\n");
        mac.update(body.as_bytes());
        let response = self
            .client
            .post(self.url.clone())
            .header("content-type", "application/json")
            .header(
                "x-brigalow-signature",
                STANDARD.encode(mac.finalize().into_bytes()),
            )
            .body(body)
            .send()
            .await
            .map_err(|err| classify_error(&err))?;
        classify_status(response.status())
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

    #[test]
    fn status_codes_map_to_fixed_safe_reasons() {
        for ok in [200, 201, 202, 204] {
            assert_eq!(
                classify_status(reqwest::StatusCode::from_u16(ok).unwrap()),
                Ok(()),
                "{ok}"
            );
        }
        for (code, expected) in [
            (301, "redirect_refused"),
            (302, "redirect_refused"),
            (303, "redirect_refused"),
            (307, "redirect_refused"),
            (308, "redirect_refused"),
            (401, "http_401"),
            (403, "http_403"),
            (404, "http_404"),
            (429, "http_429"),
            (500, "http_5xx"),
            (502, "http_5xx"),
            (503, "http_5xx"),
            (504, "http_5xx"),
            (400, "http_error"),
            (405, "http_error"),
            (409, "http_error"),
            (413, "http_error"),
            (422, "http_error"),
        ] {
            let status = reqwest::StatusCode::from_u16(code).unwrap();
            let reason = classify_status(status).unwrap_err();
            assert_eq!(reason, expected, "{code}");
            assert!(FAILURE_REASONS.contains(&reason));
        }
    }

    #[test]
    fn audit_outcome_records_event_and_static_reason_only() {
        let (action, details) = audit_outcome(Event::RequestSigned, Ok(()));
        assert_eq!(action, "notification.delivered");
        assert_eq!(details, serde_json::json!({"event": "request.signed"}));

        let (action, details) = audit_outcome(Event::ApprovalRequested, Err("http_5xx"));
        assert_eq!(action, "notification.failed");
        assert_eq!(
            details,
            serde_json::json!({"event": "approval.requested", "reason": "http_5xx"})
        );
    }

    async fn read_http_request(socket: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0_u8; 4096];
        let header_end = loop {
            let n = socket.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF before headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]);
        let content_len = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_len {
            let n = socket.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8(buf).unwrap()
    }

    fn test_endpoint(url: &str, secret: Secret, timeout: Duration) -> Endpoint {
        Endpoint {
            sending: tokio::sync::Semaphore::new(1),
            room: Arc::new(tokio::sync::Semaphore::new(WAITING)),
            url: url::Url::parse(url).unwrap(),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(timeout)
                .build()
                .unwrap(),
            secret,
            events: Event::ALL.into_iter().collect(),
        }
    }

    #[tokio::test]
    async fn send_classifies_statuses_refuses_redirects_and_keeps_payload_minimal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;

        let key = &"0123456789abcdef".repeat(3);
        let org = Uuid::from_u128(1);
        let req_id = Uuid::from_u128(2);
        let project = Uuid::from_u128(3);

        for (response, expected) in [
            (
                "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
                Ok(()),
            ),
            (
                "HTTP/1.1 302 Found\r\nLocation: /evil-redirect\r\nContent-Length: 0\r\n\r\n",
                Err("redirect_refused"),
            ),
            (
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 17\r\n\r\nSECRET_BODY_LEAK1",
                Err("http_401"),
            ),
            (
                "HTTP/1.1 403 Forbidden\r\nContent-Length: 17\r\n\r\nSECRET_BODY_LEAK2",
                Err("http_403"),
            ),
            (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n",
                Err("http_404"),
            ),
            (
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
                Err("http_429"),
            ),
            (
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 17\r\n\r\nSECRET_BODY_LEAK3",
                Err("http_5xx"),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 17\r\n\r\nSECRET_BODY_LEAK4",
                Err("http_error"),
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_server = hits.clone();
            let reply = response.to_owned();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                hits_server.fetch_add(1, Ordering::SeqCst);
                let raw = read_http_request(&mut socket).await;
                socket.write_all(reply.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
                raw
            });

            let endpoint = test_endpoint(
                &format!("http://{addr}/notify"),
                Secret::File(zeroize::Zeroizing::new(key.into())),
                Duration::from_secs(2),
            );
            let outcome = endpoint
                .send(org, req_id, project, Event::RequestSigned)
                .await;
            assert_eq!(outcome, expected, "{response}");
            if let Err(reason) = outcome {
                assert!(FAILURE_REASONS.contains(&reason));
                assert!(!reason.contains("SECRET_BODY_LEAK"));
                assert!(!reason.contains("evil-redirect"));
                assert!(!reason.contains(key));
            }
            let raw = server.await.unwrap();
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            if expected.is_ok() {
                let (head, body) = raw.split_once("\r\n\r\n").unwrap();
                let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                assert_eq!(parsed.as_object().unwrap().len(), 7);
                assert_eq!(parsed["version"], 1);
                assert_eq!(parsed["event"], "request.signed");
                assert_eq!(parsed["org"], serde_json::json!(org));
                assert_eq!(parsed["request"], serde_json::json!(req_id));
                assert_eq!(parsed["project"], serde_json::json!(project));
                assert!(parsed["event_id"].as_str().is_some());
                assert!(parsed["at"].as_i64().is_some());

                let sig = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("x-brigalow-signature")
                            .then(|| v.trim())
                    })
                    .unwrap();
                let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
                mac.update(b"brigalow.notification.v1\n");
                mac.update(body.as_bytes());
                assert_eq!(sig, STANDARD.encode(mac.finalize().into_bytes()));
            }
        }
    }

    #[tokio::test]
    async fn delivery_classifies_timeout_connect_queue_and_secret_failures() {
        let org = Uuid::from_u128(1);
        let req_id = Uuid::from_u128(2);
        let project = Uuid::from_u128(3);
        let key = &"0123456789abcdef".repeat(3);

        // 1. Timeout when receiver stalls past client timeout.
        let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_server = tokio::spawn(async move {
            let (_socket, _) = slow_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let slow = test_endpoint(
            &format!("http://{slow_addr}/notify"),
            Secret::File(zeroize::Zeroizing::new(key.into())),
            Duration::from_millis(120),
        );
        assert_eq!(
            slow.send(org, req_id, project, Event::ApprovalRequested)
                .await,
            Err("timeout")
        );
        slow_server.abort();

        // 2. Connect/TLS failure via real HTTPS client on closed port and non-TLS peer.
        let closed_port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap().port()
        };
        let cfg = Config {
            org,
            url: format!("https://127.0.0.1:{closed_port}/notify"),
            secret_url: None,
            client_id: None,
            secret_file: None,
            tls_ca_file: None,
            events: vec!["all".into()],
        };
        let https_notifications = Notifications::with(vec![(
            &cfg,
            Secret::File(zeroize::Zeroizing::new(key.into())),
        )])
        .unwrap();
        let https_endpoint = https_notifications.0.get(&org).unwrap();
        assert_eq!(
            https_endpoint
                .send(org, req_id, project, Event::ApprovalRequested)
                .await,
            Err("connect_failed")
        );

        let bad_tls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_tls_addr = bad_tls.local_addr().unwrap();
        let bad_tls_server = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let (mut socket, _) = bad_tls.accept().await.unwrap();
            let _ = socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        });
        let cfg_tls = Config {
            url: format!("https://{bad_tls_addr}/notify"),
            ..cfg.clone()
        };
        let tls_notifications = Notifications::with(vec![(
            &cfg_tls,
            Secret::File(zeroize::Zeroizing::new(key.into())),
        )])
        .unwrap();
        assert_eq!(
            tls_notifications
                .0
                .get(&org)
                .unwrap()
                .send(org, req_id, project, Event::ApprovalRequested)
                .await,
            Err("connect_failed")
        );
        let _ = bad_tls_server.await;

        // 3. Queue full when all 500 permits are held.
        let _held = https_endpoint
            .room
            .clone()
            .acquire_many_owned(WAITING as u32)
            .await
            .unwrap();
        assert_eq!(
            https_endpoint
                .deliver(org, req_id, project, Event::ApprovalRequested)
                .await,
            Err("queue_full")
        );

        // 4. Short secret refuses to send anything at all.
        let short = test_endpoint(
            &format!("http://127.0.0.1:{closed_port}/notify"),
            Secret::File(zeroize::Zeroizing::new("too-short".into())),
            Duration::from_secs(1),
        );
        assert_eq!(
            short
                .send(org, req_id, project, Event::ApprovalRequested)
                .await,
            Err("secret_too_short")
        );

        // 5. Unavailable Key Vault secret returns secret_unavailable.
        // ManagedIdentity owns a blocking reqwest client, so build and drop it off the async worker.
        let vault = tokio::task::spawn_blocking(move || {
            let identity = brigalow_crypto::azure::ManagedIdentity::new(
                &format!("http://127.0.0.1:{closed_port}/msi/token"),
                "test-header".into(),
                Uuid::from_u128(9),
                "https://vault.azure.net",
            )
            .unwrap();
            crate::secret::VaultSecret::new(
                url::Url::parse("https://kv.vault.azure.net/secrets/webhook-key").unwrap(),
                identity,
                None,
            )
            .unwrap()
        })
        .await
        .unwrap();
        let missing_secret = test_endpoint(
            &format!("http://127.0.0.1:{closed_port}/notify"),
            Secret::Vault(vault),
            Duration::from_secs(1),
        );
        assert_eq!(
            missing_secret
                .send(org, req_id, project, Event::ApprovalRequested)
                .await,
            Err("secret_unavailable")
        );
        tokio::task::spawn_blocking(move || drop(missing_secret))
            .await
            .unwrap();
    }
}
