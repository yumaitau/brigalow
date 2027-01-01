//! Informational lifecycle webhooks. Delivery never confers approval or signing authority.
//!
//! A message is saved before it's sent, and tried again for a day if it doesn't arrive. One task for each organisation
//! sends them one at a time, so a receiver that's away or slow never holds up signing or another organisation.
use crate::{secret::Secret, signing};
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::policy::{RequestState, SignRequest};
use brigalow_store::{webhooks::Webhook, within, Store, Whole, Why, PATIENCE};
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
/// How many messages for one organisation can wait. After that, new ones are recorded as failed. It's far more than a busy
/// day, and about a megabyte in the database.
const MOST_WAITING: i64 = 5000;
/// Nothing is sent once it's this old. Receivers have to remember what they've had for a little longer than this.
const GIVE_UP: i64 = 24 * 3600;
/// How long to wait after a message has failed this many times before: a minute, then longer, up to an hour.
fn wait_after(tries: i32) -> i64 {
    (60 << tries.clamp(0, 6)).min(3600)
}
/// How long to leave a receiver alone after this many tries in a row didn't arrive, whichever message it was. Without it,
/// a long queue would mean trying a receiver that's away every three seconds, all day.
fn pause(misses: u32) -> Duration {
    Duration::from_secs((1 << misses.min(6)).min(60))
}
struct Endpoint {
    /// Says that there's something new, so it goes straight away.
    wake: tokio::sync::Notify,
    url: url::Url,
    client: reqwest::Client,
    secret: Secret,
    events: BTreeSet<Event>,
}
/// Shorter keys could be guessed.
const SHORTEST_KEY: usize = 32;
#[cfg(test)]
pub(crate) const FAILURE_REASONS: [&str; 14] = [
    "timeout",
    "connect_failed",
    "redirect_refused",
    "http_401",
    "http_403",
    "http_404",
    "http_408",
    "http_429",
    "http_5xx",
    "http_error",
    "queue_full",
    "too_old",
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
        408 => Err("http_408"),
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

/// Whether a message didn't arrive, and so is worth sending again. Any other answer means that the receiver got it and said
/// no, or that the address is wrong. It would say the same about the same message an hour later.
fn didnt_arrive(reason: &str) -> bool {
    matches!(
        reason,
        "timeout"
            | "connect_failed"
            | "http_408"
            | "http_429"
            | "http_5xx"
            | "secret_unavailable"
            | "secret_too_short"
    )
}

/// What the audit log keeps. There's one entry for each message, once it's known how it ended, and never one for each try.
fn audit_outcome(
    id: Uuid,
    event: &str,
    tries: i32,
    outcome: Result<(), &str>,
) -> (&'static str, serde_json::Value) {
    let mut details = serde_json::json!({"event": event, "event_id": id, "tries": tries});
    match outcome {
        Ok(()) => ("notification.delivered", details),
        Err(reason) => {
            details["reason"] = reason.into();
            ("notification.failed", details)
        }
    }
}
/// What came of looking for something to send.
#[derive(Debug, PartialEq, Eq)]
pub enum Turn {
    Nothing,
    /// The receiver took it, or said no to it. Either way, it's out of the queue.
    Answered,
    /// It goes again later, unless that was the last try.
    Missed,
    /// It had waited for a day, so it wasn't sent.
    TooOld,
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
                        wake: Default::default(),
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

    /// Which organisations have somewhere to send messages.
    pub fn orgs(&self) -> impl Iterator<Item = Uuid> + '_ {
        self.0.keys().copied()
    }
    pub fn has(&self, org: Uuid) -> bool {
        self.0.contains_key(&org)
    }

    /// Saves the message in the background: whoever is signing never waits for that, or for a receiver.
    fn emit(&self, store: &Store, request: &SignRequest, event: Event) {
        let Some(org) = request.principal.as_ref().map(|p| p.org_id) else {
            return;
        };
        if !self.0.get(&org).is_some_and(|e| e.events.contains(&event)) {
            return;
        }
        let (endpoints, tenant) = (self.0.clone(), store.whole(org, Why::Webhooks));
        let message = Webhook {
            id: Uuid::new_v4(),
            event: event.as_str().into(),
            project: request.project,
            request: request.submission.request_id,
            tries: 0,
            age: 0,
            problem: None,
        };
        tokio::spawn(async move {
            let Some(endpoint) = endpoints.get(&org) else {
                return;
            };
            let m = &message;
            let save = || tenant.queue_webhook(m.id, &m.event, m.project, m.request, MOST_WAITING);
            let (tries, outcome) = match signing::persist(save, &signing::SAVE_AGAIN).await.0 {
                Ok(true) => {
                    endpoint.wake.notify_one();
                    return;
                }
                Ok(false) => (0, Err("queue_full")),
                // Nobody would hear at all otherwise. It may have been saved after all, and then it goes twice.
                Err(why) => {
                    tracing::warn!(%org, request = %m.request, %why, "couldn't save a webhook message, so it's only tried once");
                    (1, endpoint.send(org, m).await)
                }
            };
            let (action, details) = audit_outcome(m.id, &m.event, tries, outcome);
            let subject = m.request.to_string();
            let noted = tenant.record("system", action, &subject, details);
            if within(PATIENCE, noted).await.is_err() {
                tracing::warn!(%org, request = %m.request, "couldn't record whether a webhook message arrived");
            }
        });
    }

    /// Sends what's waiting for one organisation, until the server stops. An organisation with no receiver has one of these
    /// too, because its webhook may have been turned off while messages were waiting.
    pub async fn run(self, store: Store, org: Uuid) {
        const LOOK_AGAIN: Duration = Duration::from_secs(20);
        const NO_RECEIVER: Duration = Duration::from_secs(3600);
        let tenant = store.whole(org, Why::Webhooks);
        let mut misses = 0;
        loop {
            match within(PATIENCE, self.send_next(&tenant)).await {
                Ok(Turn::Answered) => misses = 0,
                Ok(Turn::TooOld) => {}
                Ok(Turn::Missed) => {
                    misses += 1;
                    tokio::time::sleep(pause(misses)).await;
                }
                Ok(Turn::Nothing) => match self.0.get(&org) {
                    Some(endpoint) => {
                        let _ = tokio::time::timeout(LOOK_AGAIN, endpoint.wake.notified()).await;
                    }
                    None => tokio::time::sleep(NO_RECEIVER).await,
                },
                Err(why) => {
                    tracing::warn!(%org, %why, "couldn't look for webhook messages to send; will retry");
                    tokio::time::sleep(LOOK_AGAIN).await;
                }
            }
        }
    }

    /// Sends one message, if one is due.
    pub async fn send_next(&self, tenant: &Whole) -> Result<Turn, brigalow_store::Error> {
        let org = tenant.org();
        let endpoint = self.0.get(&org);
        let Some(message) = tenant.due_webhook(GIVE_UP, endpoint.is_none()).await? else {
            return Ok(Turn::Nothing);
        };
        let m = &message;
        let (turn, tries, outcome) = match endpoint.filter(|_| m.age < GIVE_UP) {
            None => {
                let why = m.problem.as_deref().unwrap_or("too_old");
                (Turn::TooOld, m.tries, Err(why))
            }
            Some(endpoint) => match endpoint.send(org, m).await {
                Err(why) if didnt_arrive(why) => {
                    let wait = wait_after(m.tries);
                    if m.age + wait < GIVE_UP {
                        tenant.webhook_later(m.id, wait, why).await?;
                        return Ok(Turn::Missed);
                    }
                    (Turn::Missed, m.tries + 1, Err(why))
                }
                outcome => (Turn::Answered, m.tries + 1, outcome),
            },
        };
        if let Err(reason) = outcome {
            tracing::warn!(%org, request = %m.request, event = %m.event, reason, tries, "a webhook message won't be sent again");
        }
        let (action, details) = audit_outcome(m.id, &m.event, tries, outcome);
        // If this can't be saved, the message goes again in five minutes. That's why receivers have to look for repeats.
        let save = || tenant.webhook_done(m, action, details.clone());
        signing::persist(save, &signing::SAVE_AGAIN[..3]).await.0?;
        Ok(turn)
    }

    pub fn requested(&self, store: &Store, request: &SignRequest) {
        self.emit(store, request, Event::ApprovalRequested);
    }

    pub fn decided(&self, store: &Store, request: &SignRequest) {
        self.emit(store, request, Event::ApprovalDecided);
    }

    pub fn finished(&self, store: &Store, request: &SignRequest) {
        let event = match request.state {
            RequestState::Signed => Event::RequestSigned,
            RequestState::Rejected => Event::RequestRejected,
            RequestState::Failed => Event::RequestFailed,
            RequestState::Expired => Event::RequestExpired,
            _ => return,
        };
        self.emit(store, request, event);
    }
}
impl Endpoint {
    /// One try. The message says which request to look at and nothing about its contents.
    async fn send(&self, org: Uuid, message: &Webhook) -> Result<(), &'static str> {
        let body = serde_json::json!({
            "version":1,"event":message.event,"org":org,"request":message.request,"project":message.project,
            // The ID is the same for every try, so that the receiver knows it's had this one. The time is when this try was
            // sent, not when it happened: receivers refuse old messages, and this may have waited for hours.
            "event_id":message.id,"at":crate::auth::now()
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
            (408, "http_408"),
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
        let id = Uuid::from_u128(7);
        let (action, details) = audit_outcome(id, "request.signed", 3, Ok(()));
        assert_eq!(action, "notification.delivered");
        assert_eq!(
            details,
            serde_json::json!({"event": "request.signed", "event_id": id, "tries": 3})
        );

        let (action, details) = audit_outcome(id, "approval.requested", 1, Err("http_5xx"));
        assert_eq!(action, "notification.failed");
        assert_eq!(
            details,
            serde_json::json!({"event": "approval.requested", "event_id": id, "tries": 1, "reason": "http_5xx"})
        );
    }

    /// Only a message that nobody can have read goes again. A refusal would be the same the next time.
    #[test]
    fn what_didnt_arrive_goes_again_for_about_a_day() {
        let again: Vec<_> = FAILURE_REASONS
            .into_iter()
            .filter(|r| didnt_arrive(r))
            .collect();
        assert_eq!(
            again,
            [
                "timeout",
                "connect_failed",
                "http_408",
                "http_429",
                "http_5xx",
                "secret_unavailable",
                "secret_too_short"
            ]
        );
        let (mut at, mut waits) = (0, vec![]);
        while at + wait_after(waits.len() as i32) < GIVE_UP {
            waits.push(wait_after(waits.len() as i32));
            at += waits[waits.len() - 1];
        }
        assert_eq!(waits[..8], [60, 120, 240, 480, 960, 1920, 3600, 3600]);
        assert!(at > 23 * 3600 && at < GIVE_UP);
        assert_eq!(waits.len() + 1, 29, "the guide says how many tries");
        assert_eq!(wait_after(i32::MAX), 3600);
        assert_eq!(
            [1, 2, 5, 6, 60].map(|n| pause(n).as_secs()),
            [2, 4, 32, 60, 60]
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

    fn about(event: Event) -> Webhook {
        Webhook {
            id: Uuid::from_u128(4),
            event: event.as_str().into(),
            project: Uuid::from_u128(3),
            request: Uuid::from_u128(2),
            tries: 0,
            age: 0,
            problem: None,
        }
    }

    fn test_endpoint(url: &str, secret: Secret, timeout: Duration) -> Endpoint {
        Endpoint {
            wake: Default::default(),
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
            let outcome = endpoint.send(org, &about(Event::RequestSigned)).await;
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
                assert_eq!(parsed["event_id"], serde_json::json!(Uuid::from_u128(4)));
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
    async fn delivery_classifies_timeout_connect_and_secret_failures() {
        let org = Uuid::from_u128(1);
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
            slow.send(org, &about(Event::ApprovalRequested)).await,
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
                .send(org, &about(Event::ApprovalRequested))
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
                .send(org, &about(Event::ApprovalRequested))
                .await,
            Err("connect_failed")
        );
        let _ = bad_tls_server.await;

        // 3. Short secret refuses to send anything at all.
        let short = test_endpoint(
            &format!("http://127.0.0.1:{closed_port}/notify"),
            Secret::File(zeroize::Zeroizing::new("too-short".into())),
            Duration::from_secs(1),
        );
        assert_eq!(
            short.send(org, &about(Event::ApprovalRequested)).await,
            Err("secret_too_short")
        );

        // 4. Unavailable Key Vault secret returns secret_unavailable.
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
                .send(org, &about(Event::ApprovalRequested))
                .await,
            Err("secret_unavailable")
        );
        tokio::task::spawn_blocking(move || drop(missing_secret))
            .await
            .unwrap();
    }
}
