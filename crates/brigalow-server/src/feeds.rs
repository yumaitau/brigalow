//! Sends every audit entry to the operator's SIEM, in order, starting from the first one. Progress
//! is kept in the database and only moves once the SIEM has accepted an entry. After an outage or a
//! restart it carries on where it stopped, so an entry can arrive twice but is never skipped.
//! `seq` is unique within an organisation, for removing repeats.
use brigalow_core::audit::Entry;
use brigalow_store::{within, Store, Whole, PATIENCE};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;
use zeroize::Zeroizing;

const BATCH: i64 = 500;
/// Azure Monitor accepts 1 MB in one call. Stay under it everywhere.
const MAX_BODY: usize = 800_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub org: Uuid,
    /// Shown on the audit log page. Renaming a feed starts it again from the first entry.
    pub name: String,
    pub to: To,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum To {
    /// HTTP Event Collector. `url` ends in /services/collector/event.
    Splunk {
        url: String,
        token_file: PathBuf,
        tls_ca_file: Option<PathBuf>,
    },
    /// Azure Monitor's Logs Ingestion API, which fills a Log Analytics table Sentinel can read.
    Sentinel {
        endpoint: String,
        rule_id: String,
        stream: String,
        client_id: Uuid,
    },
    /// A JSON array of entries, for anything else that accepts HTTPS.
    Https {
        url: String,
        token_file: PathBuf,
        tls_ca_file: Option<PathBuf>,
    },
    /// RFC 5424 messages over TLS (RFC 5425). Syslog sends no receipts, so an entry lost by the
    /// receiver can't be noticed here.
    Syslog {
        host: String,
        #[serde(default = "syslog_port")]
        port: u16,
        tls_ca_file: PathBuf,
    },
}
fn syslog_port() -> u16 {
    6514
}
enum Route {
    Http {
        client: reqwest::Client,
        url: url::Url,
        kind: Http,
    },
    Syslog {
        name: tokio_rustls::rustls::pki_types::ServerName<'static>,
        address: (String, u16),
        tls: tokio_rustls::TlsConnector,
    },
}
enum Http {
    Splunk(Zeroizing<String>),
    Bearer(Zeroizing<String>),
    Azure(Arc<brigalow_crypto::azure::ManagedIdentity>),
}
pub struct Feed {
    pub org: Uuid,
    pub name: String,
    /// What it is, for people.
    pub kind: &'static str,
    /// Where it goes: a host, or a table.
    pub destination: String,
    route: Route,
}
fn https(value: &str) -> Result<url::Url, &'static str> {
    url::Url::parse(value)
        .ok()
        .filter(|u| {
            u.scheme() == "https"
                && u.host_str().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
        })
        .ok_or("SIEM address must be HTTPS without credentials, query or fragment")
}
fn host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(Into::into))
        .unwrap_or_default()
}
fn client(ca: Option<&PathBuf>) -> Result<reqwest::Client, &'static str> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20));
    if let Some(path) = ca {
        builder = crate::config::add_ca_bundle(builder, path).map_err(|_| "invalid SIEM TLS CA")?;
    }
    builder.build().map_err(|_| "cannot build SIEM client")
}
fn token(path: &std::path::Path) -> Result<Zeroizing<String>, &'static str> {
    let token = crate::config::secret_file(path).map_err(|_| "cannot read SIEM token")?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("invalid SIEM token");
    }
    Ok(Zeroizing::new(token))
}
fn syslog_tls(ca: &std::path::Path) -> Result<tokio_rustls::TlsConnector, &'static str> {
    use tokio_rustls::rustls::{
        crypto::ring,
        pki_types::{pem::PemObject, CertificateDer},
        ClientConfig, RootCertStore,
    };
    let bytes = crate::config::pem_file(ca).map_err(|_| "cannot read SIEM TLS CA")?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        roots
            .add(cert.map_err(|_| "invalid SIEM TLS CA")?)
            .map_err(|_| "invalid SIEM TLS CA")?;
    }
    if roots.is_empty() {
        return Err("invalid SIEM TLS CA");
    }
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| "cannot build SIEM client")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config).into())
}
pub fn build(configs: &[Config]) -> Result<Vec<Arc<Feed>>, &'static str> {
    let mut seen = std::collections::BTreeSet::new();
    configs
        .iter()
        .map(|config| {
            if config.org.is_nil() {
                return Err("SIEM requires a valid organisation");
            }
            let named = !config.name.trim().is_empty()
                && config.name.chars().count() <= 80
                && !config.name.chars().any(char::is_control);
            if !named || !seen.insert((config.org, &config.name)) {
                return Err("each SIEM needs its own name");
            }
            let (kind, route) = match &config.to {
                To::Splunk {
                    url,
                    token_file,
                    tls_ca_file,
                } => (
                    "Splunk",
                    Route::Http {
                        client: client(tls_ca_file.as_ref())?,
                        url: https(url)?,
                        kind: Http::Splunk(token(token_file)?),
                    },
                ),
                To::Https {
                    url,
                    token_file,
                    tls_ca_file,
                } => (
                    "HTTPS",
                    Route::Http {
                        client: client(tls_ca_file.as_ref())?,
                        url: https(url)?,
                        kind: Http::Bearer(token(token_file)?),
                    },
                ),
                To::Sentinel {
                    endpoint,
                    rule_id,
                    stream,
                    client_id,
                } => {
                    let plain = |v: &str| {
                        !v.is_empty()
                            && v.len() <= 256
                            && v.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    };
                    if client_id.is_nil() || !plain(rule_id) || !plain(stream) {
                        return Err("invalid Sentinel rule or stream");
                    }
                    let mut url = https(endpoint)?;
                    url.set_path(&format!("/dataCollectionRules/{rule_id}/streams/{stream}"));
                    url.set_query(Some("api-version=2023-01-01"));
                    let identity =
                        crate::config::managed_identity(*client_id, "https://monitor.azure.com")
                            .map_err(|_| "managed identity unavailable")?;
                    (
                        "Microsoft Sentinel",
                        Route::Http {
                            client: client(None)?,
                            url,
                            kind: Http::Azure(Arc::new(identity)),
                        },
                    )
                }
                To::Syslog {
                    host,
                    port,
                    tls_ca_file,
                } => {
                    if *port == 0 || host.is_empty() {
                        return Err("invalid syslog host or port");
                    }
                    (
                        "Syslog",
                        Route::Syslog {
                            name: host.clone().try_into().map_err(|_| "invalid syslog host")?,
                            address: (host.clone(), *port),
                            tls: syslog_tls(tls_ca_file)?,
                        },
                    )
                }
            };
            Ok(Arc::new(Feed {
                org: config.org,
                name: config.name.clone(),
                kind,
                destination: match &config.to {
                    To::Splunk { url, .. } | To::Https { url, .. } => host(url),
                    To::Sentinel { stream, .. } => {
                        format!("{}_CL", stream.trim_start_matches("Custom-"))
                    }
                    To::Syslog { host, port, .. } => format!("{host}, port {port}"),
                },
                route,
            }))
        })
        .collect()
}
/// RFC 3339 with milliseconds, in UTC.
pub(crate) fn timestamp(ms: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}
/// The entry with its hashes intact, plus names a person or a search can recognise.
fn event(entry: &Entry, name: Option<&brigalow_store::people::Person>) -> Value {
    json!({
        "TimeGenerated": timestamp(entry.at),
        "Product": "Brigalow",
        "Organisation": entry.org_id,
        "Seq": entry.seq,
        "Actor": entry.actor,
        "ActorName": name.map(|n| &n.name),
        "ActorLogin": name.and_then(|n| n.login.as_ref()),
        "Action": entry.action,
        "Subject": entry.subject,
        "Details": entry.details,
        "PrevHash": entry.prev_hash,
        "EntryHash": entry.entry_hash,
    })
}
/// One RFC 5424 message, with the length in front that TLS transport needs.
fn syslog_line(entry: &Entry, event: &Value) -> Vec<u8> {
    let action: String = entry
        .action
        .chars()
        .filter(char::is_ascii_graphic)
        .take(32)
        .collect();
    // Facility 13 (log audit), severity 6 (informational).
    let message = format!(
        "<110>1 {} brigalow brigalow - {} - {event}",
        timestamp(entry.at),
        if action.is_empty() { "-" } else { &action },
    );
    format!("{} {message}", message.len()).into_bytes()
}
/// Waits for the other end to finish reading and close. Closing first would leave its last TLS messages unread
/// here, and then the operating system resets the connection, which throws away entries it hadn't read yet.
async fn received(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> std::io::Result<()> {
    let finished = async {
        let mut ignored = [0; 1024];
        loop {
            match stream.read(&mut ignored).await {
                Ok(0) => return Ok(()),
                Ok(_) => {}
                // It closed without saying goodbye first, which is common.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    };
    // Some receivers keep connections open. Everything has been read here by then, so closing is safe.
    tokio::time::timeout(Duration::from_secs(5), finished)
        .await
        .unwrap_or(Ok(()))
}
impl Feed {
    /// Whether the other end says when it has an entry.
    pub fn confirms(&self) -> bool {
        matches!(self.route, Route::Http { .. })
    }
    async fn send(&self, entries: &[(&Entry, Value)]) -> Result<(), &'static str> {
        match &self.route {
            Route::Http { client, url, kind } => {
                let request = client.post(url.clone());
                let request = match kind {
                    Http::Splunk(token) => {
                        let body: String = entries
                            .iter()
                            .map(|(entry, event)| {
                                json!({"time": entry.at as f64 / 1000.0, "source": "brigalow",
                                       "sourcetype": "brigalow:audit", "event": event})
                                .to_string()
                            })
                            .collect();
                        request
                            .header("authorization", format!("Splunk {}", token.as_str()))
                            .header("content-type", "application/json")
                            .body(body)
                    }
                    Http::Bearer(token) => request
                        .bearer_auth(token.as_str())
                        .json(&entries.iter().map(|(_, e)| e).collect::<Vec<_>>()),
                    Http::Azure(identity) => {
                        let identity = identity.clone();
                        let token = tokio::task::spawn_blocking(move || identity.token())
                            .await
                            .ok()
                            .and_then(Result::ok)
                            .ok_or("Azure didn\u{2019}t give Brigalow a sign-in token.")?;
                        request
                            .bearer_auth(token.as_str())
                            .json(&entries.iter().map(|(_, e)| e).collect::<Vec<_>>())
                    }
                };
                let status = request
                    .send()
                    .await
                    .map_err(|_| {
                        "It can\u{2019}t be reached, or its certificate isn\u{2019}t trusted."
                    })?
                    .status();
                match status.as_u16() {
                    200..=299 => Ok(()),
                    401 | 403 => Err("It refused Brigalow\u{2019}s credentials."),
                    404 => Err("Its address is wrong. It answered \u{201c}not found\u{201d}."),
                    413 => Err("It said the message was too big."),
                    429 | 503 => Err("It\u{2019}s too busy to accept more."),
                    _ => Err("It answered with an error."),
                }
            }
            Route::Syslog { name, address, tls } => {
                let work = async {
                    let tcp = tokio::net::TcpStream::connect(address).await?;
                    let mut stream = tls.connect(name.clone(), tcp).await?;
                    for (entry, event) in entries {
                        stream.write_all(&syslog_line(entry, event)).await?;
                    }
                    stream.flush().await?;
                    stream.shutdown().await?;
                    received(&mut stream).await
                };
                tokio::time::timeout(Duration::from_secs(20), work)
                    .await
                    .ok()
                    .and_then(|r: std::io::Result<()>| r.ok())
                    .ok_or("It can\u{2019}t be reached, or its certificate isn\u{2019}t trusted.")
            }
        }
    }
    /// Sends what's new. Returns whether there may be more.
    pub async fn deliver(&self, tenant: &Whole) -> Result<bool, brigalow_store::Error> {
        let after = tenant.feed(&self.name).await?.seq;
        let entries = tenant.audit_page(after, BATCH).await?;
        if entries.is_empty() {
            return Ok(false);
        }
        let mut actors: Vec<String> = entries.iter().map(|e| e.actor.clone()).collect();
        actors.sort_unstable();
        actors.dedup();
        let people = tenant.people(&actors).await?;
        let mut batch: Vec<(&Entry, Value)> = vec![];
        let mut size = 0;
        for entry in &entries {
            let event = event(entry, people.get(&entry.actor));
            // Splunk adds about 80 bytes of its own around each event.
            let length = event.to_string().len() + 100;
            if !batch.is_empty() && size + length > MAX_BODY {
                if !self.send_and_note(tenant, &batch).await? {
                    return Ok(false);
                }
                batch.clear();
                size = 0;
            }
            size += length;
            batch.push((entry, event));
        }
        Ok(self.send_and_note(tenant, &batch).await? && entries.len() as i64 == BATCH)
    }
    async fn send_and_note(
        &self,
        tenant: &Whole,
        batch: &[(&Entry, Value)],
    ) -> Result<bool, brigalow_store::Error> {
        match self.send(batch).await {
            Ok(()) => {
                if let Some((e, _)) = batch.last() {
                    let last = i64::try_from(e.seq).map_err(|_| brigalow_store::Error::Invalid)?;
                    tenant.feed_sent(&self.name, last).await?;
                }
                Ok(true)
            }
            Err(problem) => {
                tenant.feed_failed(&self.name, problem).await?;
                Ok(false)
            }
        }
    }
}
/// Far longer than one delivery takes. Without it, a connection that goes quiet would stop the feed until a restart.
const LONGEST: Duration = Duration::from_secs(15 * 60);
/// Runs until the server stops. A SIEM that's down is tried again every few seconds at first, then
/// every five minutes.
pub async fn run(store: Store, feed: Arc<Feed>) {
    let tenant = store.whole(feed.org, brigalow_store::Why::Siem);
    let mut wait = Duration::from_secs(5);
    loop {
        // Entries that were sent but not noted go again. They have the same number, so a SIEM can tell.
        let more = within(LONGEST, feed.deliver(&tenant))
            .await
            .unwrap_or(false);
        let failing = match within(PATIENCE, tenant.feed(&feed.name)).await {
            Ok(state) => state.failing_since.is_some(),
            Err(_) => true,
        };
        wait = if failing {
            tracing::warn!(feed = %feed.name, "SIEM delivery failing; will retry");
            (wait * 2).min(Duration::from_secs(300))
        } else {
            Duration::from_secs(5)
        };
        if failing || !more {
            tokio::time::sleep(wait).await;
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    /// The samples in the assurance folder are what really leaves Brigalow: same fields, and hashes that fit together.
    /// To write them again: BRIGALOW_SAMPLES=1 cargo test -p brigalow-server --lib sample_events
    #[test]
    fn sample_events_in_the_documents_are_what_is_sent() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/assurance/audit-events.md"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let id = |n: u128| Uuid::from_u128(0x5f0c_0000_0000_4000_8000_0000_0000_0000 + n);
        let (org, file) = (id(1), id(2).to_string());
        let people = |name: &str| brigalow_store::people::Person {
            name: format!("{name} Example"),
            login: Some(format!("{}@agency.example", name.to_lowercase())),
            shared: false,
            address_moved: false,
        };
        let roles = json!({"roles":["approver"],"file_types":null,"blocked":false,
            "was":{"roles":[],"file_types":null,"blocked":false},"sessions_ended":1});
        let events = [
            (
                "Somebody signs in",
                "Alex",
                "credential.issued",
                id(3).to_string(),
                json!({"kind":"session"}),
            ),
            (
                "Somebody without a role tries to sign in",
                "Jo",
                "access.refused",
                "jo".into(),
                json!({"reason":"no_role"}),
            ),
            (
                "A setting changes",
                "Priya",
                "retention.changed",
                org.to_string(),
                json!({"signed_days":365,"other_days":30,"starts_at":1_798_848_000,"was":{"signed_days":null,"other_days":null}}),
            ),
            (
                "Somebody gets another role",
                "Priya",
                "access.changed",
                "alex".into(),
                roles,
            ),
            (
                "Somebody downloads a list",
                "Priya",
                "export.made",
                org.to_string(),
                json!({"file":"brigalow-users.csv","sha256":"9f2c".repeat(16)}),
            ),
            (
                "A reviewer decides",
                "Alex",
                "approval.decided",
                file,
                json!({"decision":"approve","reason":null}),
            ),
        ];
        let (mut previous, mut samples) = (brigalow_core::audit::GENESIS.to_string(), vec![]);
        for (n, (title, who, action, subject, details)) in events.into_iter().enumerate() {
            let event = brigalow_core::audit::Event {
                org_id: org,
                at: 1_798_761_600_000 + n as i64 * 61_007,
                actor: who.to_lowercase(),
                action: action.into(),
                subject,
                details,
            };
            let entry = Entry::new(n as u64 + 1, previous, event).unwrap();
            previous = entry.entry_hash.clone();
            let json = serde_json::to_string_pretty(&super::event(&entry, Some(&people(who))));
            samples.push(format!("### {title}\n\n```json\n{}\n```\n", json.unwrap()));
        }
        let samples = samples.join("\n");
        let (start, end) = ("<!-- samples -->\n", "<!-- end of samples -->");
        let (before, rest) = text.split_once(start).unwrap();
        let (now, after) = rest.split_once(end).unwrap();
        if std::env::var_os("BRIGALOW_SAMPLES").is_some() {
            return std::fs::write(path, format!("{before}{start}{samples}{end}{after}")).unwrap();
        }
        assert_eq!(now, samples);
    }

    fn entry() -> Entry {
        let event = brigalow_core::audit::Event {
            org_id: Uuid::from_u128(1),
            at: 1_798_000_500_123,
            actor: "sam".into(),
            action: "script.uploaded".into(),
            subject: "x".into(),
            details: json!({"name":"Caf\u{e9}.ps1\n<13>1 forged"}),
        };
        Entry::new(1, brigalow_core::audit::GENESIS.to_string(), event).unwrap()
    }
    #[test]
    fn syslog_messages_are_framed_and_cannot_be_split() {
        let entry = entry();
        let line = syslog_line(&entry, &event(&entry, None));
        let text = String::from_utf8(line).unwrap();
        let (length, message) = text.split_once(' ').unwrap();
        assert_eq!(length.parse::<usize>().unwrap(), message.len());
        assert!(message.starts_with(
            "<110>1 2026-12-23T04:35:00.123Z brigalow brigalow - script.uploaded - {"
        ));
        assert!(!message.contains('\n'));
    }
    #[test]
    fn events_keep_what_proves_the_log_is_intact() {
        let entry = entry();
        let event = event(&entry, None);
        assert_eq!(event["Seq"], 1);
        assert_eq!(event["EntryHash"], entry.entry_hash);
        assert_eq!(event["PrevHash"], entry.prev_hash);
        assert_eq!(event["Details"], entry.details);
    }
    #[test]
    fn only_https_without_credentials_is_accepted() {
        for bad in [
            "http://siem.example/x",
            "https://user:pass@siem.example/x",
            "https://siem.example/x?token=1",
            "siem.example",
        ] {
            assert!(https(bad).is_err(), "{bad}");
        }
        assert!(https("https://siem.example:8088/services/collector/event").is_ok());
    }
    #[test]
    fn rejects_zero_syslog_port_and_malformed_sentinel_config() {
        let org = Uuid::from_u128(1);
        assert!(build(&[Config {
            org,
            name: "syslog".into(),
            to: To::Syslog {
                host: "siem.example".into(),
                port: 0,
                tls_ca_file: PathBuf::from("/nonexistent"),
            },
        }])
        .is_err());
        assert!(build(&[Config {
            org,
            name: "sentinel".into(),
            to: To::Sentinel {
                endpoint: "https://dce.eastus-1.ingest.monitor.azure.com/unexpected".into(),
                rule_id: "dcr-123".into(),
                stream: "Custom-Brigalow".into(),
                client_id: Uuid::from_u128(2),
            },
        }])
        .is_err());
        assert!(build(&[Config {
            org,
            name: "sentinel".into(),
            to: To::Sentinel {
                endpoint: "https://dce.eastus-1.ingest.monitor.azure.com".into(),
                rule_id: "dcr-123".into(),
                stream: "Custom-Brigalow".into(),
                client_id: Uuid::nil(),
            },
        }])
        .is_err());
    }
}
