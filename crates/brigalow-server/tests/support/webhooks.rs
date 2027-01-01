//! AT-HOOK-01: a webhook message that doesn't arrive is sent again, and a receiver that's away for good costs nothing else.
use super::*;
use brigalow_core::policy::Policy;
use brigalow_server::notifications::{Config, Notifications, Turn};
use std::{io::BufRead, os::unix::fs::PermissionsExt, time::Duration};

/// The other system. `deploy/dev/test_notifications.py` follows the guide, and was written apart from Brigalow's own code.
struct Receiver {
    dir: tempfile::TempDir,
    _child: ChildGuard,
    config: Config,
}
impl Receiver {
    fn start(org: Uuid) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, auth::random_secret()).unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut child = ChildGuard(
            std::process::Command::new("python3")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../deploy/dev/test_notifications.py"
                ))
                .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
                .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
                .arg(dir.path())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut port = String::new();
        std::io::BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut port)
            .unwrap();
        let config = Config {
            org,
            url: format!("https://127.0.0.1:{}/notify", port.trim()),
            secret_url: None,
            client_id: None,
            secret_file: Some(secret),
            tls_ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
            events: vec!["request.signed".into()],
        };
        let made = Self {
            dir,
            _child: child,
            config,
        };
        made.answers("204");
        made
    }
    fn answers(&self, status: &str) {
        std::fs::write(self.dir.path().join("status"), status).unwrap();
    }
    /// What a server has in memory. Making another is what a restart does.
    fn server(&self) -> Notifications {
        Notifications::new(std::slice::from_ref(&self.config)).unwrap()
    }
    fn lines(&self, file: &str) -> Vec<String> {
        let text = std::fs::read_to_string(self.dir.path().join(file)).unwrap_or_default();
        text.lines().map(String::from).collect()
    }
}
fn use_these(f: &mut Fixture, notifications: Notifications) {
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications,
        store: f.store.clone(),
        identity: Some(f.identity.clone()),
        mode: Mode::Lab,
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
    });
}
/// Something that signs a new request each time, with nobody's approval.
struct Signer {
    path: String,
    policy: Uuid,
    who: (String, String),
}
impl Signer {
    async fn new(f: &Fixture) -> Self {
        let (org, project) = (f.orgs[0], f.objects[0][0]);
        let custodian = role_session(f, "hooks-c", vec![Role::KeyCustodian]).await;
        let admin = role_session(f, "hooks-a", vec![Role::OrgAdmin]).await;
        let key = json!({"algorithm":"p256","purpose":"test","offline":false});
        let path = format!("/v1/orgs/{org}/projects/{project}");
        let made = json_as(f, &format!("{path}/keys"), &custodian, key).await;
        assert_eq!(made.0, 201);
        let key: brigalow_core::keys::KeyRecord = serde_json::from_str(&made.2).unwrap();
        let id = key.key.id;
        let activate = format!("/v1/orgs/{org}/keys/{id}/activate");
        assert_eq!(json_as(f, &activate, &custodian, json!({})).await.0, 200);
        let policy = json!({"name":"hooks","key":id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled"});
        let made = json_as(f, &format!("{path}/policies"), &admin, policy).await;
        assert_eq!(made.0, 201);
        let policy: Policy = serde_json::from_str(&made.2).unwrap();
        Self {
            path: format!("{path}/sign-requests"),
            policy: policy.id,
            who: role_session(f, "hooks-s", vec![Role::Submitter]).await,
        }
    }
    async fn sign(&self, f: &Fixture) -> Uuid {
        let id = Uuid::new_v4();
        let request = json!({"request_id":id,"policy":self.policy,"digest_alg":"sha256","digest":vec![7;32],"artifact_name":"tool.bin","format":"raw"});
        assert_eq!(json_as(f, &self.path, &self.who, request).await.0, 201);
        id
    }
}
/// Waits for the message about this request to be in the queue, and says its ID.
async fn queued(f: &Fixture, request: Uuid) -> Uuid {
    for _ in 0..200 {
        let id = sqlx::query_scalar(
            "SELECT id FROM brigalow.webhook_outbox WHERE org_id=$1 AND request_id=$2",
        )
        .bind(f.orgs[0])
        .bind(request)
        .fetch_optional(&f.admin)
        .await
        .unwrap();
        if let Some(id) = id {
            return id;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no message for {request}");
}
async fn change(f: &Fixture, set: &'static str) {
    let sql = format!("UPDATE brigalow.webhook_outbox SET {set} WHERE org_id=$1");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(f.orgs[0])
        .execute(&f.admin)
        .await
        .unwrap();
}
/// As if the time for the next try had come.
async fn later(f: &Fixture) {
    change(f, "next_try=clock_timestamp()").await;
}
async fn waiting(f: &Fixture) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM brigalow.webhook_outbox WHERE org_id=$1")
        .bind(f.orgs[0])
        .fetch_one(&f.admin)
        .await
        .unwrap()
}
/// Every entry about a request's messages: what happened, why, and after how many tries.
async fn said(f: &Fixture, request: Uuid) -> Vec<(String, Option<String>, i64)> {
    let log = f
        .store
        .whole(f.orgs[0], brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    log.into_iter()
        .filter(|e| e.action.starts_with("notification.") && e.subject == request.to_string())
        .map(|e| {
            let reason = e.details["reason"].as_str().map(String::from);
            (
                e.action.clone(),
                reason,
                e.details["tries"].as_i64().unwrap(),
            )
        })
        .collect()
}
fn failed(reason: &str, tries: i64) -> Vec<(String, Option<String>, i64)> {
    vec![("notification.failed".into(), Some(reason.into()), tries)]
}
fn delivered(tries: i64) -> Vec<(String, Option<String>, i64)> {
    vec![("notification.delivered".into(), None, tries)]
}

#[tokio::test]
async fn at_hook_01_a_webhook_is_sent_again_until_it_arrives() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let receiver = Receiver::start(org);
    let first = receiver.server();
    use_these(&mut f, first.clone());
    let signer = Signer::new(&f).await;
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);

    // It fails twice, with a restart in between.
    receiver.answers("503");
    let file = signer.sign(&f).await;
    let message = queued(&f, file).await;
    assert_eq!(first.send_next(&tenant).await.unwrap(), Turn::Missed);
    assert_eq!(first.send_next(&tenant).await.unwrap(), Turn::Nothing);
    drop(first);
    let second = receiver.server();
    use_these(&mut f, second.clone());
    later(&f).await;
    assert_eq!(second.send_next(&tenant).await.unwrap(), Turn::Missed);
    let wait: i64 = sqlx::query_scalar("SELECT extract(epoch FROM next_try-clock_timestamp())::bigint FROM brigalow.webhook_outbox WHERE org_id=$1")
        .bind(org)
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert!(
        (100..=120).contains(&wait),
        "the second wait is longer: {wait}"
    );
    // The log has nothing yet, and the Overview does.
    assert_eq!(said(&f, file).await, []);
    let overview = |who: (String, String)| {
        let f = &f;
        async move {
            let path = format!("/orgs/{org}");
            let page = request(f, "GET", &path, Some(&who.0), None, None, Value::Null).await;
            assert_eq!(page.0, 200);
            page.2
        }
    };
    let admin = role_session(&f, "hooks-a", vec![Role::OrgAdmin]).await;
    let page = overview(admin.clone()).await;
    assert!(page.contains("1 message to your other system hasn’t arrived"));
    assert!(page.contains("The receiver answered with a server error (HTTP 5xx)."));
    let page = overview(signer.who.clone()).await;
    assert!(!page.contains("your other system"));

    // Then it answers, and the running server sends it by itself.
    receiver.answers("204");
    later(&f).await;
    let running = tokio::spawn(second.clone().run(f.store.clone(), org));
    for _ in 0..200 {
        if waiting(&f).await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    running.abort();
    let _ = running.await;
    assert_eq!(said(&f, file).await, delivered(3));
    assert_eq!(receiver.lines("arrivals"), vec![message.to_string(); 3]);
    // Every try had its own time and signature, or the receiver would have refused it as too old.
    let sent: Vec<Value> = receiver
        .lines("events.jsonl")
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(sent.len(), 3);
    assert!(sent
        .iter()
        .all(|e| e["request"] == json!(file) && e.as_object().unwrap().len() == 7));
    assert!(!overview(admin).await.contains("your other system"));

    // The receiver handles one, and its answer is lost. It comes again with the same ID, so it isn't handled twice.
    receiver.answers("lost");
    let file = signer.sign(&f).await;
    let message = queued(&f, file).await.to_string();
    assert_eq!(second.send_next(&tenant).await.unwrap(), Turn::Missed);
    receiver.answers("204");
    later(&f).await;
    assert_eq!(second.send_next(&tenant).await.unwrap(), Turn::Answered);
    assert_eq!(said(&f, file).await, delivered(2));
    assert_eq!(
        receiver.lines("arrivals")[3..],
        [message.clone(), message.clone()]
    );
    let handled = receiver.lines("events.jsonl");
    assert_eq!(handled.iter().filter(|l| l.contains(&message)).count(), 1);

    // A refusal isn't tried again. Too many requests, or a receiver that stopped waiting, is.
    for (answer, turn) in [
        ("403", Turn::Answered),
        ("408", Turn::Missed),
        ("429", Turn::Missed),
    ] {
        receiver.answers(answer);
        let file = signer.sign(&f).await;
        queued(&f, file).await;
        assert_eq!(second.send_next(&tenant).await.unwrap(), turn, "{answer}");
        let expected = match turn {
            Turn::Answered => failed("http_403", 1),
            _ => vec![],
        };
        assert_eq!(said(&f, file).await, expected, "{answer}");
    }
    assert_eq!(waiting(&f).await, 2);

    // Two servers run for a moment during an upgrade. Only one of them gets each message.
    later(&f).await;
    let take = || tenant.due_webhook(86_400, false);
    let (one, two, three) = tokio::join!(take(), take(), take());
    let mut got: Vec<_> = [one, two, three]
        .into_iter()
        .flat_map(|m| m.unwrap())
        .collect();
    while let Some(message) = take().await.unwrap() {
        got.push(message);
    }
    let ids: std::collections::BTreeSet<_> = got.iter().map(|m| m.id).collect();
    assert_eq!((got.len(), ids.len()), (2, 2));
    // Another organisation can't see them.
    later(&f).await;
    let other = f.store.whole(f.orgs[1], brigalow_store::Why::Tests);
    assert!(other.due_webhook(86_400, false).await.unwrap().is_none());
    f.store.close().await;
    f.admin.close().await;
}

#[tokio::test]
async fn at_hook_01_a_receiver_thats_away_for_good_costs_nothing_else() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let receiver = Receiver::start(org);
    let server = receiver.server();
    use_these(&mut f, server.clone());
    let signer = Signer::new(&f).await;
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);

    // It never answers in time. Were signing to wait for it, each file would take three seconds more.
    receiver.answers("slow");
    let running = tokio::spawn(server.clone().run(f.store.clone(), org));
    let began = std::time::Instant::now();
    let mut files = vec![];
    for _ in 0..10 {
        files.push(signer.sign(&f).await);
    }
    let took = began.elapsed();
    assert!(took < Duration::from_secs(15), "signing waited: {took:?}");
    for file in &files {
        queued(&f, *file).await;
    }
    running.abort();
    let _ = running.await;
    assert!(said(&f, files[9]).await.is_empty());

    // A day later: the last try is made, and then it's given up, with one entry for each message.
    sqlx::query("DELETE FROM brigalow.webhook_outbox WHERE org_id=$1")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let gone = Notifications::new(&[Config {
        url: format!("https://{}/notify", port.local_addr().unwrap()),
        ..receiver.config.clone()
    }])
    .unwrap();
    drop(port);
    use_these(&mut f, gone.clone());
    let last = signer.sign(&f).await;
    queued(&f, last).await;
    assert_eq!(gone.send_next(&tenant).await.unwrap(), Turn::Missed);
    assert_eq!(said(&f, last).await, []);
    change(
        &f,
        "next_try=clock_timestamp(), tries=28, created_at=clock_timestamp()-interval '23 hours 30 minutes'",
    )
    .await;
    assert_eq!(gone.send_next(&tenant).await.unwrap(), Turn::Missed);
    assert_eq!(said(&f, last).await, failed("connect_failed", 29));
    assert_eq!(waiting(&f).await, 0);

    // After more than a day, such as when the server was off or the database is an old copy, it isn't sent at all.
    receiver.answers("204");
    let before = receiver.lines("arrivals").len();
    let old = signer.sign(&f).await;
    queued(&f, old).await;
    change(&f, "created_at=clock_timestamp()-interval '25 hours'").await;
    assert_eq!(server.send_next(&tenant).await.unwrap(), Turn::TooOld);
    assert_eq!(said(&f, old).await, failed("too_old", 0));
    assert_eq!(receiver.lines("arrivals").len(), before);

    // If the webhook was turned off, messages from before don't stay for ever.
    let none = Notifications::default();
    let left = signer.sign(&f).await;
    queued(&f, left).await;
    assert_eq!(none.send_next(&tenant).await.unwrap(), Turn::Nothing);
    change(
        &f,
        "problem='timeout', tries=5, created_at=clock_timestamp()-interval '25 hours'",
    )
    .await;
    assert_eq!(none.send_next(&tenant).await.unwrap(), Turn::TooOld);
    assert_eq!(said(&f, left).await, failed("timeout", 5));

    // The queue has a limit. What comes after that is given up straight away, and files are still signed.
    sqlx::query(
        "INSERT INTO brigalow.webhook_outbox (org_id,id,event,project_id,request_id)
         SELECT $1, gen_random_uuid(), 'request.signed', $2, gen_random_uuid() FROM generate_series(1,5000)",
    )
    .bind(org)
    .bind(f.objects[0][0])
    .execute(&f.admin)
    .await
    .unwrap();
    let more = signer.sign(&f).await;
    for _ in 0..200 {
        if !said(&f, more).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(said(&f, more).await, failed("queue_full", 0));
    assert_eq!(waiting(&f).await, 5000);
    f.store.close().await;
    f.admin.close().await;
}
