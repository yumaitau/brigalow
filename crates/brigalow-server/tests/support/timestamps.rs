//! AT-SIGN-06: several timestamp services. If one is away, the next is asked. A wrong answer is never used.
use super::*;
use brigalow_core::{
    keys::KeyRecord,
    policy::{Policy, RequestState, SignRequest},
};
use brigalow_crypto::timestamp::Client;
use brigalow_server::timestamps::Services;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

const ARTIFACT: &[u8] = b"Signed while one timestamp service is away";

/// The test service at each of these addresses, in this order.
pub(crate) fn services(addresses: &[String], waits: usize) -> Services {
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let client = |address: &String| {
        Client::new(
            address,
            Some(&std::fs::read(secrets.join("ca.crt")).unwrap()),
            std::fs::read(secrets.join("tsa.der")).unwrap(),
            vec![std::fs::read(secrets.join("ca.der")).unwrap()],
        )
        .unwrap()
    };
    let mut all = Services::new(addresses.iter().map(client).collect());
    all.waits = vec![Duration::from_millis(20); waits];
    all
}
pub(crate) fn address(path: &str) -> String {
    format!("{}/{path}", std::env::var("BRIGALOW_TEST_TSA_URL").unwrap())
}
/// A server that uses these services.
fn with(f: &Fixture, tsa: Services) -> Router {
    application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: Some(tsa),
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
    })
}
/// Sends a hash as a build does, waits for the end of it, and gives back the request and what the audit log says.
async fn build(f: &Fixture, who: &(String, String), policy: Uuid) -> (SignRequest, Value) {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let id = Uuid::new_v4();
    let sent = json!({"request_id":id,"policy":policy,"digest_alg":"sha256","digest":Sha256::digest(ARTIFACT).to_vec(),
        "artifact_name":"artifact.bin","format":"raw"});
    let submit = format!("/v1/orgs/{org}/projects/{project}/sign-requests");
    let answer = json_as(f, &submit, who, sent).await;
    let done = finished(f, org, id).await;
    let expected = if done.state == RequestState::Signed {
        201
    } else {
        502
    };
    assert_eq!(answer.0, expected, "{}", answer.2);
    let log = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    let action = format!("request.{}", done.state.as_str());
    let entry = log
        .into_iter()
        .find(|e| e.action == action && e.subject == id.to_string());
    (done, entry.unwrap().details)
}
/// OpenSSL accepts the signature, and the timestamp that covers it.
fn checks_out(public: &[u8], done: &SignRequest) {
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let place = tempfile::tempdir().unwrap();
    let d = place.path();
    for (name, bytes) in [
        ("artifact", ARTIFACT),
        ("public.der", public),
        ("signature", done.output.as_deref().unwrap()),
        ("token", done.timestamp.as_deref().unwrap()),
    ] {
        std::fs::write(d.join(name), bytes).unwrap();
    }
    let signature = "dgst -sha256 -verify public.der -keyform DER -signature signature artifact";
    openssl_in(d, &signature.split(' ').collect::<Vec<_>>());
    let (ca, tsa) = (secrets.join("ca.crt"), secrets.join("tsa.pem"));
    let timestamp = "ts -verify -in token -token_in -data signature -CAfile";
    let mut timestamp: Vec<_> = timestamp.split(' ').collect();
    timestamp.extend([ca.to_str().unwrap(), "-untrusted", tsa.to_str().unwrap()]);
    openssl_in(d, &timestamp);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_sign_06_the_next_timestamp_service_steps_in() {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let custodian = role_session(&f, "stamp-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "stamp-admin", vec![Role::OrgAdmin]).await;
    let sender = role_session(&f, "stamp-sender", vec![Role::Submitter]).await;
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let asked = json!({"algorithm":"p256","purpose":"test","offline":false});
    let made = json_as(&f, &keys, &custodian, asked).await;
    assert_eq!(made.0, 201, "{}", made.2);
    let key: KeyRecord = serde_json::from_str(&made.2).unwrap();
    let activate = format!("/v1/orgs/{org}/keys/{}/activate", key.key.id);
    assert_eq!(json_as(&f, &activate, &custodian, json!({})).await.0, 200);
    let mut policies = vec![];
    for timestamp in ["required", "optional", "disabled"] {
        let policy = json!({"name":format!("stamp-{timestamp}"),"key":key.key.id,"purpose":"test","claims":{},
            "algorithms":["p256"],"timestamp":timestamp});
        let path = format!("/v1/orgs/{org}/projects/{project}/policies");
        let made = json_as(&f, &path, &admin, policy).await;
        assert_eq!(made.0, 201, "{}", made.2);
        policies.push(serde_json::from_str::<Policy>(&made.2).unwrap().id);
    }
    let [required, optional, disabled] = policies[..] else {
        panic!()
    };
    let name = |n: usize, all: &Services| all.names()[n - 1].clone();
    let good = std::env::var("BRIGALOW_TEST_TSA_URL").unwrap();

    // The first is away. The second gives the timestamp, and the audit log says which it was.
    let mut two = services(&[address("down"), good.clone()], 3);
    two.rest = Duration::from_millis(1);
    f.router = with(&f, two.clone());
    let (done, log) = build(&f, &sender, required).await;
    assert_eq!(done.state, RequestState::Signed);
    checks_out(&key.public_key, &done);
    assert_eq!(
        log,
        json!({"reason":null,"timestamp_service":name(2, &two)})
    );

    // The first takes the connection and then says nothing. The build that waits still gets its signature, and the next
    // build doesn't have to wait for that one.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = silent.local_addr().unwrap().port();
    let two = services(&[format!("https://127.0.0.1:{port}"), good.clone()], 3);
    f.router = with(&f, two.clone());
    for (least, most) in [(5, 12), (0, 5)] {
        let started = Instant::now();
        let (done, _) = build(&f, &sender, required).await;
        let took = started.elapsed().as_secs();
        assert!((least..most).contains(&took), "it took {took} seconds");
        assert_eq!(done.state, RequestState::Signed);
        checks_out(&key.public_key, &done);
    }
    drop(silent);

    // The first sends an answer with a bad signature. It isn't used, and the audit log names who sent it.
    let two = services(&[address("bad-signature"), good.clone()], 3);
    f.router = with(&f, two.clone());
    let (done, log) = build(&f, &sender, required).await;
    checks_out(&key.public_key, &done);
    let both = json!({"reason":null,"timestamp_service":name(2, &two),"timestamp_untrusted":[name(1, &two)]});
    assert_eq!(log, both);
    let page = request(
        &f,
        "GET",
        &format!("/orgs/{org}/audit"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert!(
        page.2
            .contains("sent an answer that couldn\u{2019}t be trusted. Timestamp from"),
        "{}",
        page.2
    );

    // Every one is away, so a build gets the error it always has.
    f.router = with(&f, services(&[address("down"), address("down")], 3));
    let (done, log) = build(&f, &sender, required).await;
    assert_eq!(done.failure.as_deref(), Some("timestamp_unavailable"));
    assert!(done.output.is_none() && done.timestamp.is_none());
    assert_eq!(log, json!({"reason":"timestamp_unavailable"}));
    // With nobody to ask after a wrong answer, it's refused, and not as an outage.
    let two = services(&[address("bad-signature"), address("down")], 3);
    f.router = with(&f, two.clone());
    let (done, log) = build(&f, &sender, required).await;
    assert_eq!(done.failure.as_deref(), Some("timestamp_untrusted"));
    assert!(done.output.is_none() && done.timestamp.is_none());
    assert_eq!(log["timestamp_untrusted"], json!([name(1, &two)]));
    // A policy that doesn't insist still signs, without one. One that never wants a timestamp asks nobody.
    for policy in [optional, disabled] {
        let (done, log) = build(&f, &sender, policy).await;
        assert!(done.output.is_some() && done.timestamp.is_none());
        assert_eq!(log.get("timestamp_untrusted").is_some(), policy == optional);
    }

    // The first is back. The test service turns two of three away at this address, so the second is used until it's asked again.
    let mut two = services(&[address("busy"), good], 0);
    two.rest = Duration::from_millis(1);
    f.router = with(&f, two.clone());
    let mut used = vec![];
    for _ in 0..12 {
        let (_, log) = build(&f, &sender, required).await;
        used.push(log["timestamp_service"].clone());
        if used.contains(&name(1, &two)) && used.contains(&name(2, &two)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        used.contains(&name(1, &two)) && used.contains(&name(2, &two)),
        "{used:?}"
    );
    f.store.close().await;
    f.admin.close().await;
}
