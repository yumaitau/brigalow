//! AT-CERT-04: a certificate that its authority has revoked isn't used, and nothing is signed while nobody can say.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use brigalow_core::keys::KeyRecord;
use brigalow_server::{
    intake::Service,
    revocation::{Config, Lists},
};
use std::{
    path::Path,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

/// The list the test authority would publish, with these serial numbers on it.
fn list(secrets: &Path, revoked: &[&str]) -> Vec<u8> {
    let temp = tempfile::tempdir().unwrap();
    let d = temp.path();
    let lines = revoked.iter().map(|serial| {
        format!("R\t300101000000Z\t260101000000Z\t{serial}\tunknown\t/CN=Script test\n")
    });
    std::fs::write(d.join("index"), lines.collect::<String>()).unwrap();
    std::fs::write(d.join("number"), "01\n").unwrap();
    std::fs::write(d.join("cnf"), "[ca]\ndefault_ca=it\n[it]\ndatabase=index\ncrlnumber=number\ndefault_md=sha256\ndefault_crl_days=1\n").unwrap();
    let made = Command::new("openssl")
        .current_dir(d)
        .args("ca -gencrl -config cnf -out pem -cert".split(' '))
        .arg(secrets.join("ca.crt"))
        .arg("-keyfile")
        .arg(secrets.join("ca.key"))
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&made.stderr).into_owned();
    assert!(made.status.success(), "{said}");
    std::fs::read(d.join("pem")).unwrap()
}

/// Makes a key, has the test authority issue its certificate with this serial number, and tries to activate it.
async fn issue_and_activate(
    f: &Fixture,
    org: Uuid,
    project: Uuid,
    custodian: &(String, String),
    secrets: &Path,
    serial: &str,
) -> (StatusCode, HeaderMap, String) {
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let body = json!({"algorithm":"rsa3072","purpose":"intake","offline":false});
    let key = json_as(f, &keys, custodian, body).await.2;
    let key: KeyRecord = serde_json::from_str(&key).unwrap();
    let path = format!("/v1/orgs/{org}/keys/{}", key.key.id);
    let body = json!({"subject":"CN=Script test"});
    let csr = json_as(f, &format!("{path}/csr"), custodian, body).await.2;
    let csr: Value = serde_json::from_str(&csr).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let d = temp.path();
    std::fs::write(d.join("csr"), csr["csr"].as_str().unwrap()).unwrap();
    std::fs::write(d.join("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    let made = Command::new("openssl")
        .current_dir(d)
        .args("x509 -req -in csr -days 1 -extfile ext -outform DER -out leaf".split(' '))
        .args(["-set_serial", serial, "-CA"])
        .arg(secrets.join("ca.crt"))
        .arg("-CAkey")
        .arg(secrets.join("ca.key"))
        .output()
        .unwrap();
    assert!(made.status.success());
    let chain = json!({"chain":[std::fs::read(d.join("leaf")).unwrap()]});
    let loaded = json_as(f, &format!("{path}/certificate"), custodian, chain).await;
    assert_eq!(loaded.0, 200, "{}", loaded.2);
    json_as(f, &format!("{path}/activate"), custodian, json!({})).await
}

pub(crate) async fn a_revoked_certificate_signs_nothing(
    f: &mut Fixture,
    service: &Service,
    author: &(String, String),
) {
    let org = f.orgs[0];
    let project = service.bindings[0].project;
    let tenant = f.store.tenant(org);
    let policy = tenant.policy_named(project, "scripts-auto").await.unwrap();
    let in_use = policy.unwrap().key;
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let admin = role_session(f, "revoked-admin", vec![Role::OrgAdmin]).await;
    let custodian = role_session(f, "revoked-custodian", vec![Role::KeyCustodian]).await;

    // The authority's own server. Without a list, it says that it's busy.
    let published: Arc<Mutex<Option<Vec<u8>>>> = Default::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}/ca.crl", listener.local_addr().unwrap());
    let now = published.clone();
    let answer = move || {
        let list = now.lock().unwrap().clone();
        async move { list.ok_or(StatusCode::SERVICE_UNAVAILABLE) }
    };
    tokio::spawn(async move {
        let app = Router::new().route("/ca.crl", axum::routing::get(answer));
        axum::serve(listener, app).await.unwrap();
    });
    // Each one starts with nothing, so it asks straight away.
    let (store, keys, identity) = (f.store.clone(), f.keys.clone(), f.identity.clone());
    let server = || {
        let config = Config {
            lists: vec![address.clone()],
        };
        AppState {
            intake: Some(service.clone()),
            portal: brigalow_server::portal::Portal {
                revocation: Lists::new(&config).unwrap(),
                ..Default::default()
            },
            workers: Default::default(),
            rate_limit: ROOMY,
            gates: Default::default(),
            notifications: Default::default(),
            tsa: None,
            keys: Some(keys.clone()),
            store: store.clone(),
            mode: Mode::Lab,
            identity: Some(identity.clone()),
        }
    };
    let key_page = format!("/orgs/{org}/keys/{in_use}");
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();

    // Nobody can say, so it waits, and its author sees why.
    let before = std::mem::replace(&mut f.router, application(server()));
    let script = b"Write-Output 'is the certificate still good?'\r\n";
    let id = id_from(&upload(f, author, &[("Ask-First.ps1", script)]).await.1);
    let told = settle(f, author, id).await;
    let why = "Brigalow can\u{2019}t tell whether the signing certificate was revoked.";
    assert_eq!(told["waiting_for"], why, "{told}");
    let page = text(fetch(f, &admin, &key_page).await.2);
    assert!(page.contains("can\u{2019}t tell whether this certificate was revoked"));
    assert!(page.contains(&format!("look at {address}.")));

    // Once there's a list, it's signed with no help from anybody.
    *published.lock().unwrap() = Some(list(&secrets, &[]));
    let good = server();
    f.router = application(good.clone());
    sqlx::query(
        "UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
    )
    .bind(org)
    .bind(id)
    .execute(&f.admin)
    .await
    .unwrap();
    brigalow_server::signing::recover_jobs(&good, org)
        .await
        .unwrap();
    let mut left = 100;
    while settle(f, author, id).await["status"] != "signed" {
        left -= 1;
        assert!(left > 0, "it wasn't signed once there was a list");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!text(fetch(f, &admin, &key_page).await.2).contains("revoked"));

    // A new key with a certificate that isn't on the list can be activated. One that's on it can't, or while nobody can say.
    let fine = issue_and_activate(f, org, project, &custodian, &secrets, "0x50").await;
    assert_eq!(fine.0, 200, "{}", fine.2);
    *published.lock().unwrap() = Some(list(&secrets, &["4D", "51"]));
    let revoked = server();
    f.router = application(revoked.clone());
    let refused = issue_and_activate(f, org, project, &custodian, &secrets, "0x51").await;
    assert_eq!(refused.0, 409);
    assert!(refused.2.contains("has revoked this certificate"));

    // The key in use is on it too. Nothing more is signed, and people see that before they upload.
    let script = b"Write-Output 'too late'\r\n";
    let id = id_from(&upload(f, author, &[("Too-Late.ps1", script)]).await.1);
    let told = settle(f, author, id).await;
    assert_eq!(told["status"], "failed", "{told}");
    let asked = tenant.sign_request(id).await.unwrap().unwrap();
    assert_eq!(asked.failure.as_deref(), Some("certificate_revoked"));
    assert!(asked.output.is_none());
    let page = text(fetch(f, &admin, &key_page).await.2);
    assert!(page.contains("The authority has revoked this certificate"));
    let page = text(
        fetch(f, author, &format!("/orgs/{org}/scripts/new"))
            .await
            .2,
    );
    assert!(page.contains("The certificate authority has revoked a signing certificate."));
    // An older list that somebody puts in the way changes nothing, even for a server that has just started.
    *published.lock().unwrap() = Some(list(&secrets, &[]));
    f.router = application(server());
    let script = b"Write-Output 'an older list'\r\n";
    let id = id_from(&upload(f, author, &[("Older-List.ps1", script)]).await.1);
    assert_eq!(settle(f, author, id).await["status"], "failed");
    let events = tenant.key_events(in_use).await.unwrap();
    let noted = events
        .iter()
        .filter(|e| e.action == "key.certificate_revoked");
    assert_eq!(noted.count(), 1, "it's written down once");
    f.router = before;
}
