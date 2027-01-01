//! AT-CERT-04: a certificate that its authority has revoked isn't used, and nothing is signed while nobody can say.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use brigalow_core::{
    intake::WithoutReview,
    keys::{KeyRecord, KeyState},
};
use brigalow_server::{
    intake::{Binding, Service},
    revocation::{Config, Lists},
    scanner::{Scanner, Target},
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
) -> (Uuid, (StatusCode, HeaderMap, String)) {
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let body = json!({"algorithm":"rsa3072","purpose":"intake","offline":false});
    let key = json_as(f, &keys, custodian, body).await.2;
    let key: KeyRecord = serde_json::from_str(&key).unwrap();
    let done = load_and_activate(f, org, key.key.id, custodian, secrets, serial).await;
    (key.key.id, done)
}
async fn load_and_activate(
    f: &Fixture,
    org: Uuid,
    key: Uuid,
    custodian: &(String, String),
    secrets: &Path,
    serial: &str,
) -> (StatusCode, HeaderMap, String) {
    let path = format!("/v1/orgs/{org}/keys/{key}");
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
    // Somebody looks at the keys in between, so the server remembers that nobody had revoked it then.
    let keys = fetch(f, custodian, &format!("/orgs/{org}/keys")).await.2;
    let keys = String::from_utf8(keys).unwrap();
    assert!(!keys.contains("Certificate revoked"));
    json_as(f, &format!("{path}/activate"), custodian, json!({})).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_cert_04_a_revoked_certificate_signs_nothing() {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let admin = role_session(&f, "revoked-admin", vec![Role::OrgAdmin]).await;
    let custodian = role_session(&f, "revoked-custodian", vec![Role::KeyCustodian]).await;
    let author = role_session(&f, "revoked-author", vec![Role::Submitter]).await;
    let author = &author;
    // A key that's in use before anybody looks at a list.
    let (in_use, made) = issue_and_activate(&f, org, project, &custodian, &secrets, "0x4D").await;
    assert_eq!(made.0, 200, "{}", made.2);
    let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
    let review = json!({"approvers":["role:approver"],"required":1,"ttl_seconds":600});
    for (name, approval) in [("revoked-auto", Value::Null), ("revoked-review", review)] {
        let body = json!({"name":name,"key":in_use,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":approval});
        let made = json_as(&f, &policies, &admin, body).await;
        assert_eq!(made.0, 201, "{}", made.2);
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let app = Router::new().route("/scan", axum::routing::post(super::intake::sandbox));
        axum::serve(listener, app).await.unwrap();
    });
    let scanner = move || {
        Scanner::new(Target::Http {
            url: url.parse().unwrap(),
            windows: None,
            token: "sandbox-token".to_string().into(),
        })
    };
    let scanner = tokio::task::spawn_blocking(scanner).await.unwrap().unwrap();
    let binding = Binding {
        org,
        project,
        auto_policy: "revoked-auto".into(),
        review_policy: "revoked-review".into(),
        macro_policy: None,
        program_policy: None,
        macros: false,
        programs: false,
        without_review: WithoutReview::Plain,
    };
    let service = Service::new(vec![binding], scanner, 3, 5).unwrap();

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
    f.router = application(server());
    let script = b"Write-Output 'is the certificate still good?'\r\n";
    let id = id_from(&upload(&f, author, &[("Ask-First.ps1", script)]).await.1);
    let signed = id;
    let told = settle(&f, author, id).await;
    let why = "Brigalow can\u{2019}t tell whether the signing certificate was revoked.";
    assert_eq!(told["waiting_for"], why, "{told}");
    let page = text(fetch(&f, &admin, &key_page).await.2);
    assert!(page.contains("can\u{2019}t tell whether this certificate was revoked"));
    assert!(page.contains(&format!("look at {address}.")));
    // Everybody it matters to sees that files wait: before uploading, and on the pages of whoever can do something.
    let scripts = text(fetch(&f, author, &format!("/orgs/{org}/scripts")).await.2);
    assert!(scripts.contains("Files have to wait before they\u{2019}re signed"));
    assert!(scripts.contains("You can still upload."));
    let home = format!("/orgs/{org}");
    let (keys_page, policies_page) = (format!("{home}/keys"), format!("{home}/policies"));
    for path in [&home, &keys_page, &policies_page] {
        let page = text(fetch(&f, &custodian, path).await.2);
        assert!(page.contains("data-tone=\"warn\" aria-labelledby=\"halt-heading\""));
        assert!(page.contains(&format!("look at {address}.")), "{path}");
    }
    assert!(!text(fetch(&f, author, &home).await.2).contains("halt-heading"));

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
    while settle(&f, author, id).await["status"] != "signed" {
        left -= 1;
        assert!(left > 0, "it wasn't signed once there was a list");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!text(fetch(&f, &admin, &key_page).await.2).contains("revoked-heading"));
    assert!(!text(fetch(&f, &admin, &home).await.2).contains("halt-heading"));

    // A new key with a certificate that isn't on the list can be activated. One that's on it can't, or while nobody can say.
    let (_, fine) = issue_and_activate(&f, org, project, &custodian, &secrets, "0x50").await;
    assert_eq!(fine.0, 200, "{}", fine.2);
    *published.lock().unwrap() = Some(list(&secrets, &["4D", "51"]));
    let revoked = server();
    f.router = application(revoked.clone());
    let (key, refused) = issue_and_activate(&f, org, project, &custodian, &secrets, "0x51").await;
    assert_eq!(refused.0, 409);
    assert!(refused.2.contains("has revoked this certificate"));
    let keys = text(fetch(&f, &custodian, &format!("/orgs/{org}/keys")).await.2);
    assert!(keys.contains("Certificate revoked"));
    // That was about the certificate. Another one for the same key is fine, without a restart.
    let other = load_and_activate(&f, org, key, &custodian, &secrets, "0x52").await;
    assert_eq!(other.0, 200, "{}", other.2);

    // The key in use is on it too. Nothing more is signed, and people see that before they upload.
    let script = b"Write-Output 'too late'\r\n";
    let id = id_from(&upload(&f, author, &[("Too-Late.ps1", script)]).await.1);
    let told = settle(&f, author, id).await;
    assert_eq!(told["status"], "failed", "{told}");
    let asked = tenant.sign_request(id).await.unwrap().unwrap();
    assert_eq!(asked.failure.as_deref(), Some("certificate_revoked"));
    assert!(asked.output.is_none());
    let page = text(fetch(&f, &admin, &key_page).await.2);
    assert!(page.contains("The authority has revoked this certificate"));
    // The key is off now, as if a custodian had done it: nobody gets what it signed, and people see that before they upload.
    let key = tenant.key(in_use).await.unwrap().unwrap();
    assert_eq!(key.state, KeyState::Disabled);
    let copy = format!("/orgs/{org}/scripts/{signed}/download");
    assert_eq!(fetch(&f, author, &copy).await.0, 409);
    let page = text(fetch(&f, author, &format!("/orgs/{org}/scripts")).await.2);
    assert!(page.contains("Your organisation has turned off a signing key."));
    // Everybody who looks after keys or checks on them sees why, at the top of the Overview, and on Keys and Policies. A
    // server that has just started knows it too, even one that doesn't look at lists any more.
    let auditor = role_session(&f, "revoked-auditor", vec![Role::Auditor]).await;
    let manager = role_session(&f, "revoked-manager", vec![Role::ProjectAdmin]).await;
    let mut without = server();
    without.portal.revocation = None;
    for state in [revoked.clone(), server(), without] {
        f.router = application(state);
        for who in [&admin, &custodian, &auditor, &manager] {
            let page = text(fetch(&f, who, &home).await.2);
            assert!(page.contains("data-tone=\"bad\" aria-labelledby=\"halt-heading\""));
            assert!(page.contains("Nothing can be signed right now"));
            assert!(page.contains("The authority has revoked the signing certificate"));
            assert!(page.contains(&format!("{key_page}\">Open the key</a>")));
        }
        let page = text(fetch(&f, &custodian, &keys_page).await.2);
        assert!(page.contains("halt-heading") && page.contains(">Revoked</span>"));
        let page = text(fetch(&f, &admin, &policies_page).await.2);
        assert!(page.contains("halt-heading"));
        let badge = ">Disabled</span><small>Certificate revoked</small>";
        assert_eq!(page.matches(badge).count(), 2, "{page}");
        assert!(!text(fetch(&f, author, &home).await.2).contains("halt-heading"));
    }
    f.router = application(revoked.clone());

    // An older list that somebody puts in the way changes nothing, even for a server that has just started, and even if the key
    // was somehow on again.
    let on = "UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{state}','\"active\"') WHERE org_id=$1 AND id=$2";
    let turn_on = || sqlx::query(on).bind(org).bind(in_use).execute(&f.admin);
    turn_on().await.unwrap();
    *published.lock().unwrap() = Some(list(&secrets, &[]));
    f.router = application(server());
    let script = b"Write-Output 'an older list'\r\n";
    let id = id_from(&upload(&f, author, &[("Older-List.ps1", script)]).await.1);
    assert_eq!(settle(&f, author, id).await["status"], "failed");
    let events = tenant.key_events(in_use).await.unwrap();
    let count = |action: &str| events.iter().filter(|e| e.action == action).count();
    assert_eq!(
        count("key.certificate_revoked"),
        1,
        "it's written down once"
    );
    assert_eq!(count("key.disabled"), 2);
}

/// Opening a page about keys doesn't read an organisation's whole audit log. Row security can keep an index from being used
/// without saying so, so this asks the database as the server's own role.
#[tokio::test]
async fn at_cert_05_a_long_log_doesnt_slow_down_the_keys() {
    use brigalow_store::keys::{KEY_EVENTS, REVOKED_CERTIFICATES};
    let f = fixture().await;
    let org = f.orgs[0];
    // Nothing of this is kept.
    let mut tx = f.admin.begin().await.unwrap();
    for (action, from, to) in [
        ("script.downloaded", 1, 20_000),
        ("key.created", 20_001, 20_020),
    ] {
        sqlx::query(
            "INSERT INTO brigalow.audit_entries (org_id, seq, entry)
             SELECT $1, n, json_build_object('org_id', $1::uuid, 'seq', n, 'action', $2::text, 'subject', n::text, 'at', 0)
             FROM generate_series($3::bigint + 1000000, $4::bigint + 1000000) n",
        )
        .bind(org)
        .bind(action)
        .bind(from)
        .bind(to)
        .execute(&mut *tx)
        .await
        .unwrap();
    }
    for setup in [
        "ANALYZE brigalow.audit_entries".to_string(),
        "SET LOCAL ROLE brigalow_app".into(),
        format!("SELECT set_config('brigalow.org_id', '{org}', true)"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(setup))
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    for query in [
        KEY_EVENTS.replace("$2", "'1020005'"),
        REVOKED_CERTIFICATES.into(),
    ] {
        let explain = format!("EXPLAIN {}", query.replace("$1", &format!("'{org}'")));
        let plan: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(explain))
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        let plan = plan.join("\n");
        assert!(plan.contains("audit_key_events"), "{plan}");
    }
    tx.rollback().await.unwrap();
}
