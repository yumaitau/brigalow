//! AT-POL-05: a policy chooses the hash in its signatures, and macros keep SHA-256.
use super::intake::{fetch, id_from, settle, upload, upload_from};
use super::*;
use brigalow_core::keys::DigestAlgorithm;
use brigalow_crypto::{
    authenticode::Comments,
    office::sample::Sample,
    program::sample::Installer,
    verify::{verify_office_macro, verify_powershell, verify_program},
};
use brigalow_server::intake::{Binding, Service};

pub(crate) async fn a_policy_chooses_the_hash(
    f: &mut Fixture,
    service: &Service,
    author: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let project = service.bindings[0].project;
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let usual = tenant.policy_named(project, "scripts-auto").await.unwrap();
    let usual = usual.unwrap();
    assert!(usual.digest.is_usual());
    let admin = role_session(f, "hash-admin", vec![Role::OrgAdmin]).await;
    let api = format!("/v1/orgs/{org}/projects/{project}/policies");
    let asks = |name: &str, purpose: &str, digest: &str, approval: Value| {
        json!({"name":name,"key":usual.key,"purpose":purpose,"claims":{},"algorithms":["rsa3072"],
            "timestamp":"disabled","approval":approval,"digest":digest})
    };
    // Only the three that the page offers, and only for uploaded files.
    for (purpose, digest) in [("intake", "sha1"), ("intake", "md5"), ("test", "sha384")] {
        let body = asks("refused", purpose, digest, Value::Null);
        let status = json_as(f, &api, &admin, body).await.0;
        assert!(status.is_client_error(), "{purpose} {digest} {status}");
    }
    let review = json!({"approvers":["script-reviewer"],"required":1,"ttl_seconds":600});
    for (name, digest, approval) in [
        ("hash-auto", "sha384", Value::Null),
        ("hash-review", "sha512", review),
    ] {
        let made = json_as(f, &api, &admin, asks(name, "intake", digest, approval)).await;
        assert_eq!(made.0, 201, "{}", made.2);
    }
    let page = fetch(f, &admin, &format!("/orgs/{org}/policies")).await.2;
    let page = String::from_utf8(page).unwrap();
    assert_eq!(page.matches("and macros with SHA-256.").count(), 2);
    assert!(page.contains("Signs with SHA-384") && page.contains("Signs with SHA-512"));

    let chosen = service.bindings.iter().map(|b| Binding {
        auto_policy: "hash-auto".into(),
        review_policy: "hash-review".into(),
        ..b.clone()
    });
    let chosen = Service {
        bindings: std::sync::Arc::new(chosen.collect()),
        ..service.clone()
    };
    let router = application(AppState {
        intake: Some(chosen),
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: None,
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
    });
    let before = std::mem::replace(&mut f.router, router);

    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let anchors = [std::fs::read(secrets.join("ca.der")).unwrap()];
    let now = std::time::SystemTime::now();
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let script = b"Write-Output 'signed with a longer hash'\r\n";
    let id = id_from(&upload(f, author, &[("Longer.ps1", script)]).await.1);
    assert_eq!(settle(f, author, id).await["status"], "signed");
    let path = format!("/orgs/{org}/scripts/{id}/download");
    let (_, _, signed) = fetch(f, author, &path).await;
    let is = verify_powershell(Comments::Hash, &signed, &anchors, now).unwrap();
    assert_eq!(is.hash, DigestAlgorithm::Sha384);

    let msi = Installer {
        maker: "Example Department, hashes",
        files: vec![("hash.exe", 100)],
        ..Default::default()
    }
    .build();
    let code = "Sub Longer()\r\n    Range(\"A1\").Value = 384\r\nEnd Sub\r\n";
    let book = Sample::new("xlsm", code).build();
    for (name, file) in [("Hash.msi", &msi), ("Hash.xlsm", &book)] {
        let from = "Built by the Tools team";
        let id = id_from(&upload_from(f, author, from, &[(name, file)]).await.1);
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
        let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
        let done = json_as(f, &decide, reviewer, json!({"decision":"approve"})).await;
        assert!(done.0.is_success(), "{name}: {}", done.2);
        assert_eq!(settle(f, author, id).await["status"], "signed", "{name}");
        let path = format!("/orgs/{org}/scripts/{id}/download");
        let signed = fetch(f, author, &path).await.2;
        let (is, hash) = match name {
            "Hash.msi" => (
                verify_program(name, &signed, &anchors, now).unwrap(),
                DigestAlgorithm::Sha512,
            ),
            _ => (
                verify_office_macro(name, &signed, &anchors, now).unwrap(),
                DigestAlgorithm::Sha256,
            ),
        };
        assert_eq!(is.hash, hash, "{name}");
    }
    f.router = before;
}
