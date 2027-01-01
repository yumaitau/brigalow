//! AT-TEAM-19 and 20: a project that can't sign yet, and one whose key somebody turned off where it's kept. Inside `roles.rs`, which
//! has the two teams.
use super::super::{folders, intake::upload};
use super::*;
use brigalow_crypto::{Algorithm, DigestAlgorithm, Error, Key, KeyBackend, Result};
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
};

/// A vault where somebody can turn a key off without telling Brigalow.
struct Vault {
    keys: Arc<dyn KeyBackend>,
    off: Arc<Mutex<BTreeSet<Uuid>>>,
}
impl KeyBackend for Vault {
    fn generate(&self, algorithm: Algorithm, purpose: brigalow_core::Purpose) -> Result<Key> {
        self.keys.generate(algorithm, purpose)
    }
    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        self.keys.public_key(key)
    }
    fn sign_digest(&self, key: &Key, hash: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        match self.off.lock().unwrap().contains(&key.id) {
            true => Err(Error::Backend),
            false => self.keys.sign_digest(key, hash, digest),
        }
    }
    fn disable(&self, key: &Key) -> Result<()> {
        self.keys.disable(key)
    }
    fn off_where_kept(&self) -> BTreeSet<Uuid> {
        self.off.lock().unwrap().clone()
    }
    fn is_lab(&self) -> bool {
        true
    }
}
impl Teams {
    async fn files_in(&self, project: Uuid) -> i64 {
        let all = "SELECT count(*) FROM brigalow.script_intakes WHERE org_id=$1 AND project_id=$2";
        let all = sqlx::query_scalar(all).bind(self.org).bind(project);
        all.fetch_one(&self.f.admin).await.unwrap()
    }
    async fn makes(&self, project: Uuid, name: &str, key: Uuid, rule: Value) {
        let policies = format!("/v1/orgs/{}/projects/{project}/policies", self.org);
        let new = json!({"name":name,"key":key,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":rule});
        let made = json_as(&self.f, &policies, &self.admin, new).await;
        assert_eq!(made.0, 201, "{}", made.2);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_19_a_project_that_cant_sign_yet_takes_no_files() {
    let mut t = Teams::new(1).await;
    let library = t.all().create_project("fixture", "Library").await.unwrap();
    let uploads = [t.payroll, t.finance, library].map(|project| {
        let one = json!({"org":t.org,"project":project,"auto_policy":"team-auto","review_policy":"team-review"});
        serde_json::from_value(one).unwrap()
    });
    let service = Service::new(uploads.into(), scanner().await, 3, 5).unwrap();
    t.f.router = application(state(&t.f, service));
    let lib = team(&t.f, "lib", &[(Role::Submitter, library)]).await;
    let both = [(Role::Submitter, library), (Role::Submitter, t.payroll)];
    let both = team(&t.f, "bea", &both).await;

    // The API, the page and a folder all say who has to do what. Nothing is kept, so nothing ends as a failure later.
    let who_does_what = "A key custodian has to add the project\u{2019}s signing key, and then an administrator has to make its policies.";
    let (status, answer) = t.sends(&lib, library, "Early.ps1", "Get-Date").await;
    assert_eq!((status, &answer["code"]), (422, &json!("not_set_up")));
    let why = answer["error"].as_str().unwrap();
    assert!(why.starts_with("Files for this project can\u{2019}t be signed yet."));
    assert!(why.contains(who_does_what) && why.ends_with("Send it again after that."));
    let payroll = std::mem::replace(&mut t.f.objects[0][0], library);
    let file: &[u8] = b"Get-Date";
    let sent = upload(&t.f, &lib, &[("Early.ps1", file)]).await;
    assert_eq!(sent.0, 422);
    assert!(sent.2.contains(who_does_what), "{}", sent.2);
    t.f.objects[0][0] = payroll;
    let (status, made) = folders::create(&t.f, &lib, &lib.1, library, "Early").await;
    assert_eq!(status, 201);
    let folder = made["id"].as_str().unwrap().parse().unwrap();
    let (status, answer) = folders::add(&t.f, &lib, folder, "Early.ps1", Ok(file)).await;
    assert_eq!((status, &answer["result"]), (200, &json!("left_out")));
    assert!(answer.to_string().contains(who_does_what), "{answer}");
    assert_eq!(t.files_in(library).await, 0);

    // They read it before they send anything. Whoever can send to two reads which one, and the other teams hear nothing.
    let page = t.page(&lib, "/scripts").await;
    assert!(page.contains("Files can\u{2019}t be signed here yet") && page.contains(who_does_what));
    let page = t.page(&both, "/scripts").await;
    assert!(page.contains("Files for Library can\u{2019}t be signed yet"));
    for who in [&t.pat, &t.fay] {
        let page = t.page(who, "/scripts").await;
        assert!(!page.contains("no-key-heading") && !page.contains("Library"));
    }
    let (_, now) = t.sent(&t.pat, t.payroll, "Fine.ps1", "Get-Date").await;
    assert_eq!(now, "signed");
    // AT-POL-08: administrators see it by project, and only what's missing.
    let policies = t.page(&t.admin, "/policies").await;
    let line =
        "<strong>Library:</strong> <code>team-auto</code> and <code>team-review</code>. A key custodian has to";
    assert!(policies.contains(line) && policies.contains("A project isn\u{2019}t ready"));
    assert!(!policies.contains("<strong>Payroll") && !policies.contains("<strong>Finance"));
    for path in ["", "/keys"] {
        let page = t.page(&t.admin, path).await;
        assert!(page.contains("unready-heading") && page.contains("<strong>Library:</strong>"));
    }

    // With a key, it's an administrator's turn. With one policy, what it can't sign yet is only some files.
    let custodian = role_session(&t.f, "cara", vec![Role::KeyCustodian]).await;
    let key = upload_key_in(&t.f, &custodian, library).await;
    let (status, answer) = t.sends(&lib, library, "Early.ps1", "Get-Date").await;
    let why = answer["error"].as_str().unwrap();
    assert!(
        status == 422
            && why
                .contains("yet. An administrator still has to make the project\u{2019}s policies.")
    );
    let rule = json!({"approvers":["role:approver"],"required":1,"ttl_seconds":600});
    t.makes(library, "team-review", key, rule).await;
    let page = t.page(&lib, "/scripts").await;
    assert!(page.contains("Some files can\u{2019}t be signed yet"));
    let (_, now) = t.sent(&lib, library, "Risky.ps1", "RISKY").await;
    assert_eq!(now, "awaiting_approval");
    t.makes(library, "team-auto", key, Value::Null).await;
    let (_, now) = t.sent(&lib, library, "Early.ps1", "Get-Date").await;
    assert_eq!(now, "signed");
    for (who, path) in [(&lib, "/scripts"), (&t.admin, ""), (&t.admin, "/policies")] {
        let page = t.page(who, path).await;
        let hints = ["no-key-heading", "unready-heading", "missing-heading"];
        assert!(!hints.iter().any(|h| page.contains(h)), "{path}");
    }
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_20_a_key_thats_off_in_the_vault_stops_one_team() {
    let mut t = Teams::new(1).await;
    let off = Arc::new(Mutex::new(BTreeSet::new()));
    t.f.keys.backend = Arc::new(Vault {
        keys: t.f.keys.backend.clone(),
        off: off.clone(),
    });
    let uploads = [t.payroll, t.finance].map(|project| {
        let one = json!({"org":t.org,"project":project,"auto_policy":"team-auto","review_policy":"team-review"});
        serde_json::from_value(one).unwrap()
    });
    let service = Service::new(uploads.into(), scanner().await, 3, 5).unwrap();
    let server = state(&t.f, service);
    t.f.router = application(server.clone());
    let health = || async {
        let (status, body) = t.get(&t.admin, "/healthz").await;
        (status, serde_json::from_str::<Value>(&body).unwrap())
    };
    assert!(health().await.1.get("keys_off").is_none());
    off.lock().unwrap().insert(t.keys[1]);

    // Finance's file waits, and isn't signed with Payroll's key. Payroll's is signed as usual.
    let (ledger, now) = t.sent(&t.fay, t.finance, "Ledger.ps1", "Get-Date").await;
    assert_eq!(now, "awaiting_approval");
    let request = t.all().sign_request(ledger).await.unwrap().unwrap();
    assert_eq!(request.failure.as_deref(), Some("signing_unavailable"));
    assert!(request.output.is_none());
    let (_, now) = t.sent(&t.pat, t.payroll, "Fine.ps1", "Get-Date").await;
    assert_eq!(now, "signed");

    // Finance reads why, and can still send. Payroll hears nothing about it.
    let page = t.page(&t.fay, "/scripts").await;
    assert!(page.contains("Files have to wait before they\u{2019}re signed"));
    assert!(page.contains("turned off where your organisation keeps it"));
    assert!(!t.page(&t.pat, "/scripts").await.contains("no-key-heading"));
    // Whoever looks after keys sees which one, and the site says it's well, with one key off.
    for path in ["", "/keys", "/policies"] {
        let page = t.page(&t.admin, path).await;
        assert!(page.contains("No other key is used instead."), "{path}");
        assert!(page.contains(&t.keys[1].to_string()), "{path}");
    }
    let keys = t.page(&t.admin, "/keys").await;
    assert_eq!(keys.matches("Off where it\u{2019}s kept").count(), 1);
    for (key, said) in [(t.keys[1], true), (t.keys[0], false)] {
        let page = t.page(&t.admin, &format!("/keys/{key}")).await;
        assert_eq!(page.contains("kept-off-heading"), said);
    }
    let (status, said) = health().await;
    assert_eq!((status, &said["status"]), (200, &json!("ok")));
    assert_eq!(said["keys_off"], 1);

    // Somebody turns it on again. The same file is signed, with Finance's own key.
    off.lock().unwrap().clear();
    sqlx::query(
        "UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
    )
    .bind(t.org)
    .bind(ledger)
    .execute(&t.f.admin)
    .await
    .unwrap();
    brigalow_server::signing::recover_jobs(&server, t.org)
        .await
        .unwrap();
    let done = finished(&t.f, t.org, ledger).await;
    assert_eq!(done.state, brigalow_core::policy::RequestState::Signed);
    assert_eq!(done.key.unwrap().key.id, t.keys[1]);
    assert!(!t.page(&t.admin, "/keys").await.contains("halt-heading"));
    t.close().await;
}
