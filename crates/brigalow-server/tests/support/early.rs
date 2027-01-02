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
    /// Off as far as Brigalow knows, and on again once it asks.
    back: Arc<Mutex<BTreeSet<Uuid>>>,
}
impl KeyBackend for Vault {
    fn generate(&self, algorithm: Algorithm, purpose: brigalow_core::Purpose) -> Result<Key> {
        self.keys.generate(algorithm, purpose)
    }
    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        if self.back.lock().unwrap().remove(&key.id) {
            self.off.lock().unwrap().remove(&key.id);
        }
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
        back: Default::default(),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_20_email_when_a_teams_key_is_off() {
    let mut t = Teams::new(1).await;
    let off = Arc::new(Mutex::new(BTreeSet::new()));
    t.f.keys.backend = Arc::new(Vault {
        keys: t.f.keys.backend.clone(),
        off: off.clone(),
        back: Default::default(),
    });
    let uploads = [t.payroll, t.finance].map(|project| {
        let one = json!({"org":t.org,"project":project,"auto_policy":"team-auto","review_policy":"team-review"});
        serde_json::from_value(one).unwrap()
    });
    let service = Service::new(uploads.into(), scanner().await, 3, 5).unwrap();
    let mut server = state(&t.f, service);
    let outside = tokio::task::block_in_place(Outside::start);
    let mailer = tokio::task::block_in_place(|| outside.mailer(t.org));
    server.portal.mail = vec![mailer.clone()];
    let tenant = t.all();

    // Org-wide roles who should hear (unblocked admins and key custodians with an email address).
    for (actor, name, login, roles) in [
        ("priya", "Priya", "priya@example.test", vec![Role::OrgAdmin]),
        (
            "cara",
            "Cara",
            "cara@example.test",
            vec![Role::KeyCustodian],
        ),
        (
            "dana",
            "Dana",
            "dana@example.test",
            vec![Role::OrgAdmin, Role::KeyCustodian],
        ),
        ("eli", "Eli", "eli", vec![Role::KeyCustodian]),
        (
            "blocked-custodian",
            "Blocked",
            "blocked-custodian@example.test",
            vec![Role::KeyCustodian],
        ),
        ("leaver", "Leaver", "leaver@example.test", vec![]),
        (
            "org-auditor",
            "Org Auditor",
            "org-auditor@example.test",
            vec![Role::Auditor],
        ),
    ] {
        tenant
            .remember_person(actor, name, Some(login), &roles)
            .await
            .unwrap();
    }
    tenant
        .set_access(
            "priya",
            "blocked-custodian",
            &brigalow_store::access::Access {
                blocked: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    // Team-scoped managers and auditors in both Finance and Payroll must never receive key-off emails.
    for (actor, roles) in [
        ("fin-mgr", &[(Role::ProjectAdmin, t.finance)][..]),
        ("fin-aud", &[(Role::Auditor, t.finance)][..]),
        ("pay-mgr", &[(Role::ProjectAdmin, t.payroll)][..]),
        ("pay-aud", &[(Role::Auditor, t.payroll)][..]),
    ] {
        team(&t.f, actor, roles).await;
    }

    // Drain any pre-existing certificate expiry emails while both keys are on.
    mailer.plan(&server, &tenant).await.unwrap();
    mailer.deliver(&server, &tenant, 0).await.unwrap();

    // Turn Finance's key off in the vault. Only unblocked org admins and key custodians with an email hear, once.
    let mark = outside.sent().len();
    off.lock().unwrap().insert(t.keys[1]);
    for _ in 0..3 {
        mailer.plan(&server, &tenant).await.unwrap();
        mailer.deliver(&server, &tenant, 0).await.unwrap();
    }
    let mut sent = outside.sent()[mark..].to_vec();
    sent.sort();
    let recipients: Vec<&str> = sent.iter().map(|(to, ..)| to.as_str()).collect();
    assert_eq!(
        recipients,
        [
            "cara@example.test",
            "dana@example.test",
            "priya@example.test"
        ],
        "{sent:?}"
    );
    let key_link = format!("https://brigalow.test/orgs/{}/keys/{}", t.org, t.keys[1]);
    let key_short = &t.keys[1].to_string()[..8];
    let payroll_short = &t.keys[0].to_string()[..8];
    for (_, subject, body) in &sent {
        assert_eq!(
            subject,
            "A signing key for Finance is off where it\u{2019}s kept"
        );
        assert!(body.contains(&key_link) && body.contains(">Open the key<"));
        assert!(body.contains(key_short) && body.contains("Finance"));
        assert!(
            body.contains("No other key is used instead")
                || body.contains("no other key is used instead")
        );
        assert!(body.contains("SOP 8"));
        assert!(!body.contains(payroll_short));
    }

    // A simulated server restart while the key is still off must not repeat the email.
    let mark = outside.sent().len();
    let restarted = tokio::task::block_in_place(|| outside.mailer(t.org));
    restarted.plan(&server, &tenant).await.unwrap();
    restarted.deliver(&server, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());

    // Turning the key back on and later off again alerts once more.
    off.lock().unwrap().clear();
    restarted.plan(&server, &tenant).await.unwrap();
    restarted.deliver(&server, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());
    off.lock().unwrap().insert(t.keys[1]);
    for _ in 0..2 {
        restarted.plan(&server, &tenant).await.unwrap();
        restarted.deliver(&server, &tenant, 0).await.unwrap();
    }
    let mut again = outside.sent()[mark..].to_vec();
    again.sort();
    let recipients: Vec<&str> = again.iter().map(|(to, ..)| to.as_str()).collect();
    assert_eq!(
        recipients,
        [
            "cara@example.test",
            "dana@example.test",
            "priya@example.test"
        ]
    );

    // Turning the key back on, restarting while it's on, and turning it off again still alerts.
    let mark = outside.sent().len();
    off.lock().unwrap().clear();
    let after_restart = tokio::task::block_in_place(|| outside.mailer(t.org));
    after_restart.plan(&server, &tenant).await.unwrap();
    after_restart.deliver(&server, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());
    off.lock().unwrap().insert(t.keys[1]);
    after_restart.plan(&server, &tenant).await.unwrap();
    after_restart.deliver(&server, &tenant, 0).await.unwrap();
    assert_eq!(outside.sent()[mark..].len(), 3);

    // Late email (AT-MAIL-03): if the key comes back on before delivery, no stale email is sent.
    let mark = outside.sent().len();
    off.lock().unwrap().clear();
    after_restart.plan(&server, &tenant).await.unwrap();
    off.lock().unwrap().insert(t.keys[1]);
    after_restart.plan(&server, &tenant).await.unwrap();
    assert!(tenant.mail_status().await.unwrap().waiting > 0);
    off.lock().unwrap().clear();
    after_restart.deliver(&server, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 0);

    // Late email: if a custodian loses their role before delivery, they do not receive it.
    off.lock().unwrap().insert(t.keys[1]);
    after_restart.plan(&server, &tenant).await.unwrap();
    tenant
        .remember_person("cara", "Cara", Some("cara@example.test"), &[Role::Auditor])
        .await
        .unwrap();
    after_restart.deliver(&server, &tenant, 0).await.unwrap();
    let mut after_loss = outside.sent()[mark..].to_vec();
    after_loss.sort();
    let recipients: Vec<&str> = after_loss.iter().map(|(to, ..)| to.as_str()).collect();
    assert_eq!(recipients, ["dana@example.test", "priya@example.test"]);

    // Late email + already disabled in Brigalow: disabling the key in Brigalow drops waiting alerts
    // and never queues new key-off alerts for that disabled key.
    let mark = outside.sent().len();
    off.lock().unwrap().clear();
    after_restart.plan(&server, &tenant).await.unwrap();
    off.lock().unwrap().insert(t.keys[1]);
    after_restart.plan(&server, &tenant).await.unwrap();
    sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{state}','\"disabled\"') WHERE org_id=$1 AND id=$2")
        .bind(t.org)
        .bind(t.keys[1])
        .execute(&t.f.admin)
        .await
        .unwrap();
    after_restart.deliver(&server, &tenant, 0).await.unwrap();
    after_restart.plan(&server, &tenant).await.unwrap();
    after_restart.deliver(&server, &tenant, 0).await.unwrap();
    assert!(
        outside.sent()[mark..].is_empty(),
        "{:?}",
        &outside.sent()[mark..]
    );
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 0);

    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_20_the_key_email_goes_by_what_the_key_is_for() {
    let mut t = Teams::new(1).await;
    let (off, back) = (Arc::new(Mutex::new(BTreeSet::new())), Arc::default());
    t.f.keys.backend = Arc::new(Vault {
        keys: t.f.keys.backend.clone(),
        off: off.clone(),
        back: Arc::clone(&back),
    });
    let one = json!({"org":t.org,"project":t.finance,"auto_policy":"team-auto","review_policy":"team-review"});
    let one = serde_json::from_value(one).unwrap();
    let service = Service::new(vec![one], scanner().await, 3, 5).unwrap();
    let mut server = state(&t.f, service);
    let outside = tokio::task::block_in_place(Outside::start);
    let mailer = tokio::task::block_in_place(|| outside.mailer(t.org));
    server.portal.mail = vec![mailer.clone()];
    let tenant = t.all();
    let custodian = role_session(&t.f, "cara", vec![Role::KeyCustodian]).await;
    let roles = [Role::KeyCustodian];
    tenant
        .remember_person("cara", "Cara", Some("cara@example.test"), &roles)
        .await
        .unwrap();
    let mut made = vec![];
    for purpose in ["attestation", "test"] {
        let keys = format!("/v1/orgs/{}/projects/{}/keys", t.org, t.finance);
        let new = json!({"algorithm":"p256","purpose":purpose,"offline":false});
        let key = json_as(&t.f, &keys, &custodian, new).await;
        let key: Value = serde_json::from_str(&key.2).unwrap();
        let id = key["key"]["id"].as_str().unwrap();
        let on = format!("/v1/orgs/{}/keys/{id}/activate", t.org);
        let on = json_as(&t.f, &on, &custodian, json!({})).await;
        assert_eq!(on.0, 200, "{}", on.2);
        made.push(id.parse::<Uuid>().unwrap());
    }
    let turn = |mailer: Arc<brigalow_server::mail::Mailer>| {
        let (server, tenant, mark) = (&server, &tenant, outside.sent().len());
        let outside = &outside;
        async move {
            mailer.plan(server, tenant).await.unwrap();
            mailer.deliver(server, tenant, 0).await.unwrap();
            let new = outside.sent().split_off(mark);
            new.into_iter().map(|(_, s, b)| (s, b)).collect::<Vec<_>>()
        }
    };
    turn(mailer.clone()).await;

    // Nobody hears about the key for tests. The other isn't called a signing key, and only uploads from builds wait for it.
    off.lock().unwrap().extend(made.clone());
    let sent = turn(mailer.clone()).await;
    let [(subject, body)] = &sent[..] else {
        panic!("{sent:?}");
    };
    assert_eq!(
        subject,
        "A key for build records for Finance is off where it\u{2019}s kept"
    );
    assert!(body.contains("Files that builds upload under its policy wait for up to a day"));
    assert!(!body.contains(&made[1].to_string()) && !body.contains("signing key"));

    // Version 1.122 is still running and marks the next one as done without sending it. It goes on the next look.
    let ends = |outcome: &'static str| {
        let all = "UPDATE brigalow.outbox SET done_at=clock_timestamp(), outcome=$2 WHERE org_id=$1 AND kind='key-off' AND done_at IS NULL";
        sqlx::query(all)
            .bind(t.org)
            .bind(outcome)
            .execute(&t.f.admin)
    };
    off.lock().unwrap().insert(t.keys[1]);
    mailer.plan(&server, &tenant).await.unwrap();
    assert!(ends("not needed any more").await.unwrap().rows_affected() > 0);
    let sent = turn(mailer.clone()).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert!(sent[0].0.starts_with("A signing key for Finance"));
    assert!(turn(mailer.clone()).await.is_empty());

    // One that ended some other way without being sent goes after a restart, and nothing goes twice.
    off.lock().unwrap().insert(t.keys[0]);
    mailer.plan(&server, &tenant).await.unwrap();
    assert!(ends("gave up").await.unwrap().rows_affected() > 0);
    assert!(turn(mailer.clone()).await.is_empty());
    let restarted = tokio::task::block_in_place(|| outside.mailer(t.org));
    assert_eq!(turn(restarted.clone()).await.len(), 1);
    let again = tokio::task::block_in_place(|| outside.mailer(t.org));
    assert!(turn(again).await.is_empty());

    // Somebody turns it on again after the email was queued. Brigalow asks the vault once more, and nobody hears.
    off.lock().unwrap().remove(&t.keys[0]);
    restarted.plan(&server, &tenant).await.unwrap();
    off.lock().unwrap().insert(t.keys[0]);
    restarted.plan(&server, &tenant).await.unwrap();
    assert!(tenant.mail_status().await.unwrap().waiting > 0);
    let mark = outside.sent().len();
    back.lock().unwrap().insert(t.keys[0]);
    restarted.deliver(&server, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 0);
    t.close().await;
}
