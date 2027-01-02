//! AT-ATT-03 to 06: what happens to a file when the key for its build record is off, or the record would be wrong. Inside
//! `attestation.rs`, which has the site.
use super::super::{alerts::Outside, folders};
use super::*;
use brigalow_core::policy::{RequestState, SignRequest};
use brigalow_crypto::{Algorithm, DigestAlgorithm, Error, Key, KeyBackend, Result};
use brigalow_store::Why;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::Duration,
};

/// A vault where somebody can turn a key off without telling Brigalow. Like a real one, it says so when it's asked for the
/// public key. As an `hsm` it goes on giving that one out, and only the private key is off. It writes down which key made each
/// signature.
pub(super) struct Vault {
    keys: Arc<dyn KeyBackend>,
    hsm: std::sync::atomic::AtomicBool,
    off: Mutex<BTreeSet<Uuid>>,
    signed: Mutex<Vec<Uuid>>,
}
impl Vault {
    pub(super) fn new(keys: Arc<dyn KeyBackend>) -> Arc<Self> {
        Arc::new(Self {
            keys,
            hsm: Default::default(),
            off: Default::default(),
            signed: Default::default(),
        })
    }
    fn check(&self, key: &Key) -> Result<()> {
        match self.off.lock().unwrap().contains(&key.id) {
            true => Err(Error::Backend),
            false => Ok(()),
        }
    }
    fn turn(&self, key: &KeyRecord, on: bool) {
        let mut off = self.off.lock().unwrap();
        match on {
            true => off.remove(&key.key.id),
            false => off.insert(key.key.id),
        };
    }
    /// How many signatures this key has made.
    fn made_by(&self, key: &KeyRecord) -> usize {
        let signed = self.signed.lock().unwrap();
        signed.iter().filter(|id| **id == key.key.id).count()
    }
}
impl KeyBackend for Vault {
    fn generate(&self, algorithm: Algorithm, purpose: brigalow_core::Purpose) -> Result<Key> {
        self.keys.generate(algorithm, purpose)
    }
    fn public_key(&self, key: &Key) -> Result<Vec<u8>> {
        if !self.hsm.load(std::sync::atomic::Ordering::SeqCst) {
            self.check(key)?;
        }
        self.keys.public_key(key)
    }
    fn public_key_if_on(&self, key: &Key) -> Result<Vec<u8>> {
        self.check(key)?;
        self.keys.public_key(key)
    }
    fn sign_digest(&self, key: &Key, hash: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
        self.check(key)?;
        let signature = self.keys.sign_digest(key, hash, digest)?;
        self.signed.lock().unwrap().push(key.id);
        Ok(signature)
    }
    fn disable(&self, key: &Key) -> Result<()> {
        self.keys.disable(key)
    }
    fn off_where_kept(&self) -> BTreeSet<Uuid> {
        match self.hsm.load(std::sync::atomic::Ordering::SeqCst) {
            true => Default::default(),
            false => self.off.lock().unwrap().clone(),
        }
    }
    fn is_lab(&self) -> bool {
        true
    }
}
impl Site {
    async fn build(&self) -> String {
        let claims = json!({
            "iss": GH_ISSUER,
            "aud": format!("brigalow:{}", self.f.orgs[0]),
            "sub": "repo:acme/scripts:ref:refs/heads/main",
            "repository": "acme/scripts",
            "ref": "refs/heads/main",
            "ref_protected": "true",
            "sha": COMMIT_GH,
            "workflow": "Sign scripts",
            "run_id": "5005"
        });
        mint(&self.f, claims, false, "RS256").await
    }
    /// A file from a build, and what became of it.
    async fn build_sends(&self, name: &str, file: &str) -> (Uuid, Value) {
        let token = self.build().await;
        let id = api_upload(&self.f, &token, &format!("name={name}"), file.as_bytes()).await;
        (id, settle(&self.f, &self.admin, id).await)
    }
    async fn person_sends(&self, name: &str, file: &str) -> (Uuid, Value) {
        let sent = upload(&self.f, &self.author, &[(name, file.as_bytes())]).await;
        assert_eq!(sent.0, StatusCode::SEE_OTHER);
        let id = id_from(&sent.1);
        (id, settle(&self.f, &self.admin, id).await)
    }
    async fn request(&self, id: Uuid) -> SignRequest {
        let tenant = self.f.store.whole(self.f.orgs[0], Why::Tests);
        tenant.sign_request(id).await.unwrap().unwrap()
    }
    async fn approve(&self, id: Uuid) -> (StatusCode, Value) {
        let path = format!("/v1/orgs/{}/requests/{id}/decisions", self.f.orgs[0]);
        let done = json_as(
            &self.f,
            &path,
            &self.reviewer,
            json!({"decision":"approve"}),
        )
        .await;
        (done.0, serde_json::from_str(&done.2).unwrap_or_default())
    }
    async fn disable(&self, key: &KeyRecord) {
        let path = format!("/v1/orgs/{}/keys/{}/disable", self.f.orgs[0], key.key.id);
        let done = json_as(&self.f, &path, &self.custodian, json!({})).await;
        assert_eq!(done.0, 200, "{}", done.2);
    }
    async fn page(&self, id: Uuid) -> String {
        let path = format!("/orgs/{}/scripts/{id}", self.f.orgs[0]);
        let (status, _, page) = fetch(&self.f, &self.admin, &path).await;
        assert_eq!(status, 200);
        String::from_utf8(page).unwrap()
    }
    /// Another try at a file that waits for a service, without its wait.
    async fn try_again(&self, id: Uuid) {
        let (org, admin) = (self.f.orgs[0], &self.f.admin);
        let now = "UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2";
        let now = sqlx::query(now).bind(org).bind(id);
        now.execute(admin).await.unwrap();
        brigalow_server::signing::recover_jobs(&self.server, org)
            .await
            .unwrap();
        for _ in 0..600 {
            let over = "SELECT NOT dispatched AND (dispatch_at IS NULL OR dispatch_at>clock_timestamp()) FROM brigalow.sign_requests WHERE org_id=$1 AND id=$2";
            let over = sqlx::query_scalar(over).bind(org).bind(id);
            if over.fetch_one(admin).await.unwrap() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the next try never ended");
    }
    async fn close(self) {
        self.f.store.close().await;
        self.f.admin.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_03_a_record_key_thats_off_costs_no_signature() {
    let (s, vault) = vault_site(true).await;
    vault.turn(&s.auto_attest, false);
    let before = vault.made_by(&s.sign_key);
    let (file, now) = s.build_sends("Waits.ps1", "Get-Date\r\n").await;
    assert_eq!(now["status"], "awaiting_approval", "{now}");
    let why = "The key for build records is off where your organisation keeps it";
    assert!(now["waiting_for"].as_str().unwrap().starts_with(why));
    assert!(s.page(file).await.contains(why));
    for _ in 0..3 {
        s.try_again(file).await;
    }
    let waits = s.request(file).await;
    assert_eq!(waits.state, RequestState::Signing);
    assert_eq!(
        waits.failure.as_deref(),
        Some("build_record_key_unavailable")
    );
    assert_eq!(vault.made_by(&s.sign_key), before);

    // A person's file under the same policy doesn't need that key.
    let (_, now) = s
        .person_sends("Person.ps1", "Get-Date -Year 2027\r\n")
        .await;
    assert_eq!(now["status"], "signed", "{now}");
    assert_eq!(vault.made_by(&s.sign_key), before + 1);

    // It's on again: one signature, with its record.
    vault.turn(&s.auto_attest, true);
    s.try_again(file).await;
    let now = settle(&s.f, &s.admin, file).await;
    assert_eq!(
        (&now["status"], &now["has_attestation"]),
        (&json!("signed"), &json!(true))
    );
    assert_eq!(vault.made_by(&s.sign_key), before + 2);

    // Turned off in Brigalow while a file waits for it, it's over. The page says which key it was.
    vault.turn(&s.auto_attest, false);
    let (file, now) = s.build_sends("Over.ps1", "Get-Date -Day 1\r\n").await;
    assert_eq!(now["status"], "awaiting_approval");
    s.disable(&s.auto_attest).await;
    s.try_again(file).await;
    let now = settle(&s.f, &s.admin, file).await;
    assert_eq!(
        (&now["status"], &now["failure"]),
        (&json!("failed"), &json!("key_off"))
    );
    let page = s.page(file).await;
    assert!(page.contains("Your organisation has turned off the key for its build record."));
    // A list doesn't look up which of the two it was, so it doesn't say that it was the one that signs.
    let list = fetch(&s.f, &s.admin, &format!("/orgs/{}/scripts", s.f.orgs[0])).await;
    let list = String::from_utf8(list.2).unwrap();
    assert!(list.contains("turned off the signing key, or the key for its build record."));
    assert_eq!(vault.made_by(&s.sign_key), before + 2);
    s.close().await;
}

/// An HSM hands out the public key for as long as it's there, so that says nothing about whether the key can sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_03_a_record_key_thats_off_in_an_hsm_costs_no_signature() {
    let (s, vault) = vault_site(true).await;
    vault.hsm.store(true, std::sync::atomic::Ordering::SeqCst);
    vault.turn(&s.auto_attest, false);
    assert!(vault.public_key(&s.auto_attest.key).is_ok());
    let before = vault.made_by(&s.sign_key);
    let (file, now) = s.build_sends("Hardware.ps1", "Get-Date\r\n").await;
    assert_eq!(now["status"], "awaiting_approval", "{now}");
    for _ in 0..3 {
        s.try_again(file).await;
    }
    let waits = s.request(file).await;
    assert_eq!(waits.state, RequestState::Signing);
    assert_eq!(
        waits.failure.as_deref(),
        Some("build_record_key_unavailable")
    );
    assert_eq!(vault.made_by(&s.sign_key), before);

    vault.turn(&s.auto_attest, true);
    s.try_again(file).await;
    let now = settle(&s.f, &s.admin, file).await;
    assert_eq!(
        (&now["status"], &now["has_attestation"]),
        (&json!("signed"), &json!(true))
    );
    assert_eq!(vault.made_by(&s.sign_key), before + 1);
    s.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_04_policies_and_records_from_1_122_stay_as_they_were() {
    // Nobody says anything about people and tokens, as in 1.122.
    let (s, vault) = vault_site(false).await;
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let kept: Vec<Value> = sqlx::query_scalar(
        "SELECT record::jsonb FROM brigalow.policies WHERE org_id=$1 AND name LIKE 'att-%'",
    )
    .bind(org)
    .fetch_all(&s.f.admin)
    .await
    .unwrap();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|p| p.get("people_and_tokens").is_none()));

    // People and API tokens are refused. Builds aren't, with a reviewer and without.
    let refused = (json!("failed"), json!("attestation_claims_required"));
    let (_, now) = s.person_sends("Person.ps1", "Get-Date\r\n").await;
    assert_eq!((now["status"].clone(), now["failure"].clone()), refused);
    let (_, now) = s.person_sends("Risky.ps1", "RISKY person\r\n").await;
    assert_eq!((now["status"].clone(), now["failure"].clone()), refused);
    let new = json!({"project":project,"policy":s.auto_policy,"expires_at":auth::now() + 3600});
    let made = json_as(&s.f, &format!("/v1/orgs/{org}/tokens"), &s.admin, new).await;
    let made: Value = serde_json::from_str(&made.2).unwrap();
    let token = made["token"].as_str().unwrap();
    let id = api_upload(&s.f, token, "name=Token.ps1", b"Get-Date -Month 2\r\n").await;
    let now = settle(&s.f, &s.admin, id).await;
    assert_eq!((now["status"].clone(), now["failure"].clone()), refused);

    let (file, now) = s.build_sends("Build.ps1", "Get-Date -Month 1\r\n").await;
    assert_eq!(
        (&now["status"], &now["has_attestation"]),
        (&json!("signed"), &json!(true))
    );
    let (waits, now) = s.build_sends("Risky-Build.ps1", "RISKY build\r\n").await;
    assert_eq!(now["status"], "awaiting_approval");
    // The same policy as when it was sent, so it isn't refused as changed.
    assert_eq!(s.approve(waits).await.0, StatusCode::CREATED);
    assert_eq!(s.request(waits).await.state, RequestState::Signed);

    // 1.122 made a record of the hash that was signed. Nobody can compare that with the file they have.
    let request = s.request(file).await;
    let old = brigalow_crypto::attestation::provenance(
        vault.as_ref(),
        &s.auto_attest.key,
        &SignRequest {
            attestation: None,
            ..request
        },
    )
    .unwrap();
    sqlx::query(
        "UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{attestation}',$3) WHERE org_id=$1 AND id=$2",
    )
    .bind(org)
    .bind(file)
    .bind(&old)
    .execute(&s.f.admin)
    .await
    .unwrap();
    let now = settle(&s.f, &s.admin, file).await;
    assert_eq!(
        (&now["status"], &now["has_attestation"]),
        (&json!("signed"), &json!(false))
    );
    assert!(!s.page(file).await.contains("build record"));
    let build = s.build().await;
    let path = format!("/scripts/{file}/attestation");
    let api = api_get(&s.f, &build, &format!("/v1/orgs/{org}{path}")).await;
    let page = fetch(&s.f, &s.admin, &format!("/orgs/{org}{path}")).await;
    assert_eq!((api.0, page.0.as_u16()), (404, 404));
    s.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_05_a_record_key_thats_off_for_good_ends_only_what_needs_it() {
    let (s, vault) = vault_site(true).await;
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let tenant = s.f.store.whole(org, Why::Tests);
    let outside = tokio::task::block_in_place(Outside::start);
    let mailer = tokio::task::block_in_place(|| outside.mailer(org));
    tenant
        .remember_person(
            "att-reviewer",
            "Rae",
            Some("rae@example.test"),
            &[Role::Approver],
        )
        .await
        .unwrap();
    let (build, now) = s.build_sends("Build-One.ps1", "RISKY one\r\n").await;
    assert_eq!(now["status"], "awaiting_approval");
    let (decided, _) = s.build_sends("Build-Two.ps1", "RISKY two\r\n").await;
    let (person, now) = s.person_sends("Person-One.ps1", "RISKY person\r\n").await;
    assert_eq!(now["status"], "awaiting_approval");
    let made = folders::create(&s.f, &s.author, &s.author.1, project, "Both").await;
    let folder: Uuid = made.1["id"].as_str().unwrap().parse().unwrap();
    for (path, file) in [("Both/b.ps1", build), ("Both/p.ps1", person)] {
        sqlx::query("INSERT INTO brigalow.folder_files (org_id,folder_id,path,intake_id) VALUES ($1,$2,$3,$4)")
            .bind(org)
            .bind(folder)
            .bind(path)
            .bind(file)
            .execute(&s.f.admin)
            .await
            .unwrap();
    }
    assert!(tenant.folder_key_off(folder, &[]).await.unwrap().is_empty());

    // The emails are ready to go when the key is turned off. Only the person's file is still worth reading.
    let asked = || async {
        let kinds = "SELECT subject FROM brigalow.outbox WHERE org_id=$1 AND kind IN ('review','remind','closing')";
        let kinds = sqlx::query_scalar(kinds).bind(org);
        let all: Vec<String> = kinds.fetch_all(&s.f.admin).await.unwrap();
        all.into_iter().collect::<BTreeSet<_>>()
    };
    mailer.plan(&s.server, &tenant).await.unwrap();
    assert_eq!(asked().await.len(), 3);
    s.disable(&s.review_attest).await;
    mailer.deliver(&s.server, &tenant, 0).await.unwrap();
    let sent: String = outside.sent().into_iter().map(|(.., body)| body).collect();
    assert!(sent.contains("Person-One.ps1") && !sent.contains("Build-"));
    sqlx::query("DELETE FROM brigalow.outbox WHERE org_id=$1")
        .bind(org)
        .execute(&s.f.admin)
        .await
        .unwrap();
    mailer.plan(&s.server, &tenant).await.unwrap();
    assert_eq!(asked().await, BTreeSet::from([person.to_string()]));

    // A folder, and somebody who decides through the API before it's closed.
    let off = tenant.folder_key_off(folder, &[]).await.unwrap();
    assert_eq!(off.into_iter().collect::<Vec<_>>(), [build]);
    let before = vault.made_by(&s.sign_key);
    let (status, answer) = s.approve(decided).await;
    assert_eq!(
        (status, &answer["state"], &answer["failure"]),
        (StatusCode::OK, &json!("rejected"), &json!("key_off"))
    );
    assert_eq!(vault.made_by(&s.sign_key), before);

    // What waits is closed by itself, in a way that makes a build send it again. The person's file goes on, and is signed.
    brigalow_server::manage::close_unsignable(&s.server, &tenant, auth::now())
        .await
        .unwrap();
    let closed = s.request(build).await;
    assert_eq!(
        (closed.state, closed.failure.as_deref()),
        (RequestState::Failed, Some("key_off"))
    );
    assert_eq!(
        settle(&s.f, &s.admin, build).await["status"],
        json!("failed")
    );
    assert_eq!(
        s.request(person).await.state,
        RequestState::AwaitingApproval
    );
    assert!(tenant.close_unsignable(&[]).await.unwrap().is_empty());
    assert_eq!(s.approve(person).await.0, StatusCode::CREATED);
    assert_eq!(s.request(person).await.state, RequestState::Signed);

    // A new one from a build doesn't go to a reviewer first.
    let (_, now) = s.build_sends("Build-Three.ps1", "RISKY three\r\n").await;
    assert_eq!(
        (&now["status"], &now["failure"]),
        (&json!("failed"), &json!("key_off"))
    );
    s.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_06_a_record_never_says_what_somebody_wrote_into_the_request() {
    let (s, vault) = vault_site(true).await;
    let before = vault.made_by(&s.sign_key);
    // Another repository, another one only where the page reads it, and a build that's made to look like a person.
    for (n, (place, value)) in [
        ("{principal,claims,repository}", json!("acme/other")),
        ("{verified_claims,repository}", json!("acme/other")),
        ("{principal,human}", json!(true)),
    ]
    .into_iter()
    .enumerate()
    {
        let (file, now) = s
            .build_sends(&format!("Changed-{n}.ps1"), &format!("RISKY {n}\r\n"))
            .await;
        assert_eq!(now["status"], "awaiting_approval");
        sqlx::query("UPDATE brigalow.sign_requests SET record=jsonb_set(record,$3::text[],$4) WHERE org_id=$1 AND id=$2")
            .bind(s.f.orgs[0])
            .bind(file)
            .bind(place)
            .bind(value)
            .execute(&s.f.admin)
            .await
            .unwrap();
        s.approve(file).await;
        settle(&s.f, &s.admin, file).await;
        let ended = s.request(file).await;
        assert_eq!(
            (ended.state, ended.failure.as_deref()),
            (RequestState::Failed, Some("record_changed")),
            "{place}"
        );
    }
    assert_eq!(vault.made_by(&s.sign_key), before);
    s.close().await;
}
