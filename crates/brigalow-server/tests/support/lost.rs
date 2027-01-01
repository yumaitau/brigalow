//! AT-KEY-12: the HSM signs, and the connection is lost before the answer arrives. A release window's limit still holds.
use super::*;
use brigalow_core::{
    keys::KeyRecord,
    policy::{Policy, RequestState},
    windows::ReleaseWindow,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

struct LosesTheAnswer {
    keys: Arc<dyn brigalow_crypto::KeyBackend>,
    lost: AtomicBool,
    signed: AtomicUsize,
}
impl brigalow_crypto::KeyBackend for LosesTheAnswer {
    fn generate(
        &self,
        algorithm: brigalow_crypto::Algorithm,
        purpose: brigalow_core::Purpose,
    ) -> brigalow_crypto::Result<brigalow_crypto::Key> {
        self.keys.generate(algorithm, purpose)
    }
    fn public_key(&self, key: &brigalow_crypto::Key) -> brigalow_crypto::Result<Vec<u8>> {
        self.keys.public_key(key)
    }
    fn sign_digest(
        &self,
        key: &brigalow_crypto::Key,
        algorithm: brigalow_crypto::DigestAlgorithm,
        digest: &[u8],
    ) -> brigalow_crypto::Result<Vec<u8>> {
        let signature = self.keys.sign_digest(key, algorithm, digest)?;
        self.signed.fetch_add(1, SeqCst);
        match self.lost.load(SeqCst) {
            true => Err(brigalow_crypto::Error::Backend),
            false => Ok(signature),
        }
    }
    fn disable(&self, key: &brigalow_crypto::Key) -> brigalow_crypto::Result<()> {
        self.keys.disable(key)
    }
    fn is_lab(&self) -> bool {
        self.keys.is_lab()
    }
}

#[tokio::test]
async fn at_key_12_a_lost_answer_keeps_its_one_place_in_a_window() {
    let mut f = fixture().await;
    let backend = Arc::new(LosesTheAnswer {
        keys: f.keys.backend.clone(),
        lost: true.into(),
        signed: 0.into(),
    });
    f.keys.backend = backend.clone();
    let state = AppState {
        intake: None,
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
    };
    f.router = application(state.clone());
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let sender = role_session(&f, "lost-sender", vec![Role::Submitter]).await;
    let custodian = role_session(&f, "lost-custodian", vec![Role::KeyCustodian]).await;
    let admin = login(&f, org).await;
    let base = format!("/v1/orgs/{org}");
    let made = json_as(
        &f,
        &format!("{base}/projects/{project}/keys"),
        &custodian,
        json!({"algorithm":"p256","purpose":"test","offline":true}),
    )
    .await;
    let key: KeyRecord = serde_json::from_str(&made.2).unwrap();
    let key = key.key.id;
    let active = format!("{base}/keys/{key}/activate");
    assert_eq!(json_as(&f, &active, &custodian, json!({})).await.0, 200);
    let made = json_as(
        &f,
        &format!("{base}/projects/{project}/policies"),
        &admin,
        json!({"name":"lost-answers","key":key,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled"}),
    )
    .await;
    let policy: Policy = serde_json::from_str(&made.2).unwrap();
    let open = || async {
        let now = auth::now();
        let path = format!("{base}/keys/{key}/windows");
        let one = json!({"name":"one","starts_at":now-1,"ends_at":now+300,"cap":1});
        let made = json_as(&f, &path, &custodian, one).await;
        serde_json::from_str::<ReleaseWindow>(&made.2).unwrap().id
    };
    let submit = format!("{base}/projects/{project}/sign-requests");
    let input = |id: Uuid| json!({"request_id":id,"policy":policy.id,"digest_alg":"sha256","digest":vec![7;32],"artifact_name":"a","format":"raw"});
    let send = |id| json_as(&f, &submit, &sender, input(id));
    let used = |window: Uuid| {
        let tenant = f.store.whole(org, brigalow_store::Why::Tests);
        async move { tenant.window(window).await.unwrap().unwrap().used }
    };

    // A build's request fails, and keeps its place. The build has to ask again, and there's no place for that.
    let window = open().await;
    let id = Uuid::new_v4();
    assert_eq!(send(id).await.0, 502);
    let request = tenant.sign_request(id).await.unwrap().unwrap();
    assert_eq!(request.state, RequestState::Failed);
    assert!(request.output.is_none());
    assert_eq!(send(Uuid::new_v4()).await.0, 403);
    assert_eq!((backend.signed.load(SeqCst), used(window).await), (1, 1));
    let close = format!("{base}/windows/{window}/close");
    assert_eq!(json_as(&f, &close, &custodian, json!({})).await.0, 204);

    // An upload waits, is signed again later, and still has the same place.
    let window = open().await;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record,checked_at) VALUES ($1,$2,$3,'lost-sender','x','submitted',$4,clock_timestamp())")
        .bind(org).bind(id).bind(project).bind(json!({"id":id,"project":project,"state":"submitted"}))
        .execute(&f.admin).await.unwrap();
    // Not with `send`, which asks until it's signed.
    let (cookie, csrf) = (Some(&*sender.0), Some(&*sender.1));
    let sent = once(&f, "POST", &submit, cookie, None, csrf, input(id)).await;
    assert_eq!(sent.0, 202);
    let mut left = 100;
    let request = loop {
        let request = tenant.sign_request(id).await.unwrap().unwrap();
        if request.failure.is_some() {
            break request;
        }
        left -= 1;
        assert!(left > 0, "it isn't waiting");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(request.state, RequestState::Signing);
    assert_eq!(request.failure.as_deref(), Some("signing_unavailable"));
    assert!(request.output.is_none());
    assert_eq!((backend.signed.load(SeqCst), used(window).await), (2, 1));
    backend.lost.store(false, SeqCst);
    sqlx::query(
        "UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
    )
    .bind(org)
    .bind(id)
    .execute(&f.admin)
    .await
    .unwrap();
    brigalow_server::signing::recover_jobs(&state, org)
        .await
        .unwrap();
    let request = finished(&f, org, id).await;
    assert_eq!(
        (request.state, request.failure),
        (RequestState::Signed, None)
    );
    assert!(request.output.is_some());
    // The HSM has signed it twice, and one signature was given out.
    assert_eq!((backend.signed.load(SeqCst), used(window).await), (3, 1));
    assert_eq!(send(Uuid::new_v4()).await.0, 403);
    f.store.close().await;
    f.admin.close().await;
}
