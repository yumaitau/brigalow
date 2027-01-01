#![cfg(feature = "integration")]
use axum::{
    body::Body,
    http::{HeaderMap, Request, StatusCode},
    Router,
};
use brigalow_core::rbac::{Role, Scope};
use brigalow_server::{
    application,
    auth::{self, Authority, HumanConfig, Identity, IdentityConfig, WorkloadRule},
    config::Mode,
    web::{OBJECT_ROUTES, TENANT_MUTATIONS},
    AppState,
};
use brigalow_store::Store;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sqlx::{
    postgres::{PgConnectOptions, PgSslMode},
    ConnectOptions, PgPool,
};
use std::{collections::BTreeMap, sync::Arc};
use tower::ServiceExt;
use uuid::Uuid;
struct Fixture {
    keys: brigalow_server::keys::KeyService,
    tsa: brigalow_server::timestamps::Services,
    router: Router,
    store: Store,
    admin: PgPool,
    identity: Arc<Identity>,
    http: reqwest::Client,
    issuer: String,
    orgs: [Uuid; 2],
    objects: [[Uuid; 4]; 2],
}
/// The tests ask for a file's status every 50 ms while they wait. On a slow computer, that alone reaches the usual 600 requests a
/// minute for each session. The limit has a test of its own, `at_ops_02`.
const ROOMY: brigalow_server::rate_limit::RateLimit = brigalow_server::rate_limit::RateLimit {
    requests: 10_000,
    period_seconds: 60,
};
async fn fixture() -> Fixture {
    let base = PgConnectOptions::new()
        .host(
            std::env::var("BRIGALOW_TEST_DB_HOST")
                .as_deref()
                .unwrap_or("127.0.0.1"),
        )
        .port(
            std::env::var("BRIGALOW_TEST_DB_PORT")
                .expect("run scripts/e2e.sh")
                .parse()
                .unwrap(),
        )
        .database("brigalow")
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap())
        .disable_statement_logging();
    let read = |name: &str| std::fs::read_to_string(std::env::var(name).unwrap()).unwrap();
    let admin = PgPool::connect_with(
        base.clone()
            .username("postgres")
            .password(&read("BRIGALOW_TEST_ADMIN_PASSWORD_FILE")),
    )
    .await
    .unwrap();
    let store = Store::connect(
        base.username("brigalow_runtime")
            .password(&read("BRIGALOW_TEST_APP_PASSWORD_FILE")),
    )
    .await
    .unwrap();
    let orgs = [Uuid::new_v4(), Uuid::new_v4()];
    let mut objects = [[Uuid::nil(); 4]; 2];
    for (i, org) in orgs.iter().enumerate() {
        sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'identity-test')")
            .bind(org)
            .execute(&admin)
            .await
            .unwrap();
        objects[i][0] = store
            .whole(*org, brigalow_store::Why::Tests)
            .create_project("fixture", "project")
            .await
            .unwrap();
        for id in objects[i].iter_mut().skip(1) {
            *id = Uuid::new_v4();
        }
        sqlx::query("INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$2,$3)")
            .bind(org)
            .bind(objects[i][1])
            .bind(objects[i][0])
            .execute(&admin)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ($1,$2,$3,$4)",
        )
        .bind(org)
        .bind(objects[i][2])
        .bind(objects[i][0])
        .bind(objects[i][1])
        .execute(&admin)
        .await
        .unwrap();
        sqlx::query("INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id) VALUES ($1,$2,$3,$4)")
            .bind(org)
            .bind(objects[i][3])
            .bind(objects[i][0])
            .bind(objects[i][2])
            .execute(&admin)
            .await
            .unwrap();
    }
    let issuer = std::env::var("BRIGALOW_TEST_IDP_URL").unwrap();
    let mut authorities = Vec::new();
    for (i, org) in orgs.iter().enumerate() {
        for client in [
            "valid",
            "wrong-audience",
            "expired",
            "wrong-nonce",
            "missing-nonce",
            "missing-iat",
            "future-iat",
            "negative-iat",
            "extra-audience",
            "wrong-azp",
            "bad-typ",
            "bad-cty",
            "bad-crit",
            "bad-jwk-use",
            "bad-jwk-alg",
            "bad-jwk-ops",
            "duplicate-kid",
        ] {
            authorities.push(Authority {
                org_id: *org,
                name: client.into(),
                issuer: issuer.clone(),
                jwks_url: if client.starts_with("bad-jwk-") || client == "duplicate-kid" {
                    format!("{issuer}/jwks/{client}")
                } else {
                    format!("{issuer}/jwks")
                },
                human: Some(HumanConfig {
                    scope: auth::default_scope(),
                    client_id: client.into(),
                    authorization_url: format!("{issuer}/authorize"),
                    token_url: format!("{issuer}/token"),
                    logout_url: None,
                    group_roles: BTreeMap::from([("admins".into(), Role::OrgAdmin)]),
                    group_projects: vec![],
                    subject_claim: auth::default_subject_claim(),
                    cli: None,
                }),
                workloads: if client == "valid" {
                    vec![WorkloadRule {
                        project: objects[i][0],
                        policy: objects[i][2],
                        claims: BTreeMap::from([
                            ("repository".into(), "acme/app".into()),
                            ("ref".into(), "refs/heads/main".into()),
                            ("environment".into(), "release".into()),
                            ("workflow".into(), "build".into()),
                        ]),
                    }]
                } else {
                    vec![]
                },
            });
        }
    }
    let identity = Identity::new(
        IdentityConfig {
            public_url: "https://brigalow.test".into(),
            ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
            authorities,
        },
        Mode::Lab,
    )
    .unwrap();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(
            reqwest::Certificate::from_pem(
                &std::fs::read(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap()).unwrap(),
            )
            .unwrap(),
        )
        .build()
        .unwrap();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let keys = brigalow_server::keys::KeyService {
        backend: Arc::new(brigalow_crypto::software::Software::new(true).unwrap()),
        id: "test".into(),
        anchors: vec![brigalow_server::keys::Anchor {
            name: "test CA".into(),
            tier: brigalow_core::TrustTier::Private,
            der: std::fs::read(secrets.join("ca.der")).unwrap(),
        }],
    };
    let tsa: brigalow_server::timestamps::Services = brigalow_crypto::timestamp::Client::new(
        &std::env::var("BRIGALOW_TEST_TSA_URL").unwrap(),
        Some(&std::fs::read(secrets.join("ca.crt")).unwrap()),
        std::fs::read(secrets.join("tsa.der")).unwrap(),
        vec![std::fs::read(secrets.join("ca.der")).unwrap()],
    )
    .unwrap()
    .into();
    let router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: Default::default(),
        gates: Default::default(),
        notifications: Default::default(),
        tsa: Some(tsa.clone()),
        keys: Some(keys.clone()),
        store: store.clone(),
        mode: Mode::Lab,
        identity: Some(identity.clone()),
    });
    Fixture {
        keys,
        tsa,
        router,
        store,
        admin,
        identity,
        http,
        issuer,
        orgs,
        objects,
    }
}
async fn request(
    f: &Fixture,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    csrf: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, String) {
    let (status, headers, body) = once(f, method, path, cookie, bearer, csrf, body).await;
    if status == StatusCode::ACCEPTED {
        if let Some((status, body)) = settled(f, &body).await {
            return (status, headers, body);
        }
    }
    (status, headers, body)
}
/// The first answer, even if it's that signing is still in progress.
async fn once(
    f: &Fixture,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    csrf: Option<&str>,
    body: Value,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/json");
    if let Some(c) = cookie {
        builder = builder.header("cookie", c);
    }
    if let Some(b) = bearer {
        builder = builder.header("authorization", format!("Bearer {b}"));
    }
    if let Some(c) = csrf {
        builder = builder.header("x-csrf-token", c);
    }
    let response = f
        .router
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}
/// Signing that takes over two seconds is answered with 202, and the caller asks again. On a busy computer that can happen
/// to any of them, so this asks again too, and gives the answer a quicker one would have had. `None` if it's something
/// else, such as a request that's waiting for a person.
async fn settled(f: &Fixture, body: &str) -> Option<(StatusCode, String)> {
    use brigalow_core::policy::{RequestState, SignRequest};
    let sent: SignRequest = serde_json::from_str(body).ok()?;
    if !matches!(sent.state, RequestState::Signing | RequestState::Gating) {
        return None;
    }
    let done = finished(f, sent.principal?.org_id, sent.submission.request_id).await;
    let status = match done.state {
        RequestState::Failed => StatusCode::BAD_GATEWAY,
        RequestState::Rejected => StatusCode::FORBIDDEN,
        _ => return Some((StatusCode::CREATED, serde_json::to_string(&done).unwrap())),
    };
    let error = brigalow_server::web::refusal(status);
    Some((status, error.to_string()))
}
/// A request, once nothing is being checked or signed for it.
async fn finished(f: &Fixture, org: Uuid, id: Uuid) -> brigalow_core::policy::SignRequest {
    use brigalow_core::policy::RequestState;
    for _ in 0..600 {
        let now = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .sign_request(id)
            .await;
        let now = now.unwrap().unwrap();
        if !matches!(now.state, RequestState::Signing | RequestState::Gating) {
            return now;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("signing never finished");
}
/// Approves a request the way a reviewer does. Returns the status, and the page it opens.
async fn approve_in_browser(f: &Fixture, who: &(String, String), id: Uuid) -> (StatusCode, String) {
    let form = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{}/requests/{id}/decisions", f.orgs[0]))
        .header("cookie", &who.0)
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("csrf={}&decision=approve", who.1)))
        .unwrap();
    let answer = f.router.clone().oneshot(form).await.unwrap();
    let page = answer.headers().get("location");
    let page = page.map_or("", |l| l.to_str().unwrap()).to_string();
    (answer.status(), page)
}
async fn begin(f: &Fixture, org: Uuid, provider: &str) -> (String, String, String) {
    let (status, h, _) = request(
        f,
        "GET",
        &format!("/auth/{org}/{provider}/login"),
        None,
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let cookie = h["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let response = f
        .http
        .get(h["location"].to_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 302);
    let url = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let params: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    (cookie, params["state"].clone(), params["code"].clone())
}
async fn complete(
    f: &Fixture,
    org: Uuid,
    provider: &str,
    cookie: &str,
    state: &str,
    code: &str,
) -> (StatusCode, HeaderMap) {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("state", state)
        .append_pair("code", code)
        .finish();
    let response = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/auth/{org}/{provider}/complete"))
                .header("cookie", cookie)
                .header("origin", "https://brigalow.test")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form))
                .unwrap(),
        )
        .await
        .unwrap();
    (response.status(), response.headers().clone())
}
async fn login(f: &Fixture, org: Uuid) -> (String, String) {
    let (binding, state, code) = begin(f, org, "valid").await;
    let (status, h) = complete(f, org, "valid", &binding, &state, &code).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let cookie = h
        .get_all("set-cookie")
        .iter()
        .map(|h| h.to_str().unwrap())
        .find(|v| v.starts_with("__Host-brigalow="))
        .unwrap();
    for attribute in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(attribute));
    }
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let (status, _, body) = request(
        f,
        "GET",
        &format!("/orgs/{org}"),
        Some(&cookie),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    let csrf = body
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_owned();
    (cookie, csrf)
}
#[tokio::test]
async fn at_id_04_command_line_sign_in_is_the_same_person_with_the_same_limits() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let config = |subject: &str, cli: bool| IdentityConfig {
        public_url: "https://brigalow.test".into(),
        ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        authorities: vec![Authority {
            org_id: org,
            name: "entra".into(),
            issuer: f.issuer.clone(),
            jwks_url: format!("{}/jwks", f.issuer),
            human: Some(HumanConfig {
                client_id: "cli-app".into(),
                scope: "openid profile".into(),
                authorization_url: format!("{}/authorize", f.issuer),
                token_url: format!("{}/token", f.issuer),
                logout_url: None,
                group_roles: BTreeMap::from([("admins".into(), Role::OrgAdmin)]),
                group_projects: vec![],
                subject_claim: subject.into(),
                cli: cli.then(|| auth::CliConfig {
                    scope: "cli".into(),
                    clients: vec!["azure-cli".into()],
                }),
            }),
            workloads: vec![],
        }],
    };
    // Pairwise `sub` values would make one person two actors, so that setup must not start.
    assert!(Identity::new(config("sub", true), Mode::Lab).is_err());
    assert!(Identity::new(config("email", false), Mode::Lab).is_err());
    let mut mixed = config("oid", true);
    let mut second = config("sub", false).authorities.remove(0);
    second.name = "second".into();
    mixed.authorities.push(second);
    assert!(Identity::new(mixed, Mode::Lab).is_err());

    let serve = |identity| {
        application(AppState {
            intake: None,
            portal: Default::default(),
            workers: Default::default(),
            rate_limit: Default::default(),
            gates: Default::default(),
            notifications: Default::default(),
            tsa: None,
            keys: Some(f.keys.clone()),
            store: f.store.clone(),
            mode: Mode::Lab,
            identity: Some(identity),
        })
    };
    let off = serve(Identity::new(config("oid", false), Mode::Lab).unwrap());
    let on = serve(Identity::new(config("oid", true), Mode::Lab).unwrap());
    let path = format!("/auth/{org}/entra/cli");
    let good = json!({"aud":"cli-app","azp":"azure-cli","scp":"cli","sub":"pairwise-for-cli","oid":"test-object","groups":["admins"]});
    let mint = |change: Value, bad: bool| {
        let mut claims = good.clone();
        for (name, value) in change.as_object().unwrap() {
            if value.is_null() {
                claims.as_object_mut().unwrap().remove(name);
            } else {
                claims[name] = value.clone();
            }
        }
        let request = f
            .http
            .post(format!("{}/mint", f.issuer))
            .json(&json!({"claims":claims,"bad":bad}));
        async move {
            let body: Value = request.send().await.unwrap().json().await.unwrap();
            body["token"].as_str().unwrap().to_owned()
        }
    };
    let valid = mint(json!({}), false).await;
    let now = auth::now();
    let mut rejected = vec![mint(json!({}), true).await, "not-a-token".to_owned()];
    for change in [
        json!({"aud":"other-app"}),
        json!({"aud":["cli-app","other-app"]}),
        json!({"azp":"unapproved-tool"}),
        json!({"azp":null}),
        // An ID token or an app-only token carries no delegated scope.
        json!({"scp":null}),
        json!({"scp":"clip openid"}),
        json!({"idtyp":"app"}),
        json!({"oid":null}),
        json!({"exp":now-1}),
        json!({"iat":now+120}),
        json!({"iss":"https://other-issuer.test"}),
    ] {
        rejected.push(mint(change, false).await);
    }
    f.router = off;
    let call = |f: &Fixture, token: &str| {
        let (router, path, token) = (f.router.clone(), path.clone(), token.to_owned());
        async move {
            router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
        }
    };
    assert_eq!(call(&f, &valid).await.status(), 401, "off by default");
    f.router = on;
    for token in rejected {
        let response = call(&f, &token).await;
        assert_eq!(response.status(), 401);
        assert!(response.headers().get("set-cookie").is_none());
    }
    // Known people without a role get no session either, but an administrator can let them in.
    for change in [json!({"groups":["strangers"]}), json!({"groups":null})] {
        let response = call(&f, &mint(change, false).await).await;
        assert_eq!(response.status(), 403);
        assert!(response.headers().get("set-cookie").is_none());
    }
    // Entra ID leaves out the groups of someone in more than about 200, and says so. That's worth telling an
    // administrator, because it looks the same as being in none of them. It never gives anyone a role.
    let left_out = || async {
        let users = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .users()
            .await
            .unwrap();
        let mut found = users
            .into_iter()
            .filter(|u| u.actor.contains("test-object"));
        let user = found.next().unwrap();
        assert!(found.next().is_none());
        (user.groups_left_out, user.group_roles.len())
    };
    assert_eq!(left_out().await, (false, 0));
    let source = json!({"src1":{"endpoint":"https://graph.example.test/getMemberObjects"}});
    let too_many = json!({"groups":null,"_claim_names":{"groups":"src1"},"_claim_sources":source});
    let response = call(&f, &mint(too_many, false).await).await;
    assert_eq!(response.status(), 403);
    assert!(response.headers().get("set-cookie").is_none());
    assert_eq!(left_out().await, (true, 0));
    // The first one is older than what Brigalow has heard since, so it wouldn't count any more.
    let valid = mint(json!({}), false).await;
    let response = call(&f, &valid).await;
    assert_eq!(response.status(), 200);
    assert_eq!(left_out().await, (false, 1));
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .to_owned();
    for attribute in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(attribute));
    }
    let cookie = cookie.split(';').next().unwrap().to_owned();
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(body["expires_at"].as_i64().unwrap() <= auth::now() + 3600);
    assert_eq!(body["roles"], json!(["org_admin"]));
    // The session obeys the ordinary CSRF rule.
    let projects = format!("/v1/orgs/{org}/projects");
    let input = json!({"name":"From the command line","request_id":Uuid::new_v4()});
    for (csrf, expected) in [(None, 403), (body["csrf"].as_str(), 201)] {
        let (status, _, _) = request(
            &f,
            "POST",
            &projects,
            Some(&cookie),
            None,
            csrf,
            input.clone(),
        )
        .await;
        assert_eq!(status, expected);
    }
    // The same person through a browser has a different `sub` but must be the same actor.
    let (binding, state, code) = begin(&f, org, "entra").await;
    assert_eq!(
        complete(&f, org, "entra", &binding, &state, &code).await.0,
        303
    );
    let actors: Vec<(String, String)> = sqlx::query_as(
        "SELECT principal->>'actor', principal->'claims'->>'sub' FROM brigalow.credentials WHERE org_id=$1",
    )
    .bind(org)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    assert_eq!(actors.len(), 2);
    assert_eq!(actors[0].0, actors[1].0);
    assert_ne!(actors[0].1, actors[1].1);
    assert_eq!(body["actor"], json!(actors[0].0));
}
#[tokio::test]
async fn at_id_01_pkce_nonce_groups_and_one_use_browser_bound_login() {
    let f = fixture().await;
    let org = f.orgs[0];
    let (binding, state, code) = begin(&f, org, "valid").await;
    assert_eq!(
        complete(
            &f,
            org,
            "valid",
            "__Host-brigalow-login=wrong",
            &state,
            &code
        )
        .await
        .0,
        401
    );
    assert_eq!(
        complete(&f, org, "valid", &binding, &state, &code).await.0,
        303
    );
    assert_eq!(
        complete(&f, org, "valid", &binding, &state, &code).await.0,
        401
    );
    for provider in [
        "wrong-audience",
        "expired",
        "wrong-nonce",
        "missing-nonce",
        "missing-iat",
        "future-iat",
        "negative-iat",
        "extra-audience",
        "wrong-azp",
        "bad-typ",
        "bad-cty",
        "bad-crit",
        "bad-jwk-use",
        "bad-jwk-alg",
        "bad-jwk-ops",
        "duplicate-kid",
    ] {
        let (binding, state, code) = begin(&f, org, provider).await;
        assert_eq!(
            complete(&f, org, provider, &binding, &state, &code).await.0,
            401
        );
    }
    let attempt = f
        .identity
        .login(org, "valid", None, false, false)
        .await
        .unwrap();
    let response = f.http.get(attempt.url).send().await.unwrap();
    let url = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
    let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
    let response = f
        .http
        .post(format!("{}/token", f.issuer))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", query["code"].as_str()),
            ("client_id", "valid"),
            (
                "redirect_uri",
                &format!("https://brigalow.test/auth/{org}/valid/callback"),
            ),
            ("code_verifier", "wrong"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    // Group mapping confers administration; it does not confer submitter/approver authority.
    // AT-ID-09. Nobody needs an account to start one, so however many there are, the next person still gets in.
    for _ in 0..1100 {
        let started = f.identity.login(org, "valid", None, false, false).await;
        assert!(started.is_ok());
    }
    let (cookie, csrf) = login(&f, org).await;
    assert_eq!(
        request(
            &f,
            "POST",
            &format!("/v1/orgs/{org}/projects"),
            Some(&cookie),
            None,
            Some(&csrf),
            json!({"name":"group-mapped","request_id":Uuid::new_v4()})
        )
        .await
        .0,
        201
    );
}
#[tokio::test]
async fn at_id_08_a_role_is_checked_again_before_it_is_used() {
    let f = fixture().await;
    confirm::a_role_is_checked_before_it_is_used(&f).await;
}
async fn mint(f: &Fixture, claims: Value, bad: bool, alg: &str) -> String {
    let result: Value = f
        .http
        .post(format!("{}/mint", f.issuer))
        .json(&json!({"claims":claims,"bad":bad,"alg":alg}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    result["token"].as_str().unwrap().into()
}
#[tokio::test]
async fn at_id_07_azure_devops_pipelines_are_told_apart_despite_one_shared_audience() {
    const ORGANISATION: &str = "0ca3ddd9-f0b0-4635-a98c-5866526961b6";
    const SHARED: &str = "api://AzureADTokenExchange";
    let f = fixture().await;
    let org = f.orgs[0];
    let (project, policy) = (f.objects[0][0], f.objects[0][2]);
    let issuer = format!("https://vstoken.dev.azure.com/{ORGANISATION}");
    let mut config = f.identity.config.clone();
    let rule = WorkloadRule {
        project,
        policy,
        claims: BTreeMap::from(
            [
                ("org_id", ORGANISATION),
                ("prj_id", "271ef6f7-5998-4b0f-86fb-4b54d9129990"),
                ("def_id", "12"),
                ("rpo_id", "5c1f0d5e-3f0b-4a57-9d0e-0f4c9c1f7a10"),
                ("rpo_ref", "refs/heads/main"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string())),
        ),
    };
    let authority = brigalow_server::auth::Authority {
        name: "azure-devops".into(),
        issuer: issuer.clone(),
        human: None,
        workloads: vec![rule],
        ..config.authorities[0].clone()
    };
    // A rule that would let in other pipelines stops the server from starting.
    let mut loose = config.clone();
    loose.authorities.push(authority.clone());
    let last = loose.authorities.last_mut().unwrap();
    last.workloads[0].claims.remove("def_id");
    assert!(Identity::new(loose, Mode::Lab).is_err());
    config.authorities.push(authority);
    let identity = Identity::new(config, Mode::Lab).unwrap();

    // The shape Azure DevOps really sends, from a published example.
    let sent = |change: Value| {
        let mut claims = json!({
            "jti": Uuid::new_v4(),
            "iss": issuer,
            "sub": "p://example/Internal tools/Sign scripts",
            "aud": SHARED,
            "org_id": ORGANISATION,
            "prj_id": "271ef6f7-5998-4b0f-86fb-4b54d9129990",
            "def_id": "12",
            "rpo_id": "5c1f0d5e-3f0b-4a57-9d0e-0f4c9c1f7a10",
            "rpo_uri": "https://example@dev.azure.com/example/Internal%20tools/_git/scripts",
            "rpo_ver": "c291ea713801eb300054d353d279e7b02331f671",
            "rpo_ref": "refs/heads/main",
            "run_id": "77",
        });
        for (name, value) in change.as_object().unwrap() {
            claims[name] = value.clone();
        }
        claims
    };
    let token = mint(&f, sent(json!({})), false, "RS256").await;
    let who = identity.verify_workload(org, &token, None).await.unwrap();
    assert!(!who.human && who.roles == [Role::Submitter]);
    assert_eq!(
        who.actor,
        json!([
            issuer,
            "p://example/Internal tools/Sign scripts#271ef6f7-5998-4b0f-86fb-4b54d9129990/12"
        ])
        .to_string()
    );
    for (name, value) in [
        ("ref", "refs/heads/main"),
        ("sha", "c291ea713801eb300054d353d279e7b02331f671"),
        ("run_id", "77"),
        ("def_id", "12"),
    ] {
        assert_eq!(who.claims[name], value, "{name}");
    }
    let other = "11111111-2222-4333-8444-555555555555";
    for (what, change) in [
        ("another pipeline", json!({"def_id": "13"})),
        ("another project", json!({"prj_id": other})),
        ("another repository", json!({"rpo_id": other})),
        ("another branch", json!({"rpo_ref": "refs/heads/test"})),
        ("a pull request", json!({"rpo_ref": "refs/pull/5/merge"})),
        // Every organisation's identities are signed with the same keys.
        (
            "another organisation",
            json!({"iss": format!("https://vstoken.dev.azure.com/{other}"), "org_id": other}),
        ),
        (
            "one that only claims to be ours",
            json!({"iss": format!("https://vstoken.dev.azure.com/{other}")}),
        ),
        (
            "a service connection",
            json!({"sub": "sc://example/Internal tools/production"}),
        ),
        (
            "another audience",
            json!({"aud": format!("brigalow:{org}")}),
        ),
        ("two audiences", json!({"aud": [SHARED, "another"]})),
        ("an expired one", json!({"exp": 1})),
    ] {
        let token = mint(&f, sent(change), false, "RS256").await;
        let result = identity.verify_workload(org, &token, None).await;
        assert!(result.is_err(), "{what} was let in");
    }
    let forged = mint(&f, sent(json!({})), true, "RS256").await;
    assert!(identity.verify_workload(org, &forged, None).await.is_err());
    // The shared audience is only ever accepted from Azure DevOps.
    let github = json!({"aud": SHARED, "repository": "acme/app", "ref": "refs/heads/main", "environment": "release", "workflow": "build"});
    let token = mint(&f, github, false, "RS256").await;
    assert!(identity.verify_workload(org, &token, None).await.is_err());

    f.store.close().await;
    f.admin.close().await;
}

#[tokio::test]
async fn at_id_02_workload_claims_and_at_id_03_expiry_rechecked() {
    let f = fixture().await;
    let org = f.orgs[0];
    let scope = Scope {
        project: f.objects[0][0],
        policy: f.objects[0][2],
    };
    let claims = json!({"aud":format!("brigalow:{org}"),"repository":"acme/app","ref":"refs/heads/main","environment":"release","workflow":"build"});
    let valid = mint(&f, claims.clone(), false, "RS256").await;
    assert!(f.identity.workload(org, &valid, &scope).await.is_ok());
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{org}/policies/{}", scope.policy),
            None,
            Some(&valid),
            None,
            Value::Null
        )
        .await
        .0,
        200
    );
    // Out-of-scope existing policies and nonexistent policies both return uniform 404 (no 401 oracle).
    let other_policy = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ($1,$2,$3,$4)")
        .bind(org)
        .bind(other_policy)
        .bind(f.objects[0][0])
        .bind(f.objects[0][1])
        .execute(&f.admin)
        .await
        .unwrap();
    for probe in [other_policy, Uuid::new_v4()] {
        assert_eq!(
            request(
                &f,
                "GET",
                &format!("/v1/orgs/{org}/policies/{probe}"),
                None,
                Some(&valid),
                None,
                Value::Null
            )
            .await
            .0,
            404
        );
    }
    for (field, value) in [
        ("iss", json!("https://unknown.invalid")),
        ("aud", json!("wrong")),
        ("aud", json!([format!("brigalow:{org}"), "other-service"])),
        ("exp", json!(auth::now() - 1)),
        ("nbf", json!(auth::now() + 300)),
        ("repository", json!("other/app")),
        ("ref", json!("refs/heads/feature")),
        ("environment", json!("test")),
        ("workflow", json!("other")),
    ] {
        let mut invalid = claims.clone();
        invalid[field] = value;
        let token = mint(&f, invalid, false, "RS256").await;
        assert!(
            f.identity.workload(org, &token, &scope).await.is_err(),
            "accepted invalid {field}"
        );
    }
    let mut single = claims.clone();
    single["aud"] = json!([format!("brigalow:{org}")]);
    let token = mint(&f, single, false, "RS256").await;
    assert!(f.identity.workload(org, &token, &scope).await.is_ok());

    // An administrator sees the build in Brigalow, with what Brigalow can't know about it.
    let (cookie, _) = login(&f, org).await;
    let users = format!("/orgs/{org}/users");
    let page = request(&f, "GET", &users, Some(&cookie), None, None, Value::Null).await;
    assert_eq!(page.0, 200);
    for part in [
        "repository: acme/app",
        ">main<",
        "see how a branch is protected",
    ] {
        assert!(page.2.contains(part), "{part}: {}", page.2);
    }

    // A build's identity starts at the moment it's made. A server a little behind the build system still takes it, and
    // one that's far behind says why.
    for (behind, accepted) in [(5, true), (25, true), (120, false)] {
        let made = auth::now() + behind;
        let mut slow = claims.clone();
        (slow["iat"], slow["nbf"], slow["exp"]) = (json!(made), json!(made), json!(made + 600));
        let token = mint(&f, slow, false, "RS256").await;
        let taken = f.identity.workload(org, &token, &scope).await.is_ok();
        assert_eq!(taken, accepted, "{behind} seconds behind");
    }
    // One that can't be read as a time isn't taken for one that has passed.
    let mut odd = claims.clone();
    odd["nbf"] = json!("yesterday");
    let token = mint(&f, odd, false, "RS256").await;
    assert!(f.identity.workload(org, &token, &scope).await.is_err());

    // Signed but malformed dates must fail closed in debug and release builds.
    let now = auth::now();
    for (issued, expires) in [
        (i64::MIN, now + 86400 * 30),
        (now, now),
        (now + 2, now + 1),
        (now + 300, now + 600),
        (now, now + 3601),
    ] {
        let mut invalid = claims.clone();
        invalid["iat"] = json!(issued);
        invalid["exp"] = json!(expires);
        let token = mint(&f, invalid, false, "RS256").await;
        assert!(f.identity.workload(org, &token, &scope).await.is_err());
        assert_eq!(
            request(
                &f,
                "GET",
                &format!("/v1/orgs/{org}/policies/{}", scope.policy),
                None,
                Some(&token),
                None,
                Value::Null,
            )
            .await
            .0,
            401
        );
    }
    for (bad, alg) in [(true, "RS256"), (false, "none")] {
        let token = mint(&f, claims.clone(), bad, alg).await;
        assert!(f.identity.workload(org, &token, &scope).await.is_err());
    }
    let mut short = claims;
    let exp = auth::now() + 3;
    short["exp"] = json!(exp);
    let token = mint(&f, short, false, "RS256").await;
    assert!(f.identity.workload(org, &token, &scope).await.is_ok());
    while auth::now() <= exp {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(f.identity.workload(org, &token, &scope).await.is_err());
}
#[tokio::test]
async fn at_ten_01_routes_at_web_01_csrf_xss_and_at_id_03_replay() {
    let f = fixture().await;
    let a = f.orgs[0];
    let b = f.orgs[1];
    let (cookie, csrf) = login(&f, a).await;
    for (i, (name, _)) in OBJECT_ROUTES.iter().enumerate() {
        assert_eq!(
            request(
                &f,
                "GET",
                &format!("/v1/orgs/{a}/{name}/{}", f.objects[0][i]),
                Some(&cookie),
                None,
                None,
                Value::Null
            )
            .await
            .0,
            200
        );
        for org in [a, b] {
            assert_eq!(
                request(
                    &f,
                    "GET",
                    &format!("/v1/orgs/{org}/{name}/{}", f.objects[1][i]),
                    Some(&cookie),
                    None,
                    None,
                    Value::Null
                )
                .await
                .0,
                404
            );
        }
    }
    for (method, path) in TENANT_MUTATIONS {
        let path = path
            .replace("{org}", &b.to_string())
            .replace("{id}", &Uuid::new_v4().to_string());
        let body = if path.ends_with("projects") {
            json!({"name":"foreign","request_id":Uuid::new_v4()})
        } else if method == "POST" {
            json!({"project":f.objects[1][0],"policy":f.objects[1][2],"expires_at":auth::now()+60})
        } else {
            Value::Null
        };
        assert_eq!(
            request(&f, method, &path, Some(&cookie), None, Some(&csrf), body)
                .await
                .0,
            404
        );
    }
    let path = format!("/v1/orgs/{a}/projects");
    let data = json!({"name":"<script>alert(1)</script>","request_id":Uuid::new_v4()});
    assert_eq!(
        request(&f, "POST", &path, Some(&cookie), None, None, data.clone())
            .await
            .0,
        403
    );
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            Some(&cookie),
            None,
            Some("wrong"),
            data.clone()
        )
        .await
        .0,
        403
    );
    let (status, _, body) = request(
        &f,
        "POST",
        &path,
        Some(&cookie),
        None,
        Some(&csrf),
        data.clone(),
    )
    .await;
    assert_eq!(status, 201);
    assert_eq!(
        request(&f, "POST", &path, Some(&cookie), None, Some(&csrf), data)
            .await
            .0,
        409
    );
    let id: Value = serde_json::from_str(&body).unwrap();
    let (status, h, body) = request(
        &f,
        "GET",
        &format!("/orgs/{a}/projects/{}", id["id"].as_str().unwrap()),
        Some(&cookie),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(status, 200);
    assert!(!body.contains("<script>"));
    assert!(body.contains("&lt;script&gt;") || body.contains("&#60;script&#62;"));
    assert!(!h["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("unsafe-inline"));
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["strict-transport-security"], "max-age=31536000");
    assert_eq!(h["cross-origin-opener-policy"], "same-origin");
    assert_eq!(h["cross-origin-resource-policy"], "same-origin");
    // With "no-referrer", real browsers send "Origin: null" and every form below is refused.
    assert_eq!(h["referrer-policy"], "same-origin");
    // Every current ordinary form rejects a missing or incorrect CSRF token.
    for suffix in ["projects", "logout"] {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/orgs/{a}/{suffix}"))
                    .header("cookie", &cookie)
                    .header("origin", "https://brigalow.test")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!(
                        "csrf=wrong&name=test&request_id={}",
                        Uuid::new_v4()
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), 403);
    }
    // API tokens are scoped, expiring, revocable, and hashed at rest.
    let token_path = format!("/v1/orgs/{a}/tokens");
    let input =
        json!({"project":f.objects[0][0],"policy":f.objects[0][2],"expires_at":auth::now()+60});
    assert_eq!(
        request(
            &f,
            "POST",
            &token_path,
            Some(&cookie),
            None,
            None,
            input.clone()
        )
        .await
        .0,
        403
    );
    let (status, _, body) = request(
        &f,
        "POST",
        &token_path,
        Some(&cookie),
        None,
        Some(&csrf),
        input,
    )
    .await;
    assert_eq!(status, 201);
    let value: Value = serde_json::from_str(&body).unwrap();
    let token = value["token"].as_str().unwrap();
    let token_id = value["id"].as_str().unwrap();
    let stored: String = sqlx::query_scalar(
        "SELECT secret_hash FROM brigalow.credentials WHERE org_id=$1 AND id=$2",
    )
    .bind(a)
    .bind(token_id.parse::<Uuid>().unwrap())
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(stored, auth::hash(token.split_once('.').unwrap().1));
    assert!(!stored.contains(token));
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{a}/policies/{}", f.objects[0][2]),
            None,
            Some(token),
            None,
            Value::Null
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{b}/policies/{}", f.objects[1][2]),
            None,
            Some(token),
            None,
            Value::Null
        )
        .await
        .0,
        404
    );
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            None,
            Some(token),
            None,
            json!({"name":"escalation","request_id":Uuid::new_v4()})
        )
        .await
        .0,
        403
    );
    let other_key = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$2,$3)")
        .bind(a)
        .bind(other_key)
        .bind(f.objects[0][0])
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{a}/keys/{other_key}"),
            None,
            Some(token),
            None,
            Value::Null
        )
        .await
        .0,
        404
    );
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{a}/keys/{}", f.objects[0][1]),
            None,
            Some(token),
            None,
            Value::Null
        )
        .await
        .0,
        200
    );
    sqlx::query("UPDATE brigalow.credentials SET expires_at=clock_timestamp()-interval '1 second' WHERE org_id=$1 AND id=$2").bind(a).bind(token_id.parse::<Uuid>().unwrap()).execute(&f.admin).await.unwrap();
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{a}/policies/{}", f.objects[0][2]),
            None,
            Some(token),
            None,
            Value::Null
        )
        .await
        .0,
        401
    );
    sqlx::query("UPDATE brigalow.credentials SET expires_at=clock_timestamp()+interval '1 minute' WHERE org_id=$1 AND id=$2").bind(a).bind(token_id.parse::<Uuid>().unwrap()).execute(&f.admin).await.unwrap();
    assert_eq!(
        request(
            &f,
            "DELETE",
            &format!("{token_path}/{token_id}"),
            Some(&cookie),
            None,
            Some(&csrf),
            Value::Null
        )
        .await
        .0,
        204
    );
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{a}/policies/{}", f.objects[0][2]),
            None,
            Some(token),
            None,
            Value::Null
        )
        .await
        .0,
        401
    );
    let principal = brigalow_core::rbac::Principal {
        org_id: a,
        credential_owner: None,
        actor: "test".into(),
        roles: vec![Role::Submitter],
        scope: Some(Scope {
            project: f.objects[0][0],
            policy: f.objects[0][2],
        }),
        human: false,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    assert!(f
        .store
        .whole(a, brigalow_store::Why::Tests)
        .issue_credential(
            &auth::hash(&auth::random_secret()),
            &principal,
            None,
            auth::now() - 1,
            "test"
        )
        .await
        .is_err());
}

#[tokio::test]
async fn key_lifecycle_custody_tenancy_and_csrf() {
    use brigalow_core::{keys::KeyRecord, rbac::Principal};
    use brigalow_server::keys::{CREATE, MUTATIONS};
    let f = fixture().await;
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let secret = auth::random_secret();
    let csrf = auth::random_secret();
    let p = Principal {
        org_id: org,
        credential_owner: None,
        actor: "custodian".into(),
        roles: vec![Role::KeyCustodian],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    f.store
        .whole(org, brigalow_store::Why::Tests)
        .issue_credential(
            &auth::hash(&secret),
            &p,
            Some(&csrf),
            auth::now() + 300,
            "fixture",
        )
        .await
        .unwrap();
    let cookie = format!("__Host-brigalow={org}.{secret}");
    let path = CREATE
        .replace("{org}", &org.to_string())
        .replace("{id}", &project.to_string());
    let body = json!({"algorithm":"p256","purpose":"test","offline":true});
    assert_eq!(
        request(&f, "POST", &path, Some(&cookie), None, None, body.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let other_path = CREATE
        .replace("{org}", &org.to_string())
        .replace("{id}", &f.objects[1][0].to_string());
    assert_eq!(
        request(
            &f,
            "POST",
            &other_path,
            Some(&cookie),
            None,
            Some(&csrf),
            body.clone()
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, _, response) = request(
        &f,
        "POST",
        &path,
        Some(&cookie),
        None,
        Some(&csrf),
        body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let key: KeyRecord = serde_json::from_str(&response).unwrap();
    let id = key.key.id;
    assert_eq!(key.trust, brigalow_core::TrustTier::Lab);
    assert!(key.offline);
    let response: Value = serde_json::from_str(&response).unwrap();
    let fields: std::collections::BTreeSet<_> = response
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        fields,
        std::collections::BTreeSet::from([
            "key",
            "project",
            "backend",
            "state",
            "offline",
            "trust",
            "public_key",
            "chain",
            "revision",
            "anchor"
        ])
    );
    // Every registered lifecycle route rejects cross-tenant IDs and missing CSRF.
    for (name, _) in MUTATIONS {
        let route = format!("/v1/orgs/{org}/keys/{}/{name}", f.objects[1][1]);
        assert_eq!(
            request(
                &f,
                "POST",
                &route,
                Some(&cookie),
                None,
                Some(&csrf),
                json!({})
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let route = format!("/v1/orgs/{org}/keys/{id}/{name}");
        assert_eq!(
            request(&f, "POST", &route, Some(&cookie), None, None, json!({}))
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(!name.contains("export"));
    }
    let (admin, admin_csrf) = login(&f, org).await;
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            Some(&admin),
            None,
            Some(&admin_csrf),
            body
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    for (algorithm, purpose) in [("rsa2048", "test"), ("p256", "release")] {
        assert_eq!(
            request(
                &f,
                "POST",
                &path,
                Some(&cookie),
                None,
                Some(&csrf),
                json!({"algorithm":algorithm,"purpose":purpose,"offline":false})
            )
            .await
            .0,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }
    let keypath = format!("/v1/orgs/{org}/keys/{id}");
    assert_eq!(
        request(
            &f,
            "POST",
            &format!("{keypath}/csr"),
            Some(&cookie),
            None,
            Some(&csrf),
            json!({"subject":"CN=Test"})
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &f,
            "POST",
            &format!("{keypath}/certificate"),
            Some(&cookie),
            None,
            Some(&csrf),
            json!({"chain":[[0,1,2]]})
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    for action in ["activate", "disable", "retire"] {
        assert_eq!(
            request(
                &f,
                "POST",
                &format!("{keypath}/{action}"),
                Some(&cookie),
                None,
                Some(&csrf),
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        request(
            &f,
            "POST",
            &format!("{keypath}/activate"),
            Some(&cookie),
            None,
            Some(&csrf),
            json!({})
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let events = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    for action in [
        "key.generated",
        "key.csr",
        "key.activated",
        "key.disabled",
        "key.retired",
    ] {
        assert!(events.iter().any(|e| e.action == action));
    }
    // A stale writer cannot overwrite a revocation.
    assert!(f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .update_key("stale", "key.activated", &key)
        .await
        .is_err());
    f.store.close().await;
    f.admin.close().await;
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn openssl_in(dir: &std::path::Path, args: &[&str]) {
    let out = std::process::Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "OpenSSL: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_pol_01_03_and_sign_01_03_cli_https_and_tsa_fail_closed() {
    use brigalow_core::{
        keys::KeyRecord,
        policy::{Policy, RequestState, SignRequest},
        rbac::Principal,
    };
    use brigalow_server::signing::{CREATE_POLICY, LOOKUP_POLICY, SUBMIT};
    use der::Decode;
    use sha2::{Digest, Sha256};
    use std::io::BufRead;
    let mut f = fixture().await;
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let secret = auth::random_secret();
    let csrf = auth::random_secret();
    let custodian = Principal {
        org_id: org,
        credential_owner: None,
        actor: "signing-custodian".into(),
        roles: vec![Role::KeyCustodian],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    f.store
        .whole(org, brigalow_store::Why::Tests)
        .issue_credential(
            &auth::hash(&secret),
            &custodian,
            Some(&csrf),
            auth::now() + 600,
            "fixture",
        )
        .await
        .unwrap();
    let cookie = format!("__Host-brigalow={org}.{secret}");
    let keypath = format!("/v1/orgs/{org}/projects/{project}/keys");
    let result = request(
        &f,
        "POST",
        &keypath,
        Some(&cookie),
        None,
        Some(&csrf),
        json!({"algorithm":"p256","purpose":"test","offline":false}),
    )
    .await;
    assert_eq!(result.0, 201);
    let key: KeyRecord = serde_json::from_str(&result.2).unwrap();
    let key_id = key.key.id;
    let keypath = format!("/v1/orgs/{org}/keys/{key_id}");
    let result = request(
        &f,
        "POST",
        &format!("{keypath}/csr"),
        Some(&cookie),
        None,
        Some(&csrf),
        json!({"subject":"CN=Signing acceptance"}),
    )
    .await;
    assert_eq!(result.0, 200);
    let csr: Value = serde_json::from_str(&result.2).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    std::fs::write(d.join("key.csr"), csr["csr"].as_str().unwrap()).unwrap();
    std::fs::write(d.join("leaf.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    openssl_in(
        d,
        &[
            "x509",
            "-req",
            "-in",
            "key.csr",
            "-CA",
            secrets.join("ca.crt").to_str().unwrap(),
            "-CAkey",
            secrets.join("ca.key").to_str().unwrap(),
            "-set_serial",
            "42",
            "-out",
            "leaf.der",
            "-outform",
            "DER",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
        ],
    );
    assert_eq!(
        request(
            &f,
            "POST",
            &format!("{keypath}/certificate"),
            Some(&cookie),
            None,
            Some(&csrf),
            json!({"chain":[std::fs::read(d.join("leaf.der")).unwrap()]})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        request(
            &f,
            "POST",
            &format!("{keypath}/activate"),
            Some(&cookie),
            None,
            Some(&csrf),
            json!({})
        )
        .await
        .0,
        200
    );
    let (admin, admin_csrf) = login(&f, org).await;
    let path = CREATE_POLICY
        .replace("{org}", &org.to_string())
        .replace("{id}", &project.to_string());
    let policy_input = json!({"name":"test","key":key_id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"required"});
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            Some(&admin),
            None,
            None,
            policy_input.clone()
        )
        .await
        .0,
        403
    );
    let result = request(
        &f,
        "POST",
        &path,
        Some(&admin),
        None,
        Some(&admin_csrf),
        policy_input.clone(),
    )
    .await;
    assert_eq!(result.0, 201, "{}", result.2);
    let policy: Policy = serde_json::from_str(&result.2).unwrap();
    let mut wrong = policy_input.clone();
    wrong["purpose"] = json!("release");
    wrong["name"] = json!("release");
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            Some(&admin),
            None,
            Some(&admin_csrf),
            wrong
        )
        .await
        .0,
        422
    );
    // Every new registered route receives foreign tenant IDs.
    let foreign = CREATE_POLICY
        .replace("{org}", &org.to_string())
        .replace("{id}", &f.objects[1][0].to_string());
    assert_eq!(
        request(
            &f,
            "POST",
            &foreign,
            Some(&admin),
            None,
            Some(&admin_csrf),
            policy_input
        )
        .await
        .0,
        404
    );
    let foreign = LOOKUP_POLICY
        .replace("{org}", &org.to_string())
        .replace("{id}", &f.objects[1][0].to_string())
        .replace("{name}", "test");
    assert_eq!(
        request(&f, "GET", &foreign, Some(&admin), None, None, Value::Null)
            .await
            .0,
        404
    );
    let result = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/tokens"),
        Some(&admin),
        None,
        Some(&admin_csrf),
        json!({"project":project,"policy":policy.id,"expires_at":auth::now()+600}),
    )
    .await;
    assert_eq!(result.0, 201);
    let token: Value = serde_json::from_str(&result.2).unwrap();
    let token = token["token"].as_str().unwrap().to_string();
    let submit = SUBMIT
        .replace("{org}", &org.to_string())
        .replace("{id}", &project.to_string());
    let artifact = b"artifact bytes must stay local: Brigalow acceptance fixture\n".repeat(4096);
    std::fs::write(d.join("artifact.bin"), &artifact).unwrap();
    let digest: Vec<u8> = Sha256::digest(&artifact).to_vec();
    let input = |policy: Uuid| json!({"request_id":Uuid::new_v4(),"policy":policy,"digest_alg":"sha256","digest":digest,"artifact_name":"artifact.bin","format":"raw","metadata":{}});
    assert_eq!(
        request(
            &f,
            "POST",
            &submit,
            None,
            Some(&token),
            None,
            input(Uuid::new_v4())
        )
        .await
        .0,
        404
    );
    let foreign = SUBMIT
        .replace("{org}", &org.to_string())
        .replace("{id}", &f.objects[1][0].to_string());
    assert_eq!(
        request(
            &f,
            "POST",
            &foreign,
            None,
            Some(&token),
            None,
            input(policy.id)
        )
        .await
        .0,
        404
    );
    for (kind, method, path) in brigalow_server::signing::ROUTES {
        let path = path
            .replace("{org}", &org.to_string())
            .replace("{id}", &f.objects[1][0].to_string())
            .replace("{name}", "test");
        let body = match kind {
            brigalow_server::signing::Route::CreatePolicy => {
                json!({"name":"foreign","key":key_id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled"})
            }
            brigalow_server::signing::Route::LookupPolicy => Value::Null,
            brigalow_server::signing::Route::Submit => input(policy.id),
        };
        assert_eq!(
            request(&f, method, &path, None, Some(&token), None, body)
                .await
                .0,
            404
        );
    }
    let mut sha1 = input(policy.id);
    sha1["digest_alg"] = json!("sha1");
    assert_eq!(
        request(&f, "POST", &submit, None, Some(&token), None, sha1)
            .await
            .0,
        422
    );
    // A sender can't choose another hash than the policy's, even one that a policy for uploads may use.
    let mut longer = input(policy.id);
    longer["digest_alg"] = json!("sha384");
    longer["digest"] = json!(vec![7; 48]);
    let refused = request(&f, "POST", &submit, None, Some(&token), None, longer).await;
    assert_eq!(refused.0, 400, "{}", refused.2);
    let replay = input(policy.id);
    assert_eq!(
        request(
            &f,
            "POST",
            &submit,
            None,
            Some(&token),
            None,
            replay.clone()
        )
        .await
        .0,
        201
    );
    assert_eq!(
        request(&f, "POST", &submit, None, Some(&token), None, replay)
            .await
            .0,
        409
    );
    // A human submitter still needs CSRF on the signing route.
    let submitter_secret = auth::random_secret();
    let mut submitter = custodian.clone();
    submitter.roles = vec![Role::Submitter];
    f.store
        .whole(org, brigalow_store::Why::Tests)
        .issue_credential(
            &auth::hash(&submitter_secret),
            &submitter,
            Some(&csrf),
            auth::now() + 600,
            "fixture",
        )
        .await
        .unwrap();
    assert_eq!(
        request(
            &f,
            "POST",
            &submit,
            Some(&format!("__Host-brigalow={org}.{submitter_secret}")),
            None,
            None,
            input(policy.id)
        )
        .await
        .0,
        403
    );
    // Actual HTTPS CLI transport, capture bodies at the real axum listener.
    let captured = Arc::new(std::sync::Mutex::new(Vec::<Vec<u8>>::new()));
    let capture = captured.clone();
    let app = f.router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let capture = capture.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = axum::body::to_bytes(body, 65536).await.unwrap();
                if parts.uri.path().ends_with("/sign-requests") {
                    capture.lock().unwrap().push(bytes.to_vec());
                }
                next.run(Request::from_parts(parts, Body::from(bytes)))
                    .await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut proxy = ChildGuard(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/test_proxy.py"
            ))
            .arg(port.to_string())
            .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
            .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    std::io::BufReader::new(proxy.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = format!("https://127.0.0.1:{}", line.trim());
    // The test executable's depth under target/ depends on cargo's build-dir
    // layout, so look for the built `brig` binary in each ancestor directory.
    let binary = std::env::current_exe()
        .unwrap()
        .ancestors()
        .skip(1)
        .map(|dir| dir.join("brig"))
        .find(|path| path.is_file())
        .expect("build the brig binary before running this test");
    let mut sent = vec![];
    for format in ["raw", "cms"] {
        let mut command = std::process::Command::new(&binary);
        command.current_dir(d).env("BRIGALOW_TOKEN", &token).args([
            "sign",
            "--server",
            &url,
            "--org",
            &org.to_string(),
            "--project",
            &project.to_string(),
            "--policy",
            "test",
            "--format",
            format,
            "--output",
            &format!("artifact.{format}"),
            "--ca-file",
            secrets.join("ca.crt").to_str().unwrap(),
            "artifact.bin",
        ]);
        let result = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let said = String::from_utf8(result.stdout).unwrap();
        sent.push(said.trim().rsplit(' ').next().unwrap().to_string());
    }
    // Someone who stopped waiting for an approval can collect the signature later, without sending another request.
    std::fs::write(d.join("other.bin"), "not what was sent").unwrap();
    let mut late = 0;
    for (id, format, file, wrong) in [
        (&sent[1], "cms", "artifact.bin", None),
        (&sent[1], "cms", "other.bin", Some("a different file")),
        (&sent[1], "raw", "artifact.bin", Some("a different file")),
        (
            &Uuid::new_v4().to_string(),
            "cms",
            "artifact.bin",
            Some("HTTP 404"),
        ),
        (
            &"last-week".to_string(),
            "cms",
            "artifact.bin",
            Some("invalid request ID"),
        ),
    ] {
        late += 1;
        let output = format!("late{late}.sig");
        let mut command = std::process::Command::new(&binary);
        command.current_dir(d).env("BRIGALOW_TOKEN", &token).args([
            "sign",
            "--server",
            &url,
            "--org",
            &org.to_string(),
            "--project",
            &project.to_string(),
            "--policy",
            "test",
            "--format",
            format,
            "--output",
            &output,
            "--ca-file",
            secrets.join("ca.crt").to_str().unwrap(),
            "--request",
            id,
            file,
        ]);
        let result = tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap();
        let error = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.success(), wrong.is_none(), "{late}: {error}");
        match wrong {
            Some(words) => {
                assert!(error.contains(words), "{late}: {error}");
                assert!(!d.join(&output).exists(), "{late}");
            }
            None => assert_eq!(
                std::fs::read(d.join(&output)).unwrap(),
                std::fs::read(d.join("artifact.cms")).unwrap()
            ),
        }
    }
    // AT-OPS-09: the list of a release's files, signed with the real command, and checked with the ones in the guide.
    let place = d.join("release");
    std::fs::create_dir_all(place.join("brigalow-folder")).unwrap();
    std::fs::copy(secrets.join("ca.crt"), place.join("publisher-root.pem")).unwrap();
    let list = place.join("brigalow-folder/SHA256SUMS");
    std::fs::write(&list, format!("{}  brigalow.tar\n", "0".repeat(64))).unwrap();
    let mut command = std::process::Command::new(&binary);
    command
        .current_dir(&place)
        .env("BRIGALOW_TOKEN", &token)
        .args(["sign", "--server", &url, "--org", &org.to_string()])
        .args(["--project", &project.to_string(), "--policy", "test"])
        .args(["--format", "cms", "--ca-file", "publisher-root.pem"])
        .args(["--output", "SHA256SUMS.p7s", "brigalow-folder/SHA256SUMS"]);
    let result = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{error}");
    // That was one more request than the two below.
    captured.lock().unwrap().pop();
    let guide = include_str!("../../../docs/assurance/releases.md");
    let guide = guide.split("### Check a signed version").nth(1).unwrap();
    let blocks: Vec<_> = guide.split("```bash\n").skip(1).collect();
    let step = |n: usize| blocks[n].split("```").next().unwrap().to_string();
    let with_timestamp = step(2).replace("--json", "--tsa-ca-file publisher-root.pem --json");
    let tools = format!(
        "{}:{}",
        binary.parent().unwrap().display(),
        std::env::var("PATH").unwrap()
    );
    let accepted = |script: &str| {
        let mut shell = std::process::Command::new("sh");
        shell.current_dir(&place).env("PATH", &tools);
        let out = shell.args(["-e", "-c", script]).output().unwrap();
        let said = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        (out.status.success(), said)
    };
    for script in [step(0), step(2), with_timestamp.clone()] {
        let (fine, said) = accepted(&script);
        assert!(fine, "{script}: {said}");
    }
    assert!(accepted(&with_timestamp)
        .1
        .contains("timestamp_verified_at\": 1"));
    // After the certificate ends, the signature only counts with its timestamp.
    {
        use brigalow_crypto::verify::{parse_anchors, verify_detached_cms_with, VerifyOptions};
        let root = parse_anchors(&std::fs::read(secrets.join("ca.crt")).unwrap()).unwrap();
        let (list, signed) = (
            std::fs::read(&list).unwrap(),
            std::fs::read(place.join("SHA256SUMS.p7s")).unwrap(),
        );
        let at = |time, tsa_anchors| {
            let options = VerifyOptions {
                tsa_anchors,
                detached_timestamp: None,
            };
            verify_detached_cms_with(&list, &signed, &root, time, &options)
        };
        let now = u64::try_from(auth::now()).unwrap();
        let ends = at(now, None).unwrap().not_after;
        let later = u64::try_from(ends).unwrap() + 86_400;
        assert!(at(later, None).is_err());
        assert!(at(later, Some(&root[..])).is_ok());
    }
    std::fs::write(&list, "another list").unwrap();
    for script in [step(0), step(2), with_timestamp] {
        let (fine, said) = accepted(&script);
        assert!(!fine, "{script}: {said}");
    }
    let bodies = captured.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2);
    for body in &bodies {
        assert!(body.len() < 1024);
        assert!(!body.windows(20).any(|w| w == &artifact[..20]));
        let v: Value = serde_json::from_slice(body).unwrap();
        assert_eq!(v["digest"], json!(digest));
    }
    std::fs::write(d.join("public.der"), key.public_key).unwrap();
    std::fs::write(d.join("digest"), &digest).unwrap();
    openssl_in(
        d,
        &[
            "pkeyutl",
            "-verify",
            "-pubin",
            "-inkey",
            "public.der",
            "-keyform",
            "DER",
            "-sigfile",
            "artifact.raw",
            "-in",
            "digest",
            "-pkeyopt",
            "digest:sha256",
        ],
    );
    openssl_in(
        d,
        &[
            "cms",
            "-verify",
            "-binary",
            "-inform",
            "DER",
            "-in",
            "artifact.cms",
            "-content",
            "artifact.bin",
            "-CAfile",
            secrets.join("ca.crt").to_str().unwrap(),
            "-purpose",
            "any",
            "-out",
            "verified",
        ],
    );
    let cms =
        ::cms::content_info::ContentInfo::from_der(&std::fs::read(d.join("artifact.cms")).unwrap())
            .unwrap();
    let data: ::cms::signed_data::SignedData = cms.content.decode_as().unwrap();
    let signer = data.signer_infos.0.get(0).unwrap();
    assert!(signer
        .unsigned_attrs
        .as_ref()
        .unwrap()
        .iter()
        .any(|a| a.oid.to_string() == "1.2.840.113549.1.9.16.2.14"));
    std::fs::write(d.join("cms-signature"), signer.signature.as_bytes()).unwrap();
    openssl_in(
        d,
        &[
            "ts",
            "-verify",
            "-in",
            "artifact.cms.tsr",
            "-token_in",
            "-data",
            "cms-signature",
            "-CAfile",
            secrets.join("ca.crt").to_str().unwrap(),
            "-untrusted",
            secrets.join("tsa.pem").to_str().unwrap(),
        ],
    );
    server.abort();
    drop(proxy);
    // Exact release-key/test-policy mismatch, including an owner-forced binding.
    sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{key,purpose}','\"release\"') WHERE org_id=$1 AND id=$2").bind(org).bind(key_id).execute(&f.admin).await.unwrap();
    let create = CREATE_POLICY
        .replace("{org}", &org.to_string())
        .replace("{id}", &project.to_string());
    assert_eq!(request(&f,"POST",&create,Some(&admin),None,Some(&admin_csrf),json!({"name":"mismatch","key":key_id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled"})).await.0,422);
    assert_eq!(
        request(
            &f,
            "POST",
            &submit,
            None,
            Some(&token),
            None,
            input(policy.id)
        )
        .await
        .0,
        403
    );
    sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{key,purpose}','\"test\"') WHERE org_id=$1 AND id=$2").bind(org).bind(key_id).execute(&f.admin).await.unwrap();
    // Persisted policy tampering cannot bypass the independent sign-time binding check.
    sqlx::query("UPDATE brigalow.policies SET record=jsonb_set(record,'{purpose}','\"release\"') WHERE org_id=$1 AND id=$2").bind(org).bind(policy.id).execute(&f.admin).await.unwrap();
    assert_eq!(
        request(
            &f,
            "POST",
            &submit,
            None,
            Some(&token),
            None,
            input(policy.id)
        )
        .await
        .0,
        403
    );
    sqlx::query("UPDATE brigalow.policies SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(policy.id)
        .bind(sqlx::types::Json(&policy))
        .execute(&f.admin)
        .await
        .unwrap();
    let timestamps = |path: &str, tries: usize| {
        let client = brigalow_crypto::timestamp::Client::new(
            &format!("{}/{path}", std::env::var("BRIGALOW_TEST_TSA_URL").unwrap()),
            Some(&std::fs::read(secrets.join("ca.crt")).unwrap()),
            std::fs::read(secrets.join("tsa.der")).unwrap(),
            vec![std::fs::read(secrets.join("ca.der")).unwrap()],
        )
        .unwrap();
        let mut services = brigalow_server::timestamps::Services::from(client);
        services.waits = vec![std::time::Duration::from_millis(20); tries - 1];
        services
    };
    let with_timestamps = |tsa| {
        application(AppState {
            intake: None,
            portal: Default::default(),
            workers: Default::default(),
            rate_limit: Default::default(),
            gates: Default::default(),
            notifications: Default::default(),
            store: f.store.clone(),
            identity: Some(f.identity.clone()),
            mode: Mode::Lab,
            keys: Some(f.keys.clone()),
            tsa: Some(tsa),
        })
    };
    let (busy, down, wrong) = (
        with_timestamps(timestamps("busy", 3)),
        with_timestamps(timestamps("down", 3)),
        with_timestamps(timestamps("bad-signature", 1)),
    );
    // A service that turns two tries away gives a timestamp on the third.
    f.router = busy;
    let patient = input(policy.id);
    let result = request(&f, "POST", &submit, None, Some(&token), None, patient).await;
    assert_eq!(result.0, 201, "{}", result.2);
    let patient: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert!(patient.output.is_some() && patient.timestamp.is_some());
    // One whose answer can't be trusted gives nothing, and neither does one that never answers. Each says which it was.
    f.router = wrong;
    let refused = input(policy.id);
    let refused_id: Uuid = serde_json::from_value(refused["request_id"].clone()).unwrap();
    let result = request(&f, "POST", &submit, None, Some(&token), None, refused).await;
    assert_eq!(result.0, 502);
    let refused = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .sign_request(refused_id)
        .await;
    let refused = refused.unwrap().unwrap();
    assert_eq!(refused.failure.as_deref(), Some("timestamp_untrusted"));
    assert!(refused.output.is_none() && refused.timestamp.is_none());
    f.router = down;
    let failed = input(policy.id);
    let failed_id: Uuid = serde_json::from_value(failed["request_id"].clone()).unwrap();
    let result = request(&f, "POST", &submit, None, Some(&token), None, failed).await;
    assert_eq!(result.0, 502);
    assert!(!result.2.contains("output"));
    let stored: SignRequest = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .sign_request(failed_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.state, RequestState::Failed);
    assert_eq!(stored.failure.as_deref(), Some("timestamp_unavailable"));
    assert!(stored.output.is_none());
    assert!(stored.timestamp.is_none());
    // A reviewer's approval is saved even so. They see the file's page, which says what happened, and not an error.
    let author = role_session(&f, "late-author", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "late-reviewer", vec![Role::Approver]).await;
    let reviewed = json!({"name":"reviewed","key":key_id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"required",
        "approval":{"approvers":["late-reviewer"],"required":1,"ttl_seconds":120}});
    let made = request(
        &f,
        "POST",
        &create,
        Some(&admin),
        None,
        Some(&admin_csrf),
        reviewed,
    )
    .await;
    assert_eq!(made.0, 201, "{}", made.2);
    let reviewed: Policy = serde_json::from_str(&made.2).unwrap();
    let sent = json_as(&f, &submit, &author, input(reviewed.id)).await;
    assert_eq!(sent.0, 202, "{}", sent.2);
    let sent: SignRequest = serde_json::from_str(&sent.2).unwrap();
    let id = sent.submission.request_id;
    let (status, page) = approve_in_browser(&f, &reviewer, id).await;
    assert_eq!(
        (status.as_u16(), page),
        (303, format!("/orgs/{org}/requests/{id}"))
    );
    let after = finished(&f, org, id).await;
    assert_eq!(after.state, RequestState::Failed);
    assert_eq!(after.approval.unwrap().decisions.len(), 1);
    // A verified workload with a mismatched ref is rejected and names that claim in audit.
    let mut workload_policy = policy.clone();
    workload_policy.id = f.objects[0][2];
    workload_policy.name = "workload".into();
    workload_policy.claims = BTreeMap::from([
        ("repository".into(), "acme/app".into()),
        ("ref".into(), "refs/heads/main".into()),
        ("environment".into(), "release".into()),
    ]);
    sqlx::query("UPDATE brigalow.policies SET key_id=$3,record=$4 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(workload_policy.id)
        .bind(key_id)
        .bind(sqlx::types::Json(&workload_policy))
        .execute(&f.admin)
        .await
        .unwrap();
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: brigalow_server::rate_limit::RateLimit {
            requests: 2,
            period_seconds: 60,
        },
        gates: Default::default(),
        notifications: Default::default(),
        store: f.store.clone(),
        identity: Some(f.identity.clone()),
        mode: Mode::Lab,
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
    });
    let claims = json!({"aud":format!("brigalow:{org}"),"repository":"acme/app","ref":"refs/heads/main","environment":"release","workflow":"build"});
    let valid = mint(&f, claims.clone(), false, "RS256").await;
    assert_eq!(
        request(
            &f,
            "POST",
            &submit,
            None,
            Some(&valid),
            None,
            input(workload_policy.id)
        )
        .await
        .0,
        201
    );
    let mut stricter = workload_policy.clone();
    stricter
        .claims
        .insert("ref".into(), "refs/heads/protected".into());
    sqlx::query("UPDATE brigalow.policies SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(stricter.id)
        .bind(sqlx::types::Json(&stricter))
        .execute(&f.admin)
        .await
        .unwrap();
    let mut spoofed = input(stricter.id);
    spoofed["metadata"] = json!({"ref":"refs/heads/protected"});
    assert_eq!(
        request(&f, "POST", &submit, None, Some(&valid), None, spoofed)
            .await
            .0,
        403
    );
    sqlx::query("UPDATE brigalow.policies SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(workload_policy.id)
        .bind(sqlx::types::Json(&workload_policy))
        .execute(&f.admin)
        .await
        .unwrap();
    let mut bad = claims;
    bad["ref"] = json!("refs/heads/feature-x");
    // Asking again, for something else or on another route, adds nothing: they all share one limit.
    for policy in [workload_policy.id, workload_policy.id, Uuid::new_v4()] {
        let token = mint(&f, bad.clone(), false, "RS256").await;
        let sent = request(&f, "POST", &submit, None, Some(&token), None, input(policy)).await;
        assert_eq!(sent.0, 401);
        let read = format!("/v1/orgs/{org}/policies/{policy}");
        let read = request(&f, "GET", &read, None, Some(&token), None, Value::Null).await;
        assert_eq!(read.0, 401);
    }
    let audit = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    let refused: Vec<_> = audit
        .iter()
        .filter(|e| e.action.starts_with("pipeline."))
        .map(|e| (e.action.as_str(), &e.details))
        .collect();
    let why = json!({"reason":"not_trusted","claims":{"ref":"refs/heads/feature-x"}});
    assert_eq!(refused, [("pipeline.refused", &why)]);
    assert!(!audit.iter().any(|e| e.action == "credential.rate_limited"));
    assert!(audit
        .iter()
        .any(|e| e.details["reason"] == "unknown_policy_or_project"));
    f.store.close().await;
    f.admin.close().await;
}

async fn role_session(f: &Fixture, actor: &str, roles: Vec<Role>) -> (String, String) {
    let secret = auth::random_secret();
    let csrf = auth::random_secret();
    let org = f.orgs[0];
    let p = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: actor.into(),
        roles,
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    f.store
        .whole(org, brigalow_store::Why::Tests)
        .issue_credential(
            &auth::hash(&secret),
            &p,
            Some(&csrf),
            auth::now() + 600,
            "fixture",
        )
        .await
        .unwrap();
    // An approval only counts from someone whose last sign-in shows that they're an approver. An API token only works
    // while whoever made it is an administrator. Some tests have already given an administrator another name.
    let known = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .people(&[actor.to_string()])
        .await;
    let new = known.unwrap().is_empty();
    if p.roles.contains(&Role::Approver) || (p.roles.contains(&Role::OrgAdmin) && new) {
        f.store
            .whole(org, brigalow_store::Why::Tests)
            .remember_person(actor, actor, None, &p.roles)
            .await
            .unwrap();
    }
    (format!("__Host-brigalow={org}.{secret}"), csrf)
}
async fn json_as(
    f: &Fixture,
    path: &str,
    session: &(String, String),
    body: Value,
) -> (StatusCode, HeaderMap, String) {
    request(
        f,
        "POST",
        path,
        Some(&session.0),
        None,
        Some(&session.1),
        body,
    )
    .await
}
#[tokio::test]
async fn at_apr_01_03_and_rel_01_02_individual_decisions_and_atomic_caps() {
    use brigalow_core::{
        keys::KeyRecord,
        policy::{Policy, RequestState, SignRequest},
        windows::ReleaseWindow,
    };
    use std::io::BufRead;
    use std::os::unix::fs::PermissionsExt;
    let mut f = fixture().await;
    let notification_dir = tempfile::tempdir().unwrap();
    let secret_file = notification_dir.path().join("secret");
    std::fs::write(&secret_file, auth::random_secret()).unwrap();
    std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let status_file = notification_dir.path().join("status");
    std::fs::write(&status_file, "204").unwrap();
    let mut receiver = ChildGuard(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/test_notifications.py"
            ))
            .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
            .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
            .arg(notification_dir.path())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    std::io::BufReader::new(receiver.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let config = brigalow_server::notifications::Config {
        org: f.orgs[0],
        url: format!("https://127.0.0.1:{}/notify", port.trim()),
        secret_url: None,
        client_id: None,
        secret_file: Some(secret_file),
        tls_ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        events: vec![],
    };
    let notifications = brigalow_server::notifications::Notifications::new(&[config]).unwrap();
    tokio::spawn(notifications.clone().run(f.store.clone(), f.orgs[0]));
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: Default::default(),
        gates: Default::default(),
        notifications: notifications.clone(),
        store: f.store.clone(),
        identity: Some(f.identity.clone()),
        mode: Mode::Lab,
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
    });
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let requester = role_session(&f, "charlie", vec![Role::Submitter, Role::Approver]).await;
    let alice = role_session(&f, "alice", vec![Role::Approver]).await;
    let bob = role_session(&f, "bob", vec![Role::Approver]).await;
    let custodian = role_session(&f, "bob", vec![Role::Approver, Role::KeyCustodian]).await;
    let admin = login(&f, org).await;
    let keypath = format!("/v1/orgs/{org}/projects/{project}/keys");
    let result = json_as(
        &f,
        &keypath,
        &custodian,
        json!({"algorithm":"p256","purpose":"test","offline":false}),
    )
    .await;
    assert_eq!(result.0, 201);
    let key: KeyRecord = serde_json::from_str(&result.2).unwrap();
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/activate", key.key.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let policypath = format!("/v1/orgs/{org}/projects/{project}/policies");
    let policy_input = json!({"name":"approvals","key":key.key.id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled","approval":{"approvers":["alice","bob","charlie"],"required":2,"ttl_seconds":120}});
    let result = json_as(&f, &policypath, &admin, policy_input.clone()).await;
    assert_eq!(result.0, 201);
    let policy: Policy = serde_json::from_str(&result.2).unwrap();
    let submit = format!("/v1/orgs/{org}/projects/{project}/sign-requests");
    let input = |policy| json!({"request_id":Uuid::new_v4(),"policy":policy,"digest_alg":"sha256","digest":vec![7;32],"artifact_name":"<script>fixture</script>","format":"raw"});
    let result = json_as(&f, &submit, &requester, input(policy.id)).await;
    assert_eq!(result.0, 202);
    let pending: SignRequest = serde_json::from_str(&result.2).unwrap();
    let events_file = notification_dir.path().join("events.jsonl");
    let delivered = webhook_events(&events_file, 1).await;
    let event: Value = serde_json::from_str(delivered.trim()).unwrap();
    assert_eq!(event["org"], json!(org));
    assert_eq!(event["request"], json!(pending.submission.request_id));
    assert_eq!(event["event"], "approval.requested");
    assert_eq!(event.as_object().unwrap().len(), 7);
    // A foreign tenant has no endpoint; never disclose its requests to this receiver.
    let mut foreign = pending.clone();
    foreign.principal.as_mut().unwrap().org_id = f.orgs[1];
    notifications.requested(&f.store, &foreign);
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(std::fs::read_to_string(&events_file).unwrap(), delivered);
    // Redirect must not be followed. Delivery failure leaves signing authority unchanged.
    std::fs::write(&status_file, "302").unwrap();
    let id = pending.submission.request_id;
    assert!(pending.output.is_none());
    assert_eq!(pending.state, RequestState::AwaitingApproval);
    // Even while a writer holds this tenant's audit lock, an ordinary poll completes.
    let mut lock = f.admin.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))")
        .bind(org.to_string())
        .execute(&mut *lock)
        .await
        .unwrap();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        request(
            &f,
            "GET",
            &format!("/v1/orgs/{org}/requests/{id}"),
            Some(&alice.0),
            None,
            None,
            Value::Null,
        ),
    )
    .await
    .expect("status poll blocked on audit lock");
    assert_eq!(read.0, 200);
    lock.rollback().await.unwrap();
    let decision_path = format!("/v1/orgs/{org}/requests/{id}/decisions");
    for session in [&requester, &custodian] {
        assert_eq!(
            json_as(&f, &decision_path, session, json!({"decision":"approve"}))
                .await
                .0,
            403
        );
        let page = request(
            &f,
            "GET",
            &format!("/orgs/{org}/requests/{id}"),
            Some(&session.0),
            None,
            None,
            Value::Null,
        )
        .await;
        assert_eq!(page.0, 200);
        assert!(!page.2.contains("Approve this file"));
        assert!(!page.2.contains("<script>fixture"));
    }
    let page = request(
        &f,
        "GET",
        &format!("/orgs/{org}/requests/{id}"),
        Some(&alice.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert!(page.2.contains("Approve this file"));
    assert!(page.2.contains("Where it came from"));
    assert!(page.2.contains("SHA-256 of the file"));
    assert!(page.2.contains("Lab"));
    assert!(!page.2.contains("<script>fixture"));
    assert_eq!(
        request(
            &f,
            "POST",
            &decision_path,
            Some(&alice.0),
            None,
            None,
            json!({"decision":"approve"})
        )
        .await
        .0,
        403
    );
    let result = json_as(&f, &decision_path, &alice, json!({"decision":"approve"})).await;
    assert_eq!(result.0, 200);
    let one: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert_eq!(one.state, RequestState::AwaitingApproval);
    assert!(one.output.is_none());
    assert_eq!(
        json_as(&f, &decision_path, &alice, json!({"decision":"approve"}))
            .await
            .0,
        409
    );
    // The key's page says how many requests it still has to sign, so nobody disconnects it too soon.
    let key_page = format!("/orgs/{org}/keys/{}", key.key.id);
    let page = request(
        &f,
        "GET",
        &key_page,
        Some(&custodian.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(page.0, 200);
    assert!(page.2.contains("<dt>Still to sign</dt><dd>1 request</dd>"));
    assert!(page.2.contains("1 request is still waiting for this key."));
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    assert_eq!(tenant.waiting_for_key(Uuid::new_v4()).await.unwrap(), 0);
    let result = json_as(&f, &decision_path, &bob, json!({"decision":"approve"})).await;
    assert_eq!(result.0, 201);
    let signed: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert_eq!(signed.state, RequestState::Signed);
    assert!(signed.output.is_some());
    let page = request(
        &f,
        "GET",
        &key_page,
        Some(&custodian.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert!(page.2.contains("<dt>Still to sign</dt><dd>Nothing</dd>"));
    assert!(!page.2.contains("still waiting for this key"));
    let result = json_as(&f, &submit, &requester, input(policy.id)).await;
    let second: SignRequest = serde_json::from_str(&result.2).unwrap();
    let deny_path = format!(
        "/v1/orgs/{org}/requests/{}/decisions",
        second.submission.request_id
    );
    assert_eq!(
        json_as(&f, &deny_path, &alice, json!({"decision":"approve"}))
            .await
            .0,
        200
    );
    assert_eq!(
        json_as(&f, &deny_path, &bob, json!({"decision":"deny"}))
            .await
            .0,
        422
    );
    let result = json_as(
        &f,
        &deny_path,
        &bob,
        json!({"decision":"deny","reason":"Wrong build"}),
    )
    .await;
    assert_eq!(result.0, 200);
    let denied: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert_eq!(denied.state, RequestState::Rejected);
    assert!(denied.output.is_none());
    assert_eq!(webhook_events(&events_file, 2).await.lines().count(), 2);
    std::fs::write(&status_file, "204").unwrap();
    let result = json_as(&f, &submit, &requester, input(policy.id)).await;
    let form_request: SignRequest = serde_json::from_str(&result.2).unwrap();
    for session in [&alice, &bob] {
        let form = Request::builder()
            .method("POST")
            .uri(format!(
                "/orgs/{org}/requests/{}/decisions",
                form_request.submission.request_id
            ))
            .header("cookie", &session.0)
            .header("origin", "https://brigalow.test")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={}&decision=approve", session.1)))
            .unwrap();
        assert_eq!(f.router.clone().oneshot(form).await.unwrap().status(), 303);
    }
    let done = finished(&f, org, form_request.submission.request_id).await;
    assert_eq!(done.state, RequestState::Signed);
    // HTML mutation uses the same decision path and CSRF rules, without a bulk action.
    let missing = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{org}/requests/{id}/decisions"))
        .header("cookie", &alice.0)
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("csrf=wrong&decision=approve"))
        .unwrap();
    assert_eq!(
        f.router.clone().oneshot(missing).await.unwrap().status(),
        403
    );
    let mut expiry_policy = policy_input.clone();
    expiry_policy["name"] = json!("expiry");
    expiry_policy["approval"]["ttl_seconds"] = json!(2);
    let result = json_as(&f, &policypath, &admin, expiry_policy).await;
    let expires: Policy = serde_json::from_str(&result.2).unwrap();
    let result = json_as(&f, &submit, &requester, input(expires.id)).await;
    let expires: SignRequest = serde_json::from_str(&result.2).unwrap();
    let expiry_id = expires.submission.request_id;
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    // Unauthorized caller deciding an expired request still receives 403 without mutating state.
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/requests/{expiry_id}/decisions"),
            &requester,
            json!({"decision":"approve"})
        )
        .await
        .0,
        403
    );
    let result = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/requests/{expiry_id}"),
        Some(&alice.0),
        None,
        None,
        Value::Null,
    )
    .await;
    let expired: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert_eq!(expired.state, RequestState::Expired);
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/requests/{expiry_id}/decisions"),
            &alice,
            json!({"decision":"approve"})
        )
        .await
        .0,
        409
    );
    let result = json_as(
        &f,
        &keypath,
        &custodian,
        json!({"algorithm":"p256","purpose":"test","offline":true}),
    )
    .await;
    let offline: KeyRecord = serde_json::from_str(&result.2).unwrap();
    let key = offline.key.id;
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{key}/activate"),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let result=json_as(&f,&policypath,&admin,json!({"name":"offline","key":key,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled"})).await;
    assert_eq!(result.0, 201);
    let offline: Policy = serde_json::from_str(&result.2).unwrap();
    assert_eq!(
        json_as(&f, &submit, &requester, input(offline.id)).await.0,
        403
    );
    let windows = format!("/v1/orgs/{org}/keys/{key}/windows");
    let now = auth::now();
    let result = json_as(
        &f,
        &windows,
        &custodian,
        json!({"name":"future","starts_at":now+300,"ends_at":now+600,"cap":5}),
    )
    .await;
    assert_eq!(result.0, 201);
    let future: ReleaseWindow = serde_json::from_str(&result.2).unwrap();
    assert_eq!(
        json_as(&f, &submit, &requester, input(offline.id)).await.0,
        403
    );
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/windows/{}/close", future.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        204
    );
    let active = json!({"name":"five signatures","starts_at":now-1,"ends_at":now+300,"cap":5});
    assert_eq!(
        request(
            &f,
            "POST",
            &windows,
            Some(&custodian.0),
            None,
            None,
            active.clone()
        )
        .await
        .0,
        403
    );
    let result = json_as(&f, &windows, &custodian, active.clone()).await;
    assert_eq!(result.0, 201);
    let window: ReleaseWindow = serde_json::from_str(&result.2).unwrap();
    assert_eq!(json_as(&f, &windows, &custodian, active).await.0, 409);
    let results = futures_util::future::join_all(
        (0..20).map(|_| json_as(&f, &submit, &requester, input(offline.id))),
    )
    .await;
    assert_eq!(results.iter().filter(|r| r.0 == 201).count(), 5);
    assert_eq!(results.iter().filter(|r| r.0 == 403).count(), 15);
    assert_eq!(
        f.store
            .whole(org, brigalow_store::Why::Tests)
            .window(window.id)
            .await
            .unwrap()
            .unwrap()
            .used,
        5
    );
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/windows/{}/close", window.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        204
    );
    let result = json_as(
        &f,
        &windows,
        &custodian,
        json!({"name":"expiry check","starts_at":now-100,"ends_at":now+300,"cap":null}),
    )
    .await;
    let window: ReleaseWindow = serde_json::from_str(&result.2).unwrap();
    sqlx::query("UPDATE brigalow.release_windows SET record=jsonb_set(record,'{ends_at}',to_jsonb($3::bigint)) WHERE org_id=$1 AND id=$2").bind(org).bind(window.id).bind(now-1).execute(&f.admin).await.unwrap();
    assert_eq!(
        json_as(&f, &submit, &requester, input(offline.id)).await.0,
        403
    );
    sqlx::query("UPDATE brigalow.release_windows SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(window.id)
        .bind(sqlx::types::Json(&window))
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(
        json_as(&f, &submit, &requester, input(offline.id)).await.0,
        201
    );
    // Window can expire while people review: final approval must recheck it.
    let mut approval_offline = serde_json::to_value(&offline).unwrap();
    approval_offline["name"] = json!("offline-approvals");
    approval_offline.as_object_mut().unwrap().remove("id");
    approval_offline.as_object_mut().unwrap().remove("project");
    approval_offline["approval"] =
        json!({"approvers":["alice","bob"],"required":2,"ttl_seconds":120});
    let result = json_as(&f, &policypath, &admin, approval_offline).await;
    assert_eq!(result.0, 201);
    let policy: Policy = serde_json::from_str(&result.2).unwrap();
    let result = json_as(&f, &submit, &requester, input(policy.id)).await;
    assert_eq!(result.0, 202);
    let pending: SignRequest = serde_json::from_str(&result.2).unwrap();
    let path = format!(
        "/v1/orgs/{org}/requests/{}/decisions",
        pending.submission.request_id
    );
    assert_eq!(
        json_as(&f, &path, &alice, json!({"decision":"approve"}))
            .await
            .0,
        200
    );
    sqlx::query("UPDATE brigalow.release_windows SET record=jsonb_set(record,'{ends_at}',to_jsonb($3::bigint)) WHERE org_id=$1 AND id=$2").bind(org).bind(window.id).bind(now-1).execute(&f.admin).await.unwrap();
    let result = json_as(&f, &path, &bob, json!({"decision":"approve"})).await;
    assert_eq!(result.0, 200);
    let rejected: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert_eq!(rejected.state, RequestState::Rejected);
    assert!(rejected.output.is_none());
    for (kind, method, path) in brigalow_server::approvals::ROUTES {
        let foreign_id = match kind {
            brigalow_server::approvals::Route::Decide => f.objects[1][3],
            brigalow_server::approvals::Route::CreateWindow => f.objects[1][1],
            _ => Uuid::new_v4(),
        };
        let path = path
            .replace("{org}", &org.to_string())
            .replace("{id}", &foreign_id.to_string());
        let body = match kind {
            brigalow_server::approvals::Route::Decide => json!({"decision":"approve"}),
            brigalow_server::approvals::Route::CreateWindow => {
                json!({"name":"foreign","starts_at":now,"ends_at":now+60,"cap":1})
            }
            _ => json!({}),
        };
        assert_eq!(
            request(
                &f,
                method,
                &path,
                Some(&custodian.0),
                None,
                Some(&custodian.1),
                body
            )
            .await
            .0,
            404
        );
    }
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/orgs/{org}/requests/{}", f.objects[1][3]),
            Some(&alice.0),
            None,
            None,
            Value::Null
        )
        .await
        .0,
        404
    );
    audited(&f, org, "notification.delivered", "approval.requested").await;
    audited(&f, org, "notification.failed", "approval.requested").await;
    let events = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    assert!(events.iter().any(|e| {
        e.action == "notification.failed"
            && e.subject == second.submission.request_id.to_string()
            && e.details["event"] == "approval.requested"
            && e.details["reason"] == "redirect_refused"
    }));
    assert!(!events.iter().any(
        |e| e.action == "notification.failed" && e.details.to_string().contains("/redirected")
    ));
    assert!(events.iter().any(|e| e.action == "request.expired"));
    assert!(events.iter().any(|e| e.action == "approval.decided"
        && e.details["decision"] == "deny"
        && e.details["reason"] == "Wrong build"));
    // The session and its issued bearer credential have different actors but one owner.
    let issuer = role_session(&f, "alice", vec![Role::OrgAdmin, Role::Approver]).await;
    let issued = json_as(
        &f,
        &format!("/v1/orgs/{org}/tokens"),
        &issuer,
        json!({"project":project,"policy":policy.id,"expires_at":auth::now()+120}),
    )
    .await;
    assert_eq!(issued.0, 201);
    let issued: Value = serde_json::from_str(&issued.2).unwrap();
    let submission = input(policy.id);
    let delegated = request(
        &f,
        "POST",
        &submit,
        None,
        issued["token"].as_str(),
        None,
        submission,
    )
    .await;
    assert_eq!(delegated.0, 202);
    let delegated: SignRequest = serde_json::from_str(&delegated.2).unwrap();
    let path = format!(
        "/v1/orgs/{org}/requests/{}/decisions",
        delegated.submission.request_id
    );
    assert_eq!(
        json_as(&f, &path, &issuer, json!({"decision":"approve"}))
            .await
            .0,
        403
    );
    assert_eq!(
        json_as(
            &f,
            &path,
            &bob,
            json!({"decision":"deny","reason":"Not this one"})
        )
        .await
        .0,
        200
    );
    // Retain a real API-created pending request for the subsequent disposable restore drill.
    let mut restore_policy = policy_input;
    restore_policy["name"] = json!("restore-pending");
    restore_policy["approval"]["ttl_seconds"] = json!(86400);
    let restored = json_as(&f, &policypath, &admin, restore_policy).await;
    assert_eq!(restored.0, 201);
    let restored: Policy = serde_json::from_str(&restored.2).unwrap();
    assert_eq!(
        json_as(&f, &submit, &requester, input(restored.id)).await.0,
        202
    );

    f.store.close().await;
    f.admin.close().await;
}

struct CountSigning {
    backend: Arc<dyn brigalow_crypto::KeyBackend>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
}
impl brigalow_crypto::KeyBackend for CountSigning {
    fn generate(
        &self,
        a: brigalow_crypto::Algorithm,
        p: brigalow_core::Purpose,
    ) -> brigalow_crypto::Result<brigalow_crypto::Key> {
        self.backend.generate(a, p)
    }
    fn public_key(&self, k: &brigalow_crypto::Key) -> brigalow_crypto::Result<Vec<u8>> {
        self.backend.public_key(k)
    }
    fn disable(&self, k: &brigalow_crypto::Key) -> brigalow_crypto::Result<()> {
        self.backend.disable(k)
    }
    fn is_lab(&self) -> bool {
        self.backend.is_lab()
    }
    fn sign_digest(
        &self,
        k: &brigalow_crypto::Key,
        a: brigalow_crypto::DigestAlgorithm,
        d: &[u8],
    ) -> brigalow_crypto::Result<Vec<u8>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.backend.sign_digest(k, a, d)
    }
    fn sign_message(&self, k: &brigalow_crypto::Key, m: &[u8]) -> brigalow_crypto::Result<Vec<u8>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.backend.sign_message(k, m)
    }
}

#[tokio::test]
async fn at_gate_01_02_and_att_01_signed_checks_and_claim_bound_provenance() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use brigalow_core::{
        keys::KeyRecord,
        policy::{Policy, RequestState, SignRequest},
    };
    use sha2::{Digest, Sha256};
    use std::{io::BufRead, os::unix::fs::PermissionsExt};
    let mut f = fixture().await;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    f.keys.backend = Arc::new(CountSigning {
        backend: f.keys.backend.clone(),
        calls: calls.clone(),
    });
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let secret = d.join("gate-secret");
    std::fs::write(&secret, auth::random_secret()).unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut receiver = ChildGuard(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/test_gate.py"
            ))
            .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
            .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
            .arg(&secret)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    std::io::BufReader::new(receiver.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let configs: Vec<_> = [
        "pass",
        "fail",
        "timeout",
        "bad-hmac",
        "replay",
        "wrong-digest",
        "oversize",
        "redirect",
        "rebuild",
        "slow-pass",
    ]
    .into_iter()
    .map(|name| brigalow_server::gates::Config {
        org,
        name: name.into(),
        url: format!("https://127.0.0.1:{}/{name}", port.trim()),
        secret_file: secret.clone(),
        tls_ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        timeout_ms: if name == "timeout" { 500 } else { 5000 },
    })
    .collect();
    let gates = brigalow_server::gates::Gates::new(&configs).unwrap();
    assert!(!gates.configured(f.orgs[1], &["pass".into()]));
    let worker_state = AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: Default::default(),
        gates,
        notifications: Default::default(),
        store: f.store.clone(),
        identity: Some(f.identity.clone()),
        mode: Mode::Lab,
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
    };
    f.router = application(worker_state.clone());
    let custodian = role_session(&f, "custodian", vec![Role::KeyCustodian]).await;
    let submitter = role_session(&f, "submitter", vec![Role::Submitter]).await;
    let admin = login(&f, org).await;
    let result = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/keys"),
        &custodian,
        json!({"algorithm":"p256","purpose":"test","offline":false}),
    )
    .await;
    assert_eq!(result.0, 201);
    let key: KeyRecord = serde_json::from_str(&result.2).unwrap();
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/activate", key.key.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
    let submit = format!("/v1/orgs/{org}/projects/{project}/sign-requests");
    let input = |policy, digest: Vec<u8>| json!({"request_id":Uuid::new_v4(),"policy":policy,"digest_alg":"sha256","digest":digest,"artifact_name":"fixture.bin","format":"raw","metadata":{"repository":"attacker/repo","sha":"attacker-commit","workflow":"attacker-workflow","builder":"attacker-builder"}});
    let policy_input = |name: &str| json!({"name":name,"key":key.key.id,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled","gates":[name]});
    assert_eq!(
        json_as(&f, &policies, &admin, policy_input("unknown"))
            .await
            .0,
        422
    );
    for name in [
        "pass",
        "fail",
        "timeout",
        "bad-hmac",
        "replay",
        "wrong-digest",
        "oversize",
        "redirect",
    ] {
        let result = json_as(&f, &policies, &admin, policy_input(name)).await;
        assert_eq!(result.0, 201);
        let policy: Policy = serde_json::from_str(&result.2).unwrap();
        let body = input(policy.id, vec![7; 32]);
        let id: Uuid = serde_json::from_value(body["request_id"].clone()).unwrap();
        let before = calls.load(std::sync::atomic::Ordering::SeqCst);
        let result = json_as(&f, &submit, &submitter, body).await;
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst) - before,
            usize::from(name == "pass")
        );
        let stored = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .sign_request(id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            result.0,
            if name == "pass" { 201 } else { 403 },
            "gate {name}: {:?} {:?}",
            stored.failure,
            stored.gate_results
        );
        assert_eq!(stored.gate_results.len(), 1);
        assert_eq!(stored.gate_results[0].passed, name == "pass");
        if name != "pass" {
            assert_eq!(stored.state, RequestState::Rejected);
            assert!(stored.output.is_none());
            assert!(stored.attestation.is_none());
            assert!(!f
                .store
                .whole(org, brigalow_store::Why::Tests)
                .audit_page(0, 1000)
                .await
                .unwrap()
                .iter()
                .any(|e| e.subject == id.to_string() && e.action == "request.signing"));
        }
    }
    // If a check refuses a file someone has approved, they see the file's page. The API still answers 403.
    let reviewer = role_session(&f, "gate-reviewer", vec![Role::Approver]).await;
    let mut reviewed = policy_input("fail");
    reviewed["name"] = json!("fail-reviewed");
    reviewed["approval"] = json!({"approvers":["gate-reviewer"],"required":1,"ttl_seconds":120});
    let made = json_as(&f, &policies, &admin, reviewed).await;
    assert_eq!(made.0, 201, "{}", made.2);
    let reviewed: Policy = serde_json::from_str(&made.2).unwrap();
    for browser in [true, false] {
        let sent = json_as(&f, &submit, &submitter, input(reviewed.id, vec![7; 32])).await;
        assert_eq!(sent.0, 202, "{}", sent.2);
        let sent: SignRequest = serde_json::from_str(&sent.2).unwrap();
        let id = sent.submission.request_id;
        if browser {
            let (status, page) = approve_in_browser(&f, &reviewer, id).await;
            assert_eq!(
                (status.as_u16(), page),
                (303, format!("/orgs/{org}/requests/{id}"))
            );
        } else {
            let path = format!("/v1/orgs/{org}/requests/{id}/decisions");
            let answer = json_as(&f, &path, &reviewer, json!({"decision":"approve"})).await;
            assert_eq!(answer.0, 403);
        }
        let after = finished(&f, org, id).await;
        assert_eq!(after.state, RequestState::Rejected);
        assert_eq!(after.approval.unwrap().decisions.len(), 1);
    }
    let fixture = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/gates/hash_validation.py"
        ))
        .arg("--fixture")
        .output()
        .unwrap();
    assert!(fixture.status.success());
    let digest = Sha256::digest(&fixture.stdout);
    let result = json_as(&f, &policies, &admin, policy_input("rebuild")).await;
    let policy: Policy = serde_json::from_str(&result.2).unwrap();
    assert_eq!(
        json_as(&f, &submit, &submitter, input(policy.id, digest.to_vec()))
            .await
            .0,
        201
    );
    assert_eq!(
        json_as(&f, &submit, &submitter, input(policy.id, vec![8; 32]))
            .await
            .0,
        403
    );
    let mut slow = policy_input("slow-pass");
    slow["gates"] = json!(["pass", "slow-pass"]);
    let created = json_as(&f, &policies, &admin, slow).await;
    let slow: Policy = serde_json::from_str(&created.2).unwrap();
    let before = calls.load(std::sync::atomic::Ordering::SeqCst);
    // This one is slow on purpose, so the first answer is the one that matters.
    let (cookie, csrf) = (Some(submitter.0.as_str()), Some(submitter.1.as_str()));
    let sent = input(slow.id, vec![9; 32]);
    let acceptance = once(&f, "POST", &submit, cookie, None, csrf, sent).await;
    assert_eq!(acceptance.0, 202);
    let accepted: SignRequest = serde_json::from_str(&acceptance.2).unwrap();
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let id = accepted.submission.request_id;
    // The first check passes, and while the slow one runs, nobody else can take the job.
    let mut in_progress = accepted.clone();
    while in_progress.gate_results.is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        in_progress = tenant.sign_request(id).await.unwrap().unwrap();
    }
    assert_eq!(in_progress.gate_results.len(), 1);
    assert!(tenant
        .claim_signing_job(id, Uuid::new_v4())
        .await
        .unwrap()
        .is_none());
    assert_eq!(finished(&f, org, id).await.state, RequestState::Signed);
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), before + 1);

    // Simulate a restart on either side of dispatch using the same durable state.
    let mut raw = policy_input("pass");
    raw["name"] = json!("recovery");
    raw["gates"] = json!([]);
    let raw: Policy = serde_json::from_str(&json_as(&f, &policies, &admin, raw).await.2).unwrap();
    let principal = accepted.principal.unwrap();
    for dispatched in [false, true] {
        let submission = serde_json::from_value(input(raw.id, vec![9; 32])).unwrap();
        let prepared = tenant
            .prepare_sign(&principal, project, submission, true)
            .await
            .unwrap();
        let id = prepared.submission.request_id;
        assert!(tenant.due_signing_jobs().await.unwrap().contains(&id));
        assert!(!f
            .store
            .whole(f.orgs[1], brigalow_store::Why::Tests)
            .due_signing_jobs()
            .await
            .unwrap()
            .contains(&id));
        if dispatched {
            assert!(tenant
                .claim_signing_job(id, Uuid::new_v4())
                .await
                .unwrap()
                .is_some());
            sqlx::query("UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2")
                .bind(org).bind(id).execute(&f.admin).await.unwrap();
        }
        brigalow_server::signing::recover_jobs(&worker_state, org)
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let stored = tenant.sign_request(id).await.unwrap().unwrap();
                if dispatched && stored.failure.as_deref() == Some("signing_outcome_unknown") {
                    break;
                }
                if !dispatched && stored.state == RequestState::Signed {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
    }
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), before + 2);
    // A request that's waiting for a reviewer, pushed into the queue by someone who can write to the database, is
    // refused and not signed. So is one whose record no longer says it needs a reviewer.
    let mut guarded = policy_input("pass");
    guarded["name"] = json!("guarded");
    guarded["gates"] = json!([]);
    guarded["approval"] = json!({"approvers":["role:approver"],"required":1,"ttl_seconds":600});
    let guarded: Policy =
        serde_json::from_str(&json_as(&f, &policies, &admin, guarded).await.2).unwrap();
    for forget_the_rule in [false, true] {
        let submission = serde_json::from_value(input(guarded.id, vec![9; 32])).unwrap();
        let prepared = tenant
            .prepare_sign(&principal, project, submission, true)
            .await
            .unwrap();
        assert_eq!(prepared.state, RequestState::AwaitingApproval);
        let id = prepared.submission.request_id;
        let mut record = serde_json::to_value(&prepared).unwrap();
        record["state"] = json!("signing");
        if forget_the_rule {
            record["approval"] = Value::Null;
            record["policy"]["approval"] = Value::Null;
        }
        sqlx::query("UPDATE brigalow.sign_requests SET state='signing', record=$3, dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2")
            .bind(org)
            .bind(id)
            .bind(record)
            .execute(&f.admin)
            .await
            .unwrap();
        brigalow_server::signing::recover_jobs(&worker_state, org)
            .await
            .unwrap();
        let done = finished(&f, org, id).await;
        assert_eq!(done.state, RequestState::Failed, "{forget_the_rule}");
        assert_eq!(done.failure.as_deref(), Some("record_changed"));
        assert!(done.output.is_none());
    }
    // An approval stops counting if whoever gave it is blocked before the file is signed.
    let submission = serde_json::from_value(input(guarded.id, vec![8; 32])).unwrap();
    let prepared = tenant
        .prepare_sign(&principal, project, submission, true)
        .await
        .unwrap();
    let id = prepared.submission.request_id;
    let leaver = brigalow_core::rbac::Principal {
        actor: "[\"https://idp.example\",\"leaver\"]".into(),
        roles: vec![Role::Approver],
        human: true,
        scope: None,
        ..principal.clone()
    };
    let approve = brigalow_core::approvals::Decision::Approve;
    let approver = [Role::Approver];
    let arrive = |who: String, roles: Vec<Role>| {
        let tenant = f.store.whole(org, brigalow_store::Why::Tests);
        async move {
            tenant
                .remember_person(&who, &who, None, &roles)
                .await
                .unwrap()
        }
    };
    arrive(leaver.actor.clone(), approver.to_vec()).await;
    tenant
        .decide(&leaver, id, approve, None, true)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO brigalow.access (org_id,actor,blocked,changed_by) VALUES ($1,$2,true,'test')",
    )
    .bind(org)
    .bind(&leaver.actor)
    .execute(&f.admin)
    .await
    .unwrap();
    brigalow_server::signing::recover_jobs(&worker_state, org)
        .await
        .unwrap();
    let done = finished(&f, org, id).await;
    assert_eq!(done.failure.as_deref(), Some("approver_blocked"));
    assert!(done.output.is_none());
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), before + 2);
    // AT-APR-06. With two approvals needed, whoever gave the first has to be an approver still when the last one comes.
    let mut pair = policy_input("pass");
    pair["name"] = json!("pair");
    pair["gates"] = json!([]);
    pair["approval"] = json!({"approvers":["role:approver"],"required":2,"ttl_seconds":600000});
    let pair: Policy = serde_json::from_str(&json_as(&f, &policies, &admin, pair).await.2).unwrap();
    let person = |name: &str| brigalow_core::rbac::Principal {
        actor: format!("[\"https://idp.example\",\"{name}\"]"),
        ..leaver.clone()
    };
    let [first, second, third] = ["first", "second", "third"].map(person);
    let deny = brigalow_core::approvals::Decision::Deny;
    for case in ["still", "lost", "away", "later"] {
        for who in [&first, &second, &third] {
            arrive(who.actor.clone(), approver.to_vec()).await;
        }
        let submission = serde_json::from_value(input(pair.id, vec![7; 32])).unwrap();
        let prepared = tenant
            .prepare_sign(&principal, project, submission, true)
            .await
            .unwrap();
        let id = prepared.submission.request_id;
        let one = tenant.decide(&first, id, approve, None, true).await;
        assert_eq!(one.unwrap().state, RequestState::AwaitingApproval);
        // Eleven hours is fine. Thirteen isn't, because they may have left since.
        let hours = if case == "away" { 13 } else { 11 };
        sqlx::query("UPDATE brigalow.people SET seen_at=clock_timestamp()-make_interval(hours=>$3) WHERE org_id=$1 AND actor=$2")
            .bind(org).bind(&first.actor).bind(hours).execute(&f.admin).await.unwrap();
        if case == "lost" {
            // They tried to sign in after they were taken out of the group.
            arrive(first.actor.clone(), vec![Role::Submitter]).await;
        }
        let two = tenant.decide(&second, id, approve, None, true).await;
        let two = two.unwrap();
        if ["lost", "away"].contains(&case) {
            assert_eq!(two.state, RequestState::AwaitingApproval, "{case}");
            let counted = two.approval.unwrap().decisions;
            assert_eq!(counted.len(), 1);
            assert!(counted.contains_key(&second.actor));
            let waiting = tenant.lapsed_approvals().await.unwrap();
            assert!(waiting.contains(&(id, first.actor.clone())), "{case}");
            let why: String = sqlx::query_scalar("SELECT entry->'details'->>'reason' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='approval.lapsed' AND entry->>'subject'=$2")
                .bind(org).bind(id.to_string()).fetch_one(&f.admin).await.unwrap();
            assert_eq!(
                why,
                if case == "lost" {
                    "no_role"
                } else {
                    "not_confirmed"
                }
            );
            let progress = tenant.progress(id).await.unwrap().unwrap();
            let counts: Vec<_> = progress.decisions.iter().map(|d| d.counts).collect();
            assert_eq!(counts, [false, true]);
            let last = if case == "lost" { &third } else { &first };
            arrive(last.actor.clone(), approver.to_vec()).await;
            let done = tenant.decide(last, id, approve, None, true).await;
            assert_eq!(done.unwrap().state, RequestState::Signing, "{case}");
        } else {
            assert_eq!(two.state, RequestState::Signing, "{case}");
        }
        if case == "later" {
            // Between the last approval and the signature.
            arrive(first.actor.clone(), vec![]).await;
        }
        brigalow_server::signing::recover_jobs(&worker_state, org)
            .await
            .unwrap();
        let done = finished(&f, org, id).await;
        let expected = (case == "later").then_some("approver_blocked");
        assert_eq!(done.failure.as_deref(), expected, "{case}");
        assert_eq!(done.output.is_some(), case != "later", "{case}");
    }
    // AT-APR-07. Whoever approved it can still stop it, whether or not their approval has stopped counting. Their first
    // decision stays as it was. Even someone who can write to the database can't get it signed after that.
    for lapsed in [false, true] {
        for who in [&first, &second, &third] {
            arrive(who.actor.clone(), approver.to_vec()).await;
        }
        let submission = serde_json::from_value(input(pair.id, vec![6; 32])).unwrap();
        let prepared = tenant
            .prepare_sign(&principal, project, submission, true)
            .await
            .unwrap();
        let id = prepared.submission.request_id;
        let one = tenant.decide(&first, id, approve, None, true).await;
        let mut approved = one.unwrap();
        if lapsed {
            sqlx::query("UPDATE brigalow.people SET seen_at=clock_timestamp()-interval '13 hours' WHERE org_id=$1 AND actor=$2")
                .bind(org).bind(&first.actor).execute(&f.admin).await.unwrap();
            let two = tenant.decide(&second, id, approve, None, true).await;
            approved = two.unwrap();
            assert_eq!(approved.state, RequestState::AwaitingApproval);
        }
        // A rejection always needs a reason.
        assert!(tenant.decide(&first, id, deny, None, true).await.is_err());
        let no = tenant
            .decide(
                &first,
                id,
                deny,
                Some("It restarts the wrong service"),
                true,
            )
            .await
            .unwrap();
        assert_eq!(no.state, RequestState::Rejected);
        assert_eq!(no.failure.as_deref(), Some("approval_denied"));
        let progress = tenant.progress(id).await.unwrap().unwrap();
        let theirs = progress.decisions.iter().filter(|d| d.actor == first.actor);
        let theirs: Vec<_> = theirs
            .map(|d| (d.decision, d.counts, d.reason.as_deref()))
            .collect();
        let why = Some("It restarts the wrong service");
        assert_eq!(theirs, [(approve, false, None), (deny, true, why)]);
        let logged: Value = sqlx::query_scalar("SELECT entry->'details' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='approval.decided' AND entry->>'subject'=$2 ORDER BY seq DESC LIMIT 1")
            .bind(org).bind(id.to_string()).fetch_one(&f.admin).await.unwrap();
        assert_eq!(
            logged,
            json!({"decision":"deny","reason":why,"was":"approve"})
        );
        assert!(tenant
            .decide(&third, id, approve, None, true)
            .await
            .is_err());
        let mut record = serde_json::to_value(&approved).unwrap();
        record["state"] = json!("signing");
        record["approval"]["decisions"] = json!({&first.actor:"approve",&second.actor:"approve"});
        sqlx::query("UPDATE brigalow.sign_requests SET state='signing', record=$3, dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2")
            .bind(org).bind(id).bind(record).execute(&f.admin).await.unwrap();
        brigalow_server::signing::recover_jobs(&worker_state, org)
            .await
            .unwrap();
        let done = finished(&f, org, id).await;
        assert_eq!(done.failure.as_deref(), Some("record_changed"));
        assert!(done.output.is_none());
    }
    // AT-APR-08. Whoever sent it can take it back until the last approval comes, and nobody else can.
    let author = brigalow_core::rbac::Principal {
        actor: "[\"https://idp.example\",\"author\"]".into(),
        roles: vec![Role::Submitter],
        ..leaver.clone()
    };
    let send = |digest: u8| {
        let submission = serde_json::from_value(input(pair.id, vec![digest; 32])).unwrap();
        let (tenant, author) = (
            f.store.whole(org, brigalow_store::Why::Tests),
            author.clone(),
        );
        async move {
            let sent = tenant
                .prepare_sign(&author, project, submission, true)
                .await;
            sent.unwrap().submission.request_id
        }
    };
    for who in [&first, &second, &third] {
        arrive(who.actor.clone(), approver.to_vec()).await;
    }
    let id = send(5).await;
    let approved = tenant.decide(&first, id, approve, None, true).await;
    let approved = approved.unwrap();
    for other in [&first, &second, &principal] {
        let no = tenant.withdraw(other, id, None).await;
        assert!(matches!(no, Err(brigalow_store::Error::Forbidden)));
    }
    let mut token = author.clone();
    token.human = false;
    assert!(tenant.withdraw(&token, id, None).await.is_err());
    let gone = tenant.withdraw(&author, id, Some("Wrong server")).await;
    let gone = gone.unwrap();
    assert_eq!(gone.state, RequestState::Rejected);
    assert_eq!(gone.failure.as_deref(), Some("withdrawn"));
    // Nothing is removed: the approval that came first is still there, and so is what the author said.
    let progress = tenant.progress(id).await.unwrap().unwrap();
    let kept: Vec<_> = progress
        .decisions
        .iter()
        .map(|d| (d.actor.as_str(), d.decision, d.reason.as_deref()))
        .collect();
    assert_eq!(
        kept,
        [
            (first.actor.as_str(), approve, None),
            (author.actor.as_str(), deny, Some("Wrong server"))
        ]
    );
    let logged: Vec<String> = sqlx::query_scalar("SELECT entry->>'action' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'subject'=$2 AND entry->>'actor'=$3 ORDER BY seq DESC LIMIT 2")
        .bind(org).bind(id.to_string()).bind(&author.actor).fetch_all(&f.admin).await.unwrap();
    assert_eq!(logged, ["request.rejected", "request.withdrawn"]);
    // It's over for everyone, and only once.
    assert!(tenant
        .decide(&second, id, approve, None, true)
        .await
        .is_err());
    assert!(matches!(
        tenant.withdraw(&author, id, None).await,
        Err(brigalow_store::Error::Conflict)
    ));
    // Putting it back in the queue, with both approvals, doesn't get it signed.
    let mut record = serde_json::to_value(&approved).unwrap();
    record["state"] = json!("signing");
    record["approval"]["decisions"] = json!({&first.actor:"approve",&second.actor:"approve"});
    sqlx::query("INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision) VALUES ($1,$2,$3,'approve')")
        .bind(org).bind(id).bind(&second.actor).execute(&f.admin).await.unwrap();
    sqlx::query("UPDATE brigalow.sign_requests SET state='signing', record=$3, dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2")
        .bind(org).bind(id).bind(record).execute(&f.admin).await.unwrap();
    brigalow_server::signing::recover_jobs(&worker_state, org)
        .await
        .unwrap();
    let done = finished(&f, org, id).await;
    assert_eq!(done.failure.as_deref(), Some("record_changed"));
    assert!(done.output.is_none());
    // The last approval and a withdrawal at the same moment: one of them wins, and the other hears that it didn't.
    let mut signed = 0;
    for round in 0..6 {
        let id = send(40 + round).await;
        tenant
            .decide(&first, id, approve, None, true)
            .await
            .unwrap();
        let (yes, back) = tokio::join!(
            tenant.decide(&second, id, approve, None, true),
            tenant.withdraw(&author, id, None),
        );
        assert_ne!(yes.is_ok(), back.is_ok(), "round {round}");
        // Four servers on one database want it at the same moment. The key is used once: `calls` is counted below.
        let servers = (0..4).map(|_| brigalow_server::signing::recover_jobs(&worker_state, org));
        for done in futures_util::future::join_all(servers).await {
            done.unwrap();
        }
        let done = finished(&f, org, id).await;
        assert_eq!(done.output.is_some(), yes.is_ok(), "round {round}");
        signed += usize::from(yes.is_ok());
    }
    let before = before + signed;
    // Three of the first four were signed.
    let before = before + 3;
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), before + 2);
    let generated = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/keys"),
        &custodian,
        json!({"algorithm":"p256","purpose":"attestation","offline":false}),
    )
    .await;
    assert_eq!(generated.0, 201);
    let attestor: KeyRecord = serde_json::from_str(&generated.2).unwrap();
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/activate", attestor.key.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let mut binding = policy_input("pass");
    binding["name"] = json!("dedicated-attestation");
    binding["attestation"] = json!(true);
    binding["attestation_key"] = json!(key.key.id);
    assert_eq!(json_as(&f, &policies, &admin, binding.clone()).await.0, 422);
    binding["attestation_key"] = json!(attestor.key.id);
    let result = json_as(&f, &policies, &admin, binding.clone()).await;
    assert_eq!(result.0, 201);
    let policy: Policy = serde_json::from_str(&result.2).unwrap();
    binding["name"] = json!("another-policy");
    assert_eq!(json_as(&f, &policies, &admin, binding).await.0, 409);
    // Configure the workload rule with the immutable ID returned by the real creation route.
    let mut identities = f.identity.config.clone();
    for authority in &mut identities.authorities {
        if authority.org_id == org {
            for rule in &mut authority.workloads {
                rule.policy = policy.id;
            }
        }
    }
    f.identity = Identity::new(identities, Mode::Lab).unwrap();
    f.router = application(AppState {
        intake: None,
        identity: Some(f.identity.clone()),
        ..worker_state
    });
    let token=mint(&f,json!({"aud":format!("brigalow:{org}"),"repository":"acme/app","ref":"refs/heads/main","environment":"release","workflow":"build","sha":"0123456789abcdef0123456789abcdef01234567"}),false,"RS256").await;
    let body = input(policy.id, digest.to_vec());
    let result = request(&f, "POST", &submit, None, Some(&token), None, body).await;
    assert_eq!(result.0, 201);
    let signed: SignRequest = serde_json::from_str(&result.2).unwrap();
    let envelope = signed.attestation.unwrap();
    assert_eq!(envelope["payloadType"], "application/vnd.in-toto+json");
    assert_eq!(
        envelope["signatures"][0]["keyid"],
        attestor.key.id.to_string()
    );
    let payload = STANDARD
        .decode(envelope["payload"].as_str().unwrap())
        .unwrap();
    let statement: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(statement["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(statement["predicateType"], "https://slsa.dev/provenance/v1");
    assert_eq!(
        statement["subject"][0]["digest"]["sha256"],
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(
        statement["predicate"]["buildDefinition"]["externalParameters"]["repository"],
        "acme/app"
    );
    assert_eq!(
        statement["predicate"]["runDetails"]["builder"]["id"],
        f.issuer
    );
    assert!(!String::from_utf8(payload.clone())
        .unwrap()
        .contains("attacker"));
    // Independently reconstruct DSSE PAE with Python; verify its signature using OpenSSL.
    std::fs::write(
        d.join("envelope.json"),
        serde_json::to_vec(&envelope).unwrap(),
    )
    .unwrap();
    let reconstructed=std::process::Command::new("python3").arg("-c").arg("import json,base64,pathlib; e=json.loads(pathlib.Path('envelope.json').read_text()); t=e['payloadType'].encode(); p=base64.b64decode(e['payload']); pathlib.Path('pae').write_bytes(b'DSSEv1 '+str(len(t)).encode()+b' '+t+b' '+str(len(p)).encode()+b' '+p)").current_dir(d).status().unwrap();
    assert!(reconstructed.success());
    std::fs::write(
        d.join("signature"),
        STANDARD
            .decode(envelope["signatures"][0]["sig"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    std::fs::write(d.join("public.der"), &key.public_key).unwrap();
    let verify = || {
        std::process::Command::new("openssl")
            .current_dir(d)
            .args([
                "dgst",
                "-sha256",
                "-verify",
                "public.der",
                "-keyform",
                "DER",
                "-signature",
                "signature",
                "pae",
            ])
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!verify());
    std::fs::write(d.join("public.der"), &attestor.public_key).unwrap();
    assert!(verify());
    std::fs::write(d.join("pae"), b"tampered").unwrap();
    assert!(!verify());
    // Attestation cannot silently substitute metadata for missing verified claims.
    assert_eq!(
        json_as(&f, &submit, &submitter, input(policy.id, digest.to_vec()))
            .await
            .0,
        403
    );
    f.store.close().await;
    f.admin.close().await;
}

#[cfg(feature = "tool-tests")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_int_01_native_tools_through_remote_pkcs11() {
    use brigalow_core::{keys::KeyRecord, policy::Policy};
    use std::io::BufRead;
    assert_eq!(
        std::env::consts::OS,
        "linux",
        "run the disposable tools container"
    );
    let mut f = fixture().await;
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let custodian = role_session(&f, "tool-custodian", vec![Role::KeyCustodian]).await;
    let admin = login(&f, org).await;
    let result = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/keys"),
        &custodian,
        json!({"algorithm":"rsa3072","purpose":"test","offline":false}),
    )
    .await;
    assert_eq!(result.0, 201);
    let key: KeyRecord = serde_json::from_str(&result.2).unwrap();
    let result = json_as(
        &f,
        &format!("/v1/orgs/{org}/keys/{}/csr", key.key.id),
        &custodian,
        json!({"subject":"CN=Brigalow ephemeral tool signer"}),
    )
    .await;
    assert_eq!(result.0, 200);
    let csr: Value = serde_json::from_str(&result.2).unwrap();
    std::fs::write(d.join("key.csr"), csr["csr"].as_str().unwrap()).unwrap();
    std::fs::write(d.join("leaf.ext"),"basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let out = std::process::Command::new("openssl")
        .current_dir(d)
        .args([
            "x509",
            "-req",
            "-in",
            "key.csr",
            "-CA",
            secrets.join("ca.crt").to_str().unwrap(),
            "-CAkey",
            secrets.join("ca.key").to_str().unwrap(),
            "-set_serial",
            "99",
            "-days",
            "1",
            "-extfile",
            "leaf.ext",
            "-out",
            "leaf.pem",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(std::process::Command::new("openssl")
        .current_dir(d)
        .args(["x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der"])
        .status()
        .unwrap()
        .success());
    let chain = vec![
        std::fs::read(d.join("leaf.der")).unwrap(),
        std::fs::read(secrets.join("ca.der")).unwrap(),
    ];
    let valid = brigalow_crypto::certificates::validate_chain(
        &key.public_key,
        &chain,
        &[],
        auth::now() as u64,
    );
    let verification = std::process::Command::new("openssl")
        .current_dir(d)
        .args([
            "verify",
            "-CAfile",
            secrets.join("ca.crt").to_str().unwrap(),
            "-purpose",
            "any",
            "leaf.pem",
        ])
        .output()
        .unwrap();
    assert!(
        valid.is_ok(),
        "leaf validation failed; OpenSSL: {} {}",
        String::from_utf8_lossy(&verification.stdout),
        String::from_utf8_lossy(&verification.stderr)
    );
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/certificate", key.key.id),
            &custodian,
            json!({"chain":chain})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/activate", key.key.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let result=json_as(&f,&format!("/v1/orgs/{org}/projects/{project}/policies"),&admin,json!({"name":"tools","key":key.key.id,"purpose":"test","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled"})).await;
    assert_eq!(result.0, 201);
    let policy: Policy = serde_json::from_str(&result.2).unwrap();
    let result = json_as(
        &f,
        &format!("/v1/orgs/{org}/tokens"),
        &admin,
        json!({"project":project,"policy":policy.id,"expires_at":auth::now()+1800}),
    )
    .await;
    assert_eq!(result.0, 201);
    let token: Value = serde_json::from_str(&result.2).unwrap();
    let token = token["token"].as_str().unwrap();
    let mut config = f.identity.config.clone();
    for authority in config.authorities.iter_mut().filter(|a| a.org_id == org) {
        for workload in &mut authority.workloads {
            workload.policy = policy.id;
        }
    }
    f.identity = Identity::new(config, Mode::Lab).unwrap();
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: Default::default(),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
        notifications: Default::default(),
        gates: Default::default(),
    });
    let oidc=mint(&f,json!({"aud":format!("brigalow:{org}"),"repository":"acme/app","ref":"refs/heads/main","environment":"release","workflow":"build"}),false,"RS256").await;
    let mint_credential = auth::random_secret();
    let expected = mint_credential.clone();
    f.router =
        f.router.route(
            "/github-oidc",
            axum::routing::get(
                move |headers: HeaderMap,
                      axum::extract::Query(query): axum::extract::Query<
                    BTreeMap<String, String>,
                >| {
                    let token = oidc.clone();
                    let expected = expected.clone();
                    async move {
                        if headers.get("authorization").and_then(|v| v.to_str().ok())
                            != Some(format!("Bearer {expected}").as_str())
                            || query.get("audience") != Some(&format!("brigalow:{org}"))
                        {
                            return (StatusCode::FORBIDDEN, axum::Json(json!({})));
                        }
                        (StatusCode::OK, axum::Json(json!({"value":token})))
                    }
                },
            ),
        );
    let captured = Arc::new(std::sync::Mutex::new(vec![]));
    let capture = captured.clone();
    let app = f.router.clone().layer(axum::middleware::from_fn(
        move |request: axum::extract::Request, next: axum::middleware::Next| {
            let capture = capture.clone();
            async move {
                let (parts, body) = request.into_parts();
                let bytes = axum::body::to_bytes(body, 65536).await.unwrap();
                if parts.uri.path().ends_with("/sign-requests") {
                    capture.lock().unwrap().push(bytes.to_vec());
                }
                next.run(Request::from_parts(parts, Body::from(bytes)))
                    .await
            }
        },
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut proxy = ChildGuard(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/test_proxy.py"
            ))
            .arg(port.to_string())
            .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
            .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    std::io::BufReader::new(proxy.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    std::fs::write(d.join("provider.toml"),format!("server='https://127.0.0.1:{}'\norg='{org}'\nproject='{project}'\npolicy='{}'\nca_file='{}'\n",port.trim(),policy.id,secrets.join("ca.crt").display())).unwrap();
    std::fs::write(d.join("public.der"), &key.public_key).unwrap();
    let out = std::process::Command::new("python3")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../deploy/dev/test_tools.py"
        ))
        .arg(d)
        .arg(secrets.join("ca.crt"))
        .env("BRIGALOW_PKCS11_CONFIG", d.join("provider.toml"))
        .env("BRIGALOW_TOKEN", token)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tool acceptance failed: {} {}",
        String::from_utf8_lossy(&out.stdout).replace(token, "[REDACTED]"),
        String::from_utf8_lossy(&out.stderr).replace(token, "[REDACTED]")
    );
    let action = std::process::Command::new("python3")
        .arg("/work/actions/sign/sign.py")
        .env(
            "ACTIONS_ID_TOKEN_REQUEST_URL",
            format!("https://127.0.0.1:{}/github-oidc", port.trim()),
        )
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", &mint_credential)
        .env("SSL_CERT_FILE", secrets.join("ca.crt"))
        .env("BRIGALOW_BINARY", "/work/target/debug/brig")
        .env(
            "BRIGALOW_INPUT_SERVER",
            format!("https://127.0.0.1:{}", port.trim()),
        )
        .env("BRIGALOW_INPUT_ORG", org.to_string())
        .env("BRIGALOW_INPUT_PROJECT", project.to_string())
        .env("BRIGALOW_INPUT_POLICY", policy.id.to_string())
        .env("BRIGALOW_INPUT_FORMAT", "raw")
        .env("BRIGALOW_INPUT_OUTPUT", d.join("action.sig"))
        .env("BRIGALOW_INPUT_FILE", d.join("artifact.bin"))
        .env("BRIGALOW_INPUT_CA_FILE", secrets.join("ca.crt"))
        .output()
        .unwrap();
    assert!(
        action.status.success(),
        "action wrapper failed (diagnostics withheld)"
    );
    assert!(std::process::Command::new("openssl")
        .current_dir(d)
        .args([
            "dgst",
            "-sha256",
            "-verify",
            "public.pem",
            "-signature",
            "action.sig",
            "artifact.bin"
        ])
        .output()
        .unwrap()
        .status
        .success());
    {
        let bodies = captured.lock().unwrap();
        assert!(bodies.len() >= 5);
        for body in bodies.iter() {
            assert!(body.len() < 1024);
            let value: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(value["digest"].as_array().unwrap().len(), 32);
            assert!(value.get("artifact").is_none());
        }
    }
    server.abort();
    f.store.close().await;
    f.admin.close().await;
}

#[cfg(feature = "tool-tests")]
#[tokio::test]
async fn at_ca_01_02_operator_tool_restart_and_publication() {
    let f = fixture().await;
    let user = format!("ca_tool_{}", Uuid::new_v4().simple());
    let secret =
        std::fs::read_to_string(std::env::var("BRIGALOW_TEST_APP_PASSWORD_FILE").unwrap()).unwrap();
    let sql: String = sqlx::query_scalar(
        "SELECT format('CREATE ROLE %I LOGIN IN ROLE brigalow_ca PASSWORD %L',$1::text,$2::text)",
    )
    .bind(&user)
    .bind(&secret)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&f.admin)
        .await
        .map_err(|_| "cannot create ephemeral CA login")
        .unwrap();
    let result = std::process::Command::new("python3")
        .arg("/work/deploy/dev/test_ca.py")
        .arg(f.orgs[0].to_string())
        .arg(user)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "CA operator CLI failed; diagnostics withheld"
    );
    f.store.close().await;
    f.admin.close().await;
}

#[tokio::test]
async fn at_ops_02_per_credential_rate_limits_and_audit() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let first = role_session(&f, "rate-budget", vec![Role::OrgAdmin]).await;
    let second = role_session(&f, "independent-budget", vec![Role::Auditor]).await;
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: brigalow_server::rate_limit::RateLimit {
            requests: 100,
            period_seconds: 60,
        },
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
        notifications: Default::default(),
        gates: Default::default(),
    });
    let path = format!("/v1/orgs/{org}/projects/{}", f.objects[0][0]);
    let mut tasks = vec![];
    let launch = std::time::Instant::now();
    for _ in 0..200 {
        let router = f.router.clone();
        let path = path.clone();
        let cookie = first.0.clone();
        tasks.push(tokio::spawn(async move {
            router
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header("cookie", cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }));
    }
    assert!(
        launch.elapsed() < std::time::Duration::from_secs(1),
        "dispatch 200 requests in one second"
    );
    let mut accepted = 0;
    let mut limited = 0;
    for task in tasks {
        match task.await.unwrap() {
            StatusCode::OK => accepted += 1,
            StatusCode::TOO_MANY_REQUESTS => limited += 1,
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!((accepted, limited), (100, 100));
    assert_eq!(
        f.router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&path)
                    .header("cookie", &second.0)
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    let entries = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.action == "credential.rate_limited" && e.subject == "request-budget")
            .count(),
        1
    );
    // New process/replica retains the exhausted database budget.
    assert_eq!(
        f.router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("cookie", &first.0)
                    .body(Body::empty())
                    .unwrap()
            )
            .await
            .unwrap()
            .status(),
        StatusCode::TOO_MANY_REQUESTS
    );
    f.store.close().await;
    f.admin.close().await;
}

#[tokio::test]
async fn at_key_04_10_keys_and_policies_web_ui() {
    let f = fixture().await;
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let custodian = role_session(&f, "custodian-ui", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "admin-ui", vec![Role::OrgAdmin]).await;
    let submitter = role_session(&f, "submitter-ui", vec![Role::Submitter]).await;

    async fn form_post(
        router: Router,
        uri: String,
        cookie: &str,
        body: String,
    ) -> (StatusCode, Option<String>, String) {
        let resp = router
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("cookie", cookie)
                    .header("origin", "https://brigalow.test")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let loc = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, loc, String::from_utf8_lossy(&bytes).into_owned())
    }

    // Non-custodian (OrgAdmin) cannot register keys via the web UI.
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &admin.1)
        .append_pair("project", &project.to_string())
        .append_pair("algorithm", "p256")
        .append_pair("purpose", "test")
        .finish();
    let (status, _, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/keys"),
        &admin.0,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // People who only send files or approve them don't see how releases are protected.
    let approver = role_session(&f, "approver-ui", vec![Role::Approver]).await;
    let auditor = role_session(&f, "auditor-ui", vec![Role::Auditor]).await;
    let open = |path: String, cookie: String| {
        let router = f.router.clone();
        async move {
            let request = Request::builder().uri(path).header("cookie", cookie);
            let response = router
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    for page in ["keys", "policies"] {
        let path = format!("/orgs/{org}/{page}");
        for (who, allowed) in [
            (&submitter, false),
            (&approver, false),
            (&auditor, true),
            (&admin, true),
            (&custodian, true),
        ] {
            let (status, _) = open(path.clone(), who.0.clone()).await;
            assert_eq!(status == StatusCode::OK, allowed, "{page}: {status}");
        }
    }

    // KeyCustodian registers an offline test key via the web UI.
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &custodian.1)
        .append_pair("project", &project.to_string())
        .append_pair("algorithm", "p256")
        .append_pair("purpose", "test")
        .append_pair("offline", "1")
        .finish();
    let (status, loc, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/keys"),
        &custodian.0,
        body,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let key_url = loc.expect("redirect to key detail");
    assert!(key_url.ends_with("?done=key"));
    let key_url = key_url.replace("?done=key", "");
    let key_id: Uuid = key_url.rsplit('/').next().unwrap().parse().unwrap();

    // KeyCustodian creates a CSR with comma-space DN and activates the key.
    let csr_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &custodian.1)
        .append_pair("do", "csr")
        .append_pair("subject", "CN=Web UI Test, O=Brigalow")
        .finish();
    let (status, _, html) =
        form_post(f.router.clone(), key_url.clone(), &custodian.0, csr_body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("BEGIN CERTIFICATE REQUEST"));

    let act_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &custodian.1)
        .append_pair("do", "activate")
        .finish();
    let (status, _, html) =
        form_post(f.router.clone(), key_url.clone(), &custodian.0, act_body).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Key activated"));

    // Two people work on one key. Whoever activates it gets the certificate they looked at, or nothing. The log says which
    // one it was, and everybody who looks after keys hears.
    let ask = |fields: Vec<(&'static str, String)>, url: String| {
        let mut all = vec![("csrf", custodian.1.clone())];
        all.extend(fields);
        let form = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(all)
            .finish();
        form_post(f.router.clone(), url, &custodian.0, form)
    };
    for (who, role) in [
        ("drew-key", Role::OrgAdmin),
        ("cam-key", Role::KeyCustodian),
        ("sam-key", Role::Submitter),
    ] {
        f.store
            .whole(org, brigalow_store::Why::Tests)
            .remember_person(who, who, Some(&format!("{who}@example.test")), &[role])
            .await
            .unwrap();
    }
    let new = vec![
        ("project", project.to_string()),
        ("algorithm", "p256".into()),
        ("purpose", "test".into()),
    ];
    let (_, location, _) = ask(new, format!("/orgs/{org}/keys")).await;
    let shared = location.unwrap().replace("?done=key", "");
    let asked = vec![
        ("do", "csr".into()),
        ("subject", "CN=Shared Key, O=Brigalow".into()),
    ];
    let (_, _, html) = ask(asked, shared.clone()).await;
    let begin = html.find("-----BEGIN CERTIFICATE REQUEST-----").unwrap();
    let end = html[begin..]
        .find("-----END CERTIFICATE REQUEST-----")
        .unwrap()
        + 33;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.csr"), &html[begin..begin + end]).unwrap();
    std::fs::write(dir.path().join("a.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    let openssl = |args: &str| {
        let done = std::process::Command::new("openssl")
            .args(args.split(' '))
            .current_dir(dir.path())
            .output()
            .unwrap();
        assert!(done.status.success(), "{args}: {done:?}");
    };
    openssl(
        "req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj /CN=Anyone",
    );
    let mut seen = vec![];
    for days in [100, 200] {
        openssl(&format!("x509 -req -in a.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days {days} -extfile a.ext -out {days}.pem"));
        let pem = std::fs::read_to_string(dir.path().join(format!("{days}.pem"))).unwrap();
        let (status, _, html) = ask(
            vec![("do", "import".into()), ("chain_pem", pem)],
            shared.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{html}");
        let (_, rest) = html.split_once("name=\"seen\" value=\"").unwrap();
        seen.push(rest.split('"').next().unwrap().to_string());
    }
    assert_ne!(seen[0], seen[1]);
    // Nor through the API, for somebody who didn't load it. Whoever did can say which one they mean, or leave it out.
    let second = role_session(&f, "custodian-two", vec![Role::KeyCustodian]).await;
    let api = format!(
        "/v1/orgs/{org}/keys/{}/activate",
        shared.rsplit('/').next().unwrap()
    );
    for body in [json!({}), json!({ "seen": seen[0] })] {
        let (status, _, said) = json_as(&f, &api, &second, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{said}");
        assert!(
            said.contains("Somebody else loaded the certificate"),
            "{said}"
        );
    }
    for (print, status) in [(&seen[0], 409), (&String::new(), 409), (&seen[1], 200)] {
        let fields = vec![("do", "activate".into()), ("seen", print.clone())];
        let (answer, _, html) = ask(fields, shared.clone()).await;
        assert_eq!(answer, status, "{html}");
        assert_eq!(
            html.contains("Somebody has loaded another certificate"),
            status == 409
        );
    }
    let shared_id = shared.rsplit('/').next().unwrap();
    let logged: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT entry->>'action', entry->'details'->'certificate'->>'sha256' FROM brigalow.audit_entries
         WHERE org_id=$1 AND entry->>'subject'=$2 ORDER BY seq",
    )
    .bind(org)
    .bind(shared_id)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let print = |s: &String| Some(s.replace(':', "").to_lowercase());
    let of = |action: &str| -> Vec<_> {
        let ours = logged.iter().filter(|(a, _)| a == action);
        ours.map(|(_, p)| p.clone()).collect()
    };
    assert_eq!(
        of("key.certificate_imported"),
        [print(&seen[0]), print(&seen[1])]
    );
    assert_eq!(of("key.activated"), [print(&seen[1])]);
    let told: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM brigalow.outbox WHERE org_id=$1 AND kind='key-active' AND subject=$2 AND actor LIKE '%-key'",
    )
    .bind(org)
    .bind(shared_id)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(told, 2);

    // Submitter cannot create a policy via the web UI.
    let pol_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &submitter.1)
        .append_pair("project", &project.to_string())
        .append_pair("name", "ui-test-policy")
        .append_pair("key", &key_id.to_string())
        .append_pair("timestamp", "disabled")
        .finish();
    let (status, _, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/policies"),
        &submitter.0,
        pol_body,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _) = open(key_url.clone(), submitter.0.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The form says what's wrong instead of saving something nobody could use.
    let try_policy = |extra: Vec<(&'static str, String)>| {
        let mut fields = vec![
            ("csrf", admin.1.clone()),
            ("name", "ui-named-policy".to_string()),
            ("key", key_id.to_string()),
            ("timestamp", "disabled".into()),
            ("required", "1".into()),
            ("hours", "24".into()),
        ];
        for (name, value) in extra {
            if !matches!(name, "approver") {
                fields.retain(|(n, _)| *n != name);
            }
            fields.push((name, value));
        }
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        form_post(
            f.router.clone(),
            format!("/orgs/{org}/policies"),
            &admin.0,
            body,
        )
    };
    let someone = json!(["https://idp.test", "nobody"]).to_string();
    for (extra, says) in [
        (vec![], "Choose who approves requests"),
        (
            vec![("review", "named".to_string())],
            "Tick at least as many people",
        ),
        (
            vec![("review", "named".into()), ("approver", someone.clone())],
            "no longer has the Approver role",
        ),
        (
            vec![("review", "anyone".into()), ("required", "0".into())],
            "At least 1 person",
        ),
        (
            vec![("review", "anyone".into()), ("hours", "169".into())],
            "from 1 to 168 hours",
        ),
        (
            vec![("review", "none".into()), ("name", "Has Spaces".into())],
            "small letters, numbers and dashes",
        ),
        (
            vec![("review", "none".into()), ("claims", "ref=a\nref=b".into())],
            "the same name twice",
        ),
        (
            vec![("review", "anyone".into()), ("approver", someone.clone())],
            "You ticked people, but chose Anyone",
        ),
    ] {
        let (status, _, page) = try_policy(extra).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{says}");
        assert!(page.contains(says), "{says}");
        // Nothing they typed is lost.
        assert!(
            page.contains("value=\"ui-named-policy\"") || page.contains("value=\"Has Spaces\"")
        );
    }
    // Someone with the Approver role can be named, and their ID is kept whole even though it has a comma in it.
    let pat = json!(["https://idp.test", "pat"]).to_string();
    f.store
        .whole(org, brigalow_store::Why::Tests)
        .remember_person(&pat, "Pat Lee", None, &[Role::Approver])
        .await
        .unwrap();
    let (status, _, _) = try_policy(vec![
        ("name", "ui-one-person".into()),
        ("review", "named".into()),
        ("approver", pat.clone()),
    ])
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let made = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .policy_named(project, "ui-one-person")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(made.approval.unwrap().approvers, [pat]);
    let (status, _, _) =
        try_policy(vec![("review", "anyone".into()), ("required", "2".into())]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let made = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .policy_named(project, "ui-named-policy")
        .await
        .unwrap()
        .unwrap();
    let rule = made.approval.unwrap();
    assert!(rule.any_reviewer() && rule.required == 2);

    // OrgAdmin creates a policy and opens a release window via the web UI.
    let pol_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &admin.1)
        .append_pair("project", &project.to_string())
        .append_pair("name", "ui-test-policy")
        .append_pair("key", &key_id.to_string())
        .append_pair("timestamp", "disabled")
        .append_pair("review", "none")
        .finish();
    let (status, loc, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/policies"),
        &admin.0,
        pol_body,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let to = loc.unwrap();
    assert!(
        to.starts_with(&format!("/orgs/{org}/policies?policy=")) && to.ends_with("&done=policy")
    );

    // OrgAdmin without KeyCustodian cannot open a release window for an offline key.
    let win_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &admin.1)
        .append_pair("key", &key_id.to_string())
        .append_pair("name", "UI Window 1")
        .append_pair("duration_hours", "2")
        .append_pair("cap", "3")
        .finish();
    let (status, _, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/windows"),
        &admin.0,
        win_body,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // KeyCustodian opens a release window via the web UI.
    let win_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &custodian.1)
        .append_pair("key", &key_id.to_string())
        .append_pair("name", "UI Window 1")
        .append_pair("duration_hours", "2")
        .append_pair("cap", "3")
        .finish();
    let (status, _, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/windows"),
        &custodian.0,
        win_body,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Policies page renders both the new policy and the open release window.
    let resp = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/orgs/{org}/policies"))
                .header("cookie", &admin.0)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let page = String::from_utf8(
        resp.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        page.contains("ui-test-policy")
            && page.contains("UI Window 1")
            && page.contains("Open now")
    );

    f.store.close().await;
    f.admin.close().await;
}

#[tokio::test]
async fn at_id_06_gitlab_ci_oidc_protected_ref_and_pipeline_source() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let admin = role_session(
        &f,
        "[\"https://idp.test\",\"gl-admin\"]",
        vec![Role::OrgAdmin],
    )
    .await;
    let custodian = role_session(
        &f,
        "[\"https://idp.test\",\"gl-custodian\"]",
        vec![Role::KeyCustodian],
    )
    .await;

    let create_active_key = |purpose: &'static str| {
        let f = &f;
        let custodian = &custodian;
        async move {
            let (st, _, body) = request(
                f,
                "POST",
                &format!("/v1/orgs/{org}/projects/{project}/keys"),
                Some(&custodian.0),
                None,
                Some(&custodian.1),
                json!({"algorithm": "p256", "purpose": purpose, "offline": false}),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let key: brigalow_core::keys::KeyRecord = serde_json::from_str(&body).unwrap();
            let (st, _, _) = request(
                f,
                "POST",
                &format!("/v1/orgs/{org}/keys/{}/activate", key.key.id),
                Some(&custodian.0),
                None,
                Some(&custodian.1),
                json!({}),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            key
        }
    };
    let sign_key = create_active_key("test").await;
    let attest_key = create_active_key("attestation").await;

    // Policy enforcing GitLab CI protected branch + ref_type + pipeline_source + attestation.
    let (st, _, body) = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/projects/{project}/policies"),
        Some(&admin.0),
        None,
        Some(&admin.1),
        json!({
            "name": "gitlab-release",
            "key": sign_key.key.id,
            "purpose": "test",
            "claims": {
                "repository": "acme/payments",
                "ref": "main",
                "ref_type": "branch",
                "ref_protected": "true",
                "pipeline_source": "push",
                "environment": "production",
                "environment_protected": "true"
            },
            "algorithms": ["p256"],
            "timestamp": "disabled",
            "attestation": true,
            "attestation_key": attest_key.key.id
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let policy: brigalow_core::policy::Policy = serde_json::from_str(&body).unwrap();
    // Confirm the same claim set also passes Purpose::Release validation.
    let mut release_check = policy.clone();
    release_check.purpose = brigalow_core::Purpose::Release;
    assert!(release_check.valid());

    // Configure workload rule using native GitLab CI claims.
    let mut config = f.identity.config.clone();
    config.authorities[0].workloads.push(WorkloadRule {
        project,
        policy: policy.id,
        claims: BTreeMap::from([
            ("project_path".into(), "acme/payments".into()),
            ("project_id".into(), "9981".into()),
            ("ref".into(), "main".into()),
            ("ref_type".into(), "branch".into()),
            ("ref_protected".into(), "true".into()),
            ("pipeline_source".into(), "push".into()),
            ("environment".into(), "production".into()),
            ("environment_protected".into(), "true".into()),
        ]),
    });
    f.identity = Identity::new(config, Mode::Lab).unwrap();
    f.router = application(AppState {
        workers: Default::default(),
        rate_limit: Default::default(),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
        notifications: Default::default(),
        gates: Default::default(),
        intake: None,
        portal: Default::default(),
    });

    let base_gitlab = |ref_type: &str, ref_protected: &str, pipeline_source: &str| {
        json!({
            "aud": format!("brigalow:{org}"),
            "sub": format!("project_path:acme/payments:ref_type:{ref_type}:ref:main"),
            "project_path": "acme/payments",
            "project_id": "9981",
            "namespace_path": "acme",
            "ref": "main",
            "ref_type": ref_type,
            "ref_protected": ref_protected,
            "pipeline_source": pipeline_source,
            "environment": "production",
            "environment_protected": "true",
            "ci_config_ref_uri": "gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main",
            "pipeline_id": "77412",
            "job_id": "88901",
            "sha": "2222222222222222222222222222222222222222"
        })
    };
    let submit_url = format!("/v1/orgs/{org}/projects/{project}/sign-requests");
    let digest = [9u8; 32];
    // 1. Fork merge request pipeline is refused (401) and audited with pipeline_id.
    let mr_jwt = mint(
        &f,
        base_gitlab("branch", "false", "merge_request_event"),
        false,
        "RS256",
    )
    .await;
    let (st, _, _) = request(
        &f,
        "POST",
        &submit_url,
        None,
        Some(&mr_jwt),
        None,
        json!({
            "request_id": Uuid::new_v4(),
            "policy": policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "payments.bin",
            "format": "raw"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. Unprotected branch push is refused (401).
    let unprotected_jwt = mint(&f, base_gitlab("branch", "false", "push"), false, "RS256").await;
    let (st, _, _) = request(
        &f,
        "POST",
        &submit_url,
        None,
        Some(&unprotected_jwt),
        None,
        json!({
            "request_id": Uuid::new_v4(),
            "policy": policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "payments.bin",
            "format": "raw"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 3. Tag-vs-branch confusion (ref="main" as tag) is refused (401).
    let tag_jwt = mint(&f, base_gitlab("tag", "true", "push"), false, "RS256").await;
    let (st, _, _) = request(
        &f,
        "POST",
        &submit_url,
        None,
        Some(&tag_jwt),
        None,
        json!({
            "request_id": Uuid::new_v4(),
            "policy": policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "payments.bin",
            "format": "raw"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 4. Protected branch push succeeds, signs artifact, and has a build record.
    let valid_jwt = mint(&f, base_gitlab("branch", "true", "push"), false, "RS256").await;
    let (st, _, body) = request(
        &f,
        "POST",
        &submit_url,
        None,
        Some(&valid_jwt),
        None,
        json!({
            "request_id": Uuid::new_v4(),
            "policy": policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "payments.bin",
            "format": "raw"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let signed: brigalow_core::policy::SignRequest = serde_json::from_str(&body).unwrap();
    assert_eq!(signed.state, brigalow_core::policy::RequestState::Signed);
    // Its build record uses the same names as GitHub's, whatever GitLab calls them.
    let envelope = signed.attestation.as_ref().expect("provenance");
    let payload = {
        use base64::{engine::general_purpose::STANDARD, Engine};
        STANDARD
            .decode(envelope["payload"].as_str().unwrap())
            .unwrap()
    };
    let statement: Value = serde_json::from_slice(&payload).unwrap();
    let recorded = &statement["predicate"]["buildDefinition"]["externalParameters"];
    assert_eq!(recorded["repository"], "acme/payments");
    assert_eq!(
        recorded["workflow"],
        "gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main"
    );

    // The merge request was refused, and the entry says which pipeline it was.
    let audit = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    assert!(audit.iter().any(|e| {
        e.action == "pipeline.refused"
            && e.details["reason"] == "not_trusted"
            && e.details["run_id"] == "77412"
            && e.details["claims"]["pipeline_source"] == "merge_request_event"
    }));

    f.store.close().await;
    f.admin.close().await;
}

/// Webhooks go out in the background, so wait for them.
async fn webhook_events(file: &std::path::Path, wanted: usize) -> String {
    for _ in 0..200 {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        if text.lines().count() >= wanted && text.ends_with('\n') {
            return text;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("fewer than {wanted} webhook events arrived");
}
async fn audited(f: &Fixture, org: Uuid, action: &str, event: &str) {
    for _ in 0..200 {
        let entries = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .audit_page(0, 1000)
            .await
            .unwrap();
        if entries
            .iter()
            .any(|e| e.action == action && e.details["event"] == event)
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("no {action} entry for {event}");
}
/// People with only a status to go on asked what to do. The answer mustn't say more than the status does, though.
#[tokio::test]
async fn refusals_say_what_to_check_and_nothing_more() {
    let f = fixture().await;
    let org = f.orgs[0];
    let submitter = role_session(&f, "refused-s", vec![Role::Submitter]).await;
    let ask = |path: String| {
        let (f, who) = (&f, &submitter);
        async move {
            let (status, _, body) =
                request(f, "GET", &path, Some(&who.0), None, None, json!({})).await;
            (status, serde_json::from_str::<Value>(&body).unwrap())
        }
    };
    let (_, _, body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/keys/{}", Uuid::new_v4()),
        None,
        Some("not-a-token"),
        None,
        json!({}),
    )
    .await;
    let refused: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refused["error"], "Unauthorized");
    assert!(refused["message"]
        .as_str()
        .unwrap()
        .contains("wrong, expired or revoked"));
    // One that doesn't exist, and one that belongs to another organisation.
    let nothing = ask(format!("/v1/orgs/{org}/policies/{}", Uuid::new_v4())).await;
    let theirs = ask(format!("/v1/orgs/{org}/policies/{}", f.objects[1][2])).await;
    assert_eq!(nothing.0, StatusCode::NOT_FOUND);
    assert_eq!(nothing, theirs);
    assert!(nothing.1["message"]
        .as_str()
        .unwrap()
        .contains("Check the IDs"));
    f.store.close().await;
    f.admin.close().await;
}
#[tokio::test]
async fn at_apr_05_lifecycle_webhooks_hmac_filter_and_audit() {
    use brigalow_core::{
        keys::KeyRecord,
        policy::{Policy, RequestState, SignRequest},
    };
    use std::io::BufRead;

    let mut f = fixture().await;
    let notification_dir = tempfile::tempdir().unwrap();
    // The receiver has the key in a file. Brigalow reads it from a stand-in for Azure Key Vault.
    let webhook_secret = auth::random_secret();
    std::fs::write(notification_dir.path().join("secret"), &webhook_secret).unwrap();
    let azure = alerts::Outside::start();
    azure.say("vault", &format!("200 {webhook_secret}"));
    let vault = std::thread::scope(|s| s.spawn(|| azure.vault()).join().unwrap());
    let status_file = notification_dir.path().join("status");
    std::fs::write(&status_file, "204").unwrap();
    let mut receiver = ChildGuard(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/test_notifications.py"
            ))
            .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
            .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
            .arg(notification_dir.path())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    std::io::BufReader::new(receiver.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();

    let config = brigalow_server::notifications::Config {
        org: f.orgs[0],
        url: format!("https://127.0.0.1:{}/notify", port.trim()),
        secret_url: None,
        client_id: None,
        secret_file: None,
        tls_ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        events: vec!["all".into()],
    };
    let notifications =
        brigalow_server::notifications::Notifications::with(vec![(&config, vault)]).unwrap();
    tokio::spawn(notifications.clone().run(f.store.clone(), f.orgs[0]));
    f.router = application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: Default::default(),
        gates: Default::default(),
        notifications,
        store: f.store.clone(),
        identity: Some(f.identity.clone()),
        mode: Mode::Lab,
        keys: Some(f.keys.clone()),
        tsa: Some(f.tsa.clone()),
    });

    let org = f.orgs[0];
    let project = f.objects[0][0];
    let requester = role_session(&f, "submitter-w", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "reviewer-w", vec![Role::Approver]).await;
    let custodian = role_session(&f, "custodian-w", vec![Role::KeyCustodian]).await;
    let admin = login(&f, org).await;

    let (st, _, key_body) = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/keys"),
        &custodian,
        json!({"algorithm":"p256","purpose":"test","offline":false}),
    )
    .await;
    assert_eq!(st, 201);
    let key: KeyRecord = serde_json::from_str(&key_body).unwrap();
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/activate", key.key.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );

    let (st, _, pol_body) = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/policies"),
        &admin,
        json!({
            "name": "webhook-lifecycle",
            "key": key.key.id,
            "purpose": "test",
            "claims": {},
            "algorithms": ["p256"],
            "timestamp": "disabled",
            "approval": {
                "approvers": ["reviewer-w"],
                "required": 1,
                "ttl_seconds": 120
            }
        }),
    )
    .await;
    assert_eq!(st, 201);
    let policy: Policy = serde_json::from_str(&pol_body).unwrap();
    let submit_path = format!("/v1/orgs/{org}/projects/{project}/sign-requests");

    // 1. Submit -> approval.requested; approve -> approval.decided + request.signed.
    let req1_id = Uuid::new_v4();
    let (st, _, _) = json_as(
        &f,
        &submit_path,
        &requester,
        json!({
            "request_id": req1_id,
            "policy": policy.id,
            "digest_alg": "sha256",
            "digest": vec![11; 32],
            "artifact_name": "app-approved.bin",
            "format": "raw"
        }),
    )
    .await;
    assert_eq!(st, 202);

    let (st, _, dec1_body) = json_as(
        &f,
        &format!("/v1/orgs/{org}/requests/{req1_id}/decisions"),
        &reviewer,
        json!({"decision": "approve"}),
    )
    .await;
    assert_eq!(st, 201);
    let signed: SignRequest = serde_json::from_str(&dec1_body).unwrap();
    assert_eq!(signed.state, RequestState::Signed);

    // 2. Submit -> approval.requested; deny -> approval.decided + request.rejected.
    let req2_id = Uuid::new_v4();
    let (st, _, _) = json_as(
        &f,
        &submit_path,
        &requester,
        json!({
            "request_id": req2_id,
            "policy": policy.id,
            "digest_alg": "sha256",
            "digest": vec![12; 32],
            "artifact_name": "app-denied.bin",
            "format": "raw"
        }),
    )
    .await;
    assert_eq!(st, 202);
    let (st, _, dec2_body) = json_as(
        &f,
        &format!("/v1/orgs/{org}/requests/{req2_id}/decisions"),
        &reviewer,
        json!({"decision": "deny", "reason": "Unsigned third-party dependency detected."}),
    )
    .await;
    assert_eq!(st, 200);
    let rejected: SignRequest = serde_json::from_str(&dec2_body).unwrap();
    assert_eq!(rejected.state, RequestState::Rejected);

    // Both requests' events are in before the receiver starts to fail.
    let events_file = notification_dir.path().join("events.jsonl");
    webhook_events(&events_file, 6).await;
    // 3. Receiver returns 400 -> signing STILL succeeds and audit logs notification.failed. What doesn't arrive at all is
    //    sent again, which has tests of its own in webhooks.rs.
    std::fs::write(&status_file, "400").unwrap();
    let req3_id = Uuid::new_v4();
    assert_eq!(
        json_as(
            &f,
            &submit_path,
            &requester,
            json!({
                "request_id": req3_id,
                "policy": policy.id,
                "digest_alg": "sha256",
                "digest": vec![13; 32],
                "artifact_name": "app-webhook-down.bin",
                "format": "raw"
            }),
        )
        .await
        .0,
        202
    );
    let (st, _, dec3_body) = json_as(
        &f,
        &format!("/v1/orgs/{org}/requests/{req3_id}/decisions"),
        &reviewer,
        json!({"decision": "approve"}),
    )
    .await;
    assert_eq!(st, 201);
    let signed3: SignRequest = serde_json::from_str(&dec3_body).unwrap();
    assert_eq!(signed3.state, RequestState::Signed);

    // The receiver, written separately in Python, accepted the signature on every event. Each has only 7 fields.
    let raw = webhook_events(&events_file, 9).await;
    let events: Vec<Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for ev in &events {
        assert_eq!(ev.as_object().unwrap().len(), 7, "minimal disclosure: {ev}");
        assert_eq!(ev["org"], json!(org));
        assert_eq!(ev["project"], json!(project));
        assert!(!ev.to_string().contains("Unsigned third-party"));
    }
    let pairs: Vec<(&str, &str)> = events
        .iter()
        .map(|e| (e["request"].as_str().unwrap(), e["event"].as_str().unwrap()))
        .collect();
    let r1 = req1_id.to_string();
    let r2 = req2_id.to_string();
    assert!(pairs.contains(&(&r1, "approval.requested")));
    assert!(pairs.contains(&(&r1, "approval.decided")));
    assert!(pairs.contains(&(&r1, "request.signed")));
    assert!(pairs.contains(&(&r2, "approval.requested")));
    assert!(pairs.contains(&(&r2, "approval.decided")));
    assert!(pairs.contains(&(&r2, "request.rejected")));

    audited(&f, org, "notification.delivered", "request.signed").await;
    audited(&f, org, "notification.delivered", "request.rejected").await;
    audited(&f, org, "notification.failed", "request.signed").await;
    let audit_400 = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 5000)
        .await
        .unwrap();
    assert!(audit_400.iter().any(|e| {
        e.action == "notification.failed"
            && e.subject == req3_id.to_string()
            && e.details["event"] == "request.signed"
            && e.details["reason"] == "http_error"
    }));
    assert!(!audit_400.iter().any(|e| {
        e.action.starts_with("notification.") && e.details.to_string().contains(&webhook_secret)
    }));

    // 4. If the vault won't give up the key, or it's too short to trust, nothing goes out. The request still works.
    std::fs::write(&status_file, "204").unwrap();
    for (n, (answer, expected_reason)) in [
        ("403 no", "secret_unavailable"),
        ("200 short", "secret_too_short"),
    ]
    .into_iter()
    .enumerate()
    {
        azure.say("vault", answer);
        let id = Uuid::new_v4();
        let request = json!({"request_id": id, "policy": policy.id, "digest_alg": "sha256", "digest": vec![20 + n; 32], "artifact_name": "app-no-key.bin", "format": "raw"});
        assert_eq!(json_as(&f, &submit_path, &requester, request).await.0, 202);
        let mut problem = None;
        for _ in 0..100 {
            problem = sqlx::query_scalar::<_, Option<String>>(
                "SELECT problem FROM brigalow.webhook_outbox WHERE org_id=$1 AND request_id=$2",
            )
            .bind(org)
            .bind(id)
            .fetch_optional(&f.admin)
            .await
            .unwrap()
            .flatten();
            if problem.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(problem.as_deref(), Some(expected_reason), "{answer}");
    }
    assert_eq!(
        std::fs::read_to_string(&events_file)
            .unwrap()
            .lines()
            .count(),
        9
    );

    // 5. Redirect refusal records redirect_refused without disclosing redirect targets, and the
    //    Audit log renders notification events and plain-English reasons under Keys and settings.
    azure.say("vault", &format!("200 {webhook_secret}"));
    std::fs::write(&status_file, "302").unwrap();
    let req_redir_id = Uuid::new_v4();
    assert_eq!(
        json_as(
            &f,
            &submit_path,
            &requester,
            json!({
                "request_id": req_redir_id,
                "policy": policy.id,
                "digest_alg": "sha256",
                "digest": vec![22; 32],
                "artifact_name": "app-webhook-redirect.bin",
                "format": "raw"
            }),
        )
        .await
        .0,
        202
    );
    let mut redir_failed = None;
    for _ in 0..100 {
        let log = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .audit_page(0, 5000)
            .await
            .unwrap();
        redir_failed = log
            .into_iter()
            .find(|e| e.action == "notification.failed" && e.subject == req_redir_id.to_string());
        if redir_failed.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let redir_entry = redir_failed.expect("redirect failure audited");
    assert_eq!(redir_entry.details["event"], "approval.requested");
    assert_eq!(redir_entry.details["reason"], "redirect_refused");
    assert!(!redir_entry.details.to_string().contains("/redirected"));

    let (st, _, audit_page) = request(
        &f,
        "GET",
        &format!("/orgs/{org}/audit?show=settings"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, 200);
    assert!(audit_page.contains("Told your systems about a request"));
    assert!(audit_page.contains("Couldn\u{2019}t tell your systems about a request"));
    assert!(audit_page.contains("Event: request.signed"));
    assert!(audit_page.contains("The receiver answered with an HTTP error"));
    assert!(
        audit_page.contains("The receiver tried to redirect Brigalow, which isn\u{2019}t allowed")
    );
    assert!(!audit_page.contains(&webhook_secret));
    assert!(!audit_page.contains("/redirected"));

    // The two that had no good key wait, so the Overview has them and the log doesn't.
    let home = format!("/orgs/{org}");
    let home = request(&f, "GET", &home, Some(&admin.0), None, None, Value::Null).await;
    assert!(home
        .2
        .contains("2 messages to your other system haven\u{2019}t arrived"));
    assert!(!home.2.contains(&webhook_secret));
    // They'd arrive in a minute, in the middle of what comes next.
    sqlx::query("DELETE FROM brigalow.webhook_outbox WHERE org_id=$1")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();

    // 6. If the database's answer about saving a request is lost, they still hear about it, and only once.
    std::fs::write(&status_file, "204").unwrap();
    let before = webhook_events(&events_file, 9).await.lines().count();
    alerts::no_answer(&f.admin, org, "sign_requests", "INSERT", "true", 2).await;
    let (again, unheard) = (Uuid::new_v4(), Uuid::new_v4());
    let body = |id: Uuid| {
        json!({"request_id": id, "policy": policy.id, "digest_alg": "sha256", "digest": vec![31; 32],
            "artifact_name": "app-lost-answer.bin", "format": "raw"})
    };
    for id in [again, unheard] {
        assert_eq!(json_as(&f, &submit_path, &requester, body(id)).await.0, 503);
    }
    // One is sent again and denied, so they've heard everything about it already.
    assert_eq!(
        json_as(&f, &submit_path, &requester, body(again)).await.0,
        202
    );
    let path = format!("/v1/orgs/{org}/requests/{again}/decisions");
    let deny = json!({"decision": "deny", "reason": "Not this one."});
    assert_eq!(json_as(&f, &path, &reviewer, deny).await.0, 200);
    // The other was saved after all, and nobody was told.
    let by = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: "submitter-w".into(),
        roles: vec![Role::Submitter],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let input = serde_json::from_value(body(unheard)).unwrap();
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let saved = tenant.prepare_sign(&by, project, input, true).await;
    assert_eq!(saved.unwrap().state, RequestState::AwaitingApproval);
    tokio::time::sleep(std::time::Duration::from_secs(33)).await;
    let text = webhook_events(&events_file, before + 4).await;
    let mut heard: Vec<(String, String)> = text
        .lines()
        .skip(before)
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .map(|e| {
            let part = |name: &str| e[name].as_str().unwrap().to_string();
            (part("request"), part("event"))
        })
        .collect();
    heard.sort();
    let mut wanted = vec![
        (again.to_string(), "approval.decided".to_string()),
        (again.to_string(), "approval.requested".to_string()),
        (again.to_string(), "request.rejected".to_string()),
        (unheard.to_string(), "approval.requested".to_string()),
    ];
    wanted.sort();
    assert_eq!(heard, wanted);

    f.store.close().await;
    f.admin.close().await;
}

#[path = "support/alerts.rs"]
mod alerts;
#[path = "support/attestation.rs"]
mod attestation;
#[path = "support/builds.rs"]
mod builds;
#[path = "support/confirm.rs"]
mod confirm;
#[cfg(feature = "tool-tests")]
#[path = "support/csc.rs"]
mod csc;
#[path = "support/folders.rs"]
mod folders;
#[path = "support/groups.rs"]
mod groups;
#[path = "support/hashes.rs"]
mod hashes;
#[path = "support/intake.rs"]
mod intake;
#[path = "support/kinds.rs"]
mod kinds;
#[path = "support/lost.rs"]
mod lost;
#[path = "support/macros.rs"]
mod macros;
#[path = "support/managed.rs"]
mod managed;
#[path = "support/marking.rs"]
mod marking;
#[path = "support/operate.rs"]
mod operate;
#[path = "support/organisations.rs"]
mod organisations;
#[path = "support/owners.rs"]
mod owners;
#[path = "support/people.rs"]
mod people;
#[path = "support/programs.rs"]
mod programs;
#[path = "support/retention.rs"]
mod retention;
#[path = "support/revoked.rs"]
mod revoked;
#[path = "support/roles.rs"]
mod roles;
#[path = "support/second.rs"]
mod second;
#[path = "support/teams.rs"]
mod teams;
#[path = "support/timestamps.rs"]
mod timestamps;
#[path = "support/versions.rs"]
mod versions;
#[path = "support/webhooks.rs"]
mod webhooks;
