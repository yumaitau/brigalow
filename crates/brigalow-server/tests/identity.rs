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
    tsa: brigalow_crypto::timestamp::Client,
    router: Router,
    store: Store,
    admin: PgPool,
    identity: Arc<Identity>,
    http: reqwest::Client,
    issuer: String,
    orgs: [Uuid; 2],
    objects: [[Uuid; 4]; 2],
}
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
            .tenant(*org)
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
                    group_roles: BTreeMap::from([("admins".into(), Role::OrgAdmin)]),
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
    let tsa = brigalow_crypto::timestamp::Client::new(
        &std::env::var("BRIGALOW_TEST_TSA_URL").unwrap(),
        Some(&std::fs::read(secrets.join("ca.crt")).unwrap()),
        std::fs::read(secrets.join("tsa.der")).unwrap(),
        vec![std::fs::read(secrets.join("ca.der")).unwrap()],
    )
    .unwrap();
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
                group_roles: BTreeMap::from([("admins".into(), Role::OrgAdmin)]),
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
    let response = call(&f, &valid).await;
    assert_eq!(response.status(), 200);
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
    let attempt = f.identity.login(org, "valid", None, false).await.unwrap();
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
    short["exp"] = json!(auth::now() + 2);
    let token = mint(&f, short, false, "RS256").await;
    assert!(f.identity.workload(org, &token, &scope).await.is_ok());
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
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
    };
    assert!(f
        .store
        .tenant(a)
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
    };
    f.store
        .tenant(org)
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
    let events = f.store.tenant(org).audit_page(0, 1000).await.unwrap();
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
        .tenant(org)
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
    };
    f.store
        .tenant(org)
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
        .tenant(org)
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
    let down = brigalow_crypto::timestamp::Client::new(
        &format!("{}/down", std::env::var("BRIGALOW_TEST_TSA_URL").unwrap()),
        Some(&std::fs::read(secrets.join("ca.crt")).unwrap()),
        std::fs::read(secrets.join("tsa.der")).unwrap(),
        vec![std::fs::read(secrets.join("ca.der")).unwrap()],
    )
    .unwrap();
    f.router = application(AppState {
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
        tsa: Some(down),
    });
    let failed = input(policy.id);
    let failed_id: Uuid = serde_json::from_value(failed["request_id"].clone()).unwrap();
    let result = request(&f, "POST", &submit, None, Some(&token), None, failed).await;
    assert_eq!(result.0, 502);
    assert!(!result.2.contains("output"));
    let stored: SignRequest = f
        .store
        .tenant(org)
        .sign_request(failed_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.state, RequestState::Failed);
    assert!(stored.output.is_none());
    assert!(stored.timestamp.is_none());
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
    let audit = f.store.tenant(org).audit_page(0, 1000).await.unwrap();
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
    };
    f.store
        .tenant(org)
        .issue_credential(
            &auth::hash(&secret),
            &p,
            Some(&csrf),
            auth::now() + 600,
            "fixture",
        )
        .await
        .unwrap();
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
        secret_file,
        tls_ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        events: vec![],
    };
    let notifications = brigalow_server::notifications::Notifications::new(&[config]).unwrap();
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
    let delivered = std::fs::read_to_string(&events_file).unwrap();
    let event: Value = serde_json::from_str(delivered.trim()).unwrap();
    assert_eq!(event["org"], json!(org));
    assert_eq!(event["request"], json!(pending.submission.request_id));
    assert_eq!(event["event"], "approval.requested");
    assert_eq!(event.as_object().unwrap().len(), 7);
    // A foreign tenant has no endpoint; never disclose its requests to this receiver.
    let mut foreign = pending.clone();
    foreign.principal.as_mut().unwrap().org_id = f.orgs[1];
    notifications
        .requested(&f.store.tenant(f.orgs[1]), &foreign)
        .await
        .unwrap();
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
    assert!(page.2.contains("Verified identity claims"));
    assert!(page.2.contains("SHA-256 digest"));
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
    let result = json_as(&f, &decision_path, &bob, json!({"decision":"approve"})).await;
    assert_eq!(result.0, 201);
    let signed: SignRequest = serde_json::from_str(&result.2).unwrap();
    assert_eq!(signed.state, RequestState::Signed);
    assert!(signed.output.is_some());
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
    assert_eq!(
        std::fs::read_to_string(&events_file)
            .unwrap()
            .lines()
            .count(),
        2
    );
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
    assert_eq!(
        f.store
            .tenant(org)
            .sign_request(form_request.submission.request_id)
            .await
            .unwrap()
            .unwrap()
            .state,
        RequestState::Signed
    );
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
            .tenant(org)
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
    let events = f.store.tenant(org).audit_page(0, 1000).await.unwrap();
    assert!(events.iter().any(|e| e.action == "notification.delivered"));
    assert!(events.iter().any(|e| e.action == "notification.failed"));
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
        let stored = f.store.tenant(org).sign_request(id).await.unwrap().unwrap();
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
                .tenant(org)
                .audit_page(0, 1000)
                .await
                .unwrap()
                .iter()
                .any(|e| e.subject == id.to_string() && e.action == "request.signing"));
        }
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
    let acceptance = json_as(&f, &submit, &submitter, input(slow.id, vec![9; 32])).await;
    assert_eq!(acceptance.0, 202);
    let accepted: SignRequest = serde_json::from_str(&acceptance.2).unwrap();
    let tenant = f.store.tenant(org);
    let id = accepted.submission.request_id;
    let in_progress = tenant.sign_request(id).await.unwrap().unwrap();
    assert_eq!(in_progress.gate_results.len(), 1);
    assert!(tenant.claim_signing_job(id).await.unwrap().is_none());
    tokio::time::timeout(std::time::Duration::from_secs(6), async {
        loop {
            if tenant.sign_request(id).await.unwrap().unwrap().state == RequestState::Signed {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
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
            .tenant(f.orgs[1])
            .due_signing_jobs()
            .await
            .unwrap()
            .contains(&id));
        if dispatched {
            assert!(tenant.claim_signing_job(id).await.unwrap().is_some());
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
    let entries = f.store.tenant(org).audit_page(0, 1000).await.unwrap();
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
async fn keys_and_policies_web_ui_enforces_custodian_and_admin_roles() {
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

    // Submitter cannot create a policy via the web UI.
    let pol_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &submitter.1)
        .append_pair("project", &project.to_string())
        .append_pair("name", "ui-test-policy")
        .append_pair("key", &key_id.to_string())
        .append_pair("purpose", "test")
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

    // OrgAdmin creates a policy and opens a release window via the web UI.
    let pol_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &admin.1)
        .append_pair("project", &project.to_string())
        .append_pair("name", "ui-test-policy")
        .append_pair("key", &key_id.to_string())
        .append_pair("purpose", "test")
        .append_pair("timestamp", "disabled")
        .finish();
    let (status, loc, _) = form_post(
        f.router.clone(),
        format!("/orgs/{org}/policies"),
        &admin.0,
        pol_body,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(
        loc.as_deref(),
        Some(format!("/orgs/{org}/policies").as_str())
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
async fn at_att_02_signed_sbom_dsse_cyclonedx_spdx_and_fail_closed() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let project = f.objects[0][0];
    let custodian = role_session(&f, "custodian-sbom", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "admin-sbom", vec![Role::OrgAdmin]).await;

    // Generate & activate test signing key + dedicated attestation key.
    let active_key = |purpose: &'static str| {
        let f_ref = &f;
        let cust = &custodian;
        async move {
            let (st, _, body) = request(
                f_ref,
                "POST",
                &format!("/v1/orgs/{org}/projects/{project}/keys"),
                Some(&cust.0),
                None,
                Some(&cust.1),
                json!({"algorithm":"p256","purpose":purpose,"offline":false}),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let rec: brigalow_core::keys::KeyRecord = serde_json::from_str(&body).unwrap();
            let (st, _, _) = request(
                f_ref,
                "POST",
                &format!("/v1/orgs/{org}/keys/{}/activate", rec.key.id),
                Some(&cust.0),
                None,
                Some(&cust.1),
                json!({}),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            rec
        }
    };
    let sign_key = active_key("test").await;
    let attest_key = active_key("attestation").await;

    // Create two policies: one WITH attestation enabled, one WITHOUT.
    let (st, _, body) = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/projects/{project}/policies"),
        Some(&admin.0),
        None,
        Some(&admin.1),
        json!({
            "name": "sbom-attested",
            "key": sign_key.key.id,
            "purpose": "test",
            "claims": {"repository": "yumaitau/brigalow"},
            "algorithms": ["p256"],
            "timestamp": "disabled",
            "attestation": true,
            "attestation_key": attest_key.key.id
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let attested_policy: brigalow_core::policy::Policy = serde_json::from_str(&body).unwrap();

    let (st, _, body) = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/projects/{project}/policies"),
        Some(&admin.0),
        None,
        Some(&admin.1),
        json!({
            "name": "no-attest",
            "key": sign_key.key.id,
            "purpose": "test",
            "claims": {},
            "algorithms": ["p256"],
            "timestamp": "disabled"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let plain_policy: brigalow_core::policy::Policy = serde_json::from_str(&body).unwrap();

    // Re-bind workload identity rules for the newly created policies.
    let mut config = f.identity.config.clone();
    config.authorities[0].workloads.push(WorkloadRule {
        project,
        policy: attested_policy.id,
        claims: [("repository".into(), "yumaitau/brigalow".into())].into(),
    });
    config.authorities[0].workloads.push(WorkloadRule {
        project,
        policy: plain_policy.id,
        claims: [("repository".into(), "yumaitau/brigalow".into())].into(),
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

    let jwt = mint(
        &f,
        json!({
            "aud": format!("brigalow:{org}"),
            "repository": "yumaitau/brigalow",
            "ref": "refs/heads/main",
            "sha": "1111111111111111111111111111111111111111",
            "workflow": "release.yml"
        }),
        false,
        "RS256",
    )
    .await;

    let cdx = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"type": "library", "name": "brigalow-core", "version": "0.0.1"}]
    });
    let digest = [7u8; 32];

    // 1. Submitting an SBOM to a policy WITHOUT attestation fails closed (422).
    let (st, _, _) = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/projects/{project}/sign-requests"),
        None,
        Some(&jwt),
        None,
        json!({
            "request_id": Uuid::new_v4(),
            "policy": plain_policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "app.bin",
            "format": "raw",
            "sbom": cdx
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // 2. Submitting a malformed SBOM is rejected (400).
    let (st, _, _) = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/projects/{project}/sign-requests"),
        None,
        Some(&jwt),
        None,
        json!({
            "request_id": Uuid::new_v4(),
            "policy": attested_policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "app.bin",
            "format": "raw",
            "sbom": {"not": "an-sbom"}
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Submitting a valid CycloneDX SBOM produces BOTH SLSA provenance AND signed SBOM DSSE!
    let req_id = Uuid::new_v4();
    let (st, _, body) = request(
        &f,
        "POST",
        &format!("/v1/orgs/{org}/projects/{project}/sign-requests"),
        None,
        Some(&jwt),
        None,
        json!({
            "request_id": req_id,
            "policy": attested_policy.id,
            "digest_alg": "sha256",
            "digest": digest,
            "artifact_name": "app.bin",
            "format": "raw",
            "sbom": cdx
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let signed: brigalow_core::policy::SignRequest = serde_json::from_str(&body).unwrap();
    let expected_hex = "07".repeat(32);
    let prov = signed.attestation.expect("SLSA provenance envelope");
    let sbom_env = signed.sbom_attestation.expect("signed SBOM DSSE envelope");

    let v_prov = brigalow_crypto::attestation::verify_dsse(
        &prov,
        brigalow_core::keys::Algorithm::P256,
        &attest_key.public_key,
        Some(&expected_hex),
    )
    .unwrap();
    assert_eq!(v_prov.predicate_type, "https://slsa.dev/provenance/v1");

    let v_sbom = brigalow_crypto::attestation::verify_dsse(
        &sbom_env,
        brigalow_core::keys::Algorithm::P256,
        &attest_key.public_key,
        Some(&expected_hex),
    )
    .unwrap();
    assert_eq!(v_sbom.predicate_type, "https://cyclonedx.org/bom");
    assert_eq!(v_sbom.subject_name, "app.bin");

    // 4. Request detail web UI displays both SLSA provenance and Signed CycloneDX SBOM!
    let (st, _, html) = request(
        &f,
        "GET",
        &format!("/orgs/{org}/requests/{req_id}"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(html.contains("Supply-chain attestations"));
    assert!(html.contains("CycloneDX 1.5 · 1 components (DSSE v1 signed)"));

    // 5. Post-release SBOM component search works via API & Web UI, and is strictly tenant-isolated!
    let (st, _, api_body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/sboms?q=brigalow-core&version=0.0.1"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let found: Value = serde_json::from_str(&api_body).unwrap();
    assert_eq!(found["total_sboms"], 1);
    assert_eq!(found["matched_releases"], 1);
    assert_eq!(found["releases"][0]["artifact_name"], "app.bin");
    assert_eq!(
        found["releases"][0]["matched_components"][0]["name"],
        "brigalow-core"
    );

    let (st, _, miss_body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/sboms?q=log4j"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let missed: Value = serde_json::from_str(&miss_body).unwrap();
    assert_eq!(missed["total_sboms"], 1);
    assert_eq!(missed["matched_releases"], 0);

    let (st, _, sbom_page) = request(
        &f,
        "GET",
        &format!("/orgs/{org}/sboms?q=brigalow-core"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(sbom_page.contains("Signed SBOMs"));
    assert!(sbom_page.contains("brigalow-core@0.0.1"));
    assert!(sbom_page.contains(&req_id.to_string()));

    // Cross-tenant isolation: another org cannot see org 0's signed SBOMs, and org 0's cookie
    // cannot authenticate against another org's SBOM endpoint.
    let other_org = f.orgs[1];
    let (st, _, _) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{other_org}/sboms?q=brigalow-core"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (other_cookie, _) = login(&f, other_org).await;
    let (st, _, other_body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{other_org}/sboms?q=brigalow-core"),
        Some(&other_cookie),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let other_found: Value = serde_json::from_str(&other_body).unwrap();
    assert_eq!(other_found["total_sboms"], 0);
    assert_eq!(other_found["matched_releases"], 0);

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
    let spdx = json!({
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "payments-service",
        "packages": [{"name": "payments-core", "SPDXID": "SPDXRef-Pkg"}]
    });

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

    // 4. Protected branch push succeeds, signs artifact, and emits SLSA provenance + signed SPDX SBOM!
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
            "format": "raw",
            "sbom": spdx
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let signed: brigalow_core::policy::SignRequest = serde_json::from_str(&body).unwrap();
    assert_eq!(signed.state, brigalow_core::policy::RequestState::Signed);
    let expected_hex = "09".repeat(32);

    let prov = brigalow_crypto::attestation::verify_dsse(
        signed.attestation.as_ref().expect("SLSA provenance"),
        brigalow_core::keys::Algorithm::P256,
        &attest_key.public_key,
        Some(&expected_hex),
    )
    .unwrap();
    assert_eq!(
        prov.statement["predicate"]["buildDefinition"]["externalParameters"]["repository"].as_str(),
        Some("acme/payments")
    );
    assert_eq!(
        prov.statement["predicate"]["buildDefinition"]["externalParameters"]["workflow"].as_str(),
        Some("gitlab.example/acme/payments//.gitlab-ci.yml@refs/heads/main")
    );

    let sbom_verified = brigalow_crypto::attestation::verify_dsse(
        signed.sbom_attestation.as_ref().expect("SPDX SBOM DSSE"),
        brigalow_core::keys::Algorithm::P256,
        &attest_key.public_key,
        Some(&expected_hex),
    )
    .unwrap();
    assert_eq!(sbom_verified.predicate_type, "https://spdx.dev/Document");

    // Verify audit log captured the refused merge_request_event with GitLab pipeline_id!
    let audit = f.store.tenant(org).audit_page(0, 1000).await.unwrap();
    assert!(audit.iter().any(|e| {
        e.action == "pipeline.refused"
            && e.details["reason"] == "not_trusted"
            && e.details["run_id"] == "77412"
            && e.details["claims"]["pipeline_source"] == "merge_request_event"
    }));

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
        secret_file,
        tls_ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        events: vec!["all".into()],
    };
    let notifications = brigalow_server::notifications::Notifications::new(&[config]).unwrap();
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

    // 3. Receiver returns 500 -> signing STILL succeeds and audit logs notification.failed.
    std::fs::write(&status_file, "500").unwrap();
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

    // Verify independent Python HMAC verifier accepted every single lifecycle event with minimal 7-field envelope!
    let events_file = notification_dir.path().join("events.jsonl");
    let raw = std::fs::read_to_string(&events_file).unwrap();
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

    let audit = f.store.tenant(org).audit_page(0, 1000).await.unwrap();
    assert!(audit
        .iter()
        .any(|e| e.action == "notification.delivered" && e.details["event"] == "request.signed"));
    assert!(audit
        .iter()
        .any(|e| e.action == "notification.delivered" && e.details["event"] == "request.rejected"));
    assert!(audit
        .iter()
        .any(|e| e.action == "notification.failed" && e.details["event"] == "request.signed"));

    f.store.close().await;
    f.admin.close().await;
}

#[tokio::test]
async fn at_ops_05_prometheus_metrics_auth_isolation_and_counts() {
    use brigalow_core::{keys::KeyRecord, policy::Policy};
    use tower::ServiceExt;

    let f = fixture().await;
    let org = f.orgs[0];
    let other_org = f.orgs[1];
    let project = f.objects[0][0];

    // 1. Access control & cross-tenant isolation on /v1/orgs/{org}/metrics.
    let (st, _, _) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/metrics"),
        None,
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let submitter = role_session(&f, "sub-m", vec![Role::Submitter]).await;
    let (st, _, _) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/metrics"),
        Some(&submitter.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let auditor = role_session(&f, "aud-m", vec![Role::Auditor]).await;
    let (st, _, _) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{other_org}/metrics"),
        Some(&auditor.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 2. Populate org 0 with a key, a policy, and a pending approval request.
    let admin = login(&f, org).await;
    let custodian = role_session(&f, "cust-m", vec![Role::KeyCustodian]).await;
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
            "name": "metrics-pol",
            "key": key.key.id,
            "purpose": "test",
            "claims": {},
            "algorithms": ["p256"],
            "timestamp": "disabled",
            "approval": {"approvers": ["rev-m"], "required": 1, "ttl_seconds": 600}
        }),
    )
    .await;
    assert_eq!(st, 201);
    let policy: Policy = serde_json::from_str(&pol_body).unwrap();
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/projects/{project}/sign-requests"),
            &submitter,
            json!({
                "request_id": Uuid::new_v4(),
                "policy": policy.id,
                "digest_alg": "sha256",
                "digest": vec![3; 32],
                "artifact_name": "secret-artifact-name-never-in-metrics.bin",
                "format": "raw"
            })
        )
        .await
        .0,
        202
    );

    // 3. Auditor scrapes /v1/orgs/{org}/metrics and gets live RLS-scoped counts without PII/names.
    let (st, hdrs, body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/metrics"),
        Some(&auditor.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        hdrs.get("content-type").and_then(|v| v.to_str().ok()),
        Some("text/plain; version=0.0.4; charset=utf-8")
    );
    for expected in [
        "brigalow_up 1\n",
        "brigalow_database_healthy 1\n",
        "brigalow_keys_total{state=\"active\"} 1\n",
        "brigalow_policies_total{purpose=\"test\"} 1\n",
        "brigalow_sign_requests_total{state=\"awaiting_approval\"} 1\n",
        "brigalow_signed_sboms_total 0\n",
    ] {
        assert!(body.contains(expected), "missing {expected:?} in:\n{body}");
    }
    assert!(!body.contains("secret-artifact-name-never-in-metrics.bin"));

    // 4. Other org sees zero keys/policies/requests (strict tenant isolation).
    let (other_cookie, _) = login(&f, other_org).await;
    let (st, _, other_body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{other_org}/metrics"),
        Some(&other_cookie),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(other_body.contains("brigalow_keys_total{state=\"active\"} 0\n"));
    assert!(other_body.contains("brigalow_sign_requests_total{state=\"awaiting_approval\"} 0\n"));

    // 5. Process-only internal metrics router exposes SRE gauges and zero tenant counters.
    let proc_router = brigalow_server::metrics::process_router(AppState {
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
    let resp = proc_router
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let proc_body = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 65_536)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(proc_body.contains("brigalow_up 1\n"));
    assert!(proc_body.contains("brigalow_signing_workers_capacity 8\n"));
    assert!(!proc_body.contains("brigalow_keys_total"));

    f.store.close().await;
    f.admin.close().await;
}

#[path = "support/alerts.rs"]
mod alerts;
#[cfg(feature = "tool-tests")]
#[path = "support/csc.rs"]
mod csc;
#[path = "support/intake.rs"]
mod intake;
#[path = "support/macros.rs"]
mod macros;
#[path = "support/managed.rs"]
mod managed;
#[path = "support/operate.rs"]
mod operate;
#[path = "support/people.rs"]
mod people;
#[path = "support/programs.rs"]
mod programs;
#[path = "support/retention.rs"]
mod retention;
