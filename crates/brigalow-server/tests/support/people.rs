//! AT-ID-05: people see names, permissions still use actors, and sign-in has a memorable address.
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_id_05_names_are_display_only_and_sign_in_is_reachable() {
    let mut f = fixture().await;
    let [org, other] = f.orgs;
    let authority = |org: Uuid| Authority {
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
            subject_claim: "oid".into(),
            cli: Some(auth::CliConfig {
                scope: "cli".into(),
                clients: vec!["azure-cli".into()],
            }),
        }),
        workloads: vec![],
    };
    let serve = |authorities| {
        application(AppState {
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
            identity: Some(
                Identity::new(
                    IdentityConfig {
                        public_url: "https://brigalow.test".into(),
                        ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
                        authorities,
                    },
                    Mode::Lab,
                )
                .unwrap(),
            ),
        })
    };
    let shared = serve(vec![authority(org), authority(other)]);
    let several_providers = f.router.clone();
    f.router = serve(vec![authority(org)]);
    let page = |router: &Router, path: String, cookie: Option<String>| {
        let router = router.clone();
        async move {
            let mut request = Request::builder().uri(path).header("accept", "text/html");
            if let Some(cookie) = cookie {
                request = request.header("cookie", cookie);
            }
            let response = router
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let (status, headers) = (response.status(), response.headers().clone());
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, headers, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    // Signs in and returns the session cookie and the actor.
    let sign_in = |claims: Value| {
        let (http, issuer, router) = (f.http.clone(), f.issuer.clone(), f.router.clone());
        async move {
            let mut all = json!({"aud":"cli-app","azp":"azure-cli","scp":"cli","sub":"pairwise","groups":["admins"]});
            for (name, value) in claims.as_object().unwrap() {
                all[name] = value.clone();
            }
            let minted: Value = http
                .post(format!("{issuer}/mint"))
                .json(&json!({"claims":all}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let response = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/auth/{org}/entra/cli"))
                        .header(
                            "authorization",
                            format!("Bearer {}", minted["token"].as_str().unwrap()),
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), 200);
            let cookie = response.headers()["set-cookie"].to_str().unwrap();
            let cookie = cookie.split(';').next().unwrap().to_owned();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&body).unwrap();
            (cookie, body["actor"].as_str().unwrap().to_owned())
        }
    };

    let (sam, sam_actor) =
        sign_in(json!({"oid":"sam","name":"Sam Lee","preferred_username":"sam@example.test"}))
            .await;
    let home = page(&f.router, format!("/orgs/{org}"), Some(sam.clone())).await;
    assert!(home.0.is_success() && home.2.contains("<strong>Sam Lee</strong>"));

    // Two people with one name are different actors, and both are marked as sharing it.
    let (_, twin_actor) =
        sign_in(json!({"oid":"twin","name":"sam lee","email":"twin@example.test"})).await;
    assert_ne!(sam_actor, twin_actor);
    let known = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .people(&[sam_actor.clone(), twin_actor.clone()])
        .await
        .unwrap();
    assert!(known[&sam_actor].shared && known[&twin_actor].shared);
    assert_eq!(
        known[&twin_actor].login.as_deref(),
        Some("twin@example.test")
    );
    // Names stay inside their organisation.
    assert!(f
        .store
        .whole(other, brigalow_store::Why::Tests)
        .people(std::slice::from_ref(&sam_actor))
        .await
        .unwrap()
        .is_empty());

    // Hostile names are cleaned and escaped. A new name replaces the old one for the same actor.
    let (_, renamed) =
        sign_in(json!({"oid":"twin","name":"<script>x</script>\u{202e}\u{0000}"})).await;
    assert_eq!(renamed, twin_actor);
    let (cookie, _) = sign_in(json!({"oid":"twin","name":"<script>x</script>\u{202e}"})).await;
    let home = page(&f.router, format!("/orgs/{org}"), Some(cookie))
        .await
        .2;
    assert!(home.contains("script") && !home.contains("<script>x") && !home.contains('\u{202e}'));
    let known = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .people(std::slice::from_ref(&sam_actor))
        .await
        .unwrap();
    assert!(!known[&sam_actor].shared);
    // A provider that sends no name still works. They're listed by ID, so they can be managed.
    let (_, quiet) = sign_in(json!({"oid":"quiet"})).await;
    let known = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .people(std::slice::from_ref(&quiet))
        .await
        .unwrap();
    assert_eq!(known[&quiet].name, "quiet");

    // The plain address offers sign-in, and takes signed-in people straight in.
    let login = format!("href=\"/auth/{org}/entra/login\"");
    let front = page(&f.router, "/".into(), None).await;
    assert!(front.0.is_success() && front.2.contains(&login));
    let front = page(&f.router, "/".into(), Some(sam)).await;
    assert_eq!(front.0, 303);
    assert_eq!(front.1["location"], format!("/orgs/{org}"));
    let expired = Some(format!("__Host-brigalow={org}.{}", auth::random_secret()));
    assert!(page(&f.router, "/".into(), expired)
        .await
        .2
        .contains(&login));
    // Signed-out pages lead back to it.
    let out = page(&f.router, format!("/orgs/{org}"), None).await;
    assert_eq!(out.0, 401);
    assert!(out.2.contains(&format!("href=\"/orgs/{org}/sign-in\"")));
    assert!(page(&f.router, format!("/orgs/{org}/sign-in"), None)
        .await
        .2
        .contains(&login));
    let unknown = Uuid::new_v4();
    assert_eq!(
        page(&f.router, format!("/orgs/{unknown}/sign-in"), None)
            .await
            .0,
        404
    );
    // Browsers skip the pages that would only have one button, and come back to where they were.
    let open = |router: &Router, path: String, cookie: Option<String>, mode: &'static str| {
        let router = router.clone();
        async move {
            let mut request = Request::builder()
                .uri(path)
                .header("accept", "text/html")
                .header("sec-fetch-mode", mode)
                .header("sec-fetch-dest", "document");
            if let Some(cookie) = cookie {
                request = request.header("cookie", cookie);
            }
            let response = router
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let location = response
                .headers()
                .get("location")
                .map(|v| v.to_str().unwrap().to_owned());
            (response.status().as_u16(), location)
        }
    };
    let wanted = format!("/orgs/{org}/requests/{unknown}");
    let to_login = format!("/auth/{org}/entra/login");
    assert_eq!(
        open(&f.router, "/".into(), None, "navigate").await,
        (303, Some(to_login.clone()))
    );
    let asked = open(&f.router, wanted.clone(), None, "navigate").await;
    let sign_in_first = format!("/orgs/{org}/sign-in?next={wanted}");
    assert_eq!(asked, (303, Some(sign_in_first.clone())));
    assert_eq!(
        open(&f.router, sign_in_first.clone(), None, "navigate").await,
        (303, Some(format!("{to_login}?next={wanted}")))
    );
    // Background requests don't start a sign-in. Neither does a cookie the server refuses, which
    // would otherwise go round in circles.
    assert_eq!(open(&f.router, wanted.clone(), None, "cors").await.0, 401);
    let refused = Some(format!("__Host-brigalow={org}.{}", auth::random_secret()));
    assert_eq!(
        open(&f.router, wanted.clone(), refused.clone(), "navigate").await,
        (401, None)
    );
    assert_eq!(
        open(&f.router, "/".into(), refused, "navigate").await,
        (200, None)
    );
    // With several sign-in services people still choose, and the page to return to is kept.
    let choices = page(&several_providers, sign_in_first, None).await.2;
    assert!(choices.contains(&format!("/auth/{org}/valid/login?next={wanted}")));

    // The whole way round: the provider never sees the page, and another site is ignored.
    f.router = several_providers;
    let evil = "https://evil.example/".to_owned();
    for (query, expected) in [
        (format!("?next={wanted}&choose=true"), wanted.clone()),
        (format!("?next={evil}"), format!("/orgs/{org}")),
        (
            format!("?next=/orgs/{other}/scripts"),
            format!("/orgs/{org}"),
        ),
    ] {
        let path = format!("/auth/{org}/valid/login{query}");
        let (status, headers, _) = page(&f.router, path, None).await;
        assert_eq!(status, 303);
        let provider = headers["location"].to_str().unwrap();
        assert!(!provider.contains("next") && !provider.contains("evil"));
        assert_eq!(
            provider.contains("prompt=select_account"),
            query.contains("choose")
        );
        let binding = headers["set-cookie"].to_str().unwrap();
        let binding = binding.split(';').next().unwrap().to_owned();
        let response = f.http.get(provider).send().await.unwrap();
        let back = url::Url::parse(response.headers()["location"].to_str().unwrap()).unwrap();
        let sent: BTreeMap<_, _> = back.query_pairs().into_owned().collect();
        let (state, code) = (&sent["state"], &sent["code"]);
        let (status, headers) = complete(&f, org, "valid", &binding, state, code).await;
        assert_eq!(status, 303);
        assert_eq!(headers["location"], expected);
        // Sending the form twice is harmless once signed in, and refused otherwise.
        let session = headers
            .get_all("set-cookie")
            .iter()
            .map(|h| h.to_str().unwrap().split(';').next().unwrap())
            .find(|v| v.starts_with("__Host-brigalow="))
            .unwrap()
            .to_owned();
        let (status, headers) = complete(&f, org, "valid", &session, state, code).await;
        assert_eq!(status, 303);
        assert_eq!(headers["location"], format!("/orgs/{org}"));
        assert!(!headers.contains_key("set-cookie"));
        assert_eq!(
            complete(&f, org, "valid", &binding, state, code).await.0,
            401
        );
        // The signed-out page never signs anyone in by itself, and only shows when it is true.
        let signed_out = format!("/orgs/{org}/signed-out");
        assert_eq!(
            open(&f.router, signed_out.clone(), Some(session), "navigate").await,
            (303, Some(format!("/orgs/{org}")))
        );
        assert_eq!(
            open(&f.router, signed_out.clone(), None, "navigate").await,
            (200, None)
        );
        // Back from the sign-in service, nobody is told to do what they've just done.
        for (from, told) in [("cross-site", false), ("same-origin", true), ("none", true)] {
            let request = Request::builder()
                .uri(&signed_out)
                .header("sec-fetch-site", from)
                .body(Body::empty())
                .unwrap();
            let response = f.router.clone().oneshot(request).await.unwrap();
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            let page = String::from_utf8_lossy(&bytes);
            let advice = page.contains("sign out of your work account too");
            assert_eq!(advice, told, "{from}");
            assert_eq!(page.contains("should have signed you out too"), !told);
        }
    }

    // With several organisations the front page names none of them.
    let front = page(&shared, "/".into(), None).await.2;
    assert!(!front.contains(&org.to_string()) && !front.contains(&other.to_string()));
    f.store.close().await;
    f.admin.close().await;
}
