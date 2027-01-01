//! Running the site: who gets in, what the audit log shows, and what reaches a SIEM.
use super::*;
use brigalow_server::feeds;
use std::{io::BufRead, os::unix::fs::PermissionsExt};

fn serve(f: &Fixture, org: Uuid) -> Router {
    application(people_state(f, org))
}
pub(crate) fn people_state(f: &Fixture, org: Uuid) -> AppState {
    let authority = Authority {
        org_id: org,
        name: "entra".into(),
        issuer: f.issuer.clone(),
        jwks_url: format!("{}/jwks", f.issuer),
        human: Some(HumanConfig {
            client_id: "cli-app".into(),
            scope: "openid profile".into(),
            authorization_url: format!("{}/authorize", f.issuer),
            token_url: format!("{}/token", f.issuer),
            logout_url: Some(format!("{}/logout", f.issuer)),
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
    let config = IdentityConfig {
        public_url: "https://brigalow.test".into(),
        ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        authorities: vec![authority],
    };
    AppState {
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
        identity: Some(Identity::new(config, Mode::Lab).unwrap()),
    }
}
/// Signs in as someone in these groups. Returns the status, the cookie and the CSRF value.
async fn sign_in(f: &Fixture, who: &str, groups: &[&str]) -> (u16, (String, String)) {
    sign_in_with(f, who, groups, auth::now()).await
}
/// With a token that was made at a particular time.
async fn sign_in_with(
    f: &Fixture,
    who: &str,
    groups: &[&str],
    made: i64,
) -> (u16, (String, String)) {
    let claims = json!({"iat":made,"aud":"cli-app","azp":"azure-cli","scp":"cli","sub":"pairwise","oid":who,
        "name":format!("{who} Example"),"preferred_username":format!("{who}@example.test"),"groups":groups});
    let minted: Value = f
        .http
        .post(format!("{}/mint", f.issuer))
        .json(&json!({"claims":claims}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let request = Request::builder()
        .method("POST")
        .uri(format!("/auth/{}/entra/cli", f.orgs[0]))
        .header(
            "authorization",
            format!("Bearer {}", minted["token"].as_str().unwrap()),
        )
        .body(Body::empty())
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let cookie = response
        .headers()
        .get("set-cookie")
        .map(|c| c.to_str().unwrap().split(';').next().unwrap().to_owned())
        .unwrap_or_default();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap();
    let csrf = body["csrf"].as_str().unwrap_or_default().to_owned();
    (status, (cookie, csrf))
}
async fn get(f: &Fixture, who: &(String, String), path: &str) -> (u16, String) {
    let (status, _, body) = request(f, "GET", path, Some(&who.0), None, None, Value::Null).await;
    (status.as_u16(), body)
}
pub(crate) async fn change(
    f: &Fixture,
    who: &(String, String),
    page: &str,
    fields: &[(&str, &str)],
) -> u16 {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &who.1)
        .extend_pairs(fields)
        .finish();
    let request = Request::builder()
        .method("POST")
        .uri(page)
        .header("origin", "https://brigalow.test")
        .header("cookie", &who.0)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    f.router
        .clone()
        .oneshot(request)
        .await
        .unwrap()
        .status()
        .as_u16()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_usr_01_administrators_decide_who_gets_in() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    f.router = serve(&f, org);
    let users = format!("/orgs/{org}/users");

    // Someone without a role proves who they are, gets no session, and shows up for approval.
    let (status, nobody) = sign_in(&f, "kim", &["strangers"]).await;
    assert_eq!((status, nobody.0.as_str()), (403, ""));
    // Until someone is an administrator, the page doesn't tell people to ask one.
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    assert!(!tenant.has_administrator().await.unwrap());
    let (status, admin) = sign_in(&f, "priya", &["admins"]).await;
    assert_eq!(status, 200);
    assert!(tenant.has_administrator().await.unwrap());
    let (status, list) = get(&f, &admin, &users).await;
    assert_eq!(status, 200);
    let (waiting, people) = list.split_once("people-heading").unwrap();
    assert!(waiting.contains("kim Example") && waiting.contains(", 1 waiting for access"));
    assert!(people.contains("priya Example") && !people.contains("kim Example"));
    let key = |page: &str, name: &str| {
        let (before, _) = page.split_once(&format!(">{name}</a>")).unwrap();
        let (_, link) = before.rsplit_once("/users/").unwrap();
        link.split('"').next().unwrap().to_owned()
    };
    let kim = format!("{users}/{}", key(&list, "kim Example"));

    // Giving a role lets them in with exactly that role.
    let give = [("do", "save"), ("role", "submitter"), ("type", "psm1")];
    let forged = (admin.0.clone(), "wrong".to_owned());
    assert_eq!(change(&f, &forged, &kim, &give).await, 403);
    assert_eq!(change(&f, &admin, &kim, &give).await, 303);
    let (status, kim_session) = sign_in(&f, "kim", &["strangers"]).await;
    assert_eq!(status, 200);
    assert_eq!(get(&f, &kim_session, &format!("/orgs/{org}")).await.0, 200);
    let export = format!("{users}/export");
    for path in [
        &users,
        &export,
        &kim,
        &format!("/orgs/{org}/audit"),
        &format!("/orgs/{org}/audit/export?format=csv"),
    ] {
        assert_eq!(get(&f, &kim_session, path).await.0, 403, "{path}");
    }
    assert_eq!(change(&f, &kim_session, &kim, &give).await, 403);
    let page = get(&f, &admin, &kim).await.1;
    assert!(
        page.contains("value=\"submitter\" checked>") && page.contains("value=\"psm1\" checked>")
    );
    assert!(page.contains("value=\"ps1\">"));

    // The list for an access review has everyone, and says who changed what.
    let (status, sheet) = get(&f, &admin, &export).await;
    assert_eq!((status, sheet.lines().count()), (200, 3));
    let kims = sheet.lines().find(|l| l.contains("kim Example")).unwrap();
    assert!(
        kims.contains("kim@example.test") && kims.contains("\"Submitter\",\"Modules (.psm1)\"")
    );
    assert!(kims.ends_with("(priya@example.test)\"") && !sheet.contains("\"You\""));

    // Priya is the only administrator, and nobody can approve anything. A search is only for finding people.
    let roles = [
        "Only one person is an administrator",
        "Nobody is an approver",
    ];
    let (_, page) = get(&f, &admin, &users).await;
    let (_, search) = get(&f, &admin, &format!("{users}?q=kim")).await;
    assert!(roles
        .iter()
        .all(|r| page.contains(r) && !search.contains(r)));

    // However many people have signed in without getting access, nobody who has it is left out.
    sqlx::query("INSERT INTO brigalow.people (org_id,actor,name) SELECT $1, 'stranger-'||n, 'Aaron '||n FROM generate_series(1,5000) n")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    let (_, page) = get(&f, &admin, &format!("{users}?q=example.test")).await;
    assert!(page.contains("kim Example") && page.contains("priya Example"));
    assert!(page.contains("Only 5,000 people are listed"));
    assert_eq!(get(&f, &admin, &kim).await.0, 200);
    let gone = "DELETE FROM brigalow.people WHERE org_id=$1 AND actor LIKE 'stranger-%'";
    let gone = sqlx::query(gone).bind(org).execute(&f.admin).await;
    assert_eq!(gone.unwrap().rows_affected(), 5000);

    // API tokens that still work are listed too, until they're turned off, end or belong to someone who's blocked.
    let tokens = format!("/v1/orgs/{org}/tokens");
    let (project, policy) = (f.objects[0][0], f.objects[0][2]);
    let none = "None are working right now";
    let page = get(&f, &admin, &users).await.1;
    assert!(page.contains(none));
    // No build is trusted without one here, so there's nothing to warn about.
    assert!(page.contains("Builds that need no token") && page.contains("None are trusted"));
    assert!(!page.contains("see how a branch is protected"));
    let mut made = vec![];
    for _ in 0..2 {
        let ends = auth::now() + 3600;
        let ask = json!({"project":project,"policy":policy,"expires_at":ends});
        let (status, _, body) = json_as(&f, &tokens, &admin, ask).await;
        assert_eq!(status, 201, "{body}");
        made.push(serde_json::from_str::<Value>(&body).unwrap());
    }
    let id = |n: usize| made[n]["id"].as_str().unwrap();
    let page = get(&f, &admin, &users).await.1;
    assert!(!page.contains(none));
    for token in &made {
        assert!(page.contains(token["id"].as_str().unwrap()));
        assert!(!page.contains(token["token"].as_str().unwrap()));
    }
    let priya = |sheet: String| {
        let line = sheet
            .lines()
            .find(|l| l.contains("priya@example.test\",\"Has"));
        line.unwrap().to_owned()
    };
    assert!(priya(get(&f, &admin, &export).await.1).contains(",\"2\",\"20"));
    // Neither has been used. Once one is, its row says so, and links to what it did.
    let unused = "Never<a";
    assert_eq!(page.matches(unused).count(), 2);
    let bearer = format!("Bearer {}", made[1]["token"].as_str().unwrap());
    for _ in 0..2 {
        let used = Request::builder()
            .uri(format!("/v1/orgs/{org}/projects/{project}"))
            .header("authorization", &bearer)
            .body(Body::empty())
            .unwrap();
        let status = f.router.clone().oneshot(used).await.unwrap().status();
        assert_eq!(status, 200);
    }
    let page = get(&f, &admin, &users).await.1;
    assert_eq!(page.matches(unused).count(), 1);
    // Nobody knows that about one made before Brigalow recorded it.
    let older = "UPDATE brigalow.credentials SET use_recorded=$3 WHERE org_id=$1 AND id=$2";
    for (recorded, said) in [(false, "Not since the last update<a"), (true, unused)] {
        let done = sqlx::query(older)
            .bind(org)
            .bind(id(0).parse::<Uuid>().unwrap())
            .bind(recorded)
            .execute(&f.admin)
            .await;
        assert_eq!(done.unwrap().rows_affected(), 1);
        assert!(get(&f, &admin, &users).await.1.contains(said));
    }
    let working = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .tokens()
        .await
        .unwrap();
    let used = working.iter().find(|t| t.id.to_string() == id(1)).unwrap();
    assert!((used.used.unwrap() - auth::now()).abs() < 120);
    let actor = used.actor.replace(':', "%3A");
    assert!(page.contains(&format!("/audit?q={actor}")), "{actor}");
    // It only works while whoever made it is an administrator, whether a group or somebody here made them one. So it
    // stops when they leave, and it works again if that was a mistake.
    let give = "UPDATE brigalow.credentials SET principal=jsonb_set(principal,'{credential_owner}',to_jsonb(
                    (SELECT actor FROM brigalow.people WHERE org_id=$1 AND login=$3))) WHERE org_id=$1 AND id=$2";
    let hand_to = |login: &'static str| {
        let query = sqlx::query(give).bind(org);
        let query = query.bind(id(0).parse::<Uuid>().unwrap()).bind(login);
        query.execute(&f.admin)
    };
    assert_eq!(
        hand_to("kim@example.test").await.unwrap().rows_affected(),
        1
    );
    let bearer = format!("Bearer {}", made[0]["token"].as_str().unwrap());
    let used = || async {
        let asked = Request::builder()
            .uri(format!("/v1/orgs/{org}/projects/{project}"))
            .header("authorization", &bearer)
            .body(Body::empty())
            .unwrap();
        f.router.clone().oneshot(asked).await.unwrap().status()
    };
    let kims = "SELECT actor FROM brigalow.people WHERE org_id=$1 AND login='kim@example.test'";
    let kims: String = sqlx::query_scalar(kims)
        .bind(org)
        .fetch_one(&f.admin)
        .await
        .unwrap();
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let working = "kim Example made an API token that still works.</strong> If they stop being";
    let administrator = [("do", "save"), ("role", "org_admin")];
    let ordinary = [("do", "save"), ("role", "submitter"), ("type", "psm1")];
    for (roles, works) in [
        (&ordinary[..], false),
        (&administrator[..], true),
        (&ordinary[..], false),
    ] {
        assert_eq!(change(&f, &admin, &kim, roles).await, 303);
        assert_eq!(used().await == 200, works);
        assert_eq!(get(&f, &admin, &kim).await.1.contains(working), works);
        // It's still listed when it doesn't work, so that somebody can turn it off before it comes back.
        let listed = get(&f, &admin, &users).await.1;
        assert!(listed.contains(id(0)));
        assert_eq!(!listed.contains("Doesn\u{2019}t work now"), works);
        let theirs = get(&f, &admin, &kim).await.1;
        assert_eq!(
            !theirs.contains("an API token that doesn\u{2019}t work now"),
            works
        );
    }
    for (roles, works) in [(vec![Role::OrgAdmin], true), (vec![], false)] {
        let login = Some("kim@example.test");
        let seen = tenant.remember_person(&kims, "kim Example", login, &roles);
        seen.await.unwrap();
        assert_eq!(used().await == 200, works, "{roles:?}");
    }
    let why = "SELECT count(*) FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='pipeline.refused'
               AND entry->'details'->>'reason'='owner_not_administrator'";
    let why = sqlx::query_scalar::<_, i64>(why).bind(org);
    assert_eq!(why.fetch_one(&f.admin).await.unwrap(), 1);
    let page = get(&f, &admin, &format!("/orgs/{org}/audit?show=access"))
        .await
        .1;
    assert!(page.contains("Whoever made its API token is no longer an administrator"));
    assert_eq!(
        hand_to("priya@example.test").await.unwrap().rows_affected(),
        1
    );
    assert_eq!(used().await, 200);
    // Each of those changes signed Kim out.
    let (_, kim_session) = sign_in(&f, "kim", &["strangers"]).await;
    let off = format!("{tokens}/{}", id(0));
    let off = request(
        &f,
        "DELETE",
        &off,
        Some(&admin.0),
        None,
        Some(&admin.1),
        Value::Null,
    );
    assert_eq!(off.await.0, 204);
    sqlx::query("UPDATE brigalow.credentials SET expires_at=clock_timestamp()-interval '1 minute' WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(id(1).parse::<Uuid>().unwrap())
        .execute(&f.admin)
        .await
        .unwrap();
    let page = get(&f, &admin, &users).await.1;
    assert!(!page.contains(id(0)) && !page.contains(id(1)));
    assert!(priya(get(&f, &admin, &export).await.1).contains(",\"0\",\"20"));

    // Everyone who's let in can read the guides, and theirs come first.
    let help = get(&f, &kim_session, &format!("/orgs/{org}/help")).await;
    let (yours, others) = help.1.split_once("Guides for other roles").unwrap();
    assert!(yours.contains("Get a script signed") && others.contains("access"));
    let guide = get(&f, &kim_session, &format!("/orgs/{org}/help/people")).await;
    assert!(guide.0 == 200 && guide.1.contains("managed in your sign-in service"));
    assert_eq!(
        get(&f, &kim_session, &format!("/orgs/{org}/help/nope"))
            .await
            .0,
        404
    );
    let nobody = (String::new(), String::new());
    for path in ["about", "about/notices"] {
        let path = format!("/orgs/{org}/{path}");
        let (status, page) = get(&f, &kim_session, &path).await;
        assert!(status == 200 && page.contains("Apache License"), "{path}");
        assert_eq!(get(&f, &nobody, &path).await.0, 401, "{path}");
    }
    assert_eq!(get(&f, &nobody, &format!("/orgs/{org}/help")).await.0, 401);

    // Keys can't be reached this way, and nobody can change their own access.
    let keys = [("do", "save"), ("role", "key_custodian")];
    assert_eq!(change(&f, &admin, &kim, &keys).await, 422);
    let (_, own) = list.split_once("people-heading").unwrap();
    let own = own
        .split_once("/users/")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let own = format!("{users}/{own}");
    assert!(get(&f, &admin, &own)
        .await
        .1
        .contains("change your own access"));
    assert_eq!(
        change(&f, &admin, &own, &[("do", "save"), ("role", "approver")]).await,
        403
    );
    assert_eq!(change(&f, &admin, &own, &[("do", "block")]).await, 403);

    // A submitter who can upload nothing is a mistake, so it's refused with a reason.
    let nothing = [("do", "save"), ("role", "submitter")];
    assert_eq!(change(&f, &admin, &kim, &nothing).await, 422);

    // Changes and blocks apply at once, to sessions that are already open.
    assert_eq!(
        change(&f, &admin, &kim, &[("do", "save"), ("role", "auditor")]).await,
        303
    );
    assert_eq!(get(&f, &kim_session, &format!("/orgs/{org}")).await.0, 401);
    let (_, auditor) = sign_in(&f, "kim", &[]).await;
    assert_eq!(
        get(&f, &auditor, &format!("/orgs/{org}/audit")).await.0,
        200
    );
    assert_eq!(get(&f, &auditor, &users).await.0, 403);
    assert_eq!(change(&f, &admin, &kim, &[("do", "block")]).await, 303);
    assert_eq!(get(&f, &auditor, &format!("/orgs/{org}")).await.0, 401);
    // Blocking wins over a role from a sign-in group.
    assert_eq!(sign_in(&f, "kim", &["admins"]).await.0, 403);
    assert_eq!(change(&f, &admin, &kim, &[("do", "unblock")]).await, 303);
    let (status, kim_session) = sign_in(&f, "kim", &[]).await;
    assert_eq!(status, 200);
    assert_eq!(change(&f, &admin, &kim, &[("do", "sign_out")]).await, 303);
    assert_eq!(get(&f, &kim_session, &format!("/orgs/{org}")).await.0, 401);

    // After an upgrade, people keep the roles their last session had instead of looking locked out.
    let mut tx = f.admin.begin().await.unwrap();
    let forget = "UPDATE brigalow.people SET group_roles='{}' WHERE org_id=$1";
    sqlx::query(forget)
        .bind(org)
        .execute(&mut *tx)
        .await
        .unwrap();
    let upgrade = include_str!("../../../brigalow-store/migrations/0015_known_roles.sql");
    sqlx::query(upgrade).execute(&mut *tx).await.unwrap();
    let known: Vec<(String, Vec<String>)> = sqlx::query_as(
        "SELECT name, group_roles FROM brigalow.people WHERE org_id=$1 ORDER BY name",
    )
    .bind(org)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    // Kim's roles were given here, not by a group, so they aren't mistaken for one.
    assert_eq!(known[0], ("kim Example".into(), vec![]));
    assert_eq!(known[1], ("priya Example".into(), vec!["org_admin".into()]));
    tx.rollback().await.unwrap();

    // AT-LOG-01: all of that is in the audit log, in words, and can be searched and downloaded.
    let audit = format!("/orgs/{org}/audit");
    let page = get(&f, &admin, &audit).await.1;
    for text in [
        "Blocked kim Example",
        "Downloaded the list of users",
        "Changed access for kim Example",
        "Added Submitter. Can upload only Modules (.psm1).",
        "Added Auditor. Removed Submitter.",
        "Unblocked kim Example",
        "Signed in but has no access yet",
        "Tried to sign in, but is blocked",
    ] {
        assert!(page.contains(text), "{text}");
    }
    // The SIEM page is for the same people. Only administrators can send a test entry.
    let siem = format!("/orgs/{org}/siem");
    let page = get(&f, &admin, &siem).await;
    assert!(page.0 == 200 && page.1.contains("Not connected yet"));
    let test = format!("{siem}/test");
    let forged = (admin.0.clone(), "wrong".to_owned());
    assert_eq!(change(&f, &forged, &test, &[]).await, 403);
    assert_eq!(change(&f, &admin, &test, &[]).await, 303);
    let (_, reader) = sign_in(&f, "kim", &[]).await;
    assert_eq!(get(&f, &reader, &siem).await.0, 200);
    assert_eq!(change(&f, &reader, &test, &[]).await, 403);
    let page = get(&f, &admin, &audit).await.1;
    assert!(page.contains("Sent a test entry to your SIEM"));
    let found = get(&f, &admin, &format!("{audit}?q=KIM&show=access"))
        .await
        .1;
    assert!(found.contains("Blocked kim Example") && !found.contains("Created a project"));
    let none = get(&f, &admin, &format!("{audit}?q=no-such-thing")).await.1;
    assert!(none.contains("Nothing matches."));
    // Dates narrow the page and the spreadsheet. The evidence always has everything.
    for (dates, any) in [("from=2020-01-01", true), ("to=2020-01-01", false)] {
        let page = get(&f, &admin, &format!("{audit}?q=&{dates}")).await.1;
        assert_eq!(!page.contains("Nothing matches."), any, "{dates}");
        let (_, sheet) = get(&f, &admin, &format!("{audit}/export?format=csv&{dates}")).await;
        assert_eq!(sheet.lines().count() > 1, any, "{dates}");
    }
    let (_, evidence) = get(&f, &admin, &format!("{audit}/export?format=jsonl")).await;
    let mut verifier = brigalow_core::audit::Verifier::default();
    for line in evidence.lines() {
        verifier.push(&serde_json::from_str(line).unwrap()).unwrap();
    }
    assert!(verifier.finish().unwrap() > 10);
    assert!(evidence
        .trim_end()
        .lines()
        .last()
        .unwrap()
        .contains("audit.exported"));
    let (_, sheet) = get(&f, &admin, &format!("{audit}/export?format=csv")).await;
    assert!(sheet.starts_with("Entry,Time (UTC),Who,") && sheet.contains("kim@example.test"));
    // A token from before they left the group can't bring their role back, or count as having been confirmed again.
    assert_eq!(sign_in(&f, "zoe", &["admins"]).await.0, 200);
    assert_eq!(sign_in(&f, "zoe", &["strangers"]).await.0, 403);
    let earlier = auth::now() - 200;
    assert_eq!(sign_in_with(&f, "zoe", &["admins"], earlier).await.0, 403);
    // For someone Brigalow hasn't heard from since, an old token is an answer from when it was made.
    assert_eq!(sign_in_with(&f, "yan", &["admins"], earlier).await.0, 200);
    let seen: i64 = sqlx::query_scalar("SELECT extract(epoch FROM seen_at)::bigint FROM brigalow.people WHERE org_id=$1 AND login='yan@example.test'")
        .bind(org).fetch_one(&f.admin).await.unwrap();
    assert_eq!(seen, earlier);
    f.store.close().await;
    f.admin.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_siem_01_every_entry_arrives_even_after_an_outage() {
    let f = fixture().await;
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let dir = tempfile::tempdir().unwrap();
    let file = |name: &str, content: &str| {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    let (token, wrong) = (file("token", "siem-token"), file("wrong", "other-token"));
    let status = file("status", "503");
    let mut siem = ChildGuard(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deploy/dev/test_siem.py"
            ))
            .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
            .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
            .arg(dir.path())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut ports = String::new();
    std::io::BufReader::new(siem.0.stdout.take().unwrap())
        .read_line(&mut ports)
        .unwrap();
    let (https, syslog) = ports.trim().split_once(' ').unwrap();
    let ca = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap());
    let config = |name: &str, to| feeds::Config {
        org,
        name: name.into(),
        to,
    };
    let url = |path: &str| format!("https://127.0.0.1:{https}/{path}");
    let built = feeds::build(&[
        config(
            "splunk",
            feeds::To::Splunk {
                url: url("splunk"),
                token_file: token.clone(),
                tls_ca_file: Some(ca.clone()),
            },
        ),
        config(
            "https",
            feeds::To::Https {
                url: url("https"),
                token_file: token.clone(),
                tls_ca_file: Some(ca.clone()),
            },
        ),
        config(
            "syslog",
            feeds::To::Syslog {
                host: "127.0.0.1".into(),
                port: syslog.parse().unwrap(),
                tls_ca_file: ca.clone(),
            },
        ),
        config(
            "wrong",
            feeds::To::Https {
                url: url("wrong"),
                token_file: wrong,
                tls_ca_file: Some(ca),
            },
        ),
        config(
            "untrusted",
            feeds::To::Https {
                url: url("untrusted"),
                token_file: token,
                tls_ca_file: None,
            },
        ),
    ])
    .unwrap();
    let [splunk, plain, syslog, wrong, untrusted] = &built[..] else {
        panic!("five feeds");
    };
    for i in 0..620 {
        tenant
            .record(
                "sam",
                "test.recorded",
                &i.to_string(),
                json!({"note":"line\none"}),
            )
            .await
            .unwrap();
    }
    let last = tenant.last_entry().await.unwrap();

    // While the SIEM is down nothing is marked as sent, and the page can say why.
    for feed in [splunk, plain] {
        assert!(!feed.deliver(&tenant).await.unwrap());
        let state = tenant.feed(&feed.name).await.unwrap();
        assert_eq!(state.seq, 0);
        assert!(state.failing_since.is_some() && state.problem.unwrap().contains("too busy"));
    }
    std::fs::write(&status, "200").unwrap();
    for (feed, problem) in [(wrong, "credentials"), (untrusted, "certificate")] {
        assert!(!feed.deliver(&tenant).await.unwrap());
        let state = tenant.feed(&feed.name).await.unwrap();
        assert!(state.seq == 0 && state.problem.unwrap().contains(problem));
    }
    // Then everything arrives, once and in order, and later entries follow on.
    let seqs = |name: &str| -> Vec<i64> {
        let text =
            std::fs::read_to_string(dir.path().join(format!("{name}.jsonl"))).unwrap_or_default();
        text.lines()
            .map(|line| {
                let value: Value = serde_json::from_str(line).unwrap();
                let event = match &value {
                    Value::String(message) => serde_json::from_str(
                        message
                            .split_once(" - {")
                            .map(|(_, e)| format!("{{{e}"))
                            .unwrap()
                            .as_str(),
                    )
                    .unwrap(),
                    value => value.get("event").unwrap_or(value).clone(),
                };
                event["Seq"].as_i64().unwrap()
            })
            .collect()
    };
    for feed in [splunk, plain, syslog] {
        while feed.deliver(&tenant).await.unwrap() {}
        let state = tenant.feed(&feed.name).await.unwrap();
        assert_eq!(
            (state.seq, state.failing_since),
            (last, None),
            "{}",
            feed.name
        );
    }
    tenant
        .record("sam", "test.recorded", "later", Value::Null)
        .await
        .unwrap();
    for feed in [splunk, plain, syslog] {
        feed.deliver(&tenant).await.unwrap();
    }
    let expected: Vec<i64> = (1..=last + 1).collect();
    for name in ["splunk", "https", "syslog"] {
        for _ in 0..100 {
            if seqs(name).len() == expected.len() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(seqs(name), expected, "{name}");
    }
    f.store.close().await;
    f.admin.close().await;
}
/// AT-ID-10: a session that nobody uses locks, signing out also signs out of the identity provider, and the audit log has
/// the network address and what was refused.
#[tokio::test]
async fn at_id_10_an_unused_session_locks_and_refusals_are_written_down() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let mut state = people_state(&f, org);
    state.portal.lock = Some(900);
    state.portal.address = Some(brigalow_server::sessions::ClientAddress {
        header: "x-forwarded-for".into(),
        proxies: 1,
    });
    f.router = application(state);
    let (_, admin) = sign_in(&f, "priya", &["admins"]).await;
    let (_, _) = sign_in(&f, "kim", &["strangers"]).await;
    let ask = |who: (String, String), method: &'static str, path: String, refreshing: bool| {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("cookie", who.0)
            .header("accept", "text/html")
            .header("x-forwarded-for", "10.9.8.7, 203.0.113.7")
            .header("origin", "https://brigalow.test")
            .header("content-type", "application/x-www-form-urlencoded");
        if refreshing {
            request = request.header("hx-request", "true");
        }
        let body = Body::from(format!("csrf={}", who.1));
        let answer = f.router.clone().oneshot(request.body(body).unwrap());
        async move {
            let answer = answer.await.unwrap();
            let status = answer.status().as_u16();
            let bytes = answer.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&bytes).into_owned())
        }
    };
    let unused_for = |minutes: i32| {
        let sql = "UPDATE brigalow.credentials SET active_at=clock_timestamp()-make_interval(mins => $2) WHERE org_id=$1 AND kind='session'";
        let done = sqlx::query(sql).bind(org).bind(minutes).execute(&f.admin);
        async move { assert!(done.await.unwrap().rows_affected() > 0) }
    };
    let home = format!("/orgs/{org}");
    let active = format!("{home}/active");
    let page = ask(admin.clone(), "GET", home.clone(), false).await.1;
    assert!(page.contains("data-lock=\"900\"") && page.contains(&active));
    // Somebody using it keeps it open. A page that refreshes itself doesn't.
    unused_for(14).await;
    assert_eq!(ask(admin.clone(), "GET", active.clone(), true).await.0, 204);
    unused_for(14).await;
    assert_eq!(
        ask(admin.clone(), "GET", active.clone(), false).await.0,
        204
    );
    let fresh: bool = sqlx::query_scalar("SELECT bool_or(active_at>clock_timestamp()-interval '1 minute') FROM brigalow.credentials WHERE org_id=$1 AND kind='session'")
        .bind(org)
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert!(fresh);
    unused_for(14).await;
    assert_eq!(ask(admin.clone(), "GET", active.clone(), true).await.0, 204);
    let still: bool = sqlx::query_scalar("SELECT bool_and(active_at<clock_timestamp()-interval '13 minutes') FROM brigalow.credentials WHERE org_id=$1 AND kind='session'")
        .bind(org)
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert!(
        still,
        "a page that refreshes itself isn't somebody using it"
    );
    unused_for(16).await;
    for path in [&home, &active, &format!("{home}/users")] {
        let (status, page) = ask(admin.clone(), "GET", path.clone(), false).await;
        assert_eq!(status, 401, "{path}");
        assert!(!page.contains("priya"), "{path}");
    }
    // Signing in after somebody left asks for everything, whatever the identity provider remembers about this browser. It
    // goes by a cookie that outlives the session, so it's the same once the hour is over, or when an email's link opens it.
    let login = format!("/auth/{org}/entra/login");
    let to = |cookie: String| {
        let request = Request::builder().uri(&login).header("cookie", cookie);
        let answer = f
            .router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap());
        async move {
            let answer = answer.await.unwrap();
            answer.headers()["location"].to_str().unwrap().to_string()
        }
    };
    let secret = admin.0.split_once('.').unwrap().1;
    let was = format!("__Host-brigalow-was={org}.{}", auth::hash(secret));
    assert!(to(was.clone()).await.contains("prompt=login"));
    let end = "UPDATE brigalow.credentials SET expires_at=clock_timestamp()-interval '5 minutes' WHERE org_id=$1 AND kind='session'";
    sqlx::query(end).bind(org).execute(&f.admin).await.unwrap();
    assert!(to(was.clone()).await.contains("prompt=login"));
    // Somebody who was working when the hour ended isn't asked for more than before.
    unused_for(2).await;
    assert!(!to(was).await.contains("prompt="));
    for other in [
        "x=y".to_string(),
        format!("__Host-brigalow-was={org}.made-up"),
    ] {
        assert!(!to(other).await.contains("prompt="));
    }

    let (_, admin) = sign_in(&f, "priya", &["admins"]).await;
    let kim = role_session(&f, "kim-two", vec![Role::Submitter]).await;
    for page in ["users", "audit", "users/a", "users/b", "users", "audit"] {
        let refused = ask(kim.clone(), "GET", format!("{home}/{page}"), false).await;
        assert_eq!(refused.0, 403, "{page}");
    }
    // Once an hour for each kind of page, with the address our own front door wrote and not the one the browser sent.
    let logged: Vec<(String, Value)> = sqlx::query_as("SELECT entry->>'subject', entry->'details' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='access.denied' AND entry->>'actor'='kim-two' ORDER BY seq")
        .bind(org)
        .fetch_all(&f.admin)
        .await
        .unwrap();
    let details = json!({"method":"GET","network_address":"203.0.113.7"});
    let expected = ["users", "audit", "users/{key}"].map(|p| (p.to_string(), details.clone()));
    assert_eq!(logged, expected);
    let page = ask(
        admin.clone(),
        "GET",
        format!("{home}/audit?show=access"),
        false,
    )
    .await
    .1;
    assert!(page.contains("Tried something and was refused"));

    // A sign-in that nobody here started. An address that doesn't exist leaves nothing, whatever it says.
    for (provider, status) in [("entra", 401), ("Call+this+number", 401)] {
        let finish = Request::builder()
            .method("POST")
            .uri(format!("/auth/{org}/{provider}/complete"))
            .header("origin", "https://brigalow.test")
            .header("x-forwarded-for", "198.51.100.4")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from("state=made-up&code=made-up"))
            .unwrap();
        let answer = f.router.clone().oneshot(finish).await.unwrap().status();
        assert_eq!(answer, status, "{provider}");
    }
    let failed: Vec<Value> = sqlx::query_scalar("SELECT entry->'details' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='access.sign_in_failed'")
        .bind(org)
        .fetch_all(&f.admin)
        .await
        .unwrap();
    assert_eq!(failed, [json!({"network_address":"198.51.100.4"})]);

    // The browser goes on to the identity provider, which is told where to send people afterwards.
    let (status, page) = ask(admin.clone(), "POST", format!("{home}/logout"), false).await;
    assert_eq!(status, 200);
    assert!(
        page.contains("/logout?client_id=cli-app") && page.contains("signed-out"),
        "{page}"
    );
    assert_eq!(ask(admin.clone(), "GET", home.clone(), false).await.0, 401);
    // An entry without details says where it came from too.
    let from: Option<String> = sqlx::query_scalar("SELECT entry->'details'->>'network_address' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='credential.revoked' ORDER BY seq DESC LIMIT 1")
        .bind(org)
        .fetch_one(&f.admin)
        .await
        .unwrap();
    assert_eq!(from.as_deref(), Some("203.0.113.7"));
    // Once the session is over, signing out still reaches the identity provider.
    let (status, page) = ask(admin, "POST", format!("{home}/logout"), false).await;
    assert!(status == 200 && page.contains("/logout?client_id=cli-app"));
    f.store.close().await;
    f.admin.close().await;
}
