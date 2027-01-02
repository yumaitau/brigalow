#![cfg(feature = "integration")]
use brigalow_core::audit::Verifier;
use brigalow_store::{within, Error, Limits, ObjectKind, Store, MIGRATOR};
use sqlx::{
    postgres::{PgConnectOptions, PgSslMode},
    ConnectOptions, PgPool,
};
use std::{
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::{
        atomic::{AtomicBool, Ordering::SeqCst},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
use uuid::Uuid;

fn options(user: &str, variable: &str) -> PgConnectOptions {
    let secret =
        std::fs::read_to_string(std::env::var(variable).expect("run scripts/e2e.sh")).unwrap();
    PgConnectOptions::new()
        .host("127.0.0.1")
        .port(
            std::env::var("BRIGALOW_TEST_DB_PORT")
                .unwrap()
                .parse()
                .unwrap(),
        )
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap())
        .database("brigalow")
        .username(user)
        .password(&secret)
        .disable_statement_logging()
}

static DB_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The website's own login. Tests run in any order, so whichever comes first makes it.
async fn website_login(admin: &PgPool) {
    let password =
        std::fs::read_to_string(std::env::var("BRIGALOW_TEST_APP_PASSWORD_FILE").unwrap()).unwrap();
    let sql: String = sqlx::query_scalar("SELECT format('CREATE ROLE brigalow_runtime LOGIN IN ROLE brigalow_app PASSWORD %L', $1::text)")
        .bind(&password).fetch_one(admin).await.unwrap();
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='brigalow_runtime')",
    )
    .fetch_one(admin)
    .await
    .unwrap();
    if !exists {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(admin)
            .await
            .map_err(|_| "cannot provision test login")
            .unwrap();
    }
}

#[tokio::test]
async fn at_ten_01_store_isolation_and_atomic_audit() {
    let _guard = DB_SERIAL.lock().await;
    let admin_options = options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
    let admin = PgPool::connect_with(admin_options.clone()).await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    website_login(&admin).await;
    let app_options = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
    let store = Store::connect(app_options.clone()).await.unwrap();
    assert!(matches!(
        Store::connect(admin_options).await,
        Err(brigalow_store::Error::UnsafeRole)
    ));
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let mut fixture = Vec::new();
    for org in [a, b] {
        sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'test')")
            .bind(org)
            .execute(&admin)
            .await
            .unwrap();
        let tenant = store.whole(org, brigalow_store::Why::Tests);
        let project = tenant.create_project("test", "project").await.unwrap();
        let key = Uuid::new_v4();
        let policy = Uuid::new_v4();
        let request = Uuid::new_v4();
        sqlx::query("INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$2,$3)")
            .bind(org)
            .bind(key)
            .bind(project)
            .execute(&admin)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ($1,$2,$3,$4)",
        )
        .bind(org)
        .bind(policy)
        .bind(project)
        .bind(key)
        .execute(&admin)
        .await
        .unwrap();
        sqlx::query("INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id) VALUES ($1,$2,$3,$4)")
            .bind(org)
            .bind(request)
            .bind(project)
            .bind(policy)
            .execute(&admin)
            .await
            .unwrap();
        fixture.push([project, key, policy, request]);
    }
    // All object lookup kinds, both directions; repeat across pool reuse.
    for _ in 0..12 {
        for (index, org) in [a, b].into_iter().enumerate() {
            for (kind, id) in ObjectKind::ALL.into_iter().zip(fixture[index]) {
                assert_eq!(
                    store
                        .whole(org, brigalow_store::Why::Tests)
                        .find(kind, id)
                        .await
                        .unwrap(),
                    Some(id)
                );
                assert_eq!(
                    store
                        .whole(if org == a { b } else { a }, brigalow_store::Why::Tests)
                        .find(kind, id)
                        .await
                        .unwrap(),
                    None
                );
            }
        }
    }
    let app = PgPool::connect_with(app_options).await.unwrap();
    // RLS denies access without context, including when a query omits org_id.
    for table in [
        "organisations",
        "projects",
        "signing_keys",
        "policies",
        "sign_requests",
        "approval_decisions",
        "changed_minds",
        "audit_entries",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM brigalow.{table}"
        )))
        .fetch_one(&app)
        .await
        .unwrap();
        assert_eq!(count, 0);
    }
    let mut tx = app.begin().await.unwrap();
    sqlx::query("SELECT set_config('brigalow.org_id',$1,true)")
        .bind(a.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM brigalow.projects")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_eq!(count, 1);
    assert!(
        sqlx::query("INSERT INTO brigalow.projects VALUES ($1,$2,'foreign')")
            .bind(b)
            .bind(Uuid::new_v4())
            .execute(&mut *tx)
            .await
            .is_err()
    );
    tx.rollback().await.unwrap();
    // Composite foreign keys prevent cross-tenant references, even for owner writes.
    assert!(sqlx::query(
        "INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$2,$3)"
    )
    .bind(a)
    .bind(Uuid::new_v4())
    .bind(fixture[1][0])
    .execute(&admin)
    .await
    .is_err());
    let grants: Vec<String> = sqlx::query_scalar("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee='brigalow_app' AND table_schema='brigalow' AND table_name='audit_entries' ORDER BY privilege_type").fetch_all(&admin).await.unwrap();
    assert_eq!(grants, vec!["INSERT", "SELECT"]);
    for sql in [
        "UPDATE brigalow.audit_entries SET seq=seq",
        "DELETE FROM brigalow.audit_entries",
        "TRUNCATE brigalow.audit_entries",
    ] {
        assert!(sqlx::query(sql).execute(&app).await.is_err());
    }
    let tenant = store.whole(a, brigalow_store::Why::Tests);
    let before = tenant.audit_page(0, 1000).await.unwrap().len();
    assert!(tenant.create_project("test", "").await.is_err());
    assert_eq!(tenant.audit_page(0, 1000).await.unwrap().len(), before);
    assert!(tenant
        .record("test", "invalid", "test", serde_json::json!({"float":1.5}))
        .await
        .is_err());
    assert_eq!(tenant.audit_page(0, 1000).await.unwrap().len(), before);
    // Force audit insertion failure after the project INSERT: both must roll back.
    sqlx::query("REVOKE INSERT ON brigalow.audit_entries FROM brigalow_app")
        .execute(&admin)
        .await
        .unwrap();
    assert!(tenant
        .create_project("test", "must-rollback")
        .await
        .is_err());
    sqlx::query("GRANT INSERT ON brigalow.audit_entries TO brigalow_app")
        .execute(&admin)
        .await
        .unwrap();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM brigalow.projects WHERE name='must-rollback'")
            .fetch_one(&admin)
            .await
            .unwrap();
    assert_eq!(count, 0);
    // Concurrent first entries and later appends cannot fork either chain.
    let fresh = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'concurrent')")
        .bind(fresh)
        .execute(&admin)
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for i in 0..20 {
        let tenant = store.whole(fresh, brigalow_store::Why::Tests);
        tasks.push(tokio::spawn(async move {
            tenant
                .create_project("test", &format!("project-{i}"))
                .await
                .unwrap()
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    let mut verifier = Verifier::default();
    for entry in store
        .whole(fresh, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap()
    {
        verifier.push(&entry).unwrap();
    }
    assert_eq!(verifier.finish().unwrap(), 20);
    assert_eq!(
        store
            .whole(b, brigalow_store::Why::Tests)
            .audit_page(0, 1000)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(store
        .whole(Uuid::new_v4(), brigalow_store::Why::Tests)
        .create_project("test", "missing")
        .await
        .is_err());
    // AT-AUD-01: persist and export a full chain through the real tenant store.
    // Decisions can be added but never rewritten or removed, and a new denial needs a reason.
    let decide = "INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision,reason) VALUES ($1,$2,$3,'deny',$4)";
    let request = fixture[0][3];
    for (actor, reason, allowed) in [("sam", Some("Wrong build"), true), ("alex", None, false)] {
        let mut tx = app.begin().await.unwrap();
        sqlx::query("SELECT set_config('brigalow.org_id',$1,true)")
            .bind(a.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        let added = sqlx::query(decide)
            .bind(a)
            .bind(request)
            .bind(actor)
            .bind(reason)
            .execute(&mut *tx)
            .await;
        assert_eq!(added.is_ok(), allowed, "{actor}");
        if allowed {
            tx.commit().await.unwrap();
        }
    }
    for change in [
        "UPDATE brigalow.approval_decisions SET reason='Fine'",
        "DELETE FROM brigalow.approval_decisions",
    ] {
        assert!(sqlx::query(change).execute(&app).await.is_err(), "{change}");
    }
    // Sign-in sessions go 30 days after they end. Newer ones and API tokens stay, even if the website asks for more.
    let kept: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
    for (id, org, kind, hours) in [
        (kept[0], a, "session", -31 * 24),
        (kept[1], a, "session", -29 * 24),
        (kept[2], a, "session", 1),
        (kept[3], a, "api", -31 * 24),
        (kept[4], b, "session", -31 * 24),
    ] {
        sqlx::query("INSERT INTO brigalow.credentials (org_id,id,secret_hash,kind,principal,csrf,project_id,policy_id,expires_at)
                     SELECT $1,$2,encode(sha256($2::text::bytea),'hex'),$3,jsonb_build_object('org_id',$1,'actor','alice'),
                            CASE WHEN $3='session' THEN 'x' END, CASE WHEN $3='api' THEN $4::uuid END,
                            CASE WHEN $3='api' THEN $5::uuid END, clock_timestamp()+make_interval(hours=>$6)")
            .bind(org)
            .bind(id)
            .bind(kind)
            .bind(fixture[0][0])
            .bind(fixture[0][2])
            .bind(hours)
            .execute(&admin)
            .await
            .unwrap();
    }
    let left = || async {
        let left: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM brigalow.credentials WHERE id=ANY($1)")
                .bind(&kept)
                .fetch_all(&admin)
                .await
                .unwrap();
        kept.iter().map(|id| left.contains(id)).collect::<Vec<_>>()
    };
    assert_eq!(left().await, [true; 5]);
    let mut tx = app.begin().await.unwrap();
    sqlx::query("SELECT set_config('brigalow.org_id',$1,true)")
        .bind(a.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
    let all = "DELETE FROM brigalow.credentials";
    let all = sqlx::query(all).execute(&mut *tx).await.unwrap();
    assert_eq!(
        all.rows_affected(),
        1,
        "the database lets only the old one go"
    );
    tx.rollback().await.unwrap();
    assert_eq!(left().await, [true; 5]);
    assert_eq!(
        store
            .whole(a, brigalow_store::Why::Tests)
            .forget_old_sessions()
            .await
            .unwrap(),
        1
    );
    assert_eq!(left().await, [false, true, true, true, true]);
    assert_eq!(
        store
            .whole(a, brigalow_store::Why::Tests)
            .forget_old_sessions()
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .whole(b, brigalow_store::Why::Tests)
            .forget_old_sessions()
            .await
            .unwrap(),
        1
    );
    assert_eq!(left().await, [false, true, true, true, false]);
    // Upgrading fills in who decided earlier requests, and when, from the audit log.
    let mut tx = admin.begin().await.unwrap();
    for (seq, at, action, details) in [
        (
            9001_i64,
            1_798_000_500_000_i64,
            "approval.decided",
            serde_json::json!({"decision":"deny"}),
        ),
        (
            9002,
            1_798_000_501_000,
            "request.rejected",
            serde_json::json!({}),
        ),
    ] {
        sqlx::query("INSERT INTO brigalow.audit_entries (org_id,seq,entry) VALUES ($1,$2,$3)")
            .bind(a)
            .bind(seq)
            .bind(serde_json::json!({"org_id":a,"seq":seq,"at":at,"actor":"jo","action":action,"subject":request.to_string(),"details":details}))
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let migration = include_str!("../migrations/0013_decisions.sql");
    let fill = migration
        .split_once("-- The audit log already knows")
        .and_then(|(_, rest)| rest.split_once("\n"))
        .and_then(|(_, rest)| rest.split_once("-- From now on"))
        .unwrap()
        .0;
    let before = "ALTER TABLE brigalow.approval_decisions DROP CONSTRAINT denial_has_reason;
         UPDATE brigalow.sign_requests SET state='rejected' WHERE state='placeholder'";
    for statement in before.split(';').chain(fill.split(';')) {
        if !statement.trim().is_empty() {
            sqlx::query(sqlx::AssertSqlSafe(statement.to_string()))
                .execute(&mut *tx)
                .await
                .unwrap();
        }
    }
    let filled: (String, Option<String>, i64, i64) = sqlx::query_as(
        "SELECT d.decision, d.reason, extract(epoch FROM d.decided_at)::bigint, extract(epoch FROM r.closed_at)::bigint
         FROM brigalow.approval_decisions d JOIN brigalow.sign_requests r ON r.org_id=d.org_id AND r.id=d.request_id
         WHERE d.org_id=$1 AND d.actor='jo'",
    )
    .bind(a)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(filled, ("deny".into(), None, 1_798_000_500, 1_798_000_501));
    tx.rollback().await.unwrap();
    let audit_org = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'audit-export')")
        .bind(audit_org)
        .execute(&admin)
        .await
        .unwrap();
    let audit = store.whole(audit_org, brigalow_store::Why::Tests);
    for i in 0..1000 {
        audit
            .record(
                "test",
                "recorded",
                &i.to_string(),
                serde_json::json!({"name":"original"}),
            )
            .await
            .unwrap();
    }
    let path = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap())
        .join("audit.jsonl");
    let mut export = std::fs::File::create(path).unwrap();
    let mut after = 0;
    let mut verifier = Verifier::default();
    loop {
        let page = audit.audit_page(after, 137).await.unwrap();
        if page.is_empty() {
            break;
        }
        for entry in page {
            use std::io::Write;
            verifier.push(&entry).unwrap();
            after = entry.seq as i64;
            writeln!(export, "{}", serde_json::to_string(&entry).unwrap()).unwrap();
        }
    }
    assert_eq!(verifier.finish().unwrap(), 1000);

    // Activity search treats '_' and '%' literally as prefixes and handles extreme timestamps.
    let search_org = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'search-test')")
        .bind(search_org)
        .execute(&admin)
        .await
        .unwrap();
    let search_tenant = store.whole(search_org, brigalow_store::Why::Tests);
    search_tenant
        .record("alice", "a_b.one", "s1", serde_json::json!({}))
        .await
        .unwrap();
    search_tenant
        .record("alice", "axb.two", "s2", serde_json::json!({}))
        .await
        .unwrap();
    let matched = search_tenant
        .activity(
            &brigalow_store::activity::Search {
                actions: vec!["a_b".into()],
                from: Some(i64::MIN),
                to: Some(i64::MAX),
                ..Default::default()
            },
            10,
        )
        .await
        .unwrap();
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].action, "a_b.one");

    // Someone marries. What they did under the old name is still found by it, and signing in again adds nothing.
    let who = r#"["https://idp.example","0a1b2c3d-4e5f-6789"]"#;
    let (old, new) = (
        ("Ola Oldname", "ola.o@example.test"),
        ("Ola Newname", "ola.n@example.test"),
    );
    for (name, login) in [old, old] {
        search_tenant
            .remember_person(who, name, Some(login), &[])
            .await
            .unwrap();
    }
    search_tenant.refused(who, false).await.unwrap();
    // The last ones are from a provider that sent no name, or nothing at all.
    for (name, login) in [new, new] {
        search_tenant
            .remember_person(who, name, Some(login), &[])
            .await
            .unwrap();
    }
    for (name, login) in [(new.1, Some(new.1)), ("0a1b2c3d-4e5\u{2026}", None)] {
        search_tenant
            .remember_sign_in(
                who,
                name,
                false,
                login,
                (&[], &[]),
                &[],
                false,
                i64::from(i32::MAX),
            )
            .await
            .unwrap();
    }
    let known = search_tenant.people(&[who.to_string()]).await.unwrap();
    assert_eq!(
        (known[who].name.as_str(), known[who].login.as_deref()),
        (new.0, Some(new.1))
    );
    for text in ["oldname", "ola.o@", "newname"] {
        let search = brigalow_store::activity::Search {
            text: Some(text.into()),
            ..Default::default()
        };
        let found = search_tenant.activity(&search, 10).await.unwrap();
        let actions: Vec<_> = found.iter().map(|e| e.action.as_str()).collect();
        assert_eq!(actions, ["person.renamed", "access.refused"], "{text}");
    }

    // set_access rejects unknown file types and deduplicates roles and file types canonically.
    search_tenant
        .remember_person("bob", "Bob", Some("bob@example.test"), &[])
        .await
        .unwrap();
    assert!(matches!(
        search_tenant
            .set_access(
                "alice",
                "bob",
                &brigalow_store::access::Access {
                    roles: vec![brigalow_core::rbac::Role::Submitter],
                    file_types: Some(vec!["not-a-type".into()]),
                    blocked: false,
                },
            )
            .await,
        Err(brigalow_store::Error::Invalid)
    ));
    search_tenant
        .set_access(
            "alice",
            "bob",
            &brigalow_store::access::Access {
                roles: vec![
                    brigalow_core::rbac::Role::Submitter,
                    brigalow_core::rbac::Role::Submitter,
                ],
                file_types: Some(vec!["psm1".into(), "ps1".into(), "psm1".into()]),
                blocked: false,
            },
        )
        .await
        .unwrap();
    let saved_access = search_tenant.access("bob").await.unwrap();
    assert_eq!(
        saved_access.roles,
        vec![brigalow_core::rbac::Role::Submitter]
    );
    assert_eq!(
        saved_access.file_types,
        Some(vec!["ps1".into(), "psm1".into()])
    );

    // Idle expire_requests succeeds without taking unnecessary locks.
    search_tenant.expire_requests().await.unwrap();

    // Late threat-feed matching catches subdomains and ignores filtered matches without masking real ones.
    let proj = search_tenant
        .create_project("alice", "late-match-proj")
        .await
        .unwrap();
    let script_id = Uuid::new_v4();
    let intake = brigalow_core::intake::Intake {
        id: script_id,
        project: proj,
        name: "Check.ps1".into(),
        sha256: "a".repeat(64),
        size: b"Get-Date".len(),
        principal: brigalow_core::rbac::Principal {
            org_id: search_org,
            credential_owner: None,
            actor: "alice".into(),
            roles: vec![brigalow_core::rbac::Role::Submitter],
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: Default::default(),
        },
        state: brigalow_core::intake::State::Scanning,
        report: None,
        verdict: None,
        failure: None,
        reference: None,
        origin: None,
        compared: None,
        checked_by: None,
        starts: None,
    };
    search_tenant
        .create_intake(&intake, b"Get-Date", None, 5)
        .await
        .unwrap();
    sqlx::query("INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$2,$3)")
        .bind(search_org)
        .bind(Uuid::new_v4())
        .bind(proj)
        .execute(&admin)
        .await
        .unwrap();
    let key_id: Uuid =
        sqlx::query_scalar("SELECT id FROM brigalow.signing_keys WHERE org_id=$1 LIMIT 1")
            .bind(search_org)
            .fetch_one(&admin)
            .await
            .unwrap();
    let pol_id = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ($1,$2,$3,$4)")
        .bind(search_org)
        .bind(pol_id)
        .bind(proj)
        .bind(key_id)
        .execute(&admin)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state) VALUES ($1,$2,$3,$4,'signed')",
    )
    .bind(search_org)
    .bind(script_id)
    .bind(proj)
    .bind(pol_id)
    .execute(&admin)
    .await
    .unwrap();
    search_tenant
        .save_observables(
            script_id,
            &[
                brigalow_core::intel::Observable {
                    kind: brigalow_core::intel::Kind::Domain,
                    value: "ignored.example".into(),
                    line: Some(1),
                },
                brigalow_core::intel::Observable {
                    kind: brigalow_core::intel::Kind::Domain,
                    value: "c2.evil-sub.example".into(),
                    line: Some(2),
                },
            ],
        )
        .await
        .unwrap();
    search_tenant
        .save_indicators(
            "Feed",
            &["ind-1".into(), "ind-2".into()],
            &[
                brigalow_store::intel::Indicator {
                    id: "ind-1".into(),
                    kind: brigalow_core::intel::Kind::Domain,
                    value: "ignored.example".into(),
                    name: "Noisy".into(),
                    valid_from: None,
                    valid_until: None,
                },
                brigalow_store::intel::Indicator {
                    id: "ind-2".into(),
                    kind: brigalow_core::intel::Kind::Domain,
                    value: "evil-sub.example".into(),
                    name: "Real".into(),
                    valid_from: None,
                    valid_until: None,
                },
            ],
        )
        .await
        .unwrap();
    let late = search_tenant
        .find_late_matches(&["Feed".into()], |m| {
            m.feed == "Feed" && m.found == "ignored.example"
        })
        .await
        .unwrap();
    assert_eq!(late.len(), 1);
    assert_eq!(late[0].intake, script_id);
    assert_eq!(late[0].found.found, "c2.evil-sub.example");

    // What's recorded can stop counting later. Then whatever else the script matches is recorded too, once.
    let look = |ignored: &'static [&'static str]| {
        let tenant = &search_tenant;
        async move {
            let ignored = |m: &brigalow_core::intel::Match| ignored.contains(&m.found.as_str());
            let feeds = ["Feed".into()];
            tenant.find_late_matches(&feeds, ignored).await.unwrap()
        }
    };
    assert!(look(&[]).await.is_empty(), "one that counts is enough");
    let both = look(&["ignored.example", "c2.evil-sub.example"]).await;
    assert!(both.is_empty(), "there's nothing else to record");
    let next = look(&["c2.evil-sub.example"]).await;
    assert_eq!(next.len(), 1);
    assert!(next[0].found.found == "ignored.example" && next[0].again);
    assert!(
        look(&["c2.evil-sub.example"]).await.is_empty(),
        "recorded once"
    );
    assert!(look(&["ignored.example"]).await.is_empty());
    let all = search_tenant
        .late_matches(Some(&[script_id]), 1)
        .await
        .unwrap();
    let all: Vec<_> = all
        .iter()
        .map(|l| (l.found.found.as_str(), l.again))
        .collect();
    assert_eq!(
        all,
        [("ignored.example", true), ("c2.evil-sub.example", false)]
    );

    // A script can have more ignored names than fit on a page, and still match something real after them. A lot of
    // scripts can also need another look at once.
    let copies: Vec<Uuid> = (0..130).map(|_| Uuid::new_v4()).collect();
    for sql in [
        "INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record)
         SELECT i.org_id,c,i.project_id,i.submitter,i.content,i.state,jsonb_set(i.record,'{id}',to_jsonb(c))
         FROM brigalow.script_intakes i, unnest($2::uuid[]) c WHERE i.id=$1",
        "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state)
         SELECT r.org_id,c,r.project_id,r.policy_id,r.state FROM brigalow.sign_requests r, unnest($2::uuid[]) c WHERE r.id=$1",
        "INSERT INTO brigalow.script_observables (org_id,intake_id,kind,value,line)
         SELECT o.org_id,c,o.kind,o.value,o.line FROM brigalow.script_observables o, unnest($2::uuid[]) c WHERE o.intake_id=$1",
    ] {
        sqlx::query(sql)
            .bind(script_id)
            .bind(&copies)
            .execute(&admin)
            .await
            .unwrap();
    }
    let crowded = copies[0];
    sqlx::query("INSERT INTO brigalow.script_observables (org_id,intake_id,kind,value,line)
                 SELECT $1,$2,'domain','a'||n||'.c2.evil-sub.example',3 FROM generate_series(1,2100) n")
        .bind(search_org)
        .bind(crowded)
        .execute(&admin)
        .await
        .unwrap();
    // They're all recorded under a name that's then ignored, along with everything else in its domain.
    let feeds = ["Feed".to_string()];
    let noisy = |m: &brigalow_core::intel::Match| m.listed == "ignored.example";
    let evil = |m: &brigalow_core::intel::Match| m.listed == "evil-sub.example";
    let all_of = |ignored: fn(&brigalow_core::intel::Match) -> bool| {
        let (tenant, feeds) = (&search_tenant, &feeds);
        async move {
            let (mut found, mut looks) = (vec![], 0);
            loop {
                let some = tenant.find_late_matches(feeds, ignored).await.unwrap();
                if some.is_empty() {
                    return (found, looks);
                }
                looks += 1;
                found.extend(
                    some.into_iter()
                        .map(|l| (l.intake, l.found.listed, l.again)),
                );
            }
        }
    };
    let (first, looks) = all_of(noisy).await;
    assert_eq!((first.len(), looks), (130, 2));
    assert!(first
        .iter()
        .all(|(_, listed, again)| listed == "evil-sub.example" && !again));
    let (second, looks) = all_of(evil).await;
    assert_eq!((second.len(), looks), (130, 2));
    assert!(second
        .iter()
        .all(|(_, listed, again)| listed == "ignored.example" && *again));
    assert!(second.iter().any(|(id, ..)| *id == crowded));

    // A reviewer who approved a script saw some of the entries it matches. Only the others are news, whichever name in
    // the script they were shown for. If there's no record of what they saw, nothing is.
    let approved: Vec<Uuid> = (0..3).map(|_| Uuid::new_v4()).collect();
    let saw = |found: &[&str]| {
        let found: Vec<_> = found
            .iter()
            .map(|l| serde_json::json!({"listed":l,"found":"first.name.shown"}))
            .collect();
        serde_json::json!({"matches":found})
    };
    let compared = [
        saw(&["ignored.example"]),
        saw(&["ignored.example", "evil-sub.example"]),
        serde_json::Value::Null,
    ];
    for sql in [
        "INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record)
         SELECT i.org_id,c.id,i.project_id,i.submitter,i.content,i.state,
                i.record || jsonb_build_object('id',c.id,'compared',c.compared,'verdict',jsonb_build_object('reasons','[{\"rule\":\"threat-list\"}]'::jsonb))
         FROM brigalow.script_intakes i, unnest($2::uuid[],$3::jsonb[]) AS c(id,compared) WHERE i.id=$1",
        "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state)
         SELECT r.org_id,c.id,r.project_id,r.policy_id,r.state FROM brigalow.sign_requests r, unnest($2::uuid[],$3::jsonb[]) AS c(id,compared) WHERE r.id=$1",
        "INSERT INTO brigalow.script_observables (org_id,intake_id,kind,value,line)
         SELECT o.org_id,c.id,o.kind,o.value,o.line FROM brigalow.script_observables o, unnest($2::uuid[],$3::jsonb[]) AS c(id,compared) WHERE o.intake_id=$1",
    ] {
        sqlx::query(sql)
            .bind(script_id)
            .bind(&approved)
            .bind(compared.to_vec())
            .execute(&admin)
            .await
            .unwrap();
    }
    let late = search_tenant
        .find_late_matches(&feeds, |_| false)
        .await
        .unwrap();
    let late: Vec<_> = late
        .iter()
        .map(|l| (l.intake, l.found.found.as_str()))
        .collect();
    assert_eq!(late, [(approved[0], "c2.evil-sub.example")]);

    store.close().await;
    app.close().await;
    admin.close().await;
}

#[tokio::test]
async fn concurrent_signing_windows_approvals_keys_and_rate_limits() {
    let _guard = DB_SERIAL.lock().await;
    use brigalow_core::{
        approvals::{Decision, Rule},
        keys::{Algorithm, DigestAlgorithm, Key, KeyRecord, KeyState},
        policy::{Format, Policy, RequestState, Submission, Timestamp},
        rbac::{Principal, Role},
        windows::ReleaseWindow,
        Purpose, TrustTier,
    };

    let admin_options = options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
    let admin = PgPool::connect_with(admin_options).await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    let password =
        std::fs::read_to_string(std::env::var("BRIGALOW_TEST_APP_PASSWORD_FILE").unwrap()).unwrap();
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='brigalow_runtime')",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    if !exists {
        let sql: String = sqlx::query_scalar("SELECT format('CREATE ROLE brigalow_runtime LOGIN IN ROLE brigalow_app PASSWORD %L', $1::text)")
            .bind(&password)
            .fetch_one(&admin)
            .await
            .unwrap();
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&admin)
            .await
            .unwrap();
    }
    let store = Store::connect(options(
        "brigalow_runtime",
        "BRIGALOW_TEST_APP_PASSWORD_FILE",
    ))
    .await
    .unwrap();

    let org = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'concurrency')")
        .bind(org)
        .execute(&admin)
        .await
        .unwrap();
    let tenant = store.whole(org, brigalow_store::Why::Tests);
    let project = tenant.create_project("admin", "conc-proj").await.unwrap();

    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&admin)
            .await
            .unwrap();

    let make_key = |offline: bool| KeyRecord {
        key: Key {
            id: Uuid::new_v4(),
            algorithm: Algorithm::P256,
            purpose: Purpose::Test,
        },
        project,
        backend: "test-backend".into(),
        state: KeyState::Active,
        offline,
        trust: TrustTier::Lab,
        public_key: vec![0x04; 65],
        anchor: None,
        chain: vec![],
        profile_ekus: vec![],
        revision: 0,
    };

    let online_key = make_key(false);
    let offline_key = make_key(true);
    let rev_key = make_key(false);
    for k in [&online_key, &offline_key, &rev_key] {
        tenant.insert_key("custodian", k, false).await.unwrap();
    }

    let online_policy = Policy {
        id: Uuid::new_v4(),
        name: "online-fast".into(),
        project,
        key: online_key.key.id,
        purpose: Purpose::Test,
        claims: Default::default(),
        algorithms: vec![Algorithm::P256],
        timestamp: Timestamp::Disabled,
        approval: None,
        gates: vec![],
        attestation: false,
        attestation_key: None,
        people_and_tokens: false,
        digest: Default::default(),
    };
    let windowed_policy = Policy {
        id: Uuid::new_v4(),
        name: "offline-windowed".into(),
        key: offline_key.key.id,
        ..online_policy.clone()
    };
    let quorum2_policy = Policy {
        id: Uuid::new_v4(),
        name: "quorum-2".into(),
        approval: Some(Rule {
            approvers: vec!["rev1".into(), "rev2".into()],
            required: 2,
            ttl_seconds: 3600,
        }),
        ..online_policy.clone()
    };
    let quorum1_policy = Policy {
        id: Uuid::new_v4(),
        name: "quorum-1".into(),
        approval: Some(Rule {
            approvers: vec!["rev1".into(), "rev2".into()],
            required: 1,
            ttl_seconds: 3600,
        }),
        ..online_policy.clone()
    };
    for pol in [
        &online_policy,
        &windowed_policy,
        &quorum2_policy,
        &quorum1_policy,
    ] {
        tenant.create_policy("admin", pol, true).await.unwrap();
    }

    let principal = |actor: &str, roles: Vec<Role>| Principal {
        org_id: org,
        actor: actor.into(),
        credential_owner: None,
        roles,
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let submitter = principal("sub", vec![Role::Submitter]);
    let submission = |policy: Uuid, request_id: Uuid| Submission {
        request_id,
        policy,
        digest_alg: DigestAlgorithm::Sha256,
        digest: vec![0xab; 32],
        artifact_name: "app.ps1".into(),
        format: Format::Raw,
        metadata: Default::default(),
    };

    // 1. Concurrent prepare_sign with the SAME request_id: exactly 1 succeeds, 5 get Conflict.
    let dup_id = Uuid::new_v4();
    let mut tasks = Vec::new();
    for _ in 0..6 {
        let t = store.whole(org, brigalow_store::Why::Tests);
        let p = submitter.clone();
        let sub = submission(online_policy.id, dup_id);
        tasks.push(tokio::spawn(async move {
            t.prepare_sign(&p, project, sub, true).await
        }));
    }
    let mut ok = 0;
    let mut conflicts = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(req) => {
                assert_eq!(req.state, RequestState::Signing);
                ok += 1;
            }
            Err(brigalow_store::Error::Conflict) => conflicts += 1,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!((ok, conflicts), (1, 5));

    // 2. Concurrent claim_signing_job on dup_id: exactly 1 worker wins, 5 get None.
    let mut claim_tasks = Vec::new();
    for _ in 0..6 {
        let t = store.whole(org, brigalow_store::Why::Tests);
        claim_tasks.push(tokio::spawn(async move {
            t.claim_signing_job(dup_id, Uuid::new_v4()).await.unwrap()
        }));
    }
    let mut claimed = 0;
    for task in claim_tasks {
        if task.await.unwrap().is_some() {
            claimed += 1;
        }
    }
    assert_eq!(claimed, 1);

    // 3. Concurrent prepare_sign against an offline key with cap=3: exactly 3 reach Signing, 5 rejected.
    let window = ReleaseWindow {
        id: Uuid::new_v4(),
        key: offline_key.key.id,
        project,
        name: "release-cap-3".into(),
        starts_at: now - 60,
        ends_at: now + 3600,
        cap: Some(3),
        used: 0,
        closed: false,
    };
    tenant.create_window("custodian", &window).await.unwrap();
    let mut win_tasks = Vec::new();
    for _ in 0..8 {
        let t = store.whole(org, brigalow_store::Why::Tests);
        let p = submitter.clone();
        let sub = submission(windowed_policy.id, Uuid::new_v4());
        win_tasks.push(tokio::spawn(async move {
            t.prepare_sign(&p, project, sub, true).await.unwrap()
        }));
    }
    let (mut win_signed, mut win_exhausted) = (0, 0);
    for task in win_tasks {
        let req = task.await.unwrap();
        match req.state {
            RequestState::Signing => win_signed += 1,
            RequestState::Rejected => {
                assert_eq!(
                    req.failure.as_deref(),
                    Some("release_window_required_or_exhausted")
                );
                win_exhausted += 1;
            }
            other => panic!("unexpected state: {other:?}"),
        }
    }
    assert_eq!((win_signed, win_exhausted), (3, 5));
    assert_eq!(tenant.window(window.id).await.unwrap().unwrap().used, 3);

    // 4a. Concurrent duplicate decide by same reviewer: 1 Ok, 1 Conflict.
    let req_dup = Uuid::new_v4();
    tenant
        .prepare_sign(
            &submitter,
            project,
            submission(quorum2_policy.id, req_dup),
            true,
        )
        .await
        .unwrap();
    let rev1 = principal("rev1", vec![Role::Approver]);
    let rev2 = principal("rev2", vec![Role::Approver]);
    // AT-AUD-03. The rules set on the server are written down when they change, and only then.
    let loose = serde_json::json!({"uploads":{"p":{"without_review":"reports"}}});
    let tight = serde_json::json!({"uploads":{"p":{"without_review":"nothing"}}});
    let mut noted = vec![];
    for rules in [&tight, &tight, &loose, &tight, &tight] {
        noted.push(tenant.note_rules(rules).await.unwrap());
    }
    // Loosened and put back is two entries, however quickly it happened.
    assert_eq!(noted, [true, false, true, true, false]);
    // Nobody can decide without signing in first, and that's what shows they're still an approver.
    for who in [&rev1, &rev2] {
        tenant
            .remember_person(&who.actor, &who.actor, None, &who.roles)
            .await
            .unwrap();
    }
    let (r1, r2) = tokio::join!(
        tenant.decide(&rev1, req_dup, Decision::Approve, None, true),
        tenant.decide(&rev1, req_dup, Decision::Approve, None, true),
    );
    assert_eq!(
        usize::from(r1.is_ok()) + usize::from(r2.is_ok()),
        1,
        "duplicate concurrent approval must succeed once"
    );
    assert_eq!(
        usize::from(matches!(r1, Err(brigalow_store::Error::Conflict)))
            + usize::from(matches!(r2, Err(brigalow_store::Error::Conflict))),
        1
    );

    // 4b. Concurrent distinct reviewers on 2-of-2 quorum: both succeed, final state Signing.
    let req_q2 = Uuid::new_v4();
    tenant
        .prepare_sign(
            &submitter,
            project,
            submission(quorum2_policy.id, req_q2),
            true,
        )
        .await
        .unwrap();
    let (a1, a2) = tokio::join!(
        tenant.decide(&rev1, req_q2, Decision::Approve, None, true),
        tenant.decide(&rev2, req_q2, Decision::Approve, None, true),
    );
    let states = [a1.unwrap().state, a2.unwrap().state];
    assert!(states.contains(&RequestState::AwaitingApproval));
    assert!(states.contains(&RequestState::Signing));
    assert_eq!(
        tenant.sign_request(req_q2).await.unwrap().unwrap().state,
        RequestState::Signing
    );

    // Somebody who sends a lot can't bury everyone else's. After their first 20, the rest come last.
    let quiet = brigalow_core::rbac::Principal {
        actor: "sends-one".into(),
        ..submitter.clone()
    };
    let mut sent = vec![];
    for n in 0..23 {
        let (who, id) = (if n == 22 { &quiet } else { &submitter }, Uuid::new_v4());
        let asked = submission(quorum1_policy.id, id);
        tenant
            .prepare_sign(who, project, asked, true)
            .await
            .unwrap();
        sent.push(id);
    }
    let list = tenant.pending_requests().await.unwrap();
    let place = |id: &Uuid| {
        let at = list.iter().position(|r| r.submission.request_id == *id);
        at.unwrap()
    };
    let ahead = sent[..22].iter().filter(|id| place(id) < place(&sent[22]));
    // Ones made in the same second come in any order, so which 20 are first doesn't matter.
    assert!(ahead.count() <= 20);

    // 4c. Racing Approve vs Deny on 1-of-2: exactly 1 succeeds, 1 gets Conflict.
    let req_race = Uuid::new_v4();
    tenant
        .prepare_sign(
            &submitter,
            project,
            submission(quorum1_policy.id, req_race),
            true,
        )
        .await
        .unwrap();
    let (ap, dn) = tokio::join!(
        tenant.decide(&rev1, req_race, Decision::Approve, None, true),
        tenant.decide(&rev2, req_race, Decision::Deny, Some("Too risky"), true),
    );
    match (ap, dn) {
        (Ok(approved), Err(brigalow_store::Error::Conflict)) => {
            assert_eq!(approved.state, RequestState::Signing);
        }
        (Err(brigalow_store::Error::Conflict), Ok(denied)) => {
            assert_eq!(denied.state, RequestState::Rejected);
            assert_eq!(denied.failure.as_deref(), Some("approval_denied"));
        }
        other => panic!("unexpected race outcome: {other:?}"),
    }

    // 5. Concurrent optimistic update_key at same revision: 1 succeeds, 3 get Conflict.
    let mut key_tasks = Vec::new();
    for _ in 0..4 {
        let t = store.whole(org, brigalow_store::Why::Tests);
        let mut k = rev_key.clone();
        k.state = KeyState::Disabled;
        key_tasks.push(tokio::spawn(async move {
            t.update_key("custodian", "key.disabled", &k).await
        }));
    }
    let (mut key_ok, mut key_conflict) = (0, 0);
    for task in key_tasks {
        match task.await.unwrap() {
            Ok(()) => key_ok += 1,
            Err(brigalow_store::Error::Conflict) => key_conflict += 1,
            Err(other) => panic!("unexpected key update error: {other:?}"),
        }
    }
    assert_eq!((key_ok, key_conflict), (1, 3));

    // 6. Concurrent take_rate_slot (limit=4, 10 callers): exactly 4 allowed, 6 denied, 1 audit entry.
    let mut rl_tasks = Vec::new();
    for _ in 0..10 {
        let t = store.whole(org, brigalow_store::Why::Tests);
        rl_tasks.push(tokio::spawn(async move {
            t.take_rate_slot("cred-conc", "sub", 4, 60).await.unwrap()
        }));
    }
    let mut allowed = 0;
    for task in rl_tasks {
        if task.await.unwrap() {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 4);

    // 7. Concurrent due_mail claim across 4 replicas: every queued item is claimed exactly once.
    for i in 0..3 {
        assert!(tenant
            .queue_mail(
                &format!("alice-{i}"),
                "alice",
                brigalow_store::mail::Kind::Review,
                &format!("req-a-{i}"),
                &serde_json::json!({}),
            )
            .await
            .unwrap());
    }
    for i in 0..2 {
        assert!(tenant
            .queue_mail(
                &format!("bob-{i}"),
                "bob",
                brigalow_store::mail::Kind::Review,
                &format!("req-b-{i}"),
                &serde_json::json!({}),
            )
            .await
            .unwrap());
    }
    let mut mail_tasks = Vec::new();
    for _ in 0..4 {
        let t = store.whole(org, brigalow_store::Why::Tests);
        mail_tasks.push(tokio::spawn(async move { t.due_mail(0).await.unwrap() }));
    }
    let mut claimed_ids = std::collections::HashSet::new();
    let mut claimed_total = 0usize;
    for task in mail_tasks {
        let batch = task.await.unwrap();
        if let Some(first) = batch.first() {
            assert!(
                batch.iter().all(|m| m.actor == first.actor),
                "each claimed mail batch belongs to one actor"
            );
        }
        for mail in batch {
            assert!(
                claimed_ids.insert(mail.id),
                "outbox item {} claimed more than once across concurrent replicas",
                mail.id
            );
            claimed_total += 1;
        }
    }
    assert_eq!(claimed_total, 5);
    assert!(
        tenant.due_mail(0).await.unwrap().is_empty(),
        "claimed outbox items must remain leased during delivery"
    );

    // 8. Store-layer invariants: checkpoint signature, self sign-out, scoped approval, duplicate intake.
    let head_key = brigalow_core::keys::Key {
        id: Uuid::new_v4(),
        algorithm: Algorithm::P256,
        purpose: Purpose::Test,
    };
    let cp = tenant.checkpoint_head(&head_key).await.unwrap();
    assert!(matches!(
        tenant
            .save_checkpoint(&brigalow_core::audit::SignedCheckpoint {
                checkpoint: cp.clone(),
                signature: vec![],
            })
            .await,
        Err(brigalow_store::Error::Invalid)
    ));
    // Nothing new since the last one is ordinary. A log that disagrees with it isn't, and mustn't look the same.
    let signed =
        |checkpoint: &brigalow_core::audit::Checkpoint| brigalow_core::audit::SignedCheckpoint {
            checkpoint: checkpoint.clone(),
            signature: vec![1],
        };
    let mut rewritten = cp.clone();
    rewritten.entry_hash = "0".repeat(64);
    assert!(matches!(
        tenant.save_checkpoint(&signed(&rewritten)).await,
        Err(brigalow_store::Error::Audit)
    ));
    assert!(tenant.earlier_checkpoints().await.unwrap().is_empty());
    tenant.save_checkpoint(&signed(&cp)).await.unwrap();
    assert_eq!(
        tenant.earlier_checkpoints().await.unwrap(),
        [(cp.seq, Some(cp.entry_hash.clone()))].into()
    );
    assert!(matches!(
        tenant.save_checkpoint(&signed(&cp)).await,
        Err(brigalow_store::Error::Conflict)
    ));
    sqlx::query("UPDATE brigalow.audit_checkpoints SET record=jsonb_set(record, '{checkpoint,entry_hash}', '\"another\"') WHERE org_id=$1")
        .bind(org)
        .execute(&admin)
        .await
        .unwrap();
    assert!(matches!(
        tenant.save_checkpoint(&signed(&cp)).await,
        Err(brigalow_store::Error::Audit)
    ));
    let mut overflow_cp = cp;
    overflow_cp.seq = u64::MAX;
    assert!(matches!(
        tenant
            .save_checkpoint(&brigalow_core::audit::SignedCheckpoint {
                checkpoint: overflow_cp,
                signature: vec![1, 2, 3],
            })
            .await,
        Err(brigalow_store::Error::Invalid)
    ));
    assert!(matches!(
        tenant.sign_out_everywhere("admin", "admin").await,
        Err(brigalow_store::Error::Forbidden)
    ));
    assert!(matches!(
        tenant.sign_out_everywhere("admin", "nobody").await,
        Err(brigalow_store::Error::NotFound)
    ));
    let req_scope = Uuid::new_v4();
    tenant
        .prepare_sign(
            &submitter,
            project,
            submission(quorum1_policy.id, req_scope),
            true,
        )
        .await
        .unwrap();
    let mut wrong_scope_rev = principal("rev1", vec![Role::Approver]);
    wrong_scope_rev.scope = Some(brigalow_core::rbac::Scope {
        project: Uuid::new_v4(),
        policy: quorum1_policy.id,
    });
    assert!(matches!(
        tenant
            .decide(&wrong_scope_rev, req_scope, Decision::Approve, None, true)
            .await,
        Err(brigalow_store::Error::Forbidden)
    ));
    let intake_id = Uuid::new_v4();
    let mut intake = brigalow_core::intake::Intake {
        id: intake_id,
        project,
        name: "check.ps1".into(),
        sha256: "a".repeat(64),
        size: 99,
        principal: submitter.clone(),
        state: brigalow_core::intake::State::Scanning,
        report: None,
        verdict: None,
        failure: None,
        reference: None,
        origin: None,
        compared: None,
        checked_by: None,
        starts: None,
    };
    assert!(matches!(
        tenant.create_intake(&intake, b"hello", None, 5).await,
        Err(brigalow_store::Error::Invalid)
    ));
    intake.size = 5;
    tenant
        .create_intake(&intake, b"hello", None, 5)
        .await
        .unwrap();
    assert!(matches!(
        tenant.create_intake(&intake, b"hello", None, 5).await,
        Err(brigalow_store::Error::Conflict)
    ));

    // 9. Entire org's audit chain remains strictly linear and hash-verified after all races.
    let entries = tenant.audit_page(0, 1000).await.unwrap();
    let mut verifier = Verifier::default();
    for entry in &entries {
        verifier.push(entry).unwrap();
    }
    assert_eq!(verifier.finish().unwrap(), entries.len() as u64);
    let rate_limit_audits = entries
        .iter()
        .filter(|e| e.action == "credential.rate_limited")
        .count();
    assert_eq!(rate_limit_audits, 1);

    // 10. Audit checkpoint_head refuses any signing key registered in signing_keys,
    // and accepts a separate dedicated audit key.
    let registered_key = tenant.keys().await.unwrap().into_iter().next().unwrap();
    assert!(matches!(
        tenant.checkpoint_head(&registered_key.key).await,
        Err(brigalow_store::Error::Forbidden)
    ));
    let dedicated_audit_key = brigalow_core::keys::Key {
        id: Uuid::new_v4(),
        algorithm: Algorithm::P256,
        purpose: Purpose::Release,
    };
    let head = tenant.checkpoint_head(&dedicated_audit_key).await.unwrap();
    assert_eq!(head.seq, entries.len() as u64);
    assert_eq!(head.key_id, dedicated_audit_key.id);

    // A server that never heard whether it got a request puts it back, and another can sign it. It can only put back its
    // own, and only while it still has it.
    let lost = Uuid::new_v4();
    let sub = submission(online_policy.id, lost);
    tenant
        .prepare_sign(&submitter, project, sub, true)
        .await
        .unwrap();
    let (mine, theirs) = (Uuid::new_v4(), Uuid::new_v4());
    assert!(
        !tenant.hand_back(lost, mine).await.unwrap(),
        "nobody has it"
    );
    let taken = tenant.claim_signing_job(lost, mine).await.unwrap().unwrap();
    assert_eq!(taken.state, RequestState::Signing);
    assert!(tenant
        .claim_signing_job(lost, theirs)
        .await
        .unwrap()
        .is_none());
    assert!(!tenant.hand_back(lost, theirs).await.unwrap(), "not theirs");
    assert!(tenant.hand_back(lost, mine).await.unwrap());
    let mut taken = tenant
        .claim_signing_job(lost, theirs)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(taken.state, RequestState::Signing, "it hasn't failed");
    assert!(
        !tenant.hand_back(lost, mine).await.unwrap(),
        "someone else is signing it now"
    );
    taken.state = RequestState::Signed;
    taken.output = Some(vec![1]);
    tenant
        .finish_sign(&taken, &Default::default())
        .await
        .unwrap();
    assert!(
        !tenant.hand_back(lost, theirs).await.unwrap(),
        "it's finished"
    );

    // A check's result can be saved and only the answer lost. Saving it again changes nothing, and what's stored says how
    // it ended.
    let checked = Policy {
        id: Uuid::new_v4(),
        name: "checked".into(),
        gates: vec!["av".into()],
        ..online_policy.clone()
    };
    tenant.create_policy("admin", &checked, true).await.unwrap();
    let id = Uuid::new_v4();
    let made = tenant.prepare_sign(&submitter, project, submission(checked.id, id), true);
    assert_eq!(made.await.unwrap().state, RequestState::Gating);
    tenant
        .claim_signing_job(id, Uuid::new_v4())
        .await
        .unwrap()
        .unwrap();
    let no = brigalow_core::gates::Result {
        gate: "av".into(),
        passed: false,
        reason: "found something".into(),
    };
    let ended = tenant.finish_gates(id, no.clone(), true).await.unwrap();
    assert_eq!(ended.state, RequestState::Rejected);
    let again = tenant.finish_gates(id, no.clone(), true).await;
    assert!(matches!(again, Err(brigalow_store::Error::NotFound)));
    let stored = tenant.sign_request(id).await.unwrap().unwrap();
    assert_eq!(
        (stored.state, stored.gate_results),
        (RequestState::Rejected, vec![no])
    );

    // A key can be turned off while requests wait their turn. None of those is signed, whatever the HSM thinks.
    let waiting = [Uuid::new_v4(), Uuid::new_v4()];
    for id in waiting {
        let sub = submission(online_policy.id, id);
        let made = tenant.prepare_sign(&submitter, project, sub, true).await;
        assert_eq!(made.unwrap().state, RequestState::Signing);
    }
    let first = tenant
        .claim_signing_job(waiting[0], Uuid::new_v4())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.state, RequestState::Signing);
    let mut off = tenant.key(online_key.key.id).await.unwrap().unwrap();
    off.state = KeyState::Disabled;
    tenant
        .update_key("custodian", "key.disabled", &off)
        .await
        .unwrap();
    let second = tenant
        .claim_signing_job(waiting[1], Uuid::new_v4())
        .await
        .unwrap()
        .unwrap();
    let said = |r: &brigalow_core::policy::SignRequest| (r.state, r.failure.clone());
    assert_eq!(
        said(&second),
        (RequestState::Rejected, Some("key_off".into()))
    );
    let stored = tenant.sign_request(waiting[1]).await.unwrap().unwrap();
    assert_eq!(said(&stored), said(&second));
    assert!(tenant
        .claim_signing_job(waiting[1], Uuid::new_v4())
        .await
        .unwrap()
        .is_none());

    store.close().await;
    admin.close().await;
}

/// Stands between Brigalow and Postgres, and can stop passing anything on without closing the connection. That's what a
/// failed switch or a firewall that forgets does. Connections made after that work.
struct Line {
    port: u16,
    quiet: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
}
impl Line {
    fn to(database: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let quiet: Arc<Mutex<Vec<Arc<AtomicBool>>>> = Arc::default();
        let all = quiet.clone();
        thread::spawn(move || {
            for client in listener.incoming() {
                let (Ok(client), Ok(server)) =
                    (client, TcpStream::connect(("127.0.0.1", database)))
                else {
                    continue;
                };
                let cut = Arc::new(AtomicBool::new(false));
                all.lock().unwrap().push(cut.clone());
                let back = (server.try_clone().unwrap(), client.try_clone().unwrap());
                for (mut from, mut into) in [(client, server), back] {
                    let cut = cut.clone();
                    thread::spawn(move || {
                        let mut bytes = [0; 16_384];
                        loop {
                            let read = from.read(&mut bytes).unwrap_or(0);
                            // Not even a goodbye gets through.
                            while cut.load(SeqCst) {
                                thread::sleep(Duration::from_millis(50));
                            }
                            if read == 0 || into.write_all(&bytes[..read]).is_err() {
                                let _ = into.shutdown(Shutdown::Both);
                                return;
                            }
                        }
                    });
                }
            }
        });
        Self { port, quiet }
    }
    fn go_quiet(&self) {
        for cut in self.quiet.lock().unwrap().iter() {
            cut.store(true, SeqCst);
        }
    }
}
/// A connection that goes quiet in the middle of a change mustn't stop anyone else, or leave half of the change behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_that_goes_quiet_is_given_up_on() {
    let _guard = DB_SERIAL.lock().await;
    let admin = PgPool::connect_with(options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE"));
    let admin = admin.await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    let password =
        std::fs::read_to_string(std::env::var("BRIGALOW_TEST_APP_PASSWORD_FILE").unwrap()).unwrap();
    let there = "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='brigalow_runtime')";
    let there: bool = sqlx::query_scalar(there).fetch_one(&admin).await.unwrap();
    if !there {
        let make = "SELECT format('CREATE ROLE brigalow_runtime LOGIN IN ROLE brigalow_app PASSWORD %L', $1::text)";
        let make: String = sqlx::query_scalar(make)
            .bind(&password)
            .fetch_one(&admin)
            .await
            .unwrap();
        let made = sqlx::query(sqlx::AssertSqlSafe(make)).execute(&admin).await;
        assert!(made.is_ok(), "cannot provision test login");
    }
    let org = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'quiet')")
        .bind(org)
        .execute(&admin)
        .await
        .unwrap();
    let port = std::env::var("BRIGALOW_TEST_DB_PORT").unwrap();
    let line = Line::to(port.parse().unwrap());
    let app = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
    let limits = Limits {
        query: Duration::from_secs(60),
        idle: Duration::from_secs(3),
        ..Limits::default()
    };
    let far = Store::connect_within(app.clone().port(line.port), limits);
    let (far, near) = (far.await.unwrap(), Store::connect(app).await.unwrap());

    // It waits in the middle of its transaction for the lock that every change needs.
    let mut holding = admin.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(org.to_string())
        .execute(&mut *holding)
        .await
        .unwrap();
    let tenant = far.whole(org, brigalow_store::Why::Tests);
    let stuck = tokio::spawn(async move {
        let change = tenant.record("someone", "test.lost", "x", serde_json::json!({}));
        within(Duration::from_secs(20), change).await.map(|_| ())
    });
    let waiting = "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory' AND NOT granted)";
    let mut tries = 0;
    while !sqlx::query_scalar::<_, bool>(waiting)
        .fetch_one(&admin)
        .await
        .unwrap()
    {
        tries += 1;
        assert!(tries < 300, "it never got as far as the lock");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // The line goes dead, and then Postgres gives it the lock. It never hears, so it never lets go.
    line.go_quiet();
    holding.commit().await.unwrap();
    assert!(matches!(stuck.await.unwrap(), Err(Error::Unreachable)));

    // Everyone else carries on, and so does the same server once it's noticed that its connections are gone.
    for (store, said) in [(&near, "test.near"), (&far, "test.far")] {
        let tenant = store.whole(org, brigalow_store::Why::Tests);
        let change = async {
            loop {
                let change = tenant.record("someone", said, "x", serde_json::json!({}));
                match change.await {
                    Err(Error::Unreachable) => tokio::time::sleep(Duration::from_millis(100)).await,
                    done => return done,
                }
            }
        };
        let change = tokio::time::timeout(Duration::from_secs(40), change).await;
        assert!(
            matches!(change, Ok(Ok(_))),
            "{said} is still waiting for the lock"
        );
    }
    let entries = near
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 10)
        .await
        .unwrap();
    let said: Vec<_> = entries.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(said, ["test.near", "test.far"], "nothing was half saved");
    let mut verifier = Verifier::default();
    for entry in &entries {
        verifier.push(entry).unwrap();
    }
    assert_eq!(verifier.finish().unwrap(), 2);
    // The lost connection has been swapped for a new one, or this would wait for it.
    let closed = tokio::time::timeout(Duration::from_secs(90), far.close()).await;
    assert!(closed.is_ok(), "a lost connection still has its place");
    near.close().await;
    admin.close().await;
}

/// Every table that the website can reach has a place here. Somebody who adds one has to say whether people in one project may see
/// all of it. See migration 0043.
const BY_PROJECT: [&str; 15] = [
    "approval_decisions",
    "changed_minds",
    "file_holds",
    "file_owners",
    "files_due",
    "fingerprints",
    "folder_files",
    "folders",
    "late_matches",
    "rechecks",
    "script_intakes",
    "script_observables",
    "script_readings",
    "sign_requests",
    "still_needed",
];
/// Nothing in these says which project it's about.
const CLOSED: [&str; 4] = [
    "audit_checkpoints",
    "audit_entries",
    "outbox",
    "webhook_outbox",
];
/// No rule of their own, and why not.
const NO_RULE: [(&str, &str); 22] = [
    ("access", "about people, and names no file"),
    ("ca_crls", "the website can't read it"),
    ("ca_leaves", "the website can't read it"),
    ("ca_profiles", "the website can't read it"),
    ("credentials", "about people, and names no file"),
    ("event_feeds", "how far a SIEM has got"),
    ("indicators", "what threat lists say"),
    ("mail_status", "whether email works"),
    ("organisations", "its name"),
    ("people", "about people, and names no file"),
    (
        "policies",
        "checked in the program, because no row means that a policy is gone",
    ),
    (
        "policy_proposals",
        "checked in the program, with the policies",
    ),
    ("project_roles", "about people, and names no file"),
    ("projects", "checked in the program, with the keys"),
    ("rate_limits", "counts, and names no file"),
    ("release_windows", "checked in the program, with the keys"),
    ("request_ids", "random numbers"),
    ("retention_changes", "one rule for everybody"),
    ("review_periods", "one rule for everybody"),
    (
        "signing_keys",
        "checked in the program, because no row means that a key is off",
    ),
    ("techniques", "what threat lists say"),
    ("threat_feeds", "how threat lists are doing"),
];

/// What the database does by itself, whatever a page forgets.
#[tokio::test]
async fn at_team_07_the_database_keeps_people_to_their_own_projects() {
    use brigalow_core::rbac::{Principal, Reach, Role};
    use brigalow_store::Why;
    use sqlx::Row;
    let _guard = DB_SERIAL.lock().await;
    let admin = PgPool::connect_with(options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE"))
        .await
        .unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    website_login(&admin).await;
    // Every table has a place, and the ones with a rule have it.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename::text FROM pg_tables WHERE schemaname='brigalow' ORDER BY 1",
    )
    .fetch_all(&admin)
    .await
    .unwrap();
    let mut known: Vec<&str> = BY_PROJECT.into_iter().chain(CLOSED).collect();
    known.extend(NO_RULE.map(|(table, _)| table));
    known.sort_unstable();
    assert_eq!(
        tables, known,
        "say what people in one project may see of a new table"
    );
    type Rule = (String, String, Option<String>);
    let rules: Vec<Rule> = sqlx::query_as(
        "SELECT tablename::text, qual, with_check FROM pg_policies WHERE schemaname='brigalow' AND policyname='reach'
           AND permissive='RESTRICTIVE' AND cmd='ALL' AND roles='{brigalow_app}' ORDER BY 1",
    )
    .fetch_all(&admin)
    .await
    .unwrap();
    let mut ruled: Vec<&str> = BY_PROJECT.into_iter().chain(CLOSED).collect();
    ruled.sort_unstable();
    assert_eq!(
        rules.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
        ruled
    );
    for (table, rule, check) in &rules {
        // Without a check of its own, a rule goes for what's written as well.
        assert!(check.is_none(), "{table}");
        // Each setting is read once for a query. Read for every row, a list of 100,000 files takes over 50 times as long.
        let once = [
            "SELECT (COALESCE(current_setting(",
            "SELECT (current_setting(",
            "SELECT (NULLIF(current_setting(",
            "SELECT current_setting(",
        ];
        let plain = once.iter().fold(rule.clone(), |r, o| r.replace(o, "ONCE("));
        assert!(
            rule.contains("current_setting(") && !plain.contains("current_setting("),
            "{table}: {rule}"
        );
    }
    let views: Vec<(String, bool)> = sqlx::query_as(
        "SELECT c.relname::text, coalesce(c.reloptions::text[] @> '{security_invoker=true}', false) FROM pg_class c
         JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='brigalow' AND c.relkind='v'",
    )
    .fetch_all(&admin)
    .await
    .unwrap();
    assert!(
        views.len() >= 4 && views.iter().all(|(_, own_rights)| *own_rights),
        "{views:?}"
    );

    // Payroll and Finance each have a row in every table that has a rule.
    let store = Store::connect(options(
        "brigalow_runtime",
        "BRIGALOW_TEST_APP_PASSWORD_FILE",
    ))
    .await
    .unwrap();
    let org = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'teams')")
        .bind(org)
        .execute(&admin)
        .await
        .unwrap();
    let all = store.whole(org, Why::Tests);
    let (mut projects, mut files, mut folders) = (vec![], vec![], vec![]);
    for (name, who) in [("Payroll", "pat"), ("Finance", "fay")] {
        let project = all.create_project("fixture", name).await.unwrap();
        let (key, policy, file, folder) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        let statements = [
            "INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$2,$3)",
            "INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ($1,$4,$3,$2)",
            "INSERT INTO brigalow.folders (org_id,id,project_id,owner,name,expected) VALUES ($1,$6,$3,$7,'f',1)",
            "INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record) VALUES ($1,$5,$3,$7,'x','submitted',
                 jsonb_build_object('id',$5::uuid,'project',$3::uuid,'state','submitted','name','a.ps1'))",
            "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record) VALUES ($1,$5,$3,$4,'signed',
                 jsonb_build_object('submission',jsonb_build_object('request_id',$5::uuid,'policy',$4::uuid),'project',$3::uuid,'state','signed','requester',$7::text))",
            "INSERT INTO brigalow.rechecks (org_id,intake_id,kit) VALUES ($1,$5,'k')",
            "INSERT INTO brigalow.fingerprints (org_id,intake_id,value) VALUES ($1,$5,decode(repeat('ab',32),'hex'))",
            "INSERT INTO brigalow.file_owners (org_id,intake_id,owner,given_by,handover) VALUES ($1,$5,'x','y',$5)",
            "INSERT INTO brigalow.still_needed (org_id,intake_id,said_by,reason) VALUES ($1,$5,'x','y')",
            "INSERT INTO brigalow.files_due (org_id,intake_id,key_id,due_at,own) VALUES ($1,$5,$2,now(),true)",
            "INSERT INTO brigalow.file_holds (org_id,intake_id,held,reason,changed_by) VALUES ($1,$5,true,'x','y')",
            "INSERT INTO brigalow.script_readings (org_id,intake_id,reading) VALUES ($1,$5,'{}')",
            "INSERT INTO brigalow.script_observables (org_id,intake_id,kind,value) VALUES ($1,$5,'domain','x.test')",
            "INSERT INTO brigalow.late_matches (org_id,intake_id,match) VALUES ($1,$5,'{}')",
            "INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision) VALUES ($1,$5,'x','approve')",
            "INSERT INTO brigalow.changed_minds (org_id,request_id,actor,reason) VALUES ($1,$5,'x','y')",
            "INSERT INTO brigalow.folder_files (org_id,folder_id,path,intake_id) VALUES ($1,$6,'a.ps1',$5)",
            "INSERT INTO brigalow.outbox (org_id,id,reason,actor,kind,subject) VALUES ($1,$5,$7,$7,'test','x')",
            "INSERT INTO brigalow.webhook_outbox (org_id,id,event,project_id,request_id) VALUES ($1,$5,'x',$3,$5)",
            "INSERT INTO brigalow.audit_checkpoints (org_id,seq,record) SELECT $1,max(seq),'{}' FROM brigalow.audit_entries WHERE org_id=$1",
        ];
        for sql in statements {
            // Each uses only some of these, and Postgres wants to know what the others are.
            let sql = format!("WITH k AS (SELECT $1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid,$6::uuid,$7::text) {sql}");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(org)
                .bind(key)
                .bind(project)
                .bind(policy)
                .bind(file)
                .bind(folder)
                .bind(who)
                .execute(&admin)
                .await
                .unwrap();
        }
        projects.push(project);
        files.push(file);
        folders.push(folder);
    }
    let sender: Option<String> =
        sqlx::query_scalar("SELECT sender FROM brigalow.sign_requests WHERE id=$1")
            .bind(files[0])
            .fetch_one(&admin)
            .await
            .unwrap();
    assert_eq!(
        sender.as_deref(),
        Some("pat"),
        "the database fills it in itself"
    );

    // The website's own login, asking for everything there is with no conditions at all.
    let app = PgPool::connect_with(options(
        "brigalow_runtime",
        "BRIGALOW_TEST_APP_PASSWORD_FILE",
    ))
    .await
    .unwrap();
    let counts = |settings: Vec<(&'static str, String)>| {
        let app = app.clone();
        async move {
            let mut tx = app.begin().await.unwrap();
            for (name, value) in settings {
                sqlx::query("SELECT set_config($1,$2,true)")
                    .bind(name)
                    .bind(value)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
            let mut out = vec![];
            for table in BY_PROJECT.into_iter().chain(CLOSED) {
                let column = match table {
                    "approval_decisions" | "changed_minds" => "request_id",
                    "folders" | "script_intakes" | "sign_requests" | "outbox"
                    | "webhook_outbox" => "id",
                    "folder_files" => "intake_id",
                    "audit_entries" | "audit_checkpoints" => "NULL::uuid",
                    _ => "intake_id",
                };
                let sql = format!("SELECT {column} AS id FROM brigalow.{table}");
                let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .fetch_all(&mut *tx)
                    .await
                    .unwrap();
                let ids: Vec<Option<Uuid>> = rows.iter().map(|r| r.get("id")).collect();
                out.push((table, ids));
            }
            out
        }
    };
    let reach = |how: &str, projects: &str, person: &str| {
        vec![
            ("brigalow.org_id", org.to_string()),
            ("brigalow.reach", how.to_string()),
            ("brigalow.projects", projects.to_string()),
            ("brigalow.person", person.to_string()),
        ]
    };
    // A server from before this never says how far it reaches, and sees both. So does this one when it asks for everything.
    let old = counts(vec![("brigalow.org_id", org.to_string())]).await;
    assert!(
        old.iter()
            .all(|(table, ids)| ids.len() >= 2 || *table == "audit_checkpoints"),
        "{old:?}"
    );
    assert_eq!(counts(reach("all", "", "")).await, old);
    // One that was told nothing finds nothing. Nor does a word that nobody knows.
    for how in ["none", "", "everything"] {
        for (table, ids) in counts(reach(how, &format!("{{{}}}", projects[0]), "pat")).await {
            assert!(ids.is_empty(), "{table} with {how:?}");
        }
    }
    // Finance's approver finds only Finance, in every table. Its author finds their own, and somebody else nothing.
    let only = format!("{{{}}}", projects[1]);
    for (to, who, found) in [
        (only.as_str(), "lee", 1),
        ("{}", "fay", 1),
        ("{}", "lee", 0),
        ("", "", 0),
    ] {
        for (table, ids) in counts(reach("limited", to, who)).await {
            let wanted = if CLOSED.contains(&table) { 0 } else { found };
            assert_eq!(ids.len(), wanted, "{table} for {who:?}");
            assert!(
                !ids.contains(&Some(files[0])) && !ids.contains(&Some(folders[0])),
                "{table}"
            );
        }
    }
    // Somebody with a role for everything also reaches each request that isn't about a file, and what was decided about it. Payroll has
    // one of those now, and its other request is about its file. One with a policy that says nothing isn't shown either.
    let (tests, uploads, sent) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let about_a_file = Uuid::new_v4();
    for (policy, purpose, request) in [(tests, "test", sent), (uploads, "intake", about_a_file)] {
        run(&admin, format!(
            "INSERT INTO brigalow.policies (org_id,id,project_id,key_id,name,record)
                 SELECT '{org}','{policy}',project_id,key_id,'{purpose}','{{\"purpose\":\"{purpose}\"}}' FROM brigalow.policies
                 WHERE project_id='{}' AND record IS NULL;
             INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record)
                 VALUES ('{org}','{request}','{}','{policy}','signed','{{\"requester\":\"pat\"}}');
             INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision) VALUES ('{org}','{request}','x','approve');",
            projects[0], projects[0]
        )).await;
    }
    for (requests, more) in [("all", 1), ("theirs", 0), ("", 0)] {
        let mut asks = reach("limited", &only, "sue");
        asks.push(("brigalow.requests", requests.to_string()));
        for (table, ids) in counts(asks).await {
            let more = match table {
                "sign_requests" | "approval_decisions" => more,
                _ => 0,
            };
            let wanted = if CLOSED.contains(&table) { 0 } else { 1 + more };
            assert_eq!(ids.len(), wanted, "{table} with {requests:?}");
            assert_eq!(
                ids.contains(&Some(sent)),
                more == 1,
                "{table} with {requests:?}"
            );
            assert!(
                !ids.contains(&Some(files[0])) && !ids.contains(&Some(about_a_file)),
                "{table}"
            );
        }
    }
    // Nothing of a transaction is left for the next one on the same connection.
    let one = app.acquire().await.unwrap();
    drop(one);
    // Nobody can write over a row they can't see, or put one in somebody else's project.
    let mut tx = app.begin().await.unwrap();
    for (name, value) in reach("limited", &only, "fay") {
        sqlx::query("SELECT set_config($1,$2,true)")
            .bind(name)
            .bind(value)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let changed = sqlx::query("UPDATE brigalow.rechecks SET kit='mine' WHERE intake_id=ANY($1)")
        .bind(&files)
        .execute(&mut *tx)
        .await
        .unwrap();
    assert_eq!(changed.rows_affected(), 1);
    let theirs = sqlx::query("INSERT INTO brigalow.fingerprints (org_id,intake_id,value) VALUES ($1,$2,decode(repeat('cd',32),'hex'))")
        .bind(org)
        .bind(files[0])
        .execute(&mut *tx)
        .await;
    assert!(theirs.is_err());
    drop(tx);

    // The two ways to ask. A connection of this server starts at nothing.
    assert_eq!(store.starts_at().await.unwrap(), "none");
    let person = |actor: &str, in_projects: &[(Uuid, Role)]| Principal {
        org_id: org,
        actor: actor.into(),
        credential_owner: None,
        roles: vec![],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: in_projects.iter().map(|(p, r)| (*p, vec![*r])).collect(),
        groups: Default::default(),
    };
    let lee = person("lee", &[(projects[1], Role::Approver)]);
    assert!(matches!(lee.reach(), Reach::Only { .. }));
    let as_lee = store.acting_for(&lee);
    assert!(
        as_lee.intake_only(files[0]).await.is_err()
            || as_lee.intake_only(files[0]).await.unwrap().is_none()
    );
    assert_eq!(
        as_lee.find(ObjectKind::Request, files[0]).await.unwrap(),
        None
    );
    assert_eq!(
        as_lee.find(ObjectKind::Request, files[1]).await.unwrap(),
        Some(files[1])
    );
    // What a limited person does still goes in the log, which they can't read, and its chain stays whole.
    let entry = as_lee
        .record("lee", "script.read", "x", serde_json::Value::Null)
        .await
        .unwrap();
    assert!(
        as_lee
            .find(ObjectKind::Request, files[0])
            .await
            .unwrap()
            .is_none(),
        "limited again"
    );
    let mut chain = Verifier::default();
    let log = all.audit_page(0, 1000).await.unwrap();
    log.iter().for_each(|e| chain.push(e).unwrap());
    assert_eq!(log.last().unwrap().entry_hash, entry.entry_hash);
    // The same bytes are in both projects. Whoever asks for everything finds both, and only that way can it be asked.
    assert_eq!(all.copies(files[1]).await.unwrap().len(), 2);

    // Roles in projects: who gives them, which ones, and what signing in does to them.
    for who in ["kim", "priya"] {
        all.remember_person(who, who, None, &[]).await.unwrap();
    }
    let give = |by: &'static str, roles: Vec<(Role, Uuid)>| {
        let all = all.clone();
        async move { all.set_project_roles(by, "kim", &roles).await }
    };
    assert!(
        matches!(give("kim", vec![]).await, Err(Error::Forbidden)),
        "nobody gives themselves one"
    );
    for role in [Role::OrgAdmin, Role::KeyCustodian] {
        assert!(matches!(
            give("priya", vec![(role, projects[0])]).await,
            Err(Error::Invalid)
        ));
    }
    let nowhere = vec![(Role::Approver, Uuid::new_v4())];
    assert!(matches!(give("priya", nowhere).await, Err(Error::NotFound)));
    assert_eq!(all.waiting_for_access().await.unwrap(), 2);
    give("priya", vec![(Role::Approver, projects[0])])
        .await
        .unwrap();
    assert_eq!(
        all.waiting_for_access().await.unwrap(),
        1,
        "only priya waits now"
    );
    let now = i64::from(i32::MAX);
    let signs_in = |roles: Vec<(Role, Uuid)>| {
        let all = all.clone();
        async move {
            all.remember_sign_in("kim", "kim", true, None, (&[], &roles), &[], false, now)
                .await
                .unwrap();
            let roles = all.project_roles("kim").await.unwrap();
            roles
                .iter()
                .map(|r| (r.role, r.project, r.from_group))
                .collect::<Vec<_>>()
        }
    };
    let given = (Role::Approver, projects[0], false);
    let from = (Role::Auditor, projects[1], true);
    let mut both = signs_in(vec![
        (Role::Auditor, projects[1]),
        (Role::Auditor, Uuid::new_v4()),
        (Role::OrgAdmin, projects[1]),
    ])
    .await;
    both.sort_by_key(|r| r.2);
    assert_eq!(
        both,
        [given, from],
        "a project that isn't here and a role that doesn't fit are left out"
    );
    // The group is gone. What an administrator gave stays, and the other way round.
    assert_eq!(signs_in(vec![]).await, [given]);
    signs_in(vec![(Role::Auditor, projects[1])]).await;
    give("priya", vec![]).await.unwrap();
    let left = all.project_roles("kim").await.unwrap();
    assert_eq!(
        left.iter().map(|r| r.from_group).collect::<Vec<_>>(),
        [true]
    );
    let who = all.approvers(&[]).await.unwrap();
    assert!(who.of(projects[0]).next().is_none());
    give("priya", vec![(Role::Approver, projects[0])])
        .await
        .unwrap();
    let who = all.approvers(&[]).await.unwrap();
    assert_eq!(who.of(projects[0]).collect::<Vec<_>>(), ["kim"]);
    assert!(who.of(projects[1]).next().is_none());
    let users = all.users().await.unwrap();
    let kim = users.iter().find(|u| u.actor == "kim").unwrap();
    assert!(kim.roles().is_empty() && kim.has_a_role() && kim.projects.len() == 2);

    app.close().await;
    store.close().await;
    admin.close().await;
}

/// Requests from before migration 0043 get their sender afterwards, a few at a time. Until then the rule reads the record.
#[tokio::test]
async fn at_team_08_an_upgrade_fills_in_who_sent_old_requests() {
    let _guard = DB_SERIAL.lock().await;
    let admin = PgPool::connect_with(options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE"))
        .await
        .unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    website_login(&admin).await;
    let org = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.organisations VALUES ($1,'old')")
        .bind(org)
        .execute(&admin)
        .await
        .unwrap();
    let (project, key, policy, id) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    for sql in [
        "INSERT INTO brigalow.projects VALUES ($1,$2,'p')",
        "INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ($1,$3,$2)",
        "INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ($1,$4,$2,$3)",
        "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record) SELECT $1,$5,$2,$4,'signed',
             jsonb_build_object('submission',jsonb_build_object('request_id',$5::uuid,'policy',$4::uuid),'project',$2::uuid,'state','signed','requester','pat')",
    ] {
        let sql = format!("WITH k AS (SELECT $1::uuid,$2::uuid,$3::uuid,$4::uuid,$5::uuid) {sql}");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(org)
            .bind(project)
            .bind(key)
            .bind(policy)
            .bind(id)
            .execute(&admin)
            .await
            .unwrap();
    }
    sqlx::query("UPDATE brigalow.sign_requests SET sender=NULL WHERE id=$1")
        .bind(id)
        .execute(&admin)
        .await
        .unwrap();
    let store = Store::connect(options(
        "brigalow_runtime",
        "BRIGALOW_TEST_APP_PASSWORD_FILE",
    ))
    .await
    .unwrap();
    let pat = |actor: &str| brigalow_core::rbac::Principal {
        org_id: org,
        actor: actor.into(),
        credential_owner: None,
        roles: vec![],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let sees = |actor: &str| {
        let tenant = store.acting_for(&pat(actor));
        async move {
            tenant
                .find(ObjectKind::Request, id)
                .await
                .unwrap()
                .is_some()
        }
    };
    assert!(sees("pat").await && !sees("fay").await);
    let tool = brigalow_store::admin::Admin::connect(options(
        "postgres",
        "BRIGALOW_TEST_ADMIN_PASSWORD_FILE",
    ))
    .await
    .unwrap();
    tool.migrate().await.unwrap();
    let sender: Option<String> =
        sqlx::query_scalar("SELECT sender FROM brigalow.sign_requests WHERE id=$1")
            .bind(id)
            .fetch_one(&admin)
            .await
            .unwrap();
    assert_eq!(sender.as_deref(), Some("pat"));
    assert!(sees("pat").await && !sees("fay").await);
    tool.close().await;
    store.close().await;
    admin.close().await;
}

/// A database as the version before teams left it, to upgrade while something else goes on.
struct Before {
    admin: PgPool,
    /// As its owner.
    old: PgPool,
    name: String,
}
impl Before {
    async fn new() -> Self {
        let login = || options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
        let admin = PgPool::connect_with(login()).await.unwrap();
        // The database's roles are the whole server's, so they have to be there already, and can't be made again.
        MIGRATOR.run(&admin).await.unwrap();
        website_login(&admin).await;
        let name = format!("upgrade_{}", Uuid::new_v4().simple());
        run(&admin, format!("CREATE DATABASE {name}")).await;
        let old = PgPool::connect_with(login().database(&name)).await.unwrap();
        Self::steps(42).run(&old).await.unwrap();
        Self { admin, old, name }
    }
    fn steps(last: i64) -> sqlx::migrate::Migrator {
        use sqlx::SqlSafeStr;
        let all = MIGRATOR
            .iter()
            .filter(move |step| step.version <= last)
            .cloned();
        let all = all.map(|mut step| {
            let lines = step.sql.as_str().lines();
            let kept: Vec<&str> = lines.filter(|l| !l.starts_with("CREATE ROLE ")).collect();
            step.sql = sqlx::AssertSqlSafe(kept.join("\n")).into_sql_str();
            step
        });
        sqlx::migrate::Migrator::with_migrations(all.collect())
    }
    fn upgrade(&self) -> tokio::task::JoinHandle<Result<(), sqlx::migrate::MigrateError>> {
        let pool = self.old.clone();
        tokio::spawn(async move { Self::steps(43).run(&pool).await })
    }
    /// The old server's own login.
    async fn server(&self) -> PgPool {
        let login = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
        PgPool::connect_with(login.database(&self.name))
            .await
            .unwrap()
    }
    async fn is(&self, question: &str) -> bool {
        let sql = sqlx::AssertSqlSafe(question.to_string());
        sqlx::query_scalar(sql).fetch_one(&self.old).await.unwrap()
    }
    /// Until the upgrade waits for somebody.
    async fn waits(
        &self,
        upgrade: &tokio::task::JoinHandle<Result<(), sqlx::migrate::MigrateError>>,
    ) {
        let waits = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock')";
        while !self.is(waits).await {
            assert!(!upgrade.is_finished(), "it didn't wait for anybody");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    async fn close(self) {
        self.old.close().await;
        run(
            &self.admin,
            format!("DROP DATABASE {} WITH (FORCE)", self.name),
        )
        .await;
        self.admin.close().await;
    }
}
/// Something that isn't allowed inside a transaction, or several statements.
async fn run(pool: &PgPool, sql: String) {
    let done = sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(pool).await;
    done.unwrap();
}

/// An upgrade while the old server is still answering. A page that holds one table and asks for another gets it, and so does the
/// upgrade afterwards.
#[tokio::test]
async fn at_team_09_an_upgrade_and_a_page_dont_stop_each_other() {
    let _guard = DB_SERIAL.lock().await;
    let db = Before::new().await;
    let mut page = db.old.begin().await.unwrap();
    let count = |table: &str| {
        sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM brigalow.{table}"
        )))
    };
    count("outbox").fetch_one(&mut *page).await.unwrap();
    let upgrade = db.upgrade();
    db.waits(&upgrade).await;
    for table in ["rechecks", "sign_requests", "script_intakes"] {
        count(table).fetch_one(&mut *page).await.unwrap();
    }
    page.commit().await.unwrap();
    upgrade.await.unwrap().unwrap();
    let rules =
        "SELECT count(*)=19 FROM pg_policies WHERE schemaname='brigalow' AND policyname='reach'";
    assert!(db.is(rules).await);
    db.close().await;
}

/// Somebody stops a file in Payroll on the old server, before the upgrade, while it waits, and after it. Finance has the same file.
/// What they said is always written down as said about Payroll's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_14_a_stop_during_an_upgrade_stays_with_its_file() {
    let _guard = DB_SERIAL.lock().await;
    let db = Before::new().await;
    let org = Uuid::new_v4();
    let (payroll, finance, key, policy) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    run(&db.old, format!(
        "INSERT INTO brigalow.organisations VALUES ('{org}','old');
         INSERT INTO brigalow.projects VALUES ('{org}','{payroll}','Payroll'), ('{org}','{finance}','Finance');
         INSERT INTO brigalow.signing_keys (org_id,id,project_id) VALUES ('{org}','{key}','{payroll}');
         INSERT INTO brigalow.policies (org_id,id,project_id,key_id) VALUES ('{org}','{policy}','{payroll}','{key}');"
    )).await;
    let mut pairs = vec![];
    for n in 1..4 {
        let (theirs, ours) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, project) in [(theirs, payroll), (ours, finance)] {
            run(&db.old, format!(
                "INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,state,record,content)
                     VALUES ('{org}','{id}','{project}','pat','submitted','{{\"name\":\"x.ps1\"}}','x');
                 INSERT INTO brigalow.fingerprints (org_id,intake_id,value) VALUES ('{org}','{id}',decode(repeat('0{n}',32),'hex'));"
            )).await;
        }
        pairs.push((theirs, ours));
    }
    let server = db.server().await;
    // Exactly what version 1.121 writes: the file, its copy, and a line in the log about each.
    let stops = |(theirs, ours): (Uuid, Uuid), hold: Duration| {
        let server = server.clone();
        async move {
            let mut tx = server.begin().await.unwrap();
            let all = format!("SELECT set_config('brigalow.org_id','{org}',true)");
            sqlx::query(sqlx::AssertSqlSafe(all))
                .execute(&mut *tx)
                .await
                .unwrap();
            for (id, details) in [(theirs, "{}"), (ours, "{\"same_file\":true}")] {
                let row = format!(
                    "INSERT INTO brigalow.rechecks (org_id,intake_id,found,found_at,read_by,read_at,stopped_reason)
                     VALUES ('{org}','{id}','{{}}',now(),'kim',now(),'Wipes the payroll server')"
                );
                sqlx::query(sqlx::AssertSqlSafe(row))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                let log = format!(
                    "INSERT INTO brigalow.audit_entries (org_id,seq,entry)
                     SELECT '{org}', n, jsonb_build_object('org_id','{org}','seq',n,'action','script.stopped','subject','{id}','details','{details}'::jsonb)
                     FROM (SELECT coalesce(max(seq),0)+1 AS n FROM brigalow.audit_entries WHERE org_id='{org}') s"
                );
                sqlx::query(sqlx::AssertSqlSafe(log))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
            }
            tokio::time::sleep(hold).await;
            tx.commit().await.unwrap();
        }
    };
    stops(pairs[0], Duration::ZERO).await;
    let saving = tokio::spawn(stops(pairs[1], Duration::from_secs(2)));
    let half = "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE relation='brigalow.rechecks'::regclass AND mode='RowExclusiveLock')";
    while !db.is(half).await {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let upgrade = db.upgrade();
    db.waits(&upgrade).await;
    assert!(
        !saving.is_finished(),
        "the stop was saved before the upgrade came to it"
    );
    saving.await.unwrap();
    upgrade.await.unwrap().unwrap();
    stops(pairs[2], Duration::ZERO).await;
    for (when, (theirs, ours)) in ["before", "during", "after"].into_iter().zip(pairs) {
        let about: Vec<(Uuid, Option<Uuid>)> = sqlx::query_as(
            "SELECT intake_id, copied_from FROM brigalow.rechecks WHERE intake_id=ANY($1) ORDER BY copied_from NULLS FIRST",
        )
        .bind([theirs, ours])
        .fetch_all(&db.old)
        .await
        .unwrap();
        assert_eq!(about, [(theirs, None), (ours, Some(theirs))], "{when}");
    }
    server.close().await;
    db.close().await;
}

/// Postgres cleans up a big table by itself, slowly, while the old server answers. The upgrade gets its turn all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_team_15_an_upgrade_gets_past_an_automatic_vacuum() {
    let _guard = DB_SERIAL.lock().await;
    let db = Before::new().await;
    let org = Uuid::new_v4();
    // Hours of work for it: a table that changed a lot, and hardly any speed.
    run(&db.old, format!(
        "INSERT INTO brigalow.organisations VALUES ('{org}','old');
         INSERT INTO brigalow.audit_entries (org_id,seq,entry)
             SELECT '{org}', n, jsonb_build_object('org_id','{org}','seq',n,'x',repeat(md5(n::text),20)) FROM generate_series(1,20000) n;
         ALTER TABLE brigalow.audit_entries SET (autovacuum_vacuum_threshold=1, autovacuum_vacuum_scale_factor=0,
             autovacuum_analyze_threshold=1000000, autovacuum_vacuum_cost_delay=100, autovacuum_vacuum_cost_limit=1);
         DELETE FROM brigalow.audit_entries WHERE seq%3=0;"
    )).await;
    run(&db.admin, "ALTER SYSTEM SET autovacuum_naptime='1s'".into()).await;
    run(&db.admin, "SELECT pg_reload_conf()".into()).await;
    let cleans = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database()
        AND backend_type='autovacuum worker' AND query LIKE '%audit_entries%')";
    let mut started = false;
    for _ in 0..600 {
        started = db.is(cleans).await;
        if started {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    run(&db.admin, "ALTER SYSTEM RESET autovacuum_naptime".into()).await;
    run(&db.admin, "SELECT pg_reload_conf()".into()).await;
    assert!(started, "Postgres didn't start to clean it up");
    // Pages of the old server, which hold one table while they ask for the next.
    let (server, done) = (db.server().await, Arc::new(AtomicBool::new(false)));
    let pages = (0..4).map(|_| {
        let (server, done) = (server.clone(), done.clone());
        tokio::spawn(async move {
            let mut longest = Duration::ZERO;
            while !done.load(SeqCst) {
                let from = std::time::Instant::now();
                let mut tx = server.begin().await.unwrap();
                for table in ["outbox", "script_intakes", "rechecks", "audit_entries"] {
                    let read =
                        format!("SELECT count(*) FROM (SELECT 1 FROM brigalow.{table} LIMIT 50) s");
                    sqlx::query(sqlx::AssertSqlSafe(read))
                        .execute(&mut *tx)
                        .await
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                tx.commit().await.unwrap();
                longest = longest.max(from.elapsed());
            }
            longest
        })
    });
    let pages: Vec<_> = pages.collect();
    let from = std::time::Instant::now();
    let upgraded = db.upgrade().await.unwrap();
    let took = from.elapsed();
    done.store(true, SeqCst);
    for page in pages {
        let longest = page.await.expect("a page of the old server failed");
        assert!(longest < Duration::from_secs(5), "a page took {longest:?}");
    }
    upgraded.unwrap();
    assert!(took < Duration::from_secs(20), "it took {took:?}");
    server.close().await;
    db.close().await;
}

/// The list of who can approve has room for a hundred people in each team. Ana is the last of a big one, and the only one in another.
#[tokio::test]
async fn at_team_16_somebody_in_two_teams_has_a_place_in_each() {
    let _guard = DB_SERIAL.lock().await;
    let login = options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
    let admin = PgPool::connect_with(login).await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    website_login(&admin).await;
    let org = Uuid::new_v4();
    // The big one comes first, whichever way they're sorted.
    let (big, small) = (Uuid::from_u128(1), Uuid::from_u128(2));
    run(&admin, format!(
        "INSERT INTO brigalow.organisations VALUES ('{org}','many');
         INSERT INTO brigalow.projects VALUES ('{org}','{big}','Big'), ('{org}','{small}','Small');
         INSERT INTO brigalow.people (org_id,actor,name,seen_at)
             SELECT '{org}'::uuid, 'p'||n, 'Person '||n, now()-n*interval '1 minute' FROM generate_series(1,100) n
             UNION ALL SELECT '{org}'::uuid, 'ana', 'Ana', now()-interval '1 day';
         INSERT INTO brigalow.project_roles (org_id,actor,role,project_id,source,given_by)
             SELECT '{org}'::uuid, 'p'||n, 'approver', '{big}'::uuid, 'given', 'x' FROM generate_series(1,100) n
             UNION ALL SELECT '{org}'::uuid, 'ana', 'approver', p, 'given', 'x' FROM unnest(ARRAY['{big}','{small}']::uuid[]) p;"
    )).await;
    let app = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
    let store = Store::connect(app).await.unwrap();
    let able = store
        .whole(org, brigalow_store::Why::Tests)
        .approvers(&[])
        .await
        .unwrap();
    assert_eq!(able.of(small).collect::<Vec<_>>(), ["ana"]);
    assert_eq!(able.of(big).count(), 100);
    store.close().await;
    admin.close().await;
}

const IDP: &str = "https://idp.test";
/// A group of the organisation's sign-in service, as it's kept for a person and as a policy names it.
fn key(id: &str) -> String {
    brigalow_core::approvals::group_key(IDP, id)
}
fn entry(id: &str) -> String {
    brigalow_core::approvals::group_entry(IDP, id)
}
/// A policy for uploads, with a key of its own.
async fn group_policy(
    tenant: &brigalow_store::Whole,
    project: Uuid,
    name: &str,
    approvers: Vec<String>,
    required: u16,
) -> Uuid {
    let policy = new_policy(tenant, project, name, approvers, required).await;
    tenant.create_policy("admin", &policy, true).await.unwrap();
    policy.id
}
async fn new_policy(
    tenant: &brigalow_store::Whole,
    project: Uuid,
    name: &str,
    approvers: Vec<String>,
    required: u16,
) -> brigalow_core::policy::Policy {
    use brigalow_core::{
        keys::{Algorithm, Key, KeyRecord, KeyState},
        Purpose,
    };
    let key = KeyRecord {
        key: Key {
            id: Uuid::new_v4(),
            algorithm: Algorithm::Rsa3072,
            purpose: Purpose::Intake,
        },
        project,
        backend: "store-test".into(),
        state: KeyState::Active,
        offline: false,
        trust: brigalow_core::TrustTier::Lab,
        anchor: None,
        public_key: vec![0x30; 65],
        chain: vec![],
        profile_ekus: vec![],
        revision: 0,
    };
    tenant.insert_key("custodian", &key, true).await.unwrap();
    brigalow_core::policy::Policy {
        id: Uuid::new_v4(),
        name: name.into(),
        project,
        key: key.key.id,
        purpose: Purpose::Intake,
        claims: Default::default(),
        algorithms: vec![Algorithm::Rsa3072],
        timestamp: brigalow_core::policy::Timestamp::Disabled,
        approval: Some(brigalow_core::approvals::Rule {
            approvers,
            required,
            ttl_seconds: 3600,
        }),
        gates: vec![],
        attestation: false,
        attestation_key: None,
        people_and_tokens: false,
        digest: Default::default(),
    }
}
/// Somebody with the Approver role everywhere, as their session has them.
fn approver(org: Uuid, actor: &str, groups: &[&str]) -> brigalow_core::rbac::Principal {
    brigalow_core::rbac::Principal {
        org_id: org,
        actor: actor.into(),
        credential_owner: None,
        roles: vec![brigalow_core::rbac::Role::Approver],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: groups.iter().map(|g| key(g)).collect(),
    }
}
/// A request that waits for approval under this policy.
async fn asks(tenant: &brigalow_store::Whole, org: Uuid, project: Uuid, policy: Uuid) -> Uuid {
    let sender = brigalow_core::rbac::Principal {
        roles: vec![brigalow_core::rbac::Role::Submitter],
        ..approver(org, "sub", &[])
    };
    let id = Uuid::new_v4();
    let submission = brigalow_core::policy::Submission {
        request_id: id,
        policy,
        digest_alg: Default::default(),
        digest: vec![1; 32],
        artifact_name: "Test.ps1".into(),
        format: brigalow_core::policy::Format::Raw,
        metadata: Default::default(),
    };
    let asked = tenant.prepare_sign(&sender, project, submission, true);
    asked.await.unwrap();
    id
}
/// They sign in now, with the Approver role everywhere.
async fn arrives(
    tenant: &brigalow_store::Whole,
    actor: &str,
    groups: &[String],
) -> brigalow_store::people::Remembered {
    let roles = [brigalow_core::rbac::Role::Approver];
    let now = i64::from(i32::MAX);
    let signed_in =
        tenant.remember_sign_in(actor, actor, true, None, (&roles, &[]), groups, false, now);
    signed_in.await.unwrap()
}
/// A database with one organisation and one project, for the tests about groups.
async fn with_a_project() -> (PgPool, Store, brigalow_store::Whole, Uuid, Uuid) {
    let login = options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
    let admin = PgPool::connect_with(login).await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    website_login(&admin).await;
    let (org, project) = (Uuid::new_v4(), Uuid::new_v4());
    run(&admin, format!("INSERT INTO brigalow.organisations VALUES ('{org}','Groups'); INSERT INTO brigalow.projects VALUES ('{org}','{project}','Payroll');")).await;
    let app = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
    let store = Store::connect(app).await.unwrap();
    let tenant = store.whole(org, brigalow_store::Why::Tests);
    (admin, store, tenant, org, project)
}
/// What's really in the table, whatever Brigalow would say.
async fn kept(admin: &PgPool, org: Uuid, actor: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT groups FROM brigalow.people WHERE org_id=$1 AND actor=$2")
        .bind(org)
        .bind(actor)
        .fetch_one(admin)
        .await
        .unwrap()
}

/// AT-APR-09: Brigalow only keeps the groups that a policy names, and none for somebody who's blocked.
#[tokio::test]
async fn at_apr_09_only_groups_that_a_policy_names_are_kept() {
    let _guard = DB_SERIAL.lock().await;
    let (admin, store, tenant, org, project) = with_a_project().await;
    let theirs = ["reviewers", "waiting", "private"].map(key);
    // No policy names one yet, as after an upgrade.
    arrives(&tenant, "ann", &theirs).await;
    assert!(kept(&admin, org, "ann").await.is_empty());
    group_policy(&tenant, project, "review", vec![entry("reviewers")], 1).await;
    // Nobody knows that she's in it until she signs in again.
    assert!(kept(&admin, org, "ann").await.is_empty());
    let proposed = new_policy(&tenant, project, "later", vec![entry("waiting")], 1).await;
    let proposal = tenant.propose_policy("priya", &proposed, true);
    proposal.await.unwrap();
    let remembered = arrives(&tenant, "ann", &theirs).await;
    assert!(!remembered.too_many_groups);
    assert_eq!(
        kept(&admin, org, "ann").await,
        ["reviewers", "waiting"].map(key)
    );
    // The proposal goes, and so does what was only kept for it.
    tenant.remove_proposal("priya", proposed.id).await.unwrap();
    assert_eq!(kept(&admin, org, "ann").await, [key("reviewers")]);

    // 250 groups are fine. What counts is how many of them policies name.
    let mut many: Vec<String> = (0..249).map(|n| key(&format!("g-{n:03}"))).collect();
    many.push(key("reviewers"));
    assert!(!arrives(&tenant, "ann", &many).await.too_many_groups);
    assert_eq!(kept(&admin, org, "ann").await, [key("reviewers")]);
    for (n, some) in many[..201].chunks(32).enumerate() {
        let some = some.iter().map(|k| format!("group:{k}")).collect();
        group_policy(&tenant, project, &format!("many-{n}"), some, 1).await;
    }
    let remembered = arrives(&tenant, "ann", &many).await;
    assert!(remembered.too_many_groups && kept(&admin, org, "ann").await.is_empty());
    assert_eq!(remembered.roles, [brigalow_core::rbac::Role::Approver]);

    // Blocked, they have none, also if they try to sign in after that.
    arrives(&tenant, "ann", &theirs).await;
    assert_eq!(kept(&admin, org, "ann").await, [key("reviewers")]);
    let access = |blocked| brigalow_store::access::Access {
        blocked,
        ..Default::default()
    };
    let (blocked, back) = (access(true), access(false));
    let block = tenant.set_access("priya", "ann", &blocked);
    block.await.unwrap();
    assert!(kept(&admin, org, "ann").await.is_empty());
    arrives(&tenant, "ann", &theirs).await;
    assert!(kept(&admin, org, "ann").await.is_empty());
    let unblock = tenant.set_access("priya", "ann", &back);
    unblock.await.unwrap();
    arrives(&tenant, "ann", &theirs).await;
    assert_eq!(kept(&admin, org, "ann").await, [key("reviewers")]);
    store.close().await;
    admin.close().await;
}

/// AT-APR-09: an approval from a group lasts 12 hours after the last sign-in, like any other, and a file that waited for a service
/// goes back to the reviewers once too few are left in the group. A group of another service with the same name never counts.
#[tokio::test]
async fn at_apr_09_a_group_is_looked_at_again_before_a_file_is_signed() {
    use brigalow_core::{approvals::Decision::Approve, policy::RequestState};
    let _guard = DB_SERIAL.lock().await;
    let (admin, store, tenant, org, project) = with_a_project().await;
    let policy = group_policy(&tenant, project, "pair", vec![entry("reviewers")], 2).await;
    let group = [key("reviewers")];
    let namesake = [brigalow_core::approvals::group_key(
        "https://other.test",
        "reviewers",
    )];
    let [ann, bob] = ["ann", "bob"].map(|who| approver(org, who, &["reviewers"]));
    let seen = |hours: i32| {
        sqlx::query("UPDATE brigalow.people SET seen_at=clock_timestamp()-make_interval(hours=>$2) WHERE org_id=$1 AND actor='ann'")
            .bind(org)
            .bind(hours)
            .execute(&admin)
    };
    let why = |id: Uuid| {
        sqlx::query_scalar::<_, String>("SELECT entry->'details'->>'reason' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='approval.lapsed' AND entry->>'subject'=$2")
            .bind(org)
            .bind(id.to_string())
            .fetch_all(&admin)
    };
    for (hours, state, reasons) in [
        (11, RequestState::Signing, vec![]),
        (13, RequestState::AwaitingApproval, vec!["not_confirmed"]),
    ] {
        arrives(&tenant, "ann", &group).await;
        arrives(&tenant, "bob", &group).await;
        let id = asks(&tenant, org, project, policy).await;
        tenant.decide(&ann, id, Approve, None, true).await.unwrap();
        seen(hours).await.unwrap();
        let last = tenant.decide(&bob, id, Approve, None, true).await.unwrap();
        assert_eq!(last.state, state, "{hours}");
        assert_eq!(why(id).await.unwrap(), reasons);
    }
    // Both approved it, and then it waited for a service.
    for (now, hours, left) in [
        (&group[..], 0, None),
        (&group[..], 13, Some("not_confirmed")),
        (&[][..], 0, Some("left_group")),
        (&namesake[..], 0, Some("left_group")),
    ] {
        arrives(&tenant, "ann", &group).await;
        arrives(&tenant, "bob", &group).await;
        let id = asks(&tenant, org, project, policy).await;
        for who in [&ann, &bob] {
            tenant.decide(who, id, Approve, None, true).await.unwrap();
        }
        let mark = Uuid::new_v4();
        sqlx::query("UPDATE brigalow.sign_requests SET dispatched=true, claim=$3 WHERE org_id=$1 AND id=$2 AND state='signing'")
            .bind(org)
            .bind(id)
            .bind(mark)
            .execute(&admin)
            .await
            .unwrap();
        arrives(&tenant, "ann", now).await;
        seen(hours).await.unwrap();
        // Just before it's signed, only the time is left out.
        let gone = |who: &str| {
            (
                who.to_string(),
                true,
                who == "ann" && left == Some("left_group"),
            )
        };
        let mut facts = tenant.fixed_facts(id).await.unwrap().unwrap().1;
        facts.sort();
        assert_eq!(facts, [gone("ann"), gone("bob")]);
        let again = tenant.ask_again(id, mark).await.unwrap();
        assert_eq!(again.is_some(), left.is_some(), "{left:?}");
        assert_eq!(why(id).await.unwrap(), Vec::from_iter(left));
        if let Some(request) = again {
            assert_eq!(request.state, RequestState::AwaitingApproval);
            let counted = request.approval.unwrap().decisions;
            assert_eq!(counted.keys().collect::<Vec<_>>(), ["bob"]);
        }
    }
    store.close().await;
    admin.close().await;
}

/// AT-APR-09: the list of who can approve stops at a hundred, and looks for a group's people before that.
#[tokio::test]
async fn at_apr_09_a_groups_people_are_found_behind_a_hundred_others() {
    let _guard = DB_SERIAL.lock().await;
    let (admin, store, tenant, org, project) = with_a_project().await;
    let named = entry("reviewers");
    group_policy(&tenant, project, "review", vec![named.clone()], 1).await;
    arrives(&tenant, "ann", &[key("reviewers")]).await;
    // Once for everything, and once in a project.
    run(&admin, format!(
        "UPDATE brigalow.people SET seen_at=now()-interval '1 day' WHERE org_id='{org}';
         INSERT INTO brigalow.people (org_id,actor,name,seen_at,groups) VALUES ('{org}','pat','Pat',now()-interval '1 day',ARRAY['{}']);
         INSERT INTO brigalow.people (org_id,actor,name,seen_at,group_roles)
             SELECT '{org}', 'w'||n, 'Wide '||n, now(), '{{approver}}' FROM generate_series(1,120) n;
         INSERT INTO brigalow.people (org_id,actor,name,seen_at) SELECT '{org}', 'p'||n, 'Person '||n, now() FROM generate_series(1,120) n;
         INSERT INTO brigalow.project_roles (org_id,actor,role,project_id,source,given_by)
             SELECT '{org}', who, 'approver', '{project}', 'given', 'x' FROM (SELECT 'p'||n FROM generate_series(1,120) n UNION ALL SELECT 'pat') a(who);",
        key("reviewers"),
    )).await;
    let rule = |approvers| brigalow_core::approvals::Rule {
        approvers,
        required: 1,
        ttl_seconds: 60,
    };
    let able = tenant.approvers(&[key("reviewers")]).await.unwrap();
    let by_group = rule(vec![named]);
    let mut found: Vec<_> = able.of_for(project, &by_group).collect();
    found.sort();
    assert_eq!(found, ["ann", "pat"]);
    // Without one, the list is what it was.
    let able = tenant.approvers(&[]).await.unwrap();
    assert_eq!(able.of(project).count(), 200);
    assert!(!able.everybody().any(|a| ["ann", "pat"].contains(&&**a)));
    store.close().await;
    admin.close().await;
}

/// AT-APR-09: a request that waited before migration 44 is decided by the same people as before, and what 1.122 asks the database
/// still works afterwards, while both versions run.
#[tokio::test]
async fn at_apr_09_an_upgrade_changes_nothing_without_a_group() {
    use brigalow_core::{approvals::Decision::Approve, policy::RequestState};
    // 1.122's own statements, as they are in its source.
    const SIGNS_IN: &str = "INSERT INTO brigalow.people (org_id,actor,name,login,group_roles,groups_left_out,seen_at)
             VALUES ($1,$2,$3,$4,$5,$6,least(clock_timestamp(),to_timestamp($7::double precision)))
             ON CONFLICT (org_id,actor) DO UPDATE SET
                 name=CASE WHEN $8 OR people.name=people.login THEN excluded.name ELSE people.name END,
                 login=coalesce(excluded.login,people.login),
                 group_roles=excluded.group_roles, groups_left_out=excluded.groups_left_out, seen_at=excluded.seen_at
             WHERE people.seen_at <= excluded.seen_at";
    const STANDING: &str = "CASE WHEN coalesce(x.blocked,false) THEN 'blocked'
              WHEN NOT 'approver'=ANY(coalesce(p.group_roles,'{}')||coalesce(x.roles,'{}'))
               AND NOT EXISTS (SELECT 1 FROM brigalow.project_roles j WHERE j.org_id=p.org_id AND j.actor=p.actor
                   AND j.role='approver' AND j.project_id=$4) THEN 'no_role' END";
    let lapsed = format!("SELECT actor, why FROM (SELECT a.actor, coalesce({STANDING}, CASE WHEN coalesce(p.seen_at,'-infinity') < clock_timestamp() - make_interval(hours=>$3) THEN 'not_confirmed' END) AS why FROM unnest($2::text[]) a(actor)
               LEFT JOIN brigalow.people p ON p.org_id=$1 AND p.actor=a.actor
               LEFT JOIN brigalow.access x ON x.org_id=$1 AND x.actor=a.actor) s
             WHERE why IS NOT NULL ORDER BY actor");
    let _guard = DB_SERIAL.lock().await;
    let db = Before::new().await;
    Before::steps(44).run(&db.old).await.unwrap();
    let (org, project) = (Uuid::new_v4(), Uuid::new_v4());
    run(&db.old, format!("INSERT INTO brigalow.organisations VALUES ('{org}','Old'); INSERT INTO brigalow.projects VALUES ('{org}','{project}','Payroll');")).await;
    let login = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
    let store = Store::connect(login.database(&db.name)).await.unwrap();
    let tenant = store.whole(org, brigalow_store::Why::Tests);
    let anyone = group_policy(&tenant, project, "anyone", vec!["role:approver".into()], 2).await;
    let named = group_policy(
        &tenant,
        project,
        "named",
        ["ann", "bob"].map(String::from).into(),
        2,
    )
    .await;
    let waiting = [
        asks(&tenant, org, project, anyone).await,
        asks(&tenant, org, project, named).await,
    ];
    // Back to what 1.122 has. Nothing in a policy or a request is different, so only the column goes.
    run(&db.old, "ALTER TABLE brigalow.people DROP COLUMN groups; DELETE FROM _sqlx_migrations WHERE version=44;".into()).await;
    let server = db.server().await;
    let signs_in = |who: &'static str, role: &'static str| {
        let server = server.clone();
        async move {
            let mut tx = server.begin().await.unwrap();
            as_server(&mut tx, org).await;
            sqlx::query(SIGNS_IN)
                .bind(org)
                .bind(who)
                .bind(who)
                .bind(None::<String>)
                .bind([role].map(String::from).to_vec())
                .bind(false)
                .bind(i64::from(i32::MAX))
                .bind(true)
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    for who in ["ann", "bob", "cat"] {
        signs_in(who, "approver").await;
    }
    Before::steps(44).run(&db.old).await.unwrap();

    let decides = |who: &str, id| {
        let (tenant, who) = (&tenant, approver(org, who, &[]));
        async move { tenant.decide(&who, id, Approve, None, true).await }
    };
    for id in waiting {
        let first = decides("ann", id).await.unwrap();
        assert_eq!(first.state, RequestState::AwaitingApproval);
    }
    // Cat isn't named by the second one, and that's still what decides.
    assert!(matches!(
        decides("cat", waiting[1]).await,
        Err(Error::Forbidden)
    ));
    assert_eq!(
        decides("cat", waiting[0]).await.unwrap().state,
        RequestState::Signing
    );
    assert_eq!(
        decides("bob", waiting[1]).await.unwrap().state,
        RequestState::Signing
    );
    let facts = tenant.fixed_facts(waiting[1]).await.unwrap().unwrap().1;
    assert!(
        facts.iter().all(|(_, yes, gone)| *yes && !gone),
        "{facts:?}"
    );

    // A server that hasn't been upgraded yet lets people in, and looks at who approved.
    signs_in("ann", "submitter").await;
    signs_in("new", "approver").await;
    let mut tx = server.begin().await.unwrap();
    as_server(&mut tx, org).await;
    let all: Vec<(String, String)> = sqlx::query_as(sqlx::AssertSqlSafe(lapsed))
        .bind(org)
        .bind(["ann", "bob", "new"].map(String::from).to_vec())
        .bind(12)
        .bind(project)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    assert_eq!(all, [("ann".to_string(), "no_role".to_string())]);
    tx.commit().await.unwrap();
    assert!(kept(&db.old, org, "new").await.is_empty());
    server.close().await;
    store.close().await;
    db.close().await;
}
/// What the server says before it asks the database anything.
async fn as_server(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, org: Uuid) {
    sqlx::query("SELECT set_config('brigalow.org_id',$1,true), set_config('brigalow.reach','all',true), set_config('brigalow.projects','',true), set_config('brigalow.person','',true), set_config('brigalow.requests','all',true)")
        .bind(org.to_string())
        .execute(&mut **tx)
        .await
        .unwrap();
}

/// AT-APR-09 (store): migration 0044 grants under `brigalow_app`, tenant RLS on `people.groups`,
/// stale-`confirmed` timestamp preservation, `Approvers::of_for`, and `lapsed` with `left_group`.
#[tokio::test]
async fn at_apr_09_person_groups_migration_rls_and_lapsing() {
    use brigalow_core::{
        approvals::{Decision, Rule},
        keys::DigestAlgorithm,
        policy::{Format, RequestState, Submission},
        rbac::{Principal, Role},
    };

    let _guard = DB_SERIAL.lock().await;
    let login = options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
    let admin = PgPool::connect_with(login).await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    website_login(&admin).await;

    let (org_a, org_b) = (Uuid::new_v4(), Uuid::new_v4());
    let (proj_a1, proj_a2, proj_b) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    run(
        &admin,
        format!(
            "INSERT INTO brigalow.organisations VALUES ('{org_a}','Org A'), ('{org_b}','Org B');
             INSERT INTO brigalow.projects VALUES ('{org_a}','{proj_a1}','Payroll'), ('{org_a}','{proj_a2}','Finance');"
        ),
    )
    .await;

    let app = options("brigalow_runtime", "BRIGALOW_TEST_APP_PASSWORD_FILE");
    let store = Store::connect(app).await.unwrap();
    let ta = store.whole(org_a, brigalow_store::Why::Tests);
    let tb = store.whole(org_b, brigalow_store::Why::Tests);

    // Only groups that a policy names are kept.
    run(
        &admin,
        format!("INSERT INTO brigalow.projects VALUES ('{org_b}','{proj_b}','Payroll');"),
    )
    .await;
    let all = ["sec-a", "shared", "stale-group", "other"]
        .map(entry)
        .to_vec();
    group_policy(&ta, proj_a1, "names-all", all, 1).await;
    group_policy(&tb, proj_b, "names-b", vec![entry("sec-b")], 1).await;

    let t_new = ta.clock().await.unwrap() - 60;
    let t_old = t_new - 3600;

    // Insert + update `groups` under `brigalow_app` (proves `GRANT UPDATE (groups)`).
    ta.remember_sign_in(
        "alice",
        "Alice",
        true,
        Some("alice@a.test"),
        (&[], &[(Role::Approver, proj_a1)]),
        &[key("sec-a"), key("shared")],
        false,
        t_new,
    )
    .await
    .unwrap();
    assert_eq!(
        ta.person_groups("alice").await.unwrap(),
        [key("sec-a"), key("shared")]
    );

    // Tenant RLS: org B cannot see org A's `people.groups` for the same actor name.
    assert!(tb.person_groups("alice").await.unwrap().is_empty());
    tb.remember_sign_in(
        "alice",
        "Alice B",
        true,
        Some("alice@b.test"),
        (&[Role::Approver], &[]),
        &[key("sec-b")],
        false,
        t_new,
    )
    .await
    .unwrap();
    assert_eq!(tb.person_groups("alice").await.unwrap(), [key("sec-b")]);
    assert_eq!(
        ta.person_groups("alice").await.unwrap(),
        [key("sec-a"), key("shared")]
    );

    // Stale `confirmed` timestamp must preserve newer `people.groups` and `groups_left_out`.
    ta.remember_sign_in(
        "alice",
        "Alice",
        true,
        Some("alice@a.test"),
        (&[], &[(Role::Approver, proj_a1)]),
        &[key("stale-group")],
        true,
        t_old,
    )
    .await
    .unwrap();
    assert_eq!(
        ta.person_groups("alice").await.unwrap(),
        [key("sec-a"), key("shared")]
    );

    // `groups_left_out = true` with a newer timestamp clears `person_groups` (fail closed).
    let t_newer = t_new + 10;
    ta.remember_sign_in(
        "alice",
        "Alice",
        true,
        Some("alice@a.test"),
        (&[], &[(Role::Approver, proj_a1)]),
        &[key("sec-a")],
        true,
        t_newer,
    )
    .await
    .unwrap();
    assert!(ta.person_groups("alice").await.unwrap().is_empty());

    // Restore Alice into sec-a, add Bob (sec-a, Payroll), Cara (other, Payroll), Dan (sec-a, Finance).
    let t_now = i64::from(i32::MAX);
    for (actor, proj, grp) in [
        ("alice", proj_a1, "sec-a"),
        ("bob", proj_a1, "sec-a"),
        ("cara", proj_a1, "other"),
        ("dan", proj_a2, "sec-a"),
    ] {
        ta.remember_sign_in(
            actor,
            actor,
            true,
            Some(&format!("{actor}@a.test")),
            (&[], &[(Role::Approver, proj)]),
            &[key(grp)],
            false,
            t_now,
        )
        .await
        .unwrap();
    }

    // `Approvers::of_for` filters by BOTH project role AND group membership.
    let rule = Rule {
        approvers: vec![entry("sec-a")],
        required: 2,
        ttl_seconds: 3600,
    };
    let approvers = ta.approvers(&[key("sec-a")]).await.unwrap();
    let mut matching: Vec<&str> = approvers
        .of_for(proj_a1, &rule)
        .map(String::as_str)
        .collect();
    matching.sort_unstable();
    assert_eq!(matching, ["alice", "bob"]);

    // `decide` + `lapsed` with `"left_group"` when Alice leaves `sec-a` while keeping Approver role.
    let pol_id = group_policy(&ta, proj_a1, "grp-store", rule.approvers, 2).await;
    let req_id = Uuid::new_v4();
    let sender = Principal {
        org_id: org_a,
        actor: "sub".into(),
        credential_owner: None,
        roles: vec![Role::Submitter],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: vec![],
    };
    let sub = Submission {
        request_id: req_id,
        policy: pol_id,
        digest_alg: DigestAlgorithm::Sha256,
        digest: vec![1; 32],
        artifact_name: "Test.ps1".into(),
        format: Format::Raw,
        metadata: Default::default(),
    };
    ta.prepare_sign(&sender, proj_a1, sub, true).await.unwrap();

    let mk_approver = |actor: &str, groups: &[&str]| Principal {
        org_id: org_a,
        actor: actor.into(),
        credential_owner: None,
        roles: vec![],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: [(proj_a1, vec![Role::Approver])].into(),
        groups: groups.iter().map(|g| key(g)).collect(),
    };
    let alice_p = mk_approver("alice", &["sec-a"]);
    let bob_p = mk_approver("bob", &["sec-a"]);
    assert_eq!(
        ta.decide(&alice_p, req_id, Decision::Approve, None, true)
            .await
            .unwrap()
            .state,
        RequestState::AwaitingApproval
    );

    // Alice signs in again without `sec-a`, still holding Approver in Payroll.
    ta.remember_sign_in(
        "alice",
        "alice",
        true,
        Some("alice@a.test"),
        (&[], &[(Role::Approver, proj_a1)]),
        &[key("other")],
        false,
        t_now,
    )
    .await
    .unwrap();
    let after_bob = ta
        .decide(&bob_p, req_id, Decision::Approve, None, true)
        .await
        .unwrap();
    assert_eq!(after_bob.state, RequestState::AwaitingApproval);
    let log = ta.audit_page(0, 1000).await.unwrap();
    let lapsed = log
        .iter()
        .find(|e| e.action == "approval.lapsed" && e.subject == req_id.to_string())
        .expect("expected approval.lapsed");
    assert_eq!(
        (&lapsed.details["approver"], &lapsed.details["reason"]),
        (
            &serde_json::json!("alice"),
            &serde_json::json!("left_group")
        )
    );

    store.close().await;
    admin.close().await;
}
