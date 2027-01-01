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

#[tokio::test]
async fn at_ten_01_store_isolation_and_atomic_audit() {
    let _guard = DB_SERIAL.lock().await;
    let admin_options = options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE");
    let admin = PgPool::connect_with(admin_options.clone()).await.unwrap();
    MIGRATOR.run(&admin).await.unwrap();
    let password =
        std::fs::read_to_string(std::env::var("BRIGALOW_TEST_APP_PASSWORD_FILE").unwrap()).unwrap();
    let sql: String = sqlx::query_scalar("SELECT format('CREATE ROLE brigalow_runtime LOGIN IN ROLE brigalow_app PASSWORD %L', $1::text)")
        .bind(&password).fetch_one(&admin).await.unwrap();
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='brigalow_runtime')",
    )
    .fetch_one(&admin)
    .await
    .unwrap();
    if !exists {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&admin)
            .await
            .map_err(|_| "cannot provision test login")
            .unwrap();
    }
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
