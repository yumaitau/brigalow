#![cfg(feature = "integration")]
use brigalow_store::{
    admin::{Admin, Error},
    schema_current, Store,
};
use sqlx::{
    postgres::{PgConnectOptions, PgSslMode},
    ConnectOptions, PgPool,
};
use uuid::Uuid;
fn options(owner: bool) -> PgConnectOptions {
    let password = std::fs::read_to_string(
        std::env::var(if owner {
            "BRIGALOW_TEST_ADMIN_PASSWORD_FILE"
        } else {
            "BRIGALOW_TEST_APP_PASSWORD_FILE"
        })
        .unwrap(),
    )
    .unwrap();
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
        .username(if owner {
            "postgres"
        } else {
            "brigalow_runtime"
        })
        .password(&password)
        .disable_statement_logging()
}
#[tokio::test]
async fn at_ops_04_owner_bootstrap_and_schema_readiness() {
    let admin = Admin::connect(options(true)).await.unwrap();
    admin.migrate().await.unwrap();
    admin.migrate().await.unwrap();
    let org = Uuid::new_v4();
    assert!(admin.create_org(org, "bootstrap test").await.unwrap());
    assert!(!admin.create_org(org, "bootstrap test").await.unwrap());
    assert!(matches!(
        admin.create_org(org, "rename forbidden").await,
        Err(Error::Conflict)
    ));
    let owner = PgPool::connect_with(options(true)).await.unwrap();
    // Tests run independently of foundations.rs; create the restricted login once if needed.
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='brigalow_runtime')",
    )
    .fetch_one(&owner)
    .await
    .unwrap();
    if !exists {
        let password =
            std::fs::read_to_string(std::env::var("BRIGALOW_TEST_APP_PASSWORD_FILE").unwrap())
                .unwrap();
        let sql: String = sqlx::query_scalar("SELECT format('CREATE ROLE brigalow_runtime LOGIN IN ROLE brigalow_app PASSWORD %L', $1::text)").bind(password).fetch_one(&owner).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&owner)
            .await
            .map_err(|_| "test role creation failed")
            .unwrap();
    }
    assert!(matches!(
        Admin::connect(options(false)).await,
        Err(Error::UnsafeRole)
    ));
    let runtime = Store::connect(options(false)).await.unwrap();
    let events = runtime
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, "organisation.created");
    // A slip in the name can be put right, and the log says what it was.
    assert_eq!(admin.rename_org(org, "Bootstrap Test").await, Ok(true));
    assert_eq!(admin.rename_org(org, "Bootstrap Test").await, Ok(false));
    assert_eq!(admin.rename_org(org, " ").await, Err(Error::Invalid));
    assert_eq!(
        admin.rename_org(Uuid::new_v4(), "x").await,
        Err(Error::NoOrganisation)
    );
    let events = runtime
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1].action, "organisation.renamed");
    assert_eq!(events[1].details["before"], "bootstrap test");
    // After a restore, the log says where it starts again, once. The list of signed files can then say what it may not know.
    assert_eq!(
        runtime
            .whole(org, brigalow_store::Why::Tests)
            .moved_to_a_copy()
            .await
            .unwrap(),
        None
    );
    assert_eq!(admin.note_moved(org).await, Ok(true));
    assert_eq!(admin.note_moved(org).await, Ok(false));
    assert_eq!(
        admin.note_moved(Uuid::new_v4()).await,
        Err(Error::NoOrganisation)
    );
    let events = runtime
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 10)
        .await
        .unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[2].action, "database.moved");
    assert_eq!(events[2].details["last_entry"], 2);
    assert_eq!(
        runtime
            .whole(org, brigalow_store::Why::Tests)
            .moved_to_a_copy()
            .await
            .unwrap(),
        Some(events[2].at / 1000)
    );
    let mut tx = owner.begin().await.unwrap();
    assert!(schema_current(&mut tx).await.unwrap());
    sqlx::query("DELETE FROM public._sqlx_migrations WHERE version=9")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(!schema_current(&mut tx).await.unwrap());
    tx.rollback().await.unwrap();
    let mut tx = owner.begin().await.unwrap();
    sqlx::query("UPDATE public._sqlx_migrations SET checksum='bad'::bytea WHERE version=9")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(!schema_current(&mut tx).await.unwrap());
    tx.rollback().await.unwrap();
    let pool = PgPool::connect_with(options(false)).await.unwrap();
    assert!(sqlx::query("DELETE FROM public._sqlx_migrations")
        .execute(&pool)
        .await
        .is_err());
    pool.close().await;
    runtime.close().await;
    admin.close().await;
    owner.close().await;
}
/// Each of these used to say the same thing, in the middle of an installation or an upgrade.
#[tokio::test]
async fn at_ops_04_operators_are_told_what_went_wrong() {
    let admin = Admin::connect(options(true)).await.unwrap();
    admin.migrate().await.unwrap();
    let why = |o| async { Admin::connect(o).await.err().unwrap() };
    let password = "not-the-password-in-this-test";
    let refused = why(options(true).password(password)).await;
    assert_eq!(refused, Error::Login);
    assert!(!refused.to_string().contains(password));
    assert_eq!(
        why(options(true).database("nothing_here")).await,
        Error::NoDatabase
    );
    // Port 9 is the discard service, which nothing here runs.
    assert_eq!(why(options(true).port(9)).await, Error::Unreachable);
    let dir = tempfile::tempdir().unwrap();
    let other = dir.path().join("ca.crt");
    let made = std::process::Command::new("openssl")
        .args("req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=another -keyout /dev/null -out".split(' '))
        .arg(&other)
        .output()
        .unwrap();
    assert!(made.status.success());
    assert_eq!(why(options(true).ssl_root_cert(&other)).await, Error::Tls);

    let missing = options(true).ssl_root_cert(dir.path().join("missing.crt"));
    assert_eq!(why(missing).await, Error::Tls);
    // A name that doesn't exist isn't a certificate problem.
    let nowhere = options(true).host("database.invalid");
    assert_eq!(why(nowhere).await, Error::Unreachable);

    // One that nobody has set up.
    let name = format!("admin_{}", Uuid::new_v4().simple());
    let owner = PgPool::connect_with(options(true)).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
        .execute(&owner)
        .await
        .unwrap();
    let empty = Admin::connect(options(true).database(&name)).await.unwrap();
    let (org, project) = (Uuid::new_v4(), Uuid::new_v4());
    assert_eq!(empty.create_org(org, "o").await, Err(Error::NotSetUp));
    assert_eq!(
        empty.create_project(org, project, "p").await,
        Err(Error::NotSetUp)
    );
    // The first update makes roles, which the whole server shares and already has. So here it fails partway.
    let failed = empty.migrate().await;
    assert_eq!(failed, Err(Error::Update(1, Some("42710".into()))));
    // The list of updates alone is enough to tell that it isn't this version's. Nothing else may be made there.
    let pool = PgPool::connect_with(options(true).database(&name))
        .await
        .unwrap();
    for (version, wrong) in [(999_999, Error::Newer), (1, Error::Different(1))] {
        for sql in [
            "DROP TABLE IF EXISTS public._sqlx_migrations",
            "CREATE TABLE public._sqlx_migrations(version bigint PRIMARY KEY, description text NOT NULL, installed_on timestamptz NOT NULL DEFAULT now(), success boolean NOT NULL, checksum bytea NOT NULL, execution_time bigint NOT NULL)",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        sqlx::query("INSERT INTO public._sqlx_migrations(version, description, success, checksum, execution_time) VALUES($1, 'x', true, 'bad', 0)")
            .bind(i64::from(version))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(empty.migrate().await, Err(wrong));
        let made: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname='brigalow')",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!made);
    }
    pool.close().await;
    empty.close().await;
    sqlx::query(sqlx::AssertSqlSafe(format!("DROP DATABASE {name}")))
        .execute(&owner)
        .await
        .unwrap();
    owner.close().await;

    let project_in = |org, name: &'static str| admin.create_project(org, project, name);
    assert_eq!(project_in(org, "p").await, Err(Error::NoOrganisation));
    assert_eq!(
        admin.create_org(org, "two\nlines").await,
        Err(Error::Invalid)
    );
    assert_eq!(admin.create_org(org, "o").await, Ok(true));
    assert_eq!(project_in(org, "p").await, Ok(true));
    assert_eq!(project_in(org, "p").await, Ok(false));
    assert_eq!(project_in(org, "q").await, Err(Error::Conflict));
    admin.close().await;
}
