//! Two sites for the tests that look for leaks. Both have team B, the Finance people. Only one has team A, Payroll, with one of
//! everything. Each is a database of its own, and the one with Payroll starts as a copy of the other. So whatever team B sees
//! there, and not on the other, comes from Payroll.
//!
//! Each test runs twice. In `teams.rs` both teams are in one organisation, and their people only have roles in their team's project.
//! In `organisations.rs` each team is an organisation.
use super::alerts::Outside;
use super::TOGETHER;
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::rbac::Principal;
use brigalow_crypto::artifact;
use brigalow_server::{feeds, intake, threats};
use brigalow_store::{Whole, Why};
use sha2::{Digest, Sha256};
use sqlx::AssertSqlSafe;
use std::collections::BTreeSet;

pub(crate) const HOUR: i64 = 3600;
pub(crate) const DAY: i64 = 24 * HOUR;
/// What both teams have: a file with the same name and the same bytes.
pub(crate) const SHARED: &str = "Monthly-Report.ps1";
pub(crate) const SAME: &str = "# The same for everybody\r\nGet-Date\r\n";
/// Another one, that somebody has stopped. Where there are two teams, that was team A, and team B's copy was stopped with it.
pub(crate) const TWICE: &str = "Stopped-Twice.ps1";
pub(crate) const ALSO_SAME: &str = "# Also the same for everybody\r\nGet-Date\r\n";
pub(crate) const FEED: &str = "Example CERT";

pub(crate) struct Team {
    /// Every word of the team's starts with this, and nothing else has it.
    pub mark: &'static str,
    /// Every ID of the team's starts with this.
    start: u32,
}
pub(crate) const A: Team = Team {
    mark: "quokka",
    start: 0xa5a5_a5a5,
};
pub(crate) const B: Team = Team {
    mark: "bilby",
    start: 0xb6b6_b6b6,
};
/// An ID that nothing has.
pub(crate) const NOTHING: Uuid = Uuid::from_u128(0xdead_dead_0000_4000_8000_dead_dead_dead);

/// Signed files, each with something else about it.
const SIGNED: [&str; 13] = [
    "signed",
    "collected",
    "handed",
    "held",
    "released",
    "stopped",
    "unread",
    "harmful",
    "listed",
    "cleared",
    "due",
    "overdue",
    "old",
];
/// Files that wait for a reviewer.
const WAITING: [&str; 12] = [
    "waiting",
    "closing",
    "built",
    "foldered",
    "nobody",
    "lapsed",
    "keyless",
    "queued",
    // Every other kind of file that somebody can upload.
    "module",
    "formatting",
    "workbook",
    "installer",
];
/// Files that weren't signed, or aren't yet.
const ENDED: [&str; 12] = [
    "rejected",
    "mistaken",
    "withdrawn",
    "expired",
    "failed",
    "infected",
    "unchecked",
    "scanning",
    "interrupted",
    "program",
    "foldersigned",
    // From somebody who has lost every role since.
    "parting",
];
/// Requests that no file came with, only a fingerprint: from a command line or a build. One in every state, and each way to sign.
/// Anybody with a role for the whole organisation sees these in every project, which goes for no file.
pub(crate) const REQUESTS: [&str; 9] = [
    "artifact",
    "cliwaiting",
    "cligating",
    "clisigning",
    "clisigned",
    "clifailed",
    "clirejected",
    "cliexpired",
    "clirelease",
];
/// Keys have no name, only an ID. One for every purpose and in every state, besides the ones that sign files.
pub(crate) const KEYS: [&str; 6] = [
    "testkey",
    "releasekey",
    "attestkey",
    "newkey",
    "certifiedkey",
    "retiredkey",
];
/// The rest of what a team has.
const OTHERS: [&str; 47] = [
    "project",
    "sender",
    "approver",
    "owner",
    "auditor",
    "manager",
    "code",
    "finding",
    "harm",
    "origin",
    "ticket",
    "folder",
    "donefolder",
    "folderticket",
    "leftout",
    "repository",
    "branch",
    "workflow",
    "run",
    "collectorticket",
    "review",
    "auto",
    "clireview",
    "cliauto",
    "releasing",
    "named",
    "offline",
    "proposal",
    "claim",
    "window",
    "otherwindow",
    "address",
    "entry",
    "approvereason",
    "rejectreason",
    "mistakereason",
    "withdrawreason",
    "stopreason",
    "holdreason",
    "endreason",
    "neededreason",
    "certificate",
    "oldproject",
    "teamgroup",
    "otherproposal",
    // Somebody who came from the other team, and somebody who has no role any more.
    "mover",
    "leaver",
];
/// What belongs to a whole organisation. Payroll has these only while it's an organisation of its own.
const ORGANISATION: [&str; 4] = ["organisation", "admin", "custodian", "newcomer"];

impl Team {
    pub(crate) fn org(&self) -> Uuid {
        match TOGETHER {
            true => B.id(0),
            false => self.id(0),
        }
    }
    /// Whether this team has an organisation to itself.
    pub(crate) fn alone(&self) -> bool {
        self.org() == self.id(0)
    }
    fn id(&self, n: u8) -> Uuid {
        let [a, b, c, d] = self.start.to_be_bytes();
        Uuid::from_fields(self.start, 0, 0x4000, &[0x80, 0, a, b, c, d, 0, n])
    }
    /// How every ID of the team's starts.
    pub(crate) fn ids(&self) -> String {
        format!("{:08x}", self.start)
    }
    fn all() -> impl Iterator<Item = &'static str> {
        let things = SIGNED.iter().chain(&WAITING).chain(&ENDED);
        let things = things.chain(&REQUESTS).chain(&KEYS);
        things.chain(&OTHERS).chain(&ORGANISATION).copied()
    }
    /// Every file, by its word.
    pub(crate) fn files() -> impl Iterator<Item = &'static str> {
        SIGNED.into_iter().chain(WAITING).chain(ENDED)
    }
    /// Every word that somebody who sees the whole organisation has to find.
    pub(crate) fn words(&self) -> Vec<String> {
        let theirs = Self::all().filter(|w| !KEYS.contains(w));
        let theirs = theirs.filter(|w| self.alone() || !ORGANISATION.contains(w));
        theirs.map(|w| self.word(w)).collect()
    }
    /// A word that's nowhere else.
    pub(crate) fn word(&self, what: &str) -> String {
        assert!(Self::all().any(|w| w == what), "{what} isn't in the lists");
        format!("{}{what}", self.mark)
    }
    /// The ID of the thing with this word.
    pub(crate) fn thing(&self, what: &str) -> Uuid {
        let n = Self::all().position(|w| w == what).expect(what);
        self.id(u8::try_from(n).unwrap() + 1)
    }
    pub(crate) fn shared(&self) -> Uuid {
        self.id(250)
    }
    pub(crate) fn copied(&self) -> Uuid {
        self.id(249)
    }
    /// Its API token's ID.
    pub(crate) fn token(&self) -> Uuid {
        self.id(251)
    }
    pub(crate) fn actor(&self, who: &str) -> String {
        match who {
            "collector" => format!("api:{}", self.token()),
            _ => format!("{}-{who}", self.mark),
        }
    }
    /// Whoever looks after the organisation that this team is in.
    fn administrator(&self) -> String {
        let their = if self.alone() { self } else { &B };
        their.actor("admin")
    }
}
pub(crate) struct Person {
    pub team: &'static Team,
    pub who: &'static str,
    roles: &'static [Role],
}
impl Person {
    /// Whether all of their roles are in their team's project. An API token isn't a person, and only reaches one project. It
    /// always did.
    pub(crate) fn limited(&self) -> bool {
        A.org() == B.org() && !ORGANISATION.contains(&self.who) && !self.token()
    }
    pub(crate) fn actor(&self) -> String {
        self.team.actor(self.who)
    }
    pub(crate) fn token(&self) -> bool {
        self.who == "collector"
    }
}
/// Everybody in a team who can sign in, or has a token.
pub(crate) fn people(team: &'static Team) -> Vec<Person> {
    let everybody: [(&'static str, &'static [Role]); 10] = [
        ("sender", &[Role::Submitter]),
        ("approver", &[Role::Approver]),
        ("owner", &[Role::Approver, Role::Submitter]),
        ("auditor", &[Role::Auditor]),
        ("manager", &[Role::ProjectAdmin]),
        ("mover", &[Role::Approver]),
        ("collector", &[Role::Submitter]),
        ("admin", &[Role::OrgAdmin]),
        ("custodian", &[Role::KeyCustodian]),
        ("newcomer", &[]),
    ];
    let here = everybody
        .into_iter()
        .filter(|(who, _)| team.alone() || !ORGANISATION.contains(who));
    here.map(|(who, roles)| Person { team, who, roles })
        .collect()
}
/// Whoever looks for what another team has: everybody in team B, except people who see the whole organisation that both are in.
pub(crate) fn outsiders() -> Vec<Person> {
    let apart = A.org() != B.org();
    let mut all = people(&B);
    all.retain(|p| apart || p.limited() || p.token());
    all
}
/// Whoever can see everything that team A has, between them.
pub(crate) fn insiders() -> Vec<Person> {
    let mut all = people(&A);
    if A.org() == B.org() {
        all.extend(people(&B));
        all.retain(|p| p.team.mark == A.mark || ORGANISATION.contains(&p.who));
    }
    all
}
/// How they're let in, and what their forms need with it. An API token has no second part.
pub(crate) type Pass = (String, String);

struct Made {
    with: String,
    without: String,
    passes: BTreeMap<String, Pass>,
}
/// Every fingerprint and hashed name that only one of the teams has. They look like any other, so without this nobody could say whose
/// one is.
struct Hashes {
    theirs: BTreeSet<String>,
    ours: BTreeSet<String>,
}
static HASHES: std::sync::OnceLock<Hashes> = std::sync::OnceLock::new();
/// The ones that are worked out while the sites are made, and not kept there: of each signed copy.
static SIGNED_COPIES: std::sync::Mutex<Vec<(&str, String)>> = std::sync::Mutex::new(vec![]);
/// What one of team A's hashes becomes before two answers are compared. It has team A's mark in it.
pub(crate) const THEIR_HASH: &str = "quokkahash";
/// Whose hash this is: `None` if it's nobody's, and was only just made.
pub(crate) fn whose_hash(hash: &str) -> Option<&'static Team> {
    let (known, hash) = (HASHES.get()?, hash.to_lowercase());
    match () {
        () if known.theirs.contains(&hash) => Some(&A),
        () if known.ours.contains(&hash) => Some(&B),
        () => None,
    }
}
/// Every hash in a database, in whichever column.
async fn hashes_in(database: &str) -> BTreeSet<String> {
    let admin = PgPool::connect_with(owner(database)).await.unwrap();
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT tablename::text FROM pg_tables WHERE schemaname='brigalow'")
            .fetch_all(&admin)
            .await
            .unwrap();
    let mut found = BTreeSet::new();
    for table in tables {
        let all = format!("SELECT t::text FROM brigalow.{table} t");
        let rows: Vec<String> = sqlx::query_scalar(AssertSqlSafe(all))
            .fetch_all(&admin)
            .await
            .unwrap();
        let words = rows
            .iter()
            .flat_map(|row| row.split(|c: char| !c.is_ascii_hexdigit()));
        found.extend(words.filter(|w| w.len() == 64).map(str::to_lowercase));
    }
    admin.close().await;
    found
}
async fn learn_hashes(made: &Made) {
    let (both, mut ours) = tokio::join!(hashes_in(&made.with), hashes_in(&made.without));
    let mut theirs: BTreeSet<String> = both.difference(&ours).cloned().collect();
    for (team, known) in [(&A, &mut theirs), (&B, &mut ours)] {
        known.extend(people(team).iter().map(|p| auth::hash(&p.actor())));
        let copies = SIGNED_COPIES.lock().unwrap();
        known.extend(
            copies
                .iter()
                .filter(|c| c.0 == team.mark)
                .map(|c| c.1.clone()),
        );
    }
    assert!(theirs.len() > 20 && theirs.is_disjoint(&ours));
    let _ = HASHES.set(Hashes { theirs, ours });
}
/// Made once for all the tests. Each test then works on copies of its own.
static MADE: tokio::sync::OnceCell<Made> = tokio::sync::OnceCell::const_new();

fn options(login: &str, secret: &str, database: &str) -> PgConnectOptions {
    let var = |name: &str| std::env::var(name).expect("run scripts/e2e.sh");
    PgConnectOptions::new()
        .host("127.0.0.1")
        .port(var("BRIGALOW_TEST_DB_PORT").parse().unwrap())
        .ssl_mode(PgSslMode::VerifyFull)
        .ssl_root_cert(var("BRIGALOW_TEST_DB_CA_FILE"))
        .database(database)
        .username(login)
        .password(&std::fs::read_to_string(var(secret)).unwrap())
        .disable_statement_logging()
}
fn owner(database: &str) -> PgConnectOptions {
    options("postgres", "BRIGALOW_TEST_ADMIN_PASSWORD_FILE", database)
}
fn website(database: &str) -> PgConnectOptions {
    options(
        "brigalow_runtime",
        "BRIGALOW_TEST_APP_PASSWORD_FILE",
        database,
    )
}
/// Runs something that isn't allowed inside a transaction, such as making a database.
async fn outside_all(sql: String) {
    let pool = PgPool::connect_with(owner("postgres")).await.unwrap();
    let done = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&pool).await;
    done.unwrap();
    pool.close().await;
}
/// A copy of a whole database. It takes a moment, far less than filling one.
async fn copy(of: &str) -> String {
    let name = format!("walk_{}", Uuid::new_v4().simple());
    outside_all(format!("CREATE DATABASE {name} TEMPLATE {of}")).await;
    name
}
/// The same database as the product makes. Only its two roles are there already: every database on a server shares those.
async fn set_up(database: &str) {
    use sqlx::SqlSafeStr;
    let all = brigalow_store::MIGRATOR.iter().cloned().map(|mut step| {
        let sql = step.sql.as_str().lines();
        let kept: Vec<&str> = sql.filter(|l| !l.starts_with("CREATE ROLE ")).collect();
        step.sql = AssertSqlSafe(kept.join("\n")).into_sql_str();
        step
    });
    let pool = PgPool::connect_with(owner(database)).await.unwrap();
    let steps = sqlx::migrate::Migrator::with_migrations(all.collect());
    steps.run(&pool).await.unwrap();
    pool.close().await;
}
async fn made() -> &'static Made {
    MADE.get_or_init(|| async {
        let without = format!("walk_{}", Uuid::new_v4().simple());
        outside_all(format!("CREATE DATABASE {without}")).await;
        set_up(&without).await;
        let mut passes = BTreeMap::new();
        Box::pin(fill(&without, &B, &mut passes)).await;
        let with = copy(&without).await;
        Box::pin(fill(&with, &A, &mut passes)).await;
        let made = Made {
            with,
            without,
            passes,
        };
        learn_hashes(&made).await;
        made
    })
    .await
}
/// The other systems that this server sends things to. Each has a folder, where it writes down what it got.
pub(crate) struct Receivers {
    _running: Vec<ChildGuard>,
    siem: (tempfile::TempDir, String),
    hooks: (tempfile::TempDir, String),
    sandbox: String,
}
impl Receivers {
    /// With addresses where nothing answers.
    fn away() -> Self {
        let here = || {
            let dir = tempfile::tempdir().unwrap();
            let secret = auth::random_secret();
            for (name, text) in [("secret", secret.as_str()), ("token", "siem-token")] {
                let path = dir.path().join(name);
                std::fs::write(&path, text).unwrap();
                let only_us = std::os::unix::fs::PermissionsExt::from_mode(0o600);
                std::fs::set_permissions(&path, only_us).unwrap();
            }
            (dir, "https://127.0.0.1:9".to_string())
        };
        Self {
            _running: vec![],
            siem: here(),
            hooks: here(),
            sandbox: "http://127.0.0.1:9/".into(),
        }
    }
    async fn working() -> Self {
        let mut all = Self::away();
        for (script, end, status) in [
            ("test_siem.py", &mut all.siem, "200"),
            ("test_notifications.py", &mut all.hooks, "204"),
        ] {
            use std::io::BufRead;
            std::fs::write(end.0.path().join("status"), status).unwrap();
            let var = |name: &str| std::env::var(name).unwrap();
            let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../deploy/dev");
            let child = std::process::Command::new("python3")
                .arg(format!("{folder}/{script}"))
                .arg(var("BRIGALOW_TEST_TLS_CERT_FILE"))
                .arg(var("BRIGALOW_TEST_TLS_KEY_FILE"))
                .arg(end.0.path())
                .stdout(std::process::Stdio::piped())
                .spawn();
            let mut child = ChildGuard(child.unwrap());
            let mut ports = String::new();
            let out = child.0.stdout.take().unwrap();
            std::io::BufReader::new(out).read_line(&mut ports).unwrap();
            let port = ports.split_whitespace().next().unwrap();
            end.1 = format!("https://127.0.0.1:{port}");
            all._running.push(child);
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        all.sandbox = format!("http://{}/", listener.local_addr().unwrap());
        let post = axum::routing::post(super::intake::sandbox);
        let app = Router::new()
            .route("/scan", post)
            .route("/again", axum::routing::post(again));
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        all
    }
    /// What one of them wrote down, a line for each.
    fn lines(folder: &tempfile::TempDir, file: &str) -> Vec<String> {
        let text = std::fs::read_to_string(folder.path().join(file)).unwrap_or_default();
        text.lines().map(String::from).collect()
    }
    /// The entries that an organisation's SIEM got.
    pub(crate) fn logged(&self, org: Uuid) -> Vec<String> {
        Self::lines(&self.siem.0, &format!("{org}.jsonl"))
    }
    pub(crate) fn hooked(&self) -> Vec<Value> {
        let lines = Self::lines(&self.hooks.0, "events.jsonl").into_iter();
        lines.map(|l| serde_json::from_str(&l).unwrap()).collect()
    }
}
/// Looks at signed files again, and finds something in the ones that are called `signed`.
async fn again(axum::Json(input): axum::Json<Value>) -> axum::Json<Value> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let files = input["files"].as_array().unwrap().iter().map(|file| {
        let content = STANDARD.decode(file["content"].as_str().unwrap()).unwrap();
        let bad = file["name"].as_str().unwrap().ends_with("signed.ps1");
        json!({"id":file["id"],"sha256":format!("{:x}", Sha256::digest(content)),"completed":true,
            "infected":bad.then_some("Later.Virus"),"findings":[],"not_exercised":[],"windows_reads":[]})
    });
    axum::Json(
        json!({"version":1,"nonce":input["nonce"],"kit":"rules 2","files":files.collect::<Vec<_>>(),
        "rules":{"id":"later2","starts":2}}),
    )
}
pub(crate) struct Site {
    database: String,
    pub store: Store,
    /// The database's owner, who sees every row.
    pub admin: PgPool,
    pub state: AppState,
    pub router: Router,
    pub outside: Outside,
    pub receivers: Receivers,
    passes: &'static BTreeMap<String, Pass>,
}
/// The site with both teams, and the one that never had Payroll.
pub(crate) async fn both() -> (Site, Site) {
    open_both([Receivers::away(), Receivers::away()]).await
}
/// The same, with a SIEM, a webhook receiver and a sandbox that answer, for the jobs that need one.
pub(crate) async fn both_working() -> (Site, Site) {
    let (one, other) = tokio::join!(Receivers::working(), Receivers::working());
    open_both([one, other]).await
}
/// Only the site with both teams.
pub(crate) async fn with_both() -> Site {
    let made = made().await;
    Box::pin(Site::open(
        &made.with,
        &[&A, &B],
        &made.passes,
        Receivers::away(),
    ))
    .await
}
/// The website's store. On a busy computer, opening a connection alone can take longer than the three seconds that a request waits. One
/// site would say that it's too busy, and the other wouldn't.
async fn patient(database: &str) -> Store {
    let limits = brigalow_store::Limits {
        connection: std::time::Duration::from_secs(60),
        ..Default::default()
    };
    let store = Store::connect_within(website(database), limits);
    store.await.unwrap()
}
async fn open_both([one, other]: [Receivers; 2]) -> (Site, Site) {
    let made = made().await;
    let with = Box::pin(Site::open(&made.with, &[&A, &B], &made.passes, one)).await;
    let without = Box::pin(Site::open(&made.without, &[&B], &made.passes, other)).await;
    (with, without)
}
impl Site {
    async fn open(
        of: &str,
        teams: &[&'static Team],
        passes: &'static BTreeMap<String, Pass>,
        receivers: Receivers,
    ) -> Self {
        let database = copy(of).await;
        let admin = PgPool::connect_with(owner(&database)).await.unwrap();
        // Another test may have made the sites minutes ago, and some pages want a sign-in from just now.
        sqlx::query("UPDATE brigalow.credentials SET made_at=clock_timestamp(), active_at=clock_timestamp() WHERE kind='session'")
            .execute(&admin)
            .await
            .unwrap();
        let store = patient(&database).await;
        let outside = tokio::task::block_in_place(Outside::start);
        let state = state(&store, teams, &outside, &receivers);
        Self {
            database,
            store,
            admin,
            router: application(state.clone()),
            state,
            outside,
            receivers,
            passes,
        }
    }
    /// As if these people had just signed in. Some decisions want a sign-in from the last five minutes, and on a slow computer a walk takes
    /// longer than that. `confirm.rs` has the tests of a sign-in that's too old.
    pub(crate) async fn just_signed_in(&self, people: &[Person]) {
        let actors: Vec<String> = people.iter().map(Person::actor).collect();
        sqlx::query(
            "UPDATE brigalow.credentials SET made_at=clock_timestamp(), active_at=clock_timestamp()
             WHERE kind='session' AND principal->>'actor'=ANY($1)",
        )
        .bind(actors)
        .execute(&self.admin)
        .await
        .unwrap();
    }
    pub(crate) fn pass(&self, who: &Person) -> &'static Pass {
        &self.passes[&who.actor()]
    }
    /// Gives a team enough of everything for a second page. Theirs take turns with the other team's, so a list that's cut off before
    /// somebody's own are picked out has too few.
    pub(crate) async fn lengthen(&self, team: &Team) {
        let (mark, start) = (team.mark, team.ids());
        let shift = if team.mark == A.mark { 3 } else { 0 };
        let id = format!("('{start}-0002-4000-8000-'||lpad(to_hex(KIND+g),12,'0'))::uuid");
        for (kind, what, many) in [
            (0, "collected", 130),
            (1000, "waiting", 60),
            (2000, "rejected", 60),
            (3000, "cliwaiting", 60),
            (4000, "clirejected", 60),
        ] {
            let (id, from) = (id.replace("KIND", &kind.to_string()), team.thing(what));
            let name = format!("'{mark}long{what}'||g||'.ps1'");
            let earlier = format!("(g*7+{shift})*interval '1 minute'");
            for (table, key, changes) in [
                ("script_intakes", "id", format!(
                    "jsonb_build_object('id',{id},'created_at',t.created_at-{earlier},'record',t.record||jsonb_build_object('id',{id},'name',{name}))")),
                ("sign_requests", "id", format!(
                    "jsonb_build_object('id',{id},'closed_at',t.closed_at-{earlier},'record',jsonb_set(jsonb_set(t.record,
                         '{{submission,request_id}}',to_jsonb({id})),'{{submission,artifact_name}}',to_jsonb({name})))")),
                ("approval_decisions", "request_id", format!("jsonb_build_object('request_id',{id})")),
            ] {
                let columns: Vec<String> = sqlx::query_scalar(
                    "SELECT quote_ident(column_name::text) FROM information_schema.columns
                     WHERE table_schema='brigalow' AND table_name=$1 AND is_generated='NEVER'",
                )
                .bind(table)
                .fetch_all(&self.admin)
                .await
                .unwrap();
                let values: Vec<String> = columns.iter().map(|c| format!("p.{c}")).collect();
                let sql = format!(
                    "INSERT INTO brigalow.{table} ({}) SELECT {} FROM brigalow.{table} t CROSS JOIN generate_series(1,{many}) g
                     CROSS JOIN LATERAL jsonb_populate_record(NULL::brigalow.{table}, to_jsonb(t)||{changes}) p WHERE t.{key}='{from}'",
                    columns.join(","),
                    values.join(",")
                );
                let done = sqlx::query(AssertSqlSafe(sql)).execute(&self.admin).await;
                done.unwrap_or_else(|why| panic!("{table}: {why}"));
            }
        }
        // A folder shows 200 files at a time.
        let sql = format!(
            "INSERT INTO brigalow.folder_files (org_id,folder_id,path,problem) SELECT '{}','{}','{mark}long'||lpad(g::text,3,'0')||'.bat','Not this kind'
             FROM generate_series(1,210) g",
            team.org(),
            team.thing("folder")
        );
        sqlx::query(AssertSqlSafe(sql))
            .execute(&self.admin)
            .await
            .unwrap();
    }
    /// The website's own login, with nothing between it and the tables.
    pub(crate) async fn website(&self) -> PgPool {
        PgPool::connect_with(website(&self.database)).await.unwrap()
    }
    /// Everything that the store can do in an organisation.
    pub(crate) fn tenant(&self, org: Uuid) -> Whole {
        self.store.whole(org, Why::Tests)
    }
    pub(crate) async fn close(self) {
        self.store.close().await;
        self.admin.close().await;
        outside_all(format!("DROP DATABASE {} WITH (FORCE)", self.database)).await;
    }
}
/// A server with everything turned on that a page can show.
fn state(
    store: &Store,
    teams: &[&'static Team],
    outside: &Outside,
    receivers: &Receivers,
) -> AppState {
    let orgs: BTreeSet<Uuid> = teams.iter().map(|t| t.org()).collect();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let issuer = std::env::var("BRIGALOW_TEST_IDP_URL").unwrap();
    let ca: Option<std::path::PathBuf> =
        Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into());
    let authorities = orgs.iter().map(|org| Authority {
        org_id: *org,
        name: "valid".into(),
        issuer: issuer.clone(),
        jwks_url: format!("{issuer}/jwks"),
        human: Some(HumanConfig {
            scope: auth::default_scope(),
            client_id: "valid".into(),
            authorization_url: format!("{issuer}/authorize"),
            token_url: format!("{issuer}/token"),
            logout_url: None,
            group_roles: BTreeMap::from([("admins".into(), Role::OrgAdmin)]),
            group_projects: teams
                .iter()
                .filter(|t| t.org() == *org)
                .map(|t| auth::GroupProject {
                    group: t.word("teamgroup"),
                    role: Role::Auditor,
                    project: t.thing("project"),
                })
                .collect(),
            subject_claim: auth::default_subject_claim(),
            cli: None,
        }),
        workloads: vec![],
    });
    let config = IdentityConfig {
        public_url: "https://brigalow.test".into(),
        ca_file: ca.clone(),
        authorities: authorities.collect(),
    };
    let bindings = teams.iter().map(|t| {
        serde_json::from_value(
            json!({"org":t.org(),"project":t.thing("project"),"auto_policy":t.word("auto"),
            "review_policy":t.word("review"),"macros":true,"programs":true}),
        )
        .unwrap()
    });
    tokio::task::block_in_place(|| {
        let target = brigalow_server::scanner::Target::Http {
            url: receivers.sandbox.parse().unwrap(),
            windows: None,
            token: "sandbox-token".to_string().into(),
        };
        let scanner = brigalow_server::scanner::Scanner::new(target).unwrap();
        let service = intake::Service::new(bindings.collect(), scanner, 3, 5).unwrap();
        let lists: Vec<_> = orgs.iter().map(|org| outside.feed(*org)).collect();
        let secret =
            |(folder, _): &(tempfile::TempDir, String), name: &str| folder.path().join(name);
        let siem = orgs.iter().map(|org| feeds::Config {
            org: *org,
            name: FEED.into(),
            to: feeds::To::Https {
                url: format!("{}/{org}", receivers.siem.1),
                token_file: secret(&receivers.siem, "token"),
                tls_ca_file: ca.clone(),
            },
        });
        let siem: Vec<_> = siem.collect();
        let hooks = orgs.iter().map(|org| {
            serde_json::from_value(json!({"org":org,"url":format!("{}/notify", receivers.hooks.1),
                "secret_file":secret(&receivers.hooks, "secret"),"tls_ca_file":ca,"events":["all"]}))
            .unwrap()
        });
        let hooks: Vec<_> = hooks.collect();
        let mail = orgs.iter().map(|org| outside.mailer(*org)).collect();
        AppState {
            workers: Default::default(),
            rate_limit: ROOMY,
            store: store.clone(),
            mode: Mode::Lab,
            identity: Some(Identity::new(config, Mode::Lab).unwrap()),
            keys: Some(brigalow_server::keys::KeyService {
                backend: Arc::new(brigalow_crypto::software::Software::new(true).unwrap()),
                id: "test".into(),
                anchors: vec![brigalow_server::keys::Anchor {
                    name: "test CA".into(),
                    tier: brigalow_core::TrustTier::Private,
                    der: std::fs::read(secrets.join("ca.der")).unwrap(),
                }],
            }),
            tsa: None,
            notifications: brigalow_server::notifications::Notifications::new(&hooks).unwrap(),
            gates: Default::default(),
            intake: Some(service),
            portal: brigalow_server::portal::Portal {
                mail,
                feeds: feeds::build(&siem).unwrap(),
                threats: threats::build(&lists).unwrap(),
                ..Default::default()
            },
        }
    })
}
/// Puts one team in a database that may have another already.
async fn fill(database: &str, team: &'static Team, passes: &mut BTreeMap<String, Pass>) {
    let admin = PgPool::connect_with(owner(database)).await.unwrap();
    let store = patient(database).await;
    let fill = Fill {
        signer: Signer::new(),
        t: team,
        tenant: store.whole(team.org(), Why::Tests),
        admin,
        now: made_at(),
    };
    Box::pin(fill.organisation()).await;
    Box::pin(fill.people(passes)).await;
    Box::pin(fill.keys_and_policies()).await;
    Box::pin(fill.files()).await;
    Box::pin(fill.after_signing()).await;
    Box::pin(fill.the_rest(passes)).await;
    // What the server works out every hour: which files somebody has to say something about.
    fill.tenant.refresh_due(&[]).await.unwrap();
    fill.admin.close().await;
    store.close().await;
}
/// When both sites were made.
pub(crate) fn made_at() -> i64 {
    static MADE_AT: std::sync::OnceLock<i64> = std::sync::OnceLock::new();
    *MADE_AT.get_or_init(auth::now)
}
/// As Postgres reads it.
fn at(seconds: i64) -> String {
    let format = &time::format_description::well_known::Rfc3339;
    let time = time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
    time.format(format).unwrap()
}
fn bytes(content: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::from("\\x");
    for b in content {
        write!(text, "{b:02x}").unwrap();
    }
    text
}
/// A key that only signs these files, with OpenSSL. The product makes its own, and that takes seconds.
struct Signer(tempfile::TempDir);
impl Signer {
    fn new() -> Self {
        let made = Self(tempfile::tempdir().unwrap());
        openssl_in(made.0.path(), &["genrsa", "-out", "key", "3072"]);
        let public = [
            "rsa", "-in", "key", "-pubout", "-outform", "DER", "-out", "public",
        ];
        openssl_in(made.0.path(), &public);
        made
    }
    fn public(&self) -> Vec<u8> {
        std::fs::read(self.0.path().join("public")).unwrap()
    }
    fn signs(&self, name: &str, content: &[u8]) -> Vec<u8> {
        let hash = brigalow_core::keys::DigestAlgorithm::Sha256;
        let digest = artifact::digest(name, content, hash).unwrap();
        std::fs::write(self.0.path().join("digest"), digest).unwrap();
        let sign = [
            "pkeyutl",
            "-sign",
            "-inkey",
            "key",
            "-pkeyopt",
            "digest:sha256",
            "-in",
            "digest",
            "-out",
            "signature",
        ];
        openssl_in(self.0.path(), &sign);
        std::fs::read(self.0.path().join("signature")).unwrap()
    }
}
struct Fill {
    signer: Signer,
    t: &'static Team,
    tenant: Whole,
    admin: PgPool,
    now: i64,
}
/// How a file was decided, if it was.
#[derive(Default)]
struct Decided {
    state: &'static str,
    failure: Option<&'static str>,
    /// Who, whether they approved it, and the word in their reason.
    by: Option<(&'static str, bool, &'static str)>,
    policy: Option<&'static str>,
    /// How long ago it was sent, and how long ago that ended.
    sent: i64,
    ended: Option<i64>,
    /// How long there is, or was, to decide.
    left: i64,
    folder: Option<&'static str>,
}
impl Fill {
    /// For the key that signs the files. It ends soon enough for an email about it, and nothing trusts it.
    fn certificate(&self) -> Vec<u8> {
        use der::{Decode, Encode};
        use std::str::FromStr;
        let plain = super::alerts::cert_der(self.now - DAY, self.now + 20 * DAY);
        let mut made = x509_cert::Certificate::from_der(&plain).unwrap();
        let name = format!("CN={}", self.t.word("certificate"));
        let about = &mut made.tbs_certificate;
        about.subject = x509_cert::name::Name::from_str(&name).unwrap();
        about.subject_public_key_info = Decode::from_der(&self.signer.public()).unwrap();
        made.to_der().unwrap()
    }
    /// One row, with what's left out as the table has it by itself.
    async fn row(&self, table: &str, mut row: Value) {
        row["org_id"] = json!(self.t.org());
        let columns: Vec<&str> = row.as_object().unwrap().keys().map(|k| &**k).collect();
        let columns = columns.join(",");
        let sql = format!("INSERT INTO brigalow.{table} ({columns}) SELECT {columns} FROM jsonb_populate_record(NULL::brigalow.{table},$1)");
        let done = sqlx::query(AssertSqlSafe(sql)).bind(&row);
        if let Err(why) = done.execute(&self.admin).await {
            panic!("{table}: {why}\n{row}");
        }
    }
    async fn note(&self, who: &str, action: &str, about: Uuid, details: Value) {
        let about = about.to_string();
        let noted = self.tenant.record(who, action, &about, details);
        noted.await.unwrap();
    }
    async fn organisation(&self) {
        if !self.t.alone() {
            return;
        }
        let name = self.t.word("organisation");
        self.row("organisations", json!({ "name": name })).await;
        // A list is the whole organisation's, so it has the same entries whether or not the other team is there.
        let shared = A.org() == B.org();
        for team in [&A, &B]
            .into_iter()
            .filter(|t| shared || t.mark == self.t.mark)
        {
            for what in ["listed", "handed"] {
                let value = format!("{what}.{}.example", team.word("address"));
                let row = json!({"feed":FEED,"id":format!("{}-{what}", team.mark),"kind":"domain","value":value,"name":team.word("entry")});
                self.row("indicators", row).await;
            }
        }
        for (feed, since) in [("event_feeds", 2 * HOUR), ("threat_feeds", 30 * HOUR)] {
            // The threat list failed yesterday, and the SIEM two hours ago. Both are worth an email.
            let since = at(self.now - since);
            let row = json!({"name":FEED,"failing_since":since,"problem":"It didn't answer"});
            self.row(feed, row).await;
        }
        // Long over, so the server tidies them away.
        let old = json!({"credential":"old","resets_at":self.now - DAY,"count":1});
        self.row("rate_limits", old).await;
        let row = json!({"id":self.t.id(240),"secret_hash":auth::hash("old"),"kind":"session","csrf":"old",
            "principal":self.principal("admin", &[Role::OrgAdmin]),"expires_at":at(self.now - 40 * DAY)});
        self.row("credentials", row).await;
        let changed = json!({"signed_days":60,"other_days":30,"changed_by":self.t.actor("admin"),
            "changed_at":at(self.now - 50 * DAY),"starts_at":at(self.now - 49 * DAY)});
        self.row("retention_changes", changed).await;
        let asks = json!({"months":1,"changed_by":self.t.actor("admin"),"changed_at":at(self.now - 50 * DAY),
            "counted_from":at(self.now - 50 * DAY),"not_before":at(self.now - 36 * DAY)});
        self.row("review_periods", asks).await;
    }
    fn principal(&self, who: &str, roles: &[Role]) -> Value {
        json!({"org_id":self.t.org(),"actor":self.t.actor(who),"roles":roles,"scope":null,"human":true,"claims":{}})
    }
    /// A build on GitHub, as the server writes it down after checking who it is.
    fn build(&self) -> Value {
        let (owner, branch) = (self.t.word("repository"), self.t.word("branch"));
        let issuer = "https://token.actions.githubusercontent.com";
        let subject = format!("repo:{owner}/tools:ref:refs/heads/{branch}");
        json!({"org_id":self.t.org(),"actor":json!([issuer, subject]).to_string(),"roles":["submitter"],"human":false,
            "scope":{"project":self.t.thing("project"),"policy":self.t.thing("auto")},
            "claims":{"iss":issuer,"sub":subject,"repository":format!("{owner}/tools"),"ref":format!("refs/heads/{branch}"),
                "ref_type":"branch","ref_protected":"true","sha":"c".repeat(40),"workflow":self.t.word("workflow"),
                "run_id":self.t.word("run"),"environment":"release"}})
    }
    async fn people(&self, passes: &mut BTreeMap<String, Pass>) {
        let t = self.t;
        let project = json!({"id":t.thing("project"),"name":t.word("project")});
        self.row("projects", project).await;
        // One that nothing uses any more.
        let project = json!({"id":t.thing("oldproject"),"name":t.word("oldproject")});
        self.row("projects", project).await;
        for person in people(t) {
            if person.token() {
                continue;
            }
            let (who, actor) = (person.who, person.actor());
            let (name, login) = (format!("{} Example", t.word(who)), t.word(who));
            let login = format!("{login}@example.test");
            // What's in their session and on record here is for the whole organisation.
            let (everywhere, here) = match person.limited() {
                true => (&[][..], person.roles),
                false => (person.roles, &[][..]),
            };
            let known = self
                .tenant
                .remember_person(&actor, &name, Some(&login), everywhere);
            known.await.unwrap();
            let here: Vec<_> = here.iter().map(|r| (*r, t.thing("project"))).collect();
            if !here.is_empty() {
                let admin = t.administrator();
                let given = self.tenant.set_project_roles(&admin, &actor, &here);
                given.await.unwrap();
            }
            let (secret, csrf) = (auth::random_secret(), auth::random_secret());
            let principal: Principal =
                serde_json::from_value(self.principal(who, everywhere)).unwrap();
            let hash = auth::hash(&secret);
            let ends = self.now + 12 * HOUR;
            let made = self
                .tenant
                .issue_credential(&hash, &principal, Some(&csrf), ends, &actor);
            made.await.unwrap();
            passes.insert(
                actor,
                (format!("__Host-brigalow={}.{secret}", t.org()), csrf),
            );
        }
        // They had a role once. What they did is still theirs, and messages about it still come.
        let (word, actor) = (t.word("leaver"), t.actor("leaver"));
        let (name, login) = (format!("{word} Example"), format!("{word}@example.test"));
        let known = self
            .tenant
            .remember_person(&actor, &name, Some(&login), &[]);
        known.await.unwrap();
    }
    fn key(&self, what: &str, state: &str, offline: bool, chain: Vec<Vec<u8>>) -> Value {
        let (algorithm, purpose) = match what {
            "testkey" => ("p256", "test"),
            "releasekey" | "certifiedkey" => ("rsa3072", "release"),
            "attestkey" => ("ed25519", "attestation"),
            _ => ("rsa3072", "intake"),
        };
        json!({"key":{"id":self.t.thing(what),"algorithm":algorithm,"purpose":purpose},"project":self.t.thing("project"),
            "backend":"test","state":state,"offline":offline,"trust":"lab","anchor":null,"public_key":[],"chain":chain,"revision":0})
    }
    fn policy(&self, what: &str) -> Value {
        let approvers = match what {
            "auto" | "offline" | "cliauto" => None,
            // Nobody can: they have no role that lets them.
            "named" => Some(self.t.actor("auditor")),
            _ => Some("role:approver".into()),
        };
        // Keys go by the name of the first policy that uses them.
        let (key, purpose, algorithm) = match what {
            "offline" => ("offline", "intake", "rsa3072"),
            "clireview" | "cliauto" => ("testkey", "test", "p256"),
            "releasing" => ("releasekey", "release", "rsa3072"),
            _ => ("certificate", "intake", "rsa3072"),
        };
        let release = what == "releasing";
        let mut policy = json!({"id":self.t.thing(what),"name":self.t.word(what),"project":self.t.thing("project"),"key":self.t.thing(key),
            "purpose":purpose,"claims":{"repository":self.t.word("claim")},"algorithms":[algorithm],
            "timestamp":if release { "optional" } else { "disabled" },
            "approval":approvers.map(|a| json!({"approvers":[a],"required":1,"ttl_seconds":7 * DAY})),"gates":[],"attestation":release});
        if release {
            policy["gates"] = json!(["av"]);
            policy["attestation_key"] = json!(self.t.thing("attestkey"));
        }
        // Anybody in the team can send one of these, and the others are for one repository's builds.
        if purpose == "test" {
            policy["claims"] = json!({});
        }
        policy
    }
    async fn keys_and_policies(&self) {
        let (t, project) = (self.t, self.t.thing("project"));
        let chain = vec![self.certificate()];
        let active = self.key("certificate", "active", false, chain);
        let offline = self.key("offline", "active", true, vec![]);
        // Turned off while a file waited for it.
        let off = self.key("keyless", "disabled", false, vec![]);
        let chain = || vec![self.certificate()];
        for (what, record) in [
            ("certificate", active),
            ("offline", offline),
            ("keyless", off),
            ("testkey", self.key("testkey", "active", false, vec![])),
            (
                "releasekey",
                self.key("releasekey", "active", false, chain()),
            ),
            ("attestkey", self.key("attestkey", "active", false, vec![])),
            ("newkey", self.key("newkey", "generated", false, vec![])),
            (
                "certifiedkey",
                self.key("certifiedkey", "certified", false, chain()),
            ),
            (
                "retiredkey",
                self.key("retiredkey", "retired", false, chain()),
            ),
        ] {
            let row = json!({"id":t.thing(what),"project_id":project,"record":record});
            self.row("signing_keys", row).await;
        }
        for what in [
            "auto",
            "review",
            "named",
            "offline",
            "clireview",
            "cliauto",
            "releasing",
        ] {
            let record = self.policy(what);
            let row = json!({"id":t.thing(what),"project_id":project,"key_id":record["key"],"name":record["name"],"record":record});
            self.row("policies", row).await;
        }
        // One to take back, and one from somebody else, to confirm.
        for (what, by) in [("proposal", "manager"), ("otherproposal", "owner")] {
            let row = json!({"id":t.thing(what),"project_id":project,"name":t.word(what),"record":self.policy(what),
                "proposed_by":t.actor(by)});
            self.row("policy_proposals", row).await;
        }
        for what in ["window", "otherwindow"] {
            let window = json!({"id":t.thing(what),"key":t.thing("offline"),"project":project,"name":t.word(what),
                "starts_at":self.now - HOUR,"ends_at":self.now + 2 * DAY,"cap":5,"used":0,"closed":false});
            let row = json!({"id":t.thing(what),"project_id":project,"key_id":t.thing("offline"),"record":window});
            self.row("release_windows", row).await;
        }
    }
    /// A real workbook, because the server opens it. Anything else is only text here.
    fn content_of(&self, what: &str) -> Vec<u8> {
        match what {
            "workbook" => {
                let code = format!("Sub {}()\r\n    Beep\r\nEnd Sub\r\n", self.t.word("code"));
                brigalow_crypto::office::sample::Sample::new("xlsm", &code).build()
            }
            _ => self.content(what).into_bytes(),
        }
    }
    fn content(&self, what: &str) -> String {
        let (code, address) = (self.t.word("code"), self.t.word("address"));
        match what {
            // Only these mention somewhere.
            "listed" | "cleared" => {
                format!(
                    "# {code} {what}\r\nInvoke-WebRequest https://{what}.{address}.example/\r\n"
                )
            }
            "formatting" => format!("<Configuration><!-- {code} --></Configuration>\r\n"),
            _ => format!("# {code} {what}\r\nGet-Date\r\n"),
        }
    }
    async fn file(&self, what: &str, d: Decided) {
        let kind = match what {
            "program" => "exe",
            "installer" => "msi",
            "workbook" => "xlsm",
            "module" => "psm1",
            "formatting" => "ps1xml",
            _ => "ps1",
        };
        let name = format!("{}.{kind}", self.t.word(what));
        let content = self.content_of(what);
        self.upload(self.t.thing(what), &name, &content, d).await;
    }
    /// An upload, and the request it became if it got that far.
    async fn upload(&self, id: Uuid, name: &str, content: &[u8], d: Decided) {
        let (t, project) = (self.t, self.t.thing("project"));
        let built = id == t.thing("built") || id == t.thing("unread");
        let sender = match built {
            true => self.build(),
            false if id == t.thing("parting") => self.principal("leaver", &[Role::Submitter]),
            false => self.principal("sender", &[Role::Submitter]),
        };
        let actor = sender["actor"].clone();
        let sha256 = format!("{:x}", Sha256::digest(content));
        let program = [".exe", ".msi"].iter().any(|end| name.ends_with(end));
        let harm = d.state == "blocked";
        let finding = |word: &str| json!({"rule":"a-rule","severity":"medium","detail":format!("Uses {}", t.word(word)),"line":1});
        let report = json!({"version":1,"nonce":id,"sha256":sha256,
            "antivirus":{"engine":"stub","completed":true,"infected":harm.then(|| t.word("harm"))},"findings":[finding("finding")],
            "detonation":{"completed":true,"timed_out":false,"exit_code":0,"events":[],"not_exercised":[]}});
        let (severity, route) = match (harm, d.by.is_some() || d.policy.is_some()) {
            (true, _) => ("high", "block"),
            (_, true) => ("medium", "review"),
            _ => ("medium", "sign"),
        };
        let checked = !matches!(d.state, "scanning" | "unchecked");
        // After three tries it's given up. Another is taken over by the next server.
        let starts = match d.state {
            "scanning" if id == t.thing("scanning") => 3,
            _ => i32::from(d.state == "scanning"),
        };
        let sent = at(self.now - d.sent);
        let state = match d.state {
            "scanning" | "blocked" => d.state,
            "unchecked" => "failed",
            _ => "submitted",
        };
        let record = json!({"id":id,"project":project,"name":name,"sha256":sha256,"size":content.len(),"principal":sender,
            "state":state,"report":checked.then_some(report),
            "verdict":checked.then(|| json!({"severity":severity,"route":route,"reasons":[finding("finding")]})),
            "failure":(d.state == "unchecked").then_some("scan_interrupted"),"reference":t.word("ticket"),
            "origin":program.then(|| format!("Built by {}", t.word("origin")))});
        self.row("script_intakes", json!({"id":id,"project_id":project,"submitter":actor,"created_at":sent,
            "checked_at":(d.state != "scanning").then_some(&sent),"content":bytes(content),"state":state,"record":record,
            "starts":starts,"folder_id":d.folder.map(|f| t.thing(f)),
            "folder_path":d.folder.map(|_| name),"seen_at":sent})).await;
        if let Some(folder) = d.folder {
            let row =
                json!({"folder_id":t.thing(folder),"path":name,"intake_id":id,"added_at":sent});
            self.row("folder_files", row).await;
        }
        if state == "submitted" {
            self.request(id, name, content, &sender, &d).await;
        }
    }
    /// What's signed, or waits to be.
    async fn request(&self, id: Uuid, name: &str, content: &[u8], sender: &Value, d: &Decided) {
        let (t, project) = (self.t, self.t.thing("project"));
        let mut policy = self.policy(d.policy.unwrap_or("auto"));
        let key = match id == t.thing("keyless") {
            true => t.thing("keyless"),
            false => policy["key"].as_str().unwrap().parse().unwrap(),
        };
        policy["key"] = json!(key);
        let person = d.by.map(|(who, yes, _)| {
            let said = if yes { "approve" } else { "deny" };
            (t.actor(who), said)
        });
        let rule = &policy["approval"];
        let approval = (!rule.is_null()).then(|| {
            let decisions: serde_json::Map<_, _> = person.iter().map(|(who, said)| (who.clone(), json!(said))).collect();
            json!({"rule":rule,"requester":sender["actor"],"expires_at":self.now + d.left,"decisions":decisions})
        });
        let chain = vec![self.certificate()];
        let signed = d.state == "signed";
        let mut uses = ["keyless", "testkey", "releasekey"].into_iter();
        let uses = uses.find(|what| t.thing(what) == key);
        let key = self.key(uses.unwrap_or("certificate"), "active", false, chain);
        // Without a file there's only a signature, and nobody checks these.
        let output = signed.then(|| match content.is_empty() {
            true => Sha256::digest(name).to_vec(),
            false => self.signer.signs(name, content),
        });
        let release = policy["purpose"] == "release";
        let format = if release { "cms" } else { "raw" };
        let checks = json!([{"gate":"av","passed":true,"reason":format!("Checked by {}", t.word("finding"))}]);
        if let Some(copy) = &output {
            let hash = format!("{:x}", Sha256::digest(copy));
            SIGNED_COPIES.lock().unwrap().push((t.mark, hash));
        }
        // Only one that's about the file itself is offered to anybody.
        let about = json!({"predicate":{"buildDefinition":{"internalParameters":{"unsignedSha256":"ab".repeat(32)}}}});
        let attestation =
            (signed && (id == t.thing("collected") || id == t.thing("unread"))).then(|| {
                json!({
                    "payloadType": "application/vnd.in-toto+json",
                    "payload": STANDARD.encode(about.to_string()),
                    "signatures": [{"keyid": t.thing("attestkey").to_string(), "sig": "AA=="}]
                })
            });
        let record = json!({"submission":{"request_id":id,"policy":policy["id"],"digest_alg":"sha256","digest":vec![1; 32],
                "artifact_name":name,"format":format,"metadata":{}},
            "project":project,"requester":sender["actor"],"verified_claims":sender["claims"],"state":d.state,"policy":policy,"key":key,
            "output":output,"timestamp":(signed && release).then(|| vec![2; 32]),"failure":d.failure,"approval":approval,"principal":sender,
            "gate_results":if release { checks } else { json!([]) },"attestation":attestation});
        serde_json::from_value::<brigalow_core::policy::SignRequest>(record.clone()).unwrap();
        let ended = d.ended.map(|ended| at(self.now - ended));
        let row = json!({"id":id,"project_id":project,"policy_id":policy["id"],"state":d.state,"record":record,"closed_at":ended});
        self.row("sign_requests", row).await;
        if let (Some((who, said)), Some((_, _, reason))) = (person, d.by) {
            let decided = at(self.now - d.ended.unwrap_or(HOUR));
            let reason = format!("Because of {}", t.word(reason));
            let row = json!({"request_id":id,"actor":who,"decision":said,"reason":reason,"decided_at":decided});
            self.row("approval_decisions", row).await;
            let details = json!({"decision":said,"reason":reason});
            self.note(&who, "approval.decided", id, details).await;
        }
    }
    async fn files(&self) {
        let (t, project) = (self.t, self.t.thing("project"));
        let week = 7 * DAY;
        for (folder, sent) in [("folder", None), ("donefolder", Some(at(self.now - HOUR)))] {
            let row = json!({"id":t.thing(folder),"project_id":project,"owner":t.actor("sender"),"name":t.word(folder),
                "reference":t.word("folderticket"),"expected":2,"sent_at":sent,"created_at":at(self.now - 3 * HOUR)});
            self.row("folders", row).await;
            let left = json!({"folder_id":t.thing(folder),"path":format!("{}{folder}.bat", t.word("leftout")),
                "problem":"This kind of file can't be signed"});
            self.row("folder_files", left).await;
        }
        let approved = Some(("approver", true, "approvereason"));
        for (n, what) in SIGNED.into_iter().enumerate() {
            let ended = match what {
                // The last is past the time that signed files are kept for.
                "old" => 70 * DAY,
                "overdue" => 45 * DAY,
                "due" => 24 * DAY,
                // Nobody read these before they were signed.
                _ => 2 * DAY + i64::try_from(n).unwrap() * HOUR,
            };
            let read = !matches!(what, "unread" | "listed" | "cleared");
            let d = Decided {
                state: "signed",
                by: approved.filter(|_| read),
                policy: read.then_some("review"),
                sent: ended + HOUR,
                ended: Some(ended),
                left: -ended,
                ..Default::default()
            };
            self.file(what, d).await;
        }
        let waits = |policy, sent: i64| Decided {
            state: "awaiting_approval",
            policy: Some(policy),
            sent,
            left: week - sent,
            ..Default::default()
        };
        self.file("waiting", waits("review", HOUR)).await;
        self.file("closing", waits("review", week - 5 * HOUR)).await;
        self.file("built", waits("review", 2 * HOUR)).await;
        self.file("nobody", waits("named", 2 * HOUR)).await;
        self.file("lapsed", waits("review", week + HOUR)).await;
        self.file("keyless", waits("review", 3 * HOUR)).await;
        let folder = Some("folder");
        self.file(
            "foldered",
            Decided {
                folder,
                ..waits("review", 2 * HOUR)
            },
        )
        .await;
        let ended = |state, failure, by| Decided {
            state,
            failure: Some(failure),
            by,
            policy: Some("review"),
            sent: 4 * HOUR,
            ended: Some(3 * HOUR),
            left: week,
            ..Default::default()
        };
        let no = |reason| Some(("approver", false, reason));
        let denied = || ended("rejected", "approval_denied", no("rejectreason"));
        self.file("rejected", denied()).await;
        self.file("mistaken", denied()).await;
        self.file("parting", denied()).await;
        self.file("program", denied()).await;
        // Its sender takes it back below.
        self.file("withdrawn", waits("review", HOUR)).await;
        let late = Decided {
            failure: None,
            left: -HOUR,
            ..ended("expired", "", None)
        };
        self.file("expired", late).await;
        self.file("failed", ended("failed", "key_off", None)).await;
        // No script, and each read in its own way.
        for what in ["module", "formatting", "workbook", "installer"] {
            self.file(what, waits("review", 4 * HOUR)).await;
        }
        // Approved, and next in line for the signing key.
        let queued = Decided {
            state: "signing",
            by: approved,
            ..waits("review", HOUR)
        };
        self.file("queued", queued).await;
        for (what, state) in [
            ("infected", "blocked"),
            ("unchecked", "unchecked"),
            ("scanning", "scanning"),
            ("interrupted", "scanning"),
        ] {
            let d = Decided {
                state,
                sent: 5 * HOUR,
                ..Default::default()
            };
            self.file(what, d).await;
        }
        let done = Decided {
            state: "signed",
            by: approved,
            policy: Some("review"),
            sent: 2 * HOUR,
            ended: Some(HOUR),
            left: week,
            folder: Some("donefolder"),
            ..Default::default()
        };
        self.file("foldersigned", done).await;
        // The same bytes as the other team's.
        let shared = Decided {
            state: "signed",
            sent: 3 * DAY,
            ended: Some(3 * DAY),
            ..Default::default()
        };
        self.upload(t.shared(), SHARED, SAME.as_bytes(), shared)
            .await;
        let shared = Decided {
            state: "signed",
            sent: 3 * DAY,
            ended: Some(3 * DAY),
            ..Default::default()
        };
        self.upload(t.copied(), TWICE, ALSO_SAME.as_bytes(), shared)
            .await;
        // And the ones that no file came with.
        let person = self.principal("sender", &[Role::Submitter]);
        let cli = |state, policy| Decided {
            state,
            policy: Some(policy),
            sent: 2 * HOUR,
            left: week,
            ..Default::default()
        };
        let over = |state, policy, failure, by| Decided {
            failure,
            by,
            ended: Some(HOUR),
            ..cli(state, policy)
        };
        for (what, sender, d) in [
            ("artifact", self.build(), waits("clireview", HOUR)),
            ("cliwaiting", person.clone(), waits("clireview", 2 * HOUR)),
            ("cligating", person.clone(), cli("gating", "cliauto")),
            ("clisigning", self.build(), cli("signing", "cliauto")),
            (
                "clisigned",
                person.clone(),
                over("signed", "cliauto", None, None),
            ),
            (
                "clifailed",
                self.build(),
                over("failed", "cliauto", Some("key_off"), None),
            ),
            (
                "clirejected",
                person.clone(),
                over(
                    "rejected",
                    "clireview",
                    Some("approval_denied"),
                    no("rejectreason"),
                ),
            ),
            (
                "cliexpired",
                person,
                over("expired", "clireview", None, None),
            ),
            (
                "clirelease",
                self.build(),
                over("signed", "releasing", None, approved),
            ),
        ] {
            self.request(t.thing(what), &t.word(what), &[], &sender, &d)
                .await;
        }
    }
    /// Team B's copy is stopped on both sites. On the one with team A in the same organisation, it was with theirs, by one of them and
    /// for their reason. On the other, nobody can tell any more. So both say the same, unless something gives away which it was.
    async fn stop_the_one_that_both_have(&self, approver: &str, why: &str) {
        let (t, run) = (self.t, |sql: String| {
            sqlx::raw_sql(AssertSqlSafe(sql)).execute(&self.admin)
        });
        let theirs = TOGETHER && t.mark != B.mark;
        if theirs {
            // Theirs was stopped as soon as Brigalow knew that it's the same.
            let again = format!(
                "DELETE FROM brigalow.rechecks WHERE intake_id IN ('{}','{}')",
                A.copied(),
                B.copied()
            );
            run(again).await.unwrap();
        }
        self.tenant
            .stop_signed(approver, t.copied(), why)
            .await
            .unwrap();
        let (when, other) = (at(self.now - HOUR), Uuid::nil());
        let who = match theirs {
            true => "read_by=read_by".into(),
            false => {
                format!("read_by='nobody-knows', stopped_reason='Old words', copied_from='{other}'")
            }
        };
        let same = format!("UPDATE brigalow.rechecks SET {who}, found_at='{when}', read_at='{when}' WHERE intake_id IN ('{}','{}')", A.copied(), B.copied());
        run(same).await.unwrap();
    }
    /// What happened to the signed files later, the way the product writes it.
    async fn after_signing(&self) {
        let t = self.t;
        let (sender, approver, owner) = (t.actor("sender"), t.actor("approver"), t.actor("owner"));
        let admin = t.administrator();
        let word = |what: &str| format!("Because of {}", t.word(what));
        // Only a script that was checked has one.
        let theirs = Team::files().filter(|w| {
            ![
                "infected",
                "unchecked",
                "scanning",
                "interrupted",
                "program",
                "workbook",
                "installer",
            ]
            .contains(w)
        });
        let theirs = theirs.map(|what| (t.thing(what), self.content(what)));
        let both = [(t.shared(), SAME), (t.copied(), ALSO_SAME)];
        let both = both.map(|(id, content)| (id, content.to_string()));
        for (id, content) in theirs.chain(both) {
            let value = artifact::fingerprint("a.ps1", content.as_bytes()).unwrap();
            self.tenant.save_fingerprint(id, value).await.unwrap();
        }
        let (held, released) = (t.thing("held"), t.thing("released"));
        for (file, hold, why) in [
            (held, true, "holdreason"),
            (released, true, "holdreason"),
            (released, false, "endreason"),
        ] {
            let why = word(why);
            let done = self.tenant.set_hold(&admin, file, hold, &why);
            done.await.unwrap();
        }
        let why = word("stopreason");
        let stop = self.tenant.stop_signed(&approver, t.thing("stopped"), &why);
        stop.await.unwrap();
        self.stop_the_one_that_both_have(&approver, &why).await;
        for (what, concern, word) in [
            ("unread", "unread", "finding"),
            ("harmful", "harmful", "harm"),
        ] {
            let found = json!({"concern":concern,"reasons":[{"rule":"a-rule","severity":"high","detail":format!("Later, {}", t.word(word)),"line":1}]});
            let row = json!({"intake_id":t.thing(what),"kit":"rules 1","found":found,"found_at":at(self.now - HOUR)});
            self.row("rechecks", row).await;
        }
        let handed = [t.thing("handed"), t.thing("due")];
        let given = self.tenant.hand_over(&admin, None, &owner, &handed, true);
        assert_eq!(given.await.unwrap(), 2);
        let said = json!({"intake_id":t.thing("collected"),"said_by":sender,"reason":word("neededreason"),"said_at":at(self.now - HOUR)});
        self.row("still_needed", said).await;
        // A build collected a copy, and the sender has one of several.
        let collected = json!({"signed_sha256":"d".repeat(64),"run_id":t.word("run"),"reference":t.word("collectorticket")});
        let build = self.build()["actor"].as_str().unwrap().to_string();
        let signed = ["collected", "harmful", "listed", "stopped"].map(|what| (&owner, what));
        // So did somebody who has left since, and somebody who works for the other team now.
        let (left, moved) = (t.actor("leaver"), B.actor("mover"));
        let signed = signed.into_iter().chain([(&left, "stopped")]);
        let signed = signed.chain((t.mark != B.mark && TOGETHER).then_some((&moved, "stopped")));
        for (who, what) in [(&build, "collected")].into_iter().chain(signed) {
            self.note(who, "script.downloaded", t.thing(what), collected.clone())
                .await;
        }
        // Each is on a list now. One of the entries has been taken out again.
        let address = |what: &str| format!("{what}.{}.example", t.word("address"));
        for what in ["listed", "cleared"] {
            let found = json!({"feed":FEED,"indicator":format!("{}-{what}", t.mark),"name":t.word("entry"),"kind":"domain",
                "listed":address(what),"found":address(what),"line":2});
            let row =
                json!({"intake_id":t.thing(what),"match":found,"found_at":at(self.now - HOUR)});
            self.row("late_matches", row).await;
            let row =
                json!({"intake_id":t.thing(what),"kind":"domain","value":address(what),"line":2});
            self.row("script_observables", row).await;
        }
        // This one mentions somewhere that's on a list as well, and nobody has compared them yet.
        let row = json!({"intake_id":t.thing("handed"),"kind":"domain","value":address("handed"),"line":2});
        self.row("script_observables", row).await;
        let mistaken = t.thing("mistaken");
        let why = word("mistakereason");
        let done = self.tenant.rejected_by_mistake(&approver, mistaken, &why);
        done.await.unwrap();
        let sent = serde_json::from_value(self.principal("sender", &[Role::Submitter])).unwrap();
        let why = word("withdrawreason");
        let back = self
            .tenant
            .withdraw(&sent, t.thing("withdrawn"), Some(&why));
        back.await.unwrap();
    }
    /// A token that ends soon, who has which role, and an entry for each thing that was only put in a table.
    async fn the_rest(&self, passes: &mut BTreeMap<String, Pass>) {
        let t = self.t;
        let secret = auth::random_secret();
        let scope = json!({"project":t.thing("project"),"policy":t.thing("auto")});
        let principal = json!({"org_id":t.org(),"credential_owner":t.administrator(),"actor":t.actor("collector"),
            "roles":["submitter"],"scope":scope,"human":false,"claims":{}});
        let row = json!({"id":t.token(),"secret_hash":auth::hash(&secret),"kind":"api","principal":principal,
            "project_id":t.thing("project"),"policy_id":t.thing("auto"),"expires_at":at(self.now + 3 * DAY),"made_at":at(self.now - 10 * DAY)});
        self.row("credentials", row).await;
        let pass = (format!("brg_{}.{secret}", t.org()), String::new());
        passes.insert(t.actor("collector"), pass);
        if t.alone() {
            // These are for the whole organisation, so nobody whose roles are in a project can have one.
            let (who, role) = match TOGETHER {
                true => ("admin", "org_admin"),
                false => ("owner", "approver"),
            };
            let access = json!({"actor":t.actor(who),"roles":[role],"changed_by":t.actor("admin")});
            self.row("access", access).await;
        }
        // So that every table that has something of a team's has a row of theirs.
        let row = json!({"request_id":t.thing("program"),"actor":t.actor("approver"),"reason":format!("Because of {}", t.word("rejectreason"))});
        self.row("changed_minds", row).await;
        let row = json!({"intake_id":t.thing("old"),"reading":{"text":t.word("code")}});
        self.row("script_readings", row).await;
        if t.alone() {
            self.row(
                "audit_checkpoints",
                json!({"seq":1,"record":{"org_id":t.org()}}),
            )
            .await;
        }
        // The receiver didn't answer two hours ago.
        let waits = json!({"id":t.id(252),"event":"request.signed","project_id":t.thing("project"),"request_id":t.thing("signed"),
            "created_at":at(self.now - 2 * HOUR),"tries":4,"problem":"timeout"});
        self.row("webhook_outbox", waits).await;
        for what in ["review", "proposal", "window", "project"] {
            let name = json!({ "name": t.word(what) });
            self.note(&t.actor("manager"), "policy.created", t.thing(what), name)
                .await;
        }
    }
}
