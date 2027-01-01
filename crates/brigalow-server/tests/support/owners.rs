//! AT-OWN-01..06: who looks after a signed file, handing files over, and asking an owner whether a file is still needed, with real
//! Postgres and a clock that moves.
use super::alerts::{sending, Outside};
use super::intake::fetch;
use super::operate::change;
use super::*;
use brigalow_store::{
    owners::{Counts, Whose},
    Whole,
};
use sha2::{Digest, Sha256};

type Who = (String, String);

/// One organisation with signed files in it, put straight into the database.
struct World {
    f: Fixture,
    org: Uuid,
    tenant: Whole,
    state: AppState,
}
impl World {
    async fn new(mailer: Option<&Arc<brigalow_server::mail::Mailer>>) -> Self {
        let mut f = fixture().await;
        let org = f.orgs[0];
        let tenant = f.store.whole(org, brigalow_store::Why::Tests);
        for (who, roles) in [
            ("sam", vec![Role::Submitter]),
            ("lee", vec![Role::Submitter, Role::Approver]),
            ("kim", vec![Role::Approver]),
            ("priya", vec![Role::OrgAdmin]),
            ("ash", vec![Role::Auditor]),
            ("jo", vec![Role::Submitter]),
        ] {
            let (name, login) = (format!("{who} Example"), format!("{who}@example.test"));
            tenant
                .remember_person(who, &name, Some(&login), &roles)
                .await
                .unwrap();
        }
        let project = f.objects[0][0];
        let mut state = match mailer {
            Some(mailer) => sending(&f, mailer),
            None => {
                let mut state = super::operate::people_state(&f, org);
                state.portal = Default::default();
                state
            }
        };
        state.intake = tokio::task::block_in_place(|| {
            let target = brigalow_server::scanner::Target::Http {
                url: "http://127.0.0.1:9/".parse().unwrap(),
                windows: None,
                token: String::new().into(),
            };
            let scanner = brigalow_server::scanner::Scanner::new(target).unwrap();
            let binding =
                json!({"org":org,"project":project,"auto_policy":"auto","review_policy":"review"});
            let bindings = vec![serde_json::from_value(binding).unwrap()];
            Some(brigalow_server::intake::Service::new(bindings, scanner, 3, 5).unwrap())
        });
        f.router = application(state.clone());
        let world = Self {
            f,
            org,
            tenant,
            state,
        };
        world.key(world.f.objects[0][1], "active").await;
        world
    }
    fn key_record(&self, id: Uuid, state: &str) -> Value {
        json!({"key":{"id":id,"algorithm":"rsa3072","purpose":"intake"},"project":self.f.objects[0][0],"backend":"software",
            "state":state,"offline":false,"trust":"lab","anchor":null,"public_key":[],"chain":[],"profile_ekus":[],"revision":0})
    }
    async fn key(&self, id: Uuid, state: &str) {
        sqlx::query(
            "INSERT INTO brigalow.signing_keys (org_id,id,project_id,record) VALUES ($1,$2,$3,$4)
             ON CONFLICT (org_id,id) DO UPDATE SET record=excluded.record",
        )
        .bind(self.org)
        .bind(id)
        .bind(self.f.objects[0][0])
        .bind(self.key_record(id, state))
        .execute(&self.f.admin)
        .await
        .unwrap();
    }
    /// A file that was sent and signed some days ago.
    async fn signed(&self, who: &str, name: &str, content: &str, days: i32) -> Uuid {
        self.signed_with(who, name, content, days, self.f.objects[0][1])
            .await
    }
    async fn signed_with(
        &self,
        who: &str,
        name: &str,
        content: &str,
        days: i32,
        key: Uuid,
    ) -> Uuid {
        let (id, project) = (Uuid::new_v4(), self.f.objects[0][0]);
        let sha256 = format!("{:x}", Sha256::digest(content));
        let human = !who.starts_with('[') && !who.starts_with("api:");
        let record = json!({"id":id,"project":project,"name":name,"sha256":sha256,"size":content.len(),
            "principal":{"org_id":self.org,"actor":who,"roles":["submitter"],"scope":null,"human":human},
            "state":"submitted","report":null,"verdict":null,"failure":null});
        sqlx::query(
            "INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,created_at,checked_at,content,state,record)
             VALUES ($1,$2,$3,$4,clock_timestamp()-make_interval(days=>$5),clock_timestamp()-make_interval(days=>$5),$6,'submitted',$7)",
        )
        .bind(self.org)
        .bind(id)
        .bind(project)
        .bind(who)
        .bind(days)
        .bind(content.as_bytes())
        .bind(record)
        .execute(&self.f.admin)
        .await
        .unwrap();
        let policy = json!({"id":self.f.objects[0][2],"name":"auto","project":project,"key":key,"purpose":"intake","claims":{},
            "algorithms":["rsa3072"],"timestamp":"disabled","approval":null});
        let request = json!({"submission":{"request_id":id,"policy":self.f.objects[0][2],"digest_alg":"sha256","digest":vec![1;32],
                "artifact_name":name,"format":"raw","metadata":{}},
            "project":project,"requester":who,"verified_claims":{},"state":"signed","policy":policy,"key":null,
            "output":null,"timestamp":null,"failure":null,"approval":null});
        sqlx::query(
            "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record,closed_at)
             VALUES ($1,$2,$3,$4,'signed',$5,clock_timestamp()-make_interval(days=>$6))",
        )
        .bind(self.org)
        .bind(id)
        .bind(project)
        .bind(self.f.objects[0][2])
        .bind(request)
        .bind(days)
        .execute(&self.f.admin)
        .await
        .unwrap();
        // What it's known by after it's signed. Files with the same one are stopped together.
        let value: [u8; 32] = Sha256::digest(content).into();
        self.tenant.save_fingerprint(id, value).await.unwrap();
        id
    }
    /// Moves the clock on, by making everything that has happened that much older.
    async fn later(&self, days: i32) {
        for (table, columns) in [
            ("sign_requests", &["closed_at"][..]),
            ("script_intakes", &["created_at", "checked_at"]),
            (
                "review_periods",
                &["changed_at", "counted_from", "not_before"],
            ),
            ("still_needed", &["said_at"]),
            ("files_due", &["due_at"]),
            ("file_owners", &["given_at"]),
            ("rechecks", &["checked_at", "found_at", "read_at"]),
            ("outbox", &["created_at", "next_try", "done_at"]),
            ("people", &["seen_at"]),
        ] {
            let set: Vec<String> = columns
                .iter()
                .map(|c| format!("{c}={c}-make_interval(days=>$2)"))
                .collect();
            let sql = format!(
                "UPDATE brigalow.{table} SET {} WHERE org_id=$1",
                set.join(", ")
            );
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(self.org)
                .bind(days)
                .execute(&self.f.admin)
                .await
                .unwrap();
        }
    }
    /// What the server does once an hour.
    async fn hourly(&self) {
        brigalow_server::owners::refresh(&self.state, self.org)
            .await
            .unwrap();
    }
    async fn who(&self, actor: &str, roles: &[Role]) -> Who {
        let session = role_session(&self.f, actor, roles.to_vec()).await;
        // That may have given them another name.
        let (name, login) = (format!("{actor} Example"), format!("{actor}@example.test"));
        self.tenant
            .remember_person(actor, &name, Some(&login), roles)
            .await
            .unwrap();
        session
    }
    async fn see(&self, who: &Who, path: &str) -> (u16, String) {
        let path = format!("/orgs/{}/{path}", self.org);
        let (status, _, body) = fetch(&self.f, who, path.trim_end_matches('/')).await;
        (
            status.as_u16(),
            String::from_utf8_lossy(&body).replace('\u{2019}', "'"),
        )
    }
    async fn send(&self, who: &Who, path: &str, fields: &[(&str, &str)]) -> u16 {
        change(&self.f, who, &format!("/orgs/{}/{path}", self.org), fields).await
    }
    async fn owner(&self, id: Uuid) -> Option<String> {
        self.tenant.care(id).await.unwrap().unwrap().owner
    }
    async fn counts(&self, owner: Option<&str>) -> (i64, i64) {
        let whose = owner.map_or(Whose::Everyone, Whose::All);
        let Counts { soon, overdue } = self.tenant.due_counts(whose, &[]).await.unwrap();
        (soon, overdue)
    }
    async fn entries(&self, action: &str) -> Vec<brigalow_core::audit::Entry> {
        let all = self.tenant.audit_page(0, 5000).await.unwrap();
        all.into_iter().filter(|e| e.action == action).collect()
    }
    async fn period(&self, months: Option<i32>) {
        self.tenant
            .set_review_period("priya", months)
            .await
            .unwrap();
        self.hourly().await;
    }
    /// Plans and sends email, as the server does, and says who got what since the last time.
    async fn mail(
        &self,
        mailer: &brigalow_server::mail::Mailer,
        outside: &Outside,
    ) -> Vec<(String, String)> {
        let before = outside.sent().len();
        mailer.plan(&self.state, &self.tenant).await.unwrap();
        mailer.deliver(&self.state, &self.tenant, 0).await.unwrap();
        let sent = outside.sent().into_iter().skip(before);
        sent.map(|(to, _, page)| {
            let to = to.split('@').next().unwrap().to_string();
            (to, page.replace('\u{2019}', "'"))
        })
        .collect()
    }
}
fn key_of(actor: &str) -> String {
    auth::hash(actor)
}
const BUILD: &str = r#"["https://token.actions.test","repo:acme/scripts:ref:refs/heads/main"]"#;

#[tokio::test(flavor = "multi_thread")]
async fn at_own_01_files_are_handed_over_and_the_record_stays() {
    let w = World::new(None).await;
    let (sam, kim, priya, ash) = (
        w.who("sam", &[Role::Submitter]).await,
        w.who("kim", &[Role::Approver]).await,
        w.who("priya", &[Role::OrgAdmin]).await,
        w.who("ash", &[Role::Auditor]).await,
    );
    let first = w.signed("sam", "Get-One.ps1", "one", 3).await;
    let second = w.signed("sam", "Get-Two.ps1", "two", 2).await;
    let third = w.signed("lee", "Get-Three.ps1", "three", 1).await;
    let built = w.signed(BUILD, "Get-Built.ps1", "built", 1).await;
    let token = w.signed("api:7", "Get-Token.ps1", "token", 1).await;
    // Whoever sent it, and nobody for a build or a token.
    assert_eq!(w.owner(first).await.as_deref(), Some("sam"));
    assert_eq!((w.owner(built).await, w.owner(token).await), (None, None));
    let (_, page) = w.see(&priya, &format!("scripts/{built}")).await;
    assert!(page.contains("No owner") && page.contains("there's no person to ask about it"));

    // Only an administrator hands over, and only with their own form.
    let (to_kim, from_sam) = (key_of("kim"), key_of("sam"));
    let all = [("from", &*from_sam), ("to", &*to_kim)];
    let forged = (priya.0.clone(), "wrong".to_string());
    for who in [&sam, &kim, &ash, &forged] {
        assert_eq!(w.send(who, "signed/hand-over", &all).await, 403);
    }
    // To nobody, to somebody who can't open them, to an auditor, to somebody blocked, to a stranger, or no files at all.
    let blocked = brigalow_store::access::Access {
        blocked: true,
        ..Default::default()
    };
    w.tenant.set_access("priya", "lee", &blocked).await.unwrap();
    for (to, answer) in [
        ("", 422),
        (&*key_of("jo"), 422),
        (&*key_of("ash"), 422),
        (&*key_of("lee"), 422),
        ("stranger", 404),
    ] {
        let fields = [("from", &*from_sam), ("to", to)];
        assert_eq!(w.send(&priya, "signed/hand-over", &fields).await, answer);
    }
    assert_eq!(
        w.send(&priya, "signed/hand-over", &[("to", &to_kim)]).await,
        422
    );
    assert!(w.entries("script.owner_changed").await.is_empty());

    // Somebody is blocked: their page says what's left behind.
    w.tenant.set_access("priya", "sam", &blocked).await.unwrap();
    let (_, page) = w.see(&priya, &format!("users/{from_sam}")).await;
    assert!(page.contains("sam Example looks after 2 signed files"));
    assert!(page.contains("Hand them to somebody else") && page.contains("kim Example (kim@"));
    assert!(!page.contains("jo Example (jo@"));
    assert_eq!(w.send(&priya, "signed/hand-over", &all).await, 303);
    for id in [first, second] {
        assert_eq!(w.owner(id).await.as_deref(), Some("kim"));
    }
    assert_eq!(w.owner(third).await.as_deref(), Some("lee"));
    let (_, page) = w.see(&priya, &format!("users/{from_sam}?handed=2")).await;
    assert!(page.contains("2 files have a new owner") && !page.contains("looks after"));
    // Doing it again changes nothing. There's nothing left.
    assert_eq!(w.send(&priya, "signed/hand-over", &all).await, 422);
    let log = w.entries("script.owner_changed").await;
    assert_eq!(log.len(), 2);
    for entry in &log {
        assert_eq!(entry.actor, "priya");
        assert_eq!(
            (&entry.details["was"], &entry.details["owner"]),
            (&json!("sam"), &json!("kim"))
        );
    }
    // Who uploaded it stays, on its page, in the list and in the spreadsheet.
    let sent: String =
        sqlx::query_scalar("SELECT submitter FROM brigalow.script_intakes WHERE id=$1")
            .bind(first)
            .fetch_one(&w.f.admin)
            .await
            .unwrap();
    assert_eq!(sent, "sam");
    let (_, sheet) = w.see(&ash, "signed/export").await;
    let rows = super::versions::rows(&sheet);
    let row = |name: &str| rows.iter().find(|r| r["File"] == name).unwrap();
    assert_eq!(
        row("Get-One.ps1")["Uploaded by"],
        "sam Example (sam@example.test)"
    );
    assert_eq!(
        row("Get-One.ps1")["Owner"],
        "kim Example (kim@example.test)"
    );
    assert_eq!(row("Get-Built.ps1")["Owner"], "No owner");
    assert_eq!(row("Get-One.ps1")["Look at it again by (UTC)"], "");
    let headings = sheet.lines().next().unwrap();
    assert!(headings.ends_with("\"Owner\",\"Look at it again by (UTC)\",\"Last answer\",\"Answered by\",\"Answered (UTC)\""));

    // Chosen files, from the list. An administrator can have some too, and the list finds them by owner.
    let (_, page) = w.see(&priya, "signed?choose=true").await;
    assert!(page.contains(&format!("name=\"file\" value=\"{built}\"")));
    let (_, page) = w.see(&ash, "signed?choose=true").await;
    assert!(!page.contains("name=\"file\""));
    let (built_id, third_id) = (built.to_string(), third.to_string());
    let to_priya = key_of("priya");
    let some = [
        ("file", &*built_id),
        ("file", &*third_id),
        ("to", &*to_priya),
    ];
    assert_eq!(w.send(&priya, "signed/hand-over", &some).await, 303);
    let listed = |who: &Who, path: &'static str| {
        let (who, w) = (who.clone(), &w);
        async move {
            let (status, page) = w.see(&who, path).await;
            assert_eq!(status, 200, "{path}");
            [first, second, third, built, token].map(|id| page.contains(&format!("scripts/{id}")))
        }
    };
    let [yes, no] = [true, false];
    assert_eq!(
        listed(&priya, "signed?owner=me").await,
        [no, no, yes, yes, no]
    );
    assert_eq!(
        listed(&ash, "signed?owner=kim").await,
        [yes, yes, no, no, no]
    );
    assert_eq!(listed(&ash, "signed?owner=sam").await, [no; 5]);
    assert_eq!(
        listed(&ash, "signed?owner=none").await,
        [no, no, no, no, yes]
    );
    // An owner who can't be reached counts as nobody.
    w.tenant.set_access("priya", "kim", &blocked).await.unwrap();
    assert_eq!(
        listed(&ash, "signed?owner=none").await,
        [yes, yes, no, no, yes]
    );
    let (_, page) = w.see(&ash, &format!("scripts/{first}")).await;
    assert!(page.contains("They can't any more"));
    w.tenant
        .set_access("priya", "sam", &Default::default())
        .await
        .unwrap();
    // Somebody who only uploads still can't see or find anybody else's.
    let sam = w.who("sam", &[Role::Submitter]).await;
    assert_eq!(listed(&sam, "signed?owner=priya").await, [no; 5]);
    assert_eq!(w.see(&sam, &format!("scripts/{built}")).await.0, 404);
    // They can have their own back.
    let first_id = first.to_string();
    let back = [("file", &*first_id), ("to", &*from_sam), ("page", "file")];
    assert_eq!(w.send(&priya, "signed/hand-over", &back).await, 303);
    assert_eq!(w.owner(first).await.as_deref(), Some("sam"));
    // Another organisation has nothing to do with any of it.
    let other = w.f.store.whole(w.f.orgs[1], brigalow_store::Why::Tests);
    assert!(other.care(first).await.unwrap().is_none());
    assert!(other.owned(&["kim".into()]).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn at_own_03_an_owner_is_asked_when_a_period_is_set_and_never_before() {
    let w = World::new(None).await;
    let (sam, priya, ash) = (
        w.who("sam", &[Role::Submitter]).await,
        w.who("priya", &[Role::OrgAdmin]).await,
        w.who("ash", &[Role::Auditor]).await,
    );
    // An upgrade, with files that are years old.
    let old = w.signed("sam", "Get-Old.ps1", "old", 900).await;
    let lees = w.signed("lee", "Get-Lee.ps1", "lee", 900).await;
    w.hourly().await;
    w.later(200).await;
    w.hourly().await;
    assert_eq!(w.counts(None).await, (0, 0));
    for (who, path) in [
        (&priya, "signed".to_string()),
        (&priya, String::new()),
        (&ash, "signed/numbers".into()),
        (&sam, format!("scripts/{old}")),
    ] {
        let (status, page) = w.see(who, &path).await;
        assert_eq!(status, 200, "{path}");
        for word in [
            "Overdue",
            "overdue",
            "Due soon",
            "still needed",
            "Look at it again by",
        ] {
            assert!(!page.contains(word), "{path}: {word}");
        }
    }

    // Who chooses, and what.
    for who in [&sam, &ash] {
        assert_eq!(
            w.send(who, "retention/review", &[("months", "6")]).await,
            403
        );
    }
    for wrong in ["0", "37", "soon", "-1", "1.5"] {
        assert_eq!(
            w.send(&priya, "retention/review", &[("months", wrong)])
                .await,
            422
        );
    }
    assert!(w.tenant.review_period().await.unwrap().is_none());
    for _ in 0..2 {
        assert_eq!(
            w.send(&priya, "retention/review", &[("months", "6")]).await,
            303
        );
    }
    assert_eq!(w.entries("review.period_changed").await.len(), 1);
    let (_, page) = w.see(&ash, "retention").await;
    assert!(page.contains("Owners are asked about each signed file every 6 months"));
    assert!(!page.contains("name=\"months\""));

    // They were signed 1,100 days ago. So they're due 42 months after that, and the author sees when it will be.
    assert_eq!(w.counts(None).await, (0, 0));
    let due = w.tenant.care(old).await.unwrap().unwrap().due.unwrap();
    let days = (due - auth::now()) / 86_400;
    assert!((174..=182).contains(&days), "{days}");
    let (_, page) = w.see(&sam, &format!("scripts/{old}")).await;
    assert!(page.contains("Look at it again by") && !page.contains("Still needed"));

    // Two weeks before, the owner is asked. Not before that.
    w.later(160).await;
    w.hourly().await;
    assert_eq!(w.counts(None).await, (0, 0));
    w.later(10).await;
    w.hourly().await;
    assert_eq!(w.counts(None).await, (2, 0));
    assert_eq!(w.counts(Some("sam")).await, (1, 0));
    let (_, page) = w.see(&sam, "").await;
    assert!(page.contains("1 signed file you look after is due within two weeks"));
    let (_, page) = w.see(&sam, &format!("scripts/{old}")).await;
    assert!(page.contains("Is this script still needed?") && page.contains("Still needed"));
    assert!(page.contains("Stop it") && page.contains("copies already on computers still run"));
    // An administrator isn't asked about somebody else's, and can't answer for them.
    let needed = format!("scripts/{old}/needed");
    let (_, page) = w.see(&priya, &format!("scripts/{old}")).await;
    assert!(!page.contains("Is this script still needed?"));
    let why = [("reason", "Payroll runs it each month")];
    assert_eq!(w.send(&priya, &needed, &why).await, 422);
    assert_eq!(w.send(&ash, &needed, &why).await, 403);
    let jo = w.who("jo", &[Role::Submitter]).await;
    assert_eq!(w.send(&jo, &needed, &why).await, 404);

    // The date passes, with the server off for a week. Nothing is stopped.
    w.later(20).await;
    w.hourly().await;
    assert_eq!(w.counts(None).await, (0, 2));
    for (who, path, word) in [
        (&priya, "", "2 signed files are overdue"),
        (&ash, "", "2 signed files are overdue"),
        (&sam, "", "1 signed file you look after is overdue"),
        (&ash, "signed/numbers", "<dt>Overdue now</dt><dd><b>2</b>"),
        (&ash, "signed?read=overdue", "2 files"),
        (&ash, "signed?read=due", "Nothing is due within two weeks"),
        (&sam, "signed?read=overdue", "1 file"),
        (&sam, "signed?read=overdue&owner=lee", "Nothing is overdue"),
    ] {
        let (_, page) = w.see(who, path).await;
        assert!(page.contains(word), "{path}: {word}");
    }
    let (_, page) = w.see(&sam, "").await;
    assert!(!page.contains("2 signed files are overdue"));
    assert!(!w.tenant.blocked_since(&[old]).await.unwrap().contains(&old));

    // An answer needs a reason, counts once, and starts the next period.
    assert_eq!(
        w.send(&sam, &needed, &[("reason", " \u{200b} ")]).await,
        422
    );
    assert_eq!(w.send(&sam, &needed, &why).await, 303);
    assert_eq!(w.send(&sam, &needed, &why).await, 422);
    assert_eq!(w.counts(None).await, (0, 1));
    let care = w.tenant.care(old).await.unwrap().unwrap();
    let days = (care.due.unwrap() - auth::now()) / 86_400;
    assert!((180..=185).contains(&days), "{days}");
    let (_, page) = w.see(&ash, &format!("scripts/{old}")).await;
    assert!(page.contains("Payroll runs it each month") && !page.contains("Overdue"));
    let (_, sheet) = w.see(&ash, "signed/export").await;
    let rows = super::versions::rows(&sheet);
    let row = rows.iter().find(|r| r["File"] == "Get-Old.ps1").unwrap();
    assert_eq!(
        row["Last answer"],
        "Still needed: Payroll runs it each month"
    );
    assert_eq!(row["Answered by"], "sam Example (sam@example.test)");
    assert!(!row["Answered (UTC)"].is_empty() && !row["Look at it again by (UTC)"].is_empty());
    assert_eq!(w.tenant.answers(None, None).await.unwrap(), 1);
    assert_eq!(
        w.tenant
            .answers(Some(auth::now() + 60), None)
            .await
            .unwrap(),
        0
    );
    let said = w.entries("script.still_needed").await;
    assert_eq!((said.len(), &*said[0].actor), (1, "sam"));
    // Working it out again doesn't bring it back.
    w.hourly().await;
    assert_eq!(w.counts(Some("sam")).await, (0, 0));

    // The website can't write an answer for another time, or change one.
    for sql in [
        "INSERT INTO brigalow.still_needed (org_id,intake_id,said_by,reason,said_at) SELECT org_id,id,'x','x','2020-01-01' FROM brigalow.script_intakes WHERE id=$1",
        "UPDATE brigalow.still_needed SET reason='x' WHERE intake_id=$1",
        "DELETE FROM brigalow.still_needed WHERE intake_id=$1",
    ] {
        let mut tx = w.f.admin.begin().await.unwrap();
        for setup in ["SET LOCAL ROLE brigalow_app".to_string(), format!("SELECT set_config('brigalow.org_id','{}',true)", w.org)] {
            sqlx::query(sqlx::AssertSqlSafe(setup)).execute(&mut *tx).await.unwrap();
        }
        assert!(sqlx::query(sql).bind(old).execute(&mut *tx).await.is_err(), "{sql}");
    }

    // A shorter period gives everybody their two weeks first.
    w.later(70).await;
    w.period(Some(2)).await;
    assert_eq!(w.counts(Some("sam")).await.1, 0);
    w.later(2).await;
    w.hourly().await;
    assert_eq!(w.counts(Some("sam")).await, (1, 0));
    // Turning it off asks nobody, straight away. Turning it on again starts from then.
    assert_eq!(
        w.send(&priya, "retention/review", &[("months", "")]).await,
        303
    );
    assert_eq!(w.counts(None).await, (0, 0));
    assert!(w.tenant.care(lees).await.unwrap().unwrap().due.is_none());
    w.period(Some(1)).await;
    assert_eq!(w.counts(None).await, (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn at_own_04_only_the_newest_usable_copy_is_due() {
    let w = World::new(None).await;
    w.period(Some(1)).await;
    let other_key = Uuid::new_v4();
    w.key(other_key, "active").await;
    // Two versions, the same one sent twice, one whose newer version can't be used, and a few that stand alone.
    let v1 = w.signed("sam", "Report.ps1", "v1", 5).await;
    let v2 = w.signed("lee", "Report.ps1", "v2", 4).await;
    let once = w.signed("sam", "Twice.ps1", "same", 5).await;
    let again = w.signed("sam", "Twice.ps1", "same", 4).await;
    let good = w.signed("sam", "Pair.ps1", "good", 5).await;
    let bad = w.signed_with("sam", "Pair.ps1", "bad", 4, other_key).await;
    let gone = w.signed("sam", "Gone.ps1", "gone", 5).await;
    let stopped = w.signed("sam", "Stopped.ps1", "stopped", 5).await;
    // Its copy has been deleted. The record stays, and copies may still run on computers.
    let mut tx = w.f.admin.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE brigalow.script_intakes SET content=NULL, deleted_at=clock_timestamp() WHERE id=$1",
    )
    .bind(gone)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();

    w.later(40).await;
    w.hourly().await;
    let overdue = || async {
        let mut ids = w.tenant.due_files(true, &[]).await.unwrap();
        ids.sort();
        ids
    };
    let these = |ids: &[Uuid]| {
        let mut ids = ids.to_vec();
        ids.sort();
        ids
    };
    assert_eq!(overdue().await, these(&[v2, again, bad, gone, stopped]));
    let ash = w.who("ash", &[Role::Auditor]).await;
    for (id, shown) in [(v1, false), (once, false), (v2, true), (gone, true)] {
        let (_, page) = w.see(&ash, &format!("scripts/{id}")).await;
        assert_eq!(page.contains("Look at it again by"), shown, "{id}");
    }
    let (_, sheet) = w.see(&ash, "signed/export").await;
    let rows = super::versions::rows(&sheet);
    let dated = |id: Uuid| {
        let row = rows.iter().find(|r| r["Link"].ends_with(&id.to_string()));
        !row.unwrap()["Look at it again by (UTC)"].is_empty()
    };
    assert_eq!([v1, v2, once, again].map(dated), [false, true, false, true]);

    // Signing needs the audit log's lock. With nothing to change, the hourly job finishes even if somebody else has it all along.
    let mut busy = w.f.admin.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(w.org.to_string())
        .execute(&mut *busy)
        .await
        .unwrap();
    let done = tokio::time::timeout(std::time::Duration::from_secs(20), w.hourly()).await;
    assert!(done.is_ok(), "the hourly job waited for the audit log");
    busy.rollback().await.unwrap();

    // Stopping one counts straight away, without waiting for the hour. So does turning a key off.
    w.tenant
        .stop_signed("sam", stopped, "Nobody uses it")
        .await
        .unwrap();
    assert_eq!(overdue().await, these(&[v2, again, bad, gone]));
    w.key(other_key, "disabled").await;
    assert_eq!(overdue().await, these(&[v2, again, gone]));
    // Once nobody can use the newer one, the older one is what people have.
    w.hourly().await;
    assert_eq!(overdue().await, these(&[v2, again, gone, good]));
    w.tenant
        .stop_signed("priya", v2, "It deletes too much")
        .await
        .unwrap();
    w.hourly().await;
    assert_eq!(overdue().await, these(&[v1, again, gone, good]));
    // A threat list names one.
    assert_eq!(w.tenant.due_files(true, &[v1]).await.unwrap().len(), 3);
    // A new version takes its place within the hour.
    w.signed("lee", "Report.ps1", "v3", 0).await;
    w.hourly().await;
    assert_eq!(overdue().await, these(&[again, gone, good]));
}

#[tokio::test(flavor = "multi_thread")]
async fn at_own_05_an_answer_and_a_handover_never_mix() {
    let w = World::new(None).await;
    w.period(Some(1)).await;
    let mut files = vec![];
    for n in 0..12 {
        files.push(
            w.signed("lee", &format!("Race-{n}.ps1"), &format!("race {n}"), 1)
                .await,
        );
    }
    w.later(35).await;
    w.hourly().await;
    let answers = files.iter().map(|id| {
        let (t, id) = (w.tenant.clone(), *id);
        tokio::spawn(async move { t.still_needed("lee", id, "Used daily", &[]).await.is_ok() })
    });
    let answers: Vec<_> = answers.collect();
    let (t, all) = (w.tenant.clone(), files.clone());
    let handed = tokio::spawn(async move {
        t.hand_over("priya", Some("lee"), "kim", &all, false)
            .await
            .unwrap()
    });
    let mut kept = vec![];
    for (answer, id) in answers.into_iter().zip(&files) {
        if answer.await.unwrap() {
            kept.push(*id);
        }
    }
    assert_eq!(handed.await.unwrap(), 12);
    // Each is Kim's now. It's been answered by Lee before that, or Kim is asked. Never both, and never neither.
    let asked = w.tenant.due_files(true, &[]).await.unwrap();
    for id in &files {
        assert_eq!(w.owner(*id).await.as_deref(), Some("kim"));
        assert_ne!(kept.contains(id), asked.contains(id));
    }
    let log = w.tenant.audit_page(0, 5000).await.unwrap();
    let place = |action: &str, id: &Uuid| {
        log.iter()
            .position(|e| e.action == action && e.subject == id.to_string())
    };
    for id in &kept {
        assert!(place("script.still_needed", id) < place("script.owner_changed", id));
    }
    // Afterwards it's too late for Lee.
    for id in &asked {
        assert!(w
            .tenant
            .still_needed("lee", *id, "Mine", &[])
            .await
            .is_err());
        w.tenant
            .still_needed("kim", *id, "Mine", &[])
            .await
            .unwrap();
    }
    assert_eq!(w.counts(None).await, (0, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn at_own_06_owners_get_one_email_about_what_needs_them() {
    let outside = Outside::start();
    let org_of = World::new(None).await;
    let mailer = tokio::task::block_in_place(|| outside.mailer(org_of.org));
    // The same organisation, with email.
    let mut w = org_of;
    let intake = w.state.intake.clone();
    w.state = sending(&w.f, &mailer);
    w.state.intake = intake;
    w.f.router = application(w.state.clone());
    let priya = w.who("priya", &[Role::OrgAdmin]).await;
    let of = |sent: &[(String, String)], who: &str| -> Vec<String> {
        let theirs = sent.iter().filter(|(to, _)| to == who);
        theirs.map(|(_, page)| page.clone()).collect()
    };
    let mut lees = vec![];
    for n in 0..7 {
        let (name, content) = (format!("Lee-{n}.ps1"), format!("lee {n}"));
        lees.push(w.signed("lee", &name, &content, 1).await);
    }
    w.signed(BUILD, "Built.ps1", "built", 1).await;
    assert!(w.mail(&mailer, &outside).await.is_empty());

    // Seven files, one email, and it says where they're from. Nothing to whoever handed them over.
    let fields = [("from", &*key_of("lee")), ("to", &*key_of("kim"))];
    assert_eq!(w.send(&priya, "signed/hand-over", &fields).await, 303);
    let sent = w.mail(&mailer, &outside).await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    let page = &of(&sent, "kim")[0];
    assert!(page.contains("7 signed files") && page.contains("lee Example"));
    assert!(page.contains("signed?owner=me"));
    assert!(w.mail(&mailer, &outside).await.is_empty());

    // Two weeks before: one for the owner however many files, and one for the administrators about the build's.
    w.period(Some(2)).await;
    w.later(50).await;
    w.hourly().await;
    let sent = w.mail(&mailer, &outside).await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    let page = &of(&sent, "kim")[0];
    assert!(page.contains("7 signed files, due by") && page.contains("and 2 more"));
    assert!(page.contains("Nothing is stopped by itself"));
    let page = &of(&sent, "priya")[0];
    assert!(page.contains("Built.ps1") && page.contains("Nobody can answer for them"));
    assert!(page.contains("owner=none"));
    for _ in 0..2 {
        w.hourly().await;
        assert!(w.mail(&mailer, &outside).await.is_empty());
    }
    // Some are answered. Then it's due, and the server was off for a week. One more, about the rest.
    for id in &lees[..5] {
        w.tenant
            .still_needed("kim", *id, "Still used", &[])
            .await
            .unwrap();
    }
    w.later(18).await;
    w.hourly().await;
    let sent = w.mail(&mailer, &outside).await;
    assert_eq!(sent.len(), 2, "{sent:?}");
    let page = &of(&sent, "kim")[0];
    assert!(page.contains("2 signed files, due") && !page.contains("due by"));
    assert!(w.mail(&mailer, &outside).await.is_empty());

    // Kim loses the role. The files are still Kim's, but only the administrators hear, and Kim hears nothing more about them.
    w.tenant
        .remember_person(
            "kim",
            "kim Example",
            Some("kim@example.test"),
            &[Role::Submitter],
        )
        .await
        .unwrap();
    let sent = w.mail(&mailer, &outside).await;
    assert!(of(&sent, "kim").is_empty(), "{sent:?}");
    w.tenant
        .stop_signed("priya", lees[6], "It deletes too much")
        .await
        .unwrap();
    let sent = w.mail(&mailer, &outside).await;
    assert!(of(&sent, "kim").is_empty());
    // Whoever sent it still hears, as before.
    assert!(of(&sent, "lee")[0].contains("Lee-6.ps1"));

    // With the role, they'd have heard that it was stopped, as its owner.
    w.tenant
        .remember_person(
            "kim",
            "kim Example",
            Some("kim@example.test"),
            &[Role::Approver],
        )
        .await
        .unwrap();
    let sent = w.mail(&mailer, &outside).await;
    let page = &of(&sent, "kim")[0];
    assert!(page.contains("Lee-6.ps1") && page.contains("You look after it"));
    assert!(of(&sent, "lee").is_empty());

    // A later check wants a reviewer. The owner hears too, as somebody who only uploads.
    let sams = w.signed("sam", "Sam.ps1", "sam", 2).await;
    sqlx::query(
        "INSERT INTO brigalow.rechecks (org_id,intake_id,kit,found,found_at) VALUES ($1,$2,'x','{\"concern\":\"unread\",\"reasons\":[]}',clock_timestamp())",
    )
    .bind(w.org)
    .bind(sams)
    .execute(&w.f.admin)
    .await
    .unwrap();
    let sent = w.mail(&mailer, &outside).await;
    assert!(of(&sent, "sam")[0].contains("1 signed file you look after needs a reviewer"));
    assert!(of(&sent, "jo").is_empty());
    assert!(w.mail(&mailer, &outside).await.is_empty());

    // A threat list names a file that Sam sent and Kim looks after. Both hear, and why. Nobody who can't open it does.
    let feed = outside.feed(w.org);
    let feeds =
        tokio::task::spawn_blocking(move || brigalow_server::threats::build(&[feed]).unwrap());
    w.state.portal.threats = feeds.await.unwrap();
    let named = w.signed("sam", "Named.ps1", "named", 2).await;
    let given = w
        .tenant
        .hand_over("priya", None, "kim", &[named], false)
        .await;
    assert_eq!(given.unwrap(), 1);
    sqlx::query("INSERT INTO brigalow.late_matches (org_id,intake_id,match) VALUES ($1,$2,$3)")
        .bind(w.org)
        .bind(named)
        .bind(json!({"feed":"Example CERT","indicator":"i","name":"","kind":"domain","listed":"bad.example","found":"bad.example","line":1}))
        .execute(&w.f.admin)
        .await
        .unwrap();
    let sent = w.mail(&mailer, &outside).await;
    let about = |who: &str| of(&sent, who).concat();
    assert!(about("kim").contains("Named.ps1") && about("kim").contains("You look after it."));
    assert!(about("sam").contains("You uploaded or downloaded it."));
    assert!(about("priya").contains("Named.ps1") && !about("jo").contains("Named.ps1"));
    // It isn't asked about while it's on the list.
    assert!(w
        .tenant
        .due_files(true, &[named])
        .await
        .unwrap()
        .iter()
        .all(|id| *id != named));
    assert!(w.mail(&mailer, &outside).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn at_own_08_old_files_are_spread_over_the_first_period() {
    let w = World::new(None).await;
    // One every ten days for three years, and another from one of those days.
    let mut files = vec![];
    for n in 0..110 {
        let (name, days) = (format!("Old-{n}.ps1"), n * 10 + 3);
        files.push((w.signed("sam", &name, &name, days).await, days));
    }
    let twin = w.signed("lee", "Twin.ps1", "twin", 503).await;
    w.period(Some(12)).await;
    assert_eq!(w.counts(None).await, (0, 0));
    let due = |id: Uuid| {
        let w = &w;
        async move {
            let at = w.tenant.care(id).await.unwrap().unwrap().due.unwrap();
            (at - auth::now()).div_euclid(86_400)
        }
    };
    let mut months = [0; 13];
    for (id, days) in &files {
        let left = due(*id).await;
        // Never in the first two weeks, and never later than a period after those.
        assert!((14..=381).contains(&left), "{days}: {left}");
        // A whole number of years after it was signed.
        let past = (left + i64::from(*days)) % 365;
        assert!(past <= 4 || past >= 363, "{days}: {left}");
        months[usize::try_from((left - 14) / 30).unwrap()] += 1;
    }
    assert!(
        months[..12].iter().all(|n| (6..=12).contains(n)),
        "{months:?}"
    );
    assert_eq!(files[50].1, 503);
    assert_eq!(due(files[50].0).await, due(twin).await);
    // One that's signed from now on has its whole period.
    let new = w.signed("sam", "New.ps1", "new", 0).await;
    assert!((363..=367).contains(&due(new).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn at_own_09_a_lost_role_and_a_handover_that_stops_half_way() {
    let outside = Outside::start();
    let mut w = World::new(None).await;
    let mailer = tokio::task::block_in_place(|| outside.mailer(w.org));
    let intake = w.state.intake.clone();
    w.state = sending(&w.f, &mailer);
    w.state.intake = intake;
    w.f.router = application(w.state.clone());
    let role = |roles: &'static [Role]| {
        let t = w.tenant.clone();
        async move {
            let login = Some("kim@example.test");
            let done = t.remember_person("kim", "kim Example", login, roles);
            done.await.unwrap();
        }
    };
    let to = |sent: &[(String, String)], who: &str| -> String {
        let theirs = sent.iter().filter(|(to, _)| to == who);
        theirs.map(|(_, page)| page.clone()).collect()
    };
    // Kim is given two files while email is away, one of them Kim's own upload, and then loses the role.
    let secret = w.signed("sam", "Secret-Name.ps1", "secret", 1).await;
    let own = w.signed("kim", "Own-Name.ps1", "own", 1).await;
    w.tenant
        .hand_over("priya", None, "lee", &[own], false)
        .await
        .unwrap();
    w.tenant
        .hand_over("priya", None, "kim", &[secret], true)
        .await
        .unwrap();
    role(&[Role::Submitter]).await;
    let sent = w.mail(&mailer, &outside).await;
    assert!(to(&sent, "kim").is_empty(), "{sent:?}");
    // What Kim uploaded, Kim can still open.
    w.tenant
        .hand_over("priya", None, "kim", &[own], true)
        .await
        .unwrap();
    let sent = to(&w.mail(&mailer, &outside).await, "kim");
    assert!(sent.contains("Own-Name.ps1") && !sent.contains("Secret-Name.ps1"));
    // An auditor can open everything, and looks after nothing.
    w.tenant
        .hand_over("priya", None, "sam", &[own], false)
        .await
        .unwrap();
    w.tenant
        .hand_over("priya", None, "kim", &[own], true)
        .await
        .unwrap();
    role(&[Role::Auditor]).await;
    assert!(to(&w.mail(&mailer, &outside).await, "kim").is_empty());

    // The Overview only counts what somebody can answer for, and agrees with the list it links to.
    w.period(Some(1)).await;
    w.later(40).await;
    w.hourly().await;
    role(&[Role::Submitter]).await;
    let kim = role_session(&w.f, "kim", vec![Role::Submitter]).await;
    let (_, page) = w.see(&kim, "").await;
    assert!(page.contains("1 signed file you look after is overdue"));
    let (_, page) = w.see(&kim, "signed?read=overdue&owner=me").await;
    assert!(page.contains("1 file") && page.contains("Own-Name.ps1"));
    w.tenant
        .hand_over("priya", None, "lee", &[own], false)
        .await
        .unwrap();
    let (_, page) = w.see(&kim, "").await;
    assert!(!page.contains("you look after"));
    // Handing over counts at once for the new owner, without waiting for the hour.
    assert_eq!(w.counts(Some("lee")).await, (0, 1));

    // The link on a person's page finds their files, and not those of somebody whose address ends the same.
    let login = Some("joann@example.test");
    let joann = w
        .tenant
        .remember_person("joann", "Joann", login, &[Role::Submitter]);
    joann.await.unwrap();
    let login = Some("ann@example.test");
    let ann = w
        .tenant
        .remember_person("ann", "Ann", login, &[Role::Submitter]);
    ann.await.unwrap();
    w.signed("joann", "Joanns.ps1", "joanns", 1).await;
    w.signed("ann", "Anns.ps1", "anns", 1).await;
    let priya = w.who("priya", &[Role::OrgAdmin]).await;
    let (_, page) = w.see(&priya, &format!("users/{}", key_of("ann"))).await;
    let link = format!("signed?person={}", key_of("ann"));
    assert!(page.contains(&link));
    for more in ["", "&choose=true", "&read=no"] {
        let (status, page) = w.see(&priya, &format!("{link}{more}")).await;
        assert!(status == 200 && page.contains("Files that Ann looks after"));
        assert!(page.contains("Anns.ps1") && !page.contains("Joanns.ps1"));
    }
    assert_eq!(w.see(&priya, "signed?person=nobody").await.0, 404);

    // The database goes away in the second part. The first 200 have moved, and Lee hears about those.
    w.mail(&mailer, &outside).await;
    let mut many = vec![];
    for n in 0..203 {
        let name = format!("Many-{n}.ps1");
        many.push(w.signed("sam", &name, &name, 1).await);
    }
    many.sort();
    let when = format!("NEW.intake_id = '{}'", many[201]);
    super::alerts::no_answer(&w.f.admin, w.org, "file_owners", "INSERT", &when, 1).await;
    let broken = w
        .tenant
        .hand_over("priya", Some("sam"), "lee", &many, true)
        .await;
    assert!(broken.is_err());
    assert_eq!(
        w.entries("script.owner_changed")
            .await
            .iter()
            .filter(|e| e.details["was"] == "sam" && e.details["owner"] == "lee")
            .count(),
        200
    );
    // It waits a minute, in case there's more to come.
    assert!(to(&w.mail(&mailer, &outside).await, "lee").is_empty());
    sqlx::query("UPDATE brigalow.outbox SET next_try=next_try-interval '1 minute' WHERE org_id=$1")
        .bind(w.org)
        .execute(&w.f.admin)
        .await
        .unwrap();
    assert!(to(&w.mail(&mailer, &outside).await, "lee").contains("200 signed files"));
    // Doing it again does the rest, and says so straight away.
    let rest = w
        .tenant
        .hand_over("priya", Some("sam"), "lee", &many, true)
        .await;
    assert_eq!(rest.unwrap(), 3);
    assert!(to(&w.mail(&mailer, &outside).await, "lee").contains("3 signed files"));
}
