//! AT-TEN-04 and AT-TEN-05: what leaves Brigalow by itself, and what its jobs do. Each kind of email and each job runs on both of the
//! sites that `sites.rs` makes. Nobody in team B hears anything of team A's, and B's own messages are the same on the site that
//! never had team A.
use super::sites::{
    both, both_working, insiders, made_at, outsiders, people, Person, Site, A, ALSO_SAME, B, FEED,
};
use super::walk::{nothing_wrong, Answer, Ask, Sends};
use super::*;
use brigalow_store::mail::Kind;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

/// Who may get a kind of email.
#[derive(Clone, Copy, PartialEq)]
enum Reach {
    /// It's about a team's own things, so only its people get it, and whoever looks after the whole organisation.
    Team,
    /// It's about the whole organisation, or needs somebody who looks after it. Nobody whose roles are in projects gets it.
    Organisation,
}
use Reach::{Organisation, Team};
/// Every `Kind`, in the same order. Whoever adds one says here who may get it, and makes it happen below.
const KINDS: [(&str, Reach); 30] = [
    ("blocked", Team),
    ("threat", Team),
    ("withdrawn", Organisation),
    ("threat-over", Team),
    ("power", Organisation),
    ("retention", Organisation),
    ("hold", Organisation),
    ("closing", Team),
    ("review", Team),
    ("unread", Team),
    ("remind", Team),
    ("needed-now", Team),
    ("needed-soon", Team),
    ("owner", Team),
    ("folder", Team),
    ("nobody", Organisation),
    ("outcome", Team),
    ("folder-done", Team),
    ("key-active", Organisation),
    ("key-revoked", Organisation),
    ("key-off", Organisation),
    ("certificate", Organisation),
    ("policy-waiting", Team),
    ("policy-new", Organisation),
    ("token-new", Organisation),
    ("token", Organisation),
    ("siem", Organisation),
    ("feed", Organisation),
    ("access", Organisation),
    ("test", Organisation),
];
/// Wraps a key backend to report selected keys as off where they're kept, for AT-TEN-04.
struct OffKeys {
    inner: Arc<dyn brigalow_crypto::KeyBackend>,
    off: BTreeSet<Uuid>,
}
impl brigalow_crypto::KeyBackend for OffKeys {
    fn generate(
        &self,
        algorithm: brigalow_crypto::Algorithm,
        purpose: brigalow_core::Purpose,
    ) -> brigalow_crypto::Result<brigalow_crypto::Key> {
        self.inner.generate(algorithm, purpose)
    }
    fn public_key(&self, key: &brigalow_crypto::Key) -> brigalow_crypto::Result<Vec<u8>> {
        self.inner.public_key(key)
    }
    fn sign_digest(
        &self,
        key: &brigalow_crypto::Key,
        algorithm: brigalow_crypto::DigestAlgorithm,
        digest: &[u8],
    ) -> brigalow_crypto::Result<Vec<u8>> {
        self.inner.sign_digest(key, algorithm, digest)
    }
    fn disable(&self, key: &brigalow_crypto::Key) -> brigalow_crypto::Result<()> {
        self.inner.disable(key)
    }
    fn off_where_kept(&self) -> BTreeSet<Uuid> {
        self.off.clone()
    }
    fn is_lab(&self) -> bool {
        self.inner.is_lab()
    }
}
/// The ones in the product.
fn kinds() -> Vec<String> {
    let mut all = Kind::EVERY.map(|kind| kind.as_str().to_string());
    all.sort();
    all.into()
}
/// What makes the emails that no job makes by itself: somebody does something. The rest are queued the way the product does it.
async fn things_happen(site: &Site, team: &'static super::sites::Team) {
    let org = team.org();
    let tenant = site.tenant(org);
    let all = people(team);
    if let Some(admin) = all.iter().find(|p| p.who == "admin") {
        let form = |path: &str, fields: &[(&'static str, &str)]| Ask {
            method: "POST".into(),
            path: format!("/orgs/{org}/{path}"),
            sends: Sends::Form(fields.iter().map(|(n, v)| (*n, (*v).to_string())).collect()),
        };
        let newcomer = auth::hash(&team.actor("custodian"));
        let token = json!({"project":team.thing("project"),"policy":team.thing("auto"),"expires_at":made_at() + 20 * 86_400});
        let policy = json!({"name":"new-one","key":team.thing("certificate"),"purpose":"intake","claims":{},"algorithms":["rsa3072"],
            "timestamp":"disabled"});
        for ask in [
            // `power`: somebody is an administrator as well now.
            form(
                &format!("users/{newcomer}"),
                &[("do", "save"), ("role", "org_admin")],
            ),
            form("retention", &[("signed", "90"), ("other", "45")]),
            form("email/test", &[]),
            Ask {
                method: "POST".into(),
                path: format!("/v1/orgs/{org}/tokens"),
                sends: Sends::Json(token),
            },
            Ask {
                method: "POST".into(),
                path: format!("/v1/orgs/{org}/projects/{}/policies", team.thing("project")),
                sends: Sends::Json(policy),
            },
        ] {
            let answer = site.ask(Some(admin), &ask).await;
            assert!(answer.status < 400, "{}: {}", ask.path, answer.text);
        }
    }
    // These need an HSM, an authority's list, a list that changes its mind, or a second administrator.
    let key = team.thing("certificate").to_string();
    let file = team.thing("signed").to_string();
    let by = team.actor("manager");
    let house = people(team).into_iter().chain(people(&B));
    let admin = house
        .into_iter()
        .find(|p| p.who == "admin")
        .unwrap()
        .actor();
    let named =
        json!({"by":by,"name":team.word("proposal"),"project":team.word("project"),"approvals":1});
    for (kind, to, subject, details) in [
        (
            "key-active",
            &admin,
            &key,
            json!({"by":by,"issued_to":team.word("certificate"),"issued_by":"Test","ends":made_at() + 86_400}),
        ),
        ("key-revoked", &admin, &key, json!({})),
        (
            "policy-waiting",
            &by,
            &team.thing("proposal").to_string(),
            named,
        ),
        (
            "threat-over",
            &team.actor("sender"),
            &file,
            json!({"script":team.word("signed"),"feed":FEED,"holder":true}),
        ),
    ] {
        let reason = format!("{kind}:{subject}:{to}");
        let known = Kind::parse(kind).unwrap();
        let queued = tenant.queue_mail(&reason, to, known, subject, &details);
        assert!(queued.await.unwrap(), "{kind}");
    }
}
/// Every message that one person in a team was sent, evened out.
fn sent_to(site: &Site, who: &Person) -> Vec<String> {
    messages_to(site, who.team, who.who)
}
fn messages_to(site: &Site, team: &super::sites::Team, who: &str) -> Vec<String> {
    let address = format!("{}@example.test", team.word(who));
    let all = site.outside.sent().into_iter();
    let theirs = all.filter(|(to, ..)| *to == address);
    let mut theirs: Vec<String> = theirs
        .map(|(_, subject, page)| {
            let text = format!("{subject}\n{page}");
            Answer { status: 0, text }.even().text
        })
        .collect();
    theirs.sort();
    theirs
}
/// What somebody in team B may still hear about team A: that a file they have from when they worked there was stopped. Returns what
/// else there is about team A in their messages, and whether that warning came.
fn about_their_old_team(messages: &[String]) -> (Vec<String>, bool) {
    let (file, id) = (A.word("stopped"), A.thing("stopped").to_string());
    let text = messages.join("\n");
    let warned = text.contains(&file);
    let text = text.replace(&id, "OLD-FILE");
    // `stopped` is the start of another word, the reason's.
    let text = text
        .replace(&format!("{file}<"), "OLD-FILE<")
        .replace(&format!("{file}."), "OLD-FILE.");
    (Answer { status: 0, text }.marks(&A), warned)
}
/// What's about both teams at once, and so can't be the same without one of them: the row that says with which file team B's copy was
/// stopped, the one message about both copies, and what was sent to somebody who changed teams.
fn between(row: &Answer) -> bool {
    let text = &row.text;
    let both = text.starts_with("rechecks ") && text.contains(&B.copied().to_string())
        || text.starts_with("outbox ") && text.contains(&auth::hash(ALSO_SAME));
    let moved = (text.contains("email.sent") || text.starts_with("outbox "))
        && text.contains(&B.actor("mover"));
    A.org() == B.org() && (both || moved)
}
/// They worked for team A once, so they have one message more than on the site without it. `about_their_old_team` looks at that.
fn old_hand(who: &Person) -> bool {
    A.org() == B.org() && who.who == "mover"
}
/// AT-TEN-04: nobody hears about another team by email.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_ten_04_no_email_says_anything_about_another_team() {
    let mut known: Vec<String> = KINDS.iter().map(|(kind, _)| (*kind).to_string()).collect();
    known.sort();
    assert_eq!(kinds(), known, "say above who may get each kind");
    let (mut with, mut without) = Box::pin(both()).await;
    for (site, teams) in [(&mut with, &[&A, &B][..]), (&mut without, &[&B])] {
        if let Some(keys) = site.state.keys.as_mut() {
            let off: BTreeSet<Uuid> = teams.iter().map(|t| t.thing("releasekey")).collect();
            keys.backend = Arc::new(OffKeys {
                inner: keys.backend.clone(),
                off,
            });
        }
        for team in teams {
            Box::pin(things_happen(site, team)).await;
        }
        for mailer in &site.state.portal.mail {
            brigalow_server::owners::refresh(&site.state, mailer.org)
                .await
                .unwrap();
            let tenant = site.tenant(mailer.org);
            Box::pin(mailer.plan(&site.state, &tenant)).await.unwrap();
            Box::pin(mailer.deliver(&site.state, &tenant, 0))
                .await
                .unwrap();
        }
    }
    let mut wrong = vec![];
    // Every kind really went, in each team and to somebody who may have it.
    let sent: Vec<(String, String)> =
        sqlx::query_as("SELECT DISTINCT kind, actor FROM brigalow.outbox WHERE outcome='sent'")
            .fetch_all(&with.admin)
            .await
            .unwrap();
    let limited: Vec<String> = outsiders()
        .iter()
        .chain(&insiders())
        .filter(|p| p.limited())
        .map(Person::actor)
        .collect();
    for (kind, reach) in KINDS {
        let got: Vec<&str> = sent
            .iter()
            .filter(|(k, _)| k == kind)
            .map(|(_, who)| &**who)
            .collect();
        for team in [&A, &B] {
            let theirs = |who: &&str| match reach {
                Team => people(team).iter().any(|p| p.actor() == **who),
                // While they share an organisation, it's the same message for both.
                Organisation => team.org() != B.org() || who.starts_with(B.mark),
            };
            if !got.iter().any(theirs) {
                wrong.push(format!(
                    "nobody in {} got one of the kind {kind}, so this says nothing about it",
                    team.mark
                ));
            }
        }
        if reach == Organisation {
            for who in got.iter().filter(|who| limited.iter().any(|l| l == **who)) {
                wrong.push(format!(
                    "{who} only has roles in a project, and got one of the kind {kind}"
                ));
            }
        }
    }
    // And nobody in one team read a word about the other.
    // Somebody who has lost every role since hears what became of their file, and that one they downloaded was stopped. They hear
    // nothing of who it was or what they said: no page would tell them now either.
    for (site, teams) in [(&with, &[&A, &B][..]), (&without, &[&B])] {
        for team in teams {
            let text = messages_to(site, team, "leaver").join("\n");
            for about in ["stopped", "parting"] {
                if !text.contains(&team.word(about)) {
                    wrong.push(format!(
                        "somebody who left {} wasn't told about {about}",
                        team.mark
                    ));
                }
            }
            for word in ["approver", "stopreason", "rejectreason"] {
                if text.contains(&team.word(word)) {
                    wrong.push(format!("somebody who left {} was sent {word}", team.mark));
                }
            }
        }
    }
    if A.org() == B.org() {
        let moved = messages_to(&with, &B, "mover");
        let (more, warned) = about_their_old_team(&moved);
        if !more.is_empty() || !warned {
            wrong.push(format!(
                "somebody who changed teams was sent, warned {warned}:\n{}",
                more.join("\n")
            ));
        }
    }
    for who in outsiders().iter().filter(|p| !p.token() && !old_hand(p)) {
        let (here, there) = (sent_to(&with, who), sent_to(&without, who));
        for message in &here {
            let text = message.clone();
            let marks = Answer { status: 0, text }.marks(&A);
            if !marks.is_empty() {
                wrong.push(format!("{} was sent:\n{}", who.who, marks.join("\n")));
            }
        }
        if here != there {
            let first = here.iter().zip(&there).find(|(a, b)| a != b);
            let first = first.map(|(a, b)| {
                let [a, b] = [a, b].map(|t| Answer {
                    status: 0,
                    text: t.clone(),
                });
                super::walk::difference(&a, &b)
            });
            wrong.push(format!(
                "{} got {} messages, and {} on the site without the other team\n{}",
                who.who,
                here.len(),
                there.len(),
                first.unwrap_or_default()
            ));
        }
    }
    nothing_wrong(wrong);
    with.close().await;
    without.close().await;
}

/// Every job that the server starts by itself, as `main.rs` calls it, and what it changes here: something of each team's,
/// something of the organisation's, or nothing.
const JOBS: [(&str, Option<Reach>); 19] = [
    ("settings::note(", Some(Team)),
    ("tenant.expire_intakes(", Some(Team)),
    ("intake::resume(", Some(Team)),
    ("signing::recover_jobs(", Some(Team)),
    ("tenant.prune_rate_limits(", Some(Organisation)),
    ("tenant.forget_old_sessions(", Some(Organisation)),
    ("tenant.delete_expired_files(", Some(Team)),
    ("manage::close_unsignable(", Some(Team)),
    ("tenant.expire_requests(", Some(Team)),
    ("again::run(", Some(Team)),
    ("threats::first_look(", Some(Team)),
    ("threats::run(", Some(Team)),
    ("owners::run(", Some(Team)),
    ("mail::run(", Some(Team)),
    ("notifications.clone().run(", Some(Team)),
    ("feeds::run(", Some(Organisation)),
    // It deletes sandboxes in Azure that a restart left behind. There are none here, and it never looks at a file.
    ("intake::sweep(", None),
    // It only turns a key off, and no list is set here. `at_cert_04` tests it with one.
    ("revocation::watch(", None),
    // What's in hand when the server stops.
    ("intake::let_go(", None),
];
/// What the server starts with is written down for the whole organisation, with every project in it.
const SETTINGS: &str = "settings.changed";
/// Runs a job that goes on for ever, until it's done what it had to.
async fn until<F>(job: impl std::future::Future<Output = ()> + Send + 'static, done: impl Fn() -> F)
where
    F: std::future::Future<Output = bool>,
{
    let job = tokio::spawn(job);
    for _ in 0..200 {
        if done().await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    job.abort();
    let _ = job.await;
}
/// These jobs go on for ever, and stopping one can cut it off between two things that it writes. So `Site::job` does one whole turn of
/// each, with the same calls. This is every call in a turn, and how often it waits for something.
const TURNS: [(&str, &str, &[&str], usize); 5] = [
    (
        "threats",
        include_str!("../../src/threats.rs"),
        &["tick(&tenant,&feeds)"],
        2,
    ),
    (
        "owners",
        include_str!("../../src/owners.rs"),
        &["refresh(&state,org)"],
        2,
    ),
    (
        "mail",
        include_str!("../../src/mail.rs"),
        &[
            "mailer.plan(&state,&tenant)",
            "mailer.deliver(&state,&tenant,45)",
            "tenant.forget_old_mail()",
        ],
        5,
    ),
    (
        "feeds",
        include_str!("../../src/feeds.rs"),
        &["feed.deliver(&tenant)", "tenant.feed(&feed.name)"],
        3,
    ),
    (
        "notifications",
        include_str!("../../src/notifications.rs"),
        &["self.send_next(&tenant)"],
        5,
    ),
];
fn turns_are_the_same() {
    for (name, source, calls, waits) in TURNS {
        let body = source.split("pub async fn run(").nth(1).unwrap();
        // It ends where a line closes what the function's own line opened.
        let end = body
            .find("\n}\n")
            .into_iter()
            .chain(body.find("\n    }\n"))
            .min();
        let body: String = body[..end.unwrap()].split_whitespace().collect();
        let here = calls.iter().all(|call| body.contains(call));
        assert!(
            here && body.matches(".await").count() == waits,
            "{name}::run does something else now: do the same in `Site::job`, then say so in `TURNS`"
        );
    }
}
impl Site {
    async fn count(&self, sql: &str) -> i64 {
        let found = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM brigalow.{sql}"
        )));
        found.fetch_one(&self.admin).await.unwrap()
    }
    /// Every row there is, without what depends on when something happened, and without anything that names team A.
    async fn rows(&self) -> Vec<String> {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname='brigalow' ORDER BY 1",
        )
        .fetch_all(&self.admin)
        .await
        .unwrap();
        let each = tables.iter().map(|table| match table.as_str() {
            // The number and the link to the entry before depend on what else is in the log.
            "audit_entries" => "SELECT 'audit_entries '||(entry-'seq'-'prev_hash')::text FROM brigalow.audit_entries".into(),
            // How far it has come is a number in the log too.
            "event_feeds" => "SELECT 'event_feeds '||(to_jsonb(t)-'seq')::text FROM brigalow.event_feeds t".into(),
            table => format!("SELECT '{table} '||t::text FROM brigalow.{table} t"),
        });
        let all: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(
            each.collect::<Vec<_>>().join(" UNION ALL "),
        ))
        .fetch_all(&self.admin)
        .await
        .unwrap();
        let all = all.into_iter().map(|text| Answer { status: 0, text });
        let shared = |row: &Answer| A.org() == B.org() && row.text.contains(SETTINGS);
        let theirs = all.filter(|row| row.marks(&A).is_empty() && !shared(row) && !between(row));
        let mut rows: Vec<String> = theirs.map(|row| row.even().text).collect();
        rows.sort();
        rows
    }
    async fn job(&self, name: &str, orgs: &BTreeSet<Uuid>) {
        let (state, portal) = (&self.state, &self.state.portal);
        // These look after every organisation at once.
        match name {
            "settings::note(" => brigalow_server::settings::note(state.clone()).await,
            "intake::sweep(" => brigalow_server::intake::sweep(state).await,
            "intake::let_go(" => brigalow_server::intake::let_go(state).await,
            "threats::first_look(" => {
                let most = Duration::from_secs(20);
                assert!(
                    brigalow_server::threats::first_look(&self.store, &portal.threats, most).await
                );
            }
            "revocation::watch(" => {
                let all = orgs.iter().copied().collect();
                let watch = brigalow_server::revocation::watch(state.clone(), all);
                let _ = tokio::time::timeout(Duration::from_millis(300), watch).await;
            }
            _ => {}
        }
        for org in orgs {
            let tenant = self.tenant(*org);
            match name {
                "tenant.expire_intakes(" => tenant.expire_intakes(&[]).await.unwrap(),
                "intake::resume(" => {
                    brigalow_server::intake::resume(state, *org).await.unwrap();
                    let busy = format!("script_intakes i WHERE org_id='{org}' AND (state='scanning' OR state='submitted' AND NOT
                        EXISTS (SELECT 1 FROM brigalow.sign_requests r WHERE r.org_id=i.org_id AND r.id=i.id))");
                    while self.count(&busy).await > 0 {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
                "signing::recover_jobs(" => {
                    brigalow_server::signing::recover_jobs(state, *org)
                        .await
                        .unwrap();
                }
                "tenant.prune_rate_limits(" => tenant.prune_rate_limits().await.unwrap(),
                "tenant.forget_old_sessions(" => {
                    assert_eq!(tenant.forget_old_sessions().await.unwrap(), 1);
                }
                "tenant.delete_expired_files(" => {
                    while tenant.delete_expired_files().await.unwrap() > 0 {}
                }
                "manage::close_unsignable(" => {
                    brigalow_server::manage::close_unsignable(state, &tenant, auth::now())
                        .await
                        .unwrap();
                }
                "tenant.expire_requests(" => {
                    for request in tenant.expire_requests().await.unwrap() {
                        state.notifications.finished(&self.store, &request);
                    }
                }
                "again::run(" => {
                    // It saves one file at a time, so the first one isn't the end of it.
                    until(brigalow_server::again::run(state.clone(), *org), || async {
                        tenant.due_again(1, &[]).await.unwrap().is_empty()
                    })
                    .await;
                }
                "threats::run(" => {
                    let lists = brigalow_server::threats::of(&portal.threats, *org);
                    loop {
                        brigalow_server::threats::tick(&tenant, &lists)
                            .await
                            .unwrap();
                        if tenant.unread_scripts().await.unwrap().is_empty() {
                            break;
                        }
                    }
                }
                "owners::run(" => {
                    brigalow_server::owners::refresh(state, *org).await.unwrap();
                }
                "mail::run(" => {
                    for mailer in portal.mail.iter().filter(|m| m.org == *org) {
                        // It waits 45 seconds for more to say, unless everything is older than that.
                        let waits = format!("outbox WHERE org_id='{org}' AND done_at IS NULL");
                        mailer.plan(state, &tenant).await.unwrap();
                        sqlx::query(
                            "UPDATE brigalow.outbox SET created_at=created_at-interval '2 minutes', next_try=next_try-interval '2 minutes' WHERE org_id=$1",
                        )
                        .bind(org)
                        .execute(&self.admin)
                        .await
                        .unwrap();
                        while self.count(&waits).await > 0 {
                            mailer.deliver(state, &tenant, 45).await.unwrap();
                            // One that failed waits a minute or more, so this would go on and never say why.
                            let failed =
                                format!("mail_status WHERE org_id='{org}' AND problem IS NOT NULL");
                            if self.count(&failed).await > 0 {
                                let problem: String = sqlx::query_scalar(
                                    "SELECT problem FROM brigalow.mail_status WHERE org_id=$1",
                                )
                                .bind(org)
                                .fetch_one(&self.admin)
                                .await
                                .unwrap();
                                panic!("an email didn't go to the stand-in: {problem}");
                            }
                        }
                        tenant.forget_old_mail().await.unwrap();
                    }
                }
                "notifications.clone().run(" => {
                    while state.notifications.send_next(&tenant).await.unwrap()
                        != brigalow_server::notifications::Turn::Nothing
                    {}
                }
                "feeds::run(" => {
                    for feed in portal.feeds.iter().filter(|f| f.org == *org) {
                        while feed.deliver(&tenant).await.unwrap() {}
                    }
                }
                _ => {}
            }
        }
        state.workers.drain().await;
    }
}
/// AT-TEN-05: a job does the same for one team whether or not there's another, and what it sends says nothing about the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_ten_05_every_job_does_the_same_without_the_other_team() {
    turns_are_the_same();
    // Only what this knows about may be in `main.rs`.
    let main = include_str!("../../src/main.rs");
    let main: String = main
        .split("\n#[cfg(test)]")
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    let starts = main
        .split("letmutbackground")
        .nth(1)
        .expect("where the jobs start");
    for (job, _) in JOBS {
        let job: String = job.split_whitespace().collect();
        assert!(
            starts.contains(&job),
            "main.rs doesn't start {job} any more"
        );
    }
    let counted = ["tokio::spawn(", "within(PATIENCE,", "brigalow_server::"]
        .map(|w| starts.matches(w).count());
    assert_eq!(
        counted,
        [10, 8, 16],
        "main.rs starts something else now: add it to JOBS, and make it happen here"
    );

    let (with, without) = Box::pin(both_working()).await;
    let mut wrong = vec![];
    for (site, teams) in [(&with, &[&A, &B][..]), (&without, &[&B])] {
        let orgs: BTreeSet<Uuid> = teams.iter().map(|t| t.org()).collect();
        // It's their turn to be signed, and a list has an address of each team's again that it had taken out.
        sqlx::query("UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp()-interval '1 minute' WHERE state='signing'")
            .execute(&site.admin)
            .await
            .unwrap();
        // Nobody has worked out yet which files are due.
        sqlx::query("DELETE FROM brigalow.files_due")
            .execute(&site.admin)
            .await
            .unwrap();
        let again = [&A, &B].map(|team| {
            let pattern = format!("[domain-name:value = 'cleared.{}.example']", team.word("address"));
            json!(["2026-12-31T00:00:00Z", {"type":"indicator","spec_version":"2.1","id":format!("indicator--{}", team.ids()),
                "pattern_type":"stix","pattern":pattern,"name":"Again","valid_from":"2026-01-01T00:00:00Z"}])
        });
        site.outside.say("objects.json", &json!(again).to_string());
        for (job, changes) in JOBS {
            let before = (
                site.rows_of_everybody().await,
                site.receivers.hooked().len(),
            );
            let most = Duration::from_secs(30);
            let done = tokio::time::timeout(most, Box::pin(site.job(job, &orgs)));
            assert!(done.await.is_ok(), "{job}) hasn't finished");
            let after = (
                site.rows_of_everybody().await,
                site.receivers.hooked().len(),
            );
            for (team, rows) in &after.0 {
                let here = teams.iter().any(|t| {
                    t.mark == *team && changes.is_some_and(|reach| reach == Team || t.alone())
                });
                if here && before.0[team] == *rows {
                    wrong.push(format!(
                        "{job}) did nothing for {team}, so this says nothing about it"
                    ));
                }
            }
        }
    }
    // What they left behind in the database.
    let (here, there) = (with.rows().await, without.rows().await);
    let only = |one: &[String], other: &[String]| {
        let mut left: BTreeMap<&String, i64> = BTreeMap::new();
        one.iter()
            .for_each(|row| *left.entry(row).or_default() += 1);
        other
            .iter()
            .for_each(|row| *left.entry(row).or_default() -= 1);
        let more = left.into_iter().filter(|(_, n)| *n > 0);
        more.map(|(row, _)| row.chars().take(1500).collect::<String>())
            .collect::<Vec<_>>()
    };
    for (where_, rows) in [
        ("with", only(&here, &there)),
        ("without", only(&there, &here)),
    ] {
        for row in rows {
            wrong.push(format!("only on the site {where_} the other team: {row}"));
        }
    }
    // And what they sent: entries to the SIEM, messages to the webhook, and emails.
    let entries = |site: &Site| {
        let all = site.receivers.logged(B.org()).into_iter();
        let all = all.map(|line| {
            let mut entry: Value = serde_json::from_str(&line).unwrap();
            // Both depend on what else is in the log.
            entry
                .as_object_mut()
                .unwrap()
                .retain(|k, _| !["Seq", "PrevHash"].contains(&k.as_str()));
            Answer {
                status: 0,
                text: entry.to_string(),
            }
        });
        let (theirs, others): (Vec<_>, Vec<_>) = all
            .filter(|e| A.org() != B.org() || !e.text.contains(SETTINGS))
            .filter(|e| !between(e))
            .partition(|e| e.marks(&A).is_empty());
        let mut theirs: Vec<String> = theirs.into_iter().map(|e| e.even().text).collect();
        theirs.sort();
        (theirs, others.len())
    };
    let ((here, others), (there, _)) = (entries(&with), entries(&without));
    assert!(!here.is_empty());
    // The organisation's SIEM hears about every team in it, and never about another organisation.
    if others > 0 && A.org() != B.org() {
        wrong.push(format!(
            "{others} entries of another organisation's went to the SIEM"
        ));
    }
    if here != there {
        wrong.push(format!(
            "the SIEM got something else: {:#?}\n{:#?}",
            only(&here, &there),
            only(&there, &here)
        ));
    }
    let hooks = |site: &Site| {
        let all = site.receivers.hooked().into_iter();
        let theirs = all.filter(|e| e["project"] == B.thing("project").to_string());
        let mut theirs: Vec<String> = theirs
            .map(|e| {
                assert_eq!(e["org"], B.org().to_string());
                format!("{} {}", e["event"], e["request"])
            })
            .collect();
        theirs.sort();
        theirs
    };
    assert!(!hooks(&with).is_empty());
    if hooks(&with) != hooks(&without) {
        wrong.push(format!(
            "the webhook got {:?} and {:?}",
            hooks(&with),
            hooks(&without)
        ));
    }
    for who in outsiders().iter().filter(|p| !p.token() && !old_hand(p)) {
        let (here, there) = (sent_to(&with, who), sent_to(&without, who));
        let text = here.join("\n");
        let marks = Answer { status: 0, text }.marks(&A);
        if here != there || !marks.is_empty() {
            wrong.push(format!(
                "{} got other emails: {marks:?} {:#?}",
                who.who,
                only(&here, &there)
            ));
        }
    }
    nothing_wrong(wrong);
    with.close().await;
    without.close().await;
}
impl Site {
    /// Every row of each team's, by its mark.
    async fn rows_of_everybody(&self) -> BTreeMap<&'static str, BTreeSet<String>> {
        let (a, b) = tokio::join!(self.rows_of(&A), self.rows_of(&B));
        BTreeMap::from([(A.mark, a), (B.mark, b)])
    }
}
