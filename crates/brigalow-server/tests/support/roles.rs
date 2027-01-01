//! AT-TEAM-01..06, 17 and 18: people whose roles are all in projects. Payroll and Finance each have an author and an approver of their own, in
//! one organisation with one audit log.
use super::alerts::Outside;
use super::builds::{scanner, upload_key_in};
use super::intake::{fetch, settle, state};
use super::operate::change;
use super::*;
use brigalow_core::{audit::Verifier, intake::WithoutReview};
use brigalow_server::intake::{Binding, Service};
use brigalow_store::{Whole, Why};

#[path = "early.rs"]
mod early;
#[path = "members.rs"]
mod members;

type Who = (String, String);

struct Teams {
    f: Fixture,
    org: Uuid,
    payroll: Uuid,
    finance: Uuid,
    keys: [Uuid; 2],
    /// Sends files for Payroll, and decides about them.
    pat: Who,
    kim: Who,
    /// The same for Finance.
    fay: Who,
    lee: Who,
    admin: Who,
}
impl Teams {
    async fn new(approvals: u16) -> Self {
        let mut f = fixture().await;
        let (org, payroll) = (f.orgs[0], f.objects[0][0]);
        let all = f.store.whole(org, Why::Tests);
        let finance = all.create_project("fixture", "Finance").await.unwrap();
        let admin = role_session(&f, "priya", vec![Role::OrgAdmin]).await;
        let custodian = role_session(&f, "cara", vec![Role::KeyCustodian]).await;
        let mut keys = [Uuid::nil(); 2];
        let mut bindings = vec![];
        for (n, project) in [payroll, finance].into_iter().enumerate() {
            keys[n] = upload_key_in(&f, &custodian, project).await;
            let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
            let rule =
                json!({"approvers":["role:approver"],"required":approvals,"ttl_seconds":600});
            for (name, rule) in [("team-auto", Value::Null), ("team-review", rule)] {
                let new = json!({"name":name,"key":keys[n],"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":rule});
                let made = json_as(&f, &policies, &admin, new).await;
                assert_eq!(made.0, 201, "{}", made.2);
            }
            bindings.push(Binding {
                org,
                project,
                auto_policy: "team-auto".into(),
                review_policy: "team-review".into(),
                macro_policy: None,
                program_policy: None,
                macros: false,
                programs: false,
                without_review: WithoutReview::Plain,
            });
        }
        let service = Service::new(bindings, scanner().await, 3, 5).unwrap();
        f.router = application(state(&f, service));
        let pat = team(&f, "pat", &[(Role::Submitter, payroll)]).await;
        let kim = team(&f, "kim", &[(Role::Approver, payroll)]).await;
        let fay = team(&f, "fay", &[(Role::Submitter, finance)]).await;
        let lee = team(&f, "lee", &[(Role::Approver, finance)]).await;
        Self {
            f,
            org,
            payroll,
            finance,
            keys,
            pat,
            kim,
            fay,
            lee,
            admin,
        }
    }
    fn all(&self) -> Whole {
        self.f.store.whole(self.org, Why::Tests)
    }
    async fn sends(&self, who: &Who, project: Uuid, name: &str, file: &str) -> (u16, Value) {
        let (org, f) = (self.org, &self.f);
        let sent = Request::builder()
            .method("POST")
            .uri(format!(
                "/v1/orgs/{org}/projects/{project}/scripts?name={name}"
            ))
            .header("origin", "https://brigalow.test")
            .header("cookie", &who.0)
            .header("x-csrf-token", &who.1)
            .body(Body::from(file.to_string()))
            .unwrap();
        let answer = f.router.clone().oneshot(sent).await.unwrap();
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }
    /// A file that has been checked, and what became of it.
    async fn sent(&self, who: &Who, project: Uuid, name: &str, file: &str) -> (Uuid, Value) {
        let (status, answer) = self.sends(who, project, name, file).await;
        assert_eq!(status, 202, "{answer}");
        let id: Uuid = answer["id"].as_str().unwrap().parse().unwrap();
        let now = settle(&self.f, who, id).await;
        (id, now["status"].clone())
    }
    async fn decides(&self, who: &Who, id: Uuid) -> u16 {
        let decide = format!("/v1/orgs/{}/requests/{id}/decisions", self.org);
        let done = json_as(&self.f, &decide, who, json!({"decision":"approve"})).await;
        done.0.as_u16()
    }
    /// A page or an answer of the API, whatever its status.
    async fn get(&self, who: &Who, path: &str) -> (u16, String) {
        let (status, _, body) = fetch(&self.f, who, path).await;
        (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
    }
    async fn page(&self, who: &Who, path: &str) -> String {
        let (status, body) = self.get(who, &format!("/orgs/{}{path}", self.org)).await;
        assert_eq!(status, 200, "{path}");
        body
    }
    async fn status(&self, id: Uuid) -> String {
        self.all()
            .sign_request(id)
            .await
            .unwrap()
            .unwrap()
            .state
            .as_str()
            .into()
    }
    /// Takes a role away the way a group does: without signing anybody out.
    async fn lose(&self, actor: &str) {
        sqlx::query("DELETE FROM brigalow.project_roles WHERE org_id=$1 AND actor=$2")
            .bind(self.org)
            .bind(actor)
            .execute(&self.f.admin)
            .await
            .unwrap();
    }
    async fn close(self) {
        self.f.store.close().await;
        self.f.admin.close().await;
    }
}
/// A session for somebody who only has these roles.
async fn team(f: &Fixture, actor: &str, roles: &[(Role, Uuid)]) -> Who {
    with_both(f, actor, &[], roles).await
}
/// The same for somebody who also has roles for the whole organisation.
async fn with_both(f: &Fixture, actor: &str, wide: &[Role], roles: &[(Role, Uuid)]) -> Who {
    let all = f.store.whole(f.orgs[0], Why::Tests);
    let login = format!("{actor}@example.test");
    all.remember_person(actor, &format!("{actor} Example"), Some(&login), wide)
        .await
        .unwrap();
    all.set_project_roles("somebody-else", actor, roles)
        .await
        .unwrap();
    role_session(f, actor, wide.to_vec()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_01_a_role_in_one_project_counts_there_and_nowhere_else() {
    let t = Teams::new(1).await;
    let (org, never) = (t.org, Uuid::new_v4());
    // They can send for their own project. Another one isn't there, like one that never was.
    let (payslip, now) = t
        .sent(&t.pat, t.payroll, "Payslips.ps1", "RISKY payslips")
        .await;
    assert_eq!(now, "awaiting_approval");
    for project in [t.finance, never] {
        assert_eq!(t.sends(&t.pat, project, "X.ps1", "RISKY").await.0, 404);
    }
    let (ledger, _) = t
        .sent(&t.fay, t.finance, "Ledger.ps1", "RISKY ledger")
        .await;
    // Everything about one file, its request and its parts says the same as for an ID that was never used.
    for who in [&t.lee, &t.fay] {
        for (at, rest) in [
            ("orgs", "scripts/{id}"),
            ("orgs", "scripts/{id}/now"),
            ("orgs", "scripts/{id}/original"),
            ("orgs", "scripts/{id}/download"),
            ("orgs", "requests/{id}"),
            ("v1/orgs", "scripts/{id}"),
            ("v1/orgs", "scripts/{id}/signed"),
            ("v1/orgs", "requests/{id}"),
        ] {
            let path = |id: Uuid| format!("/{at}/{org}/{}", rest.replace("{id}", &id.to_string()));
            let (theirs, none) = (
                t.get(who, &path(payslip)).await,
                t.get(who, &path(never)).await,
            );
            assert_eq!(theirs.0, 404, "{rest}");
            let plain = |body: String| body.replace(&payslip.to_string(), &never.to_string());
            assert_eq!(plain(theirs.1), none.1, "{rest}");
        }
        assert_eq!(t.decides(who, payslip).await, t.decides(who, never).await);
        for page in [
            "",
            "/scripts",
            "/requests",
            "/folders",
            "/signed",
            "/scripts?q=payslips",
        ] {
            let seen = t.page(who, page).await;
            assert!(
                !seen.contains("Payslips") && !seen.contains("pat Example"),
                "{page}"
            );
        }
    }
    assert!(t.page(&t.lee, "/requests").await.contains("Ledger.ps1"));
    // An author sees their own, and not what others sent for the same project.
    assert!(t.page(&t.pat, "/scripts").await.contains("Payslips.ps1"));
    let (_, bonus) = (
        0,
        t.sent(
            &t.admin_as_author().await,
            t.payroll,
            "Bonus.ps1",
            "RISKY bonus",
        )
        .await,
    );
    assert_eq!(
        t.get(&t.pat, &format!("/orgs/{org}/scripts/{}", bonus.0))
            .await
            .0,
        404
    );
    assert!(!t.page(&t.pat, "/scripts").await.contains("Bonus"));
    // The author can't decide, and the approver can. The signature is saved, and the log is whole afterwards.
    assert_eq!(t.decides(&t.pat, payslip).await, 403);
    assert!(t.decides(&t.kim, payslip).await < 300);
    assert_eq!(settle(&t.f, &t.kim, payslip).await["status"], "signed");
    assert_eq!(t.status(ledger).await, "awaiting_approval");
    let mut chain = Verifier::default();
    for entry in t.all().audit_page(0, 1000).await.unwrap() {
        chain.push(&entry).unwrap();
    }
    // What's kept about the sender can be read by a version that never heard of this, and says no more than that they could send.
    let kept = t
        .all()
        .sign_request(payslip)
        .await
        .unwrap()
        .unwrap()
        .principal
        .unwrap();
    assert_eq!(kept.roles, [Role::Submitter]);
    let text = serde_json::to_string(&kept).unwrap();
    assert!(!text.contains("in_projects"), "{text}");
    // The search goes by the signed copy's fingerprint, which is in a log that they can't see.
    let (status, _, copy) = fetch(
        &t.f,
        &t.kim,
        &format!("/orgs/{org}/scripts/{payslip}/download"),
    )
    .await;
    assert_eq!(status, 200);
    let print = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(&copy))
    };
    for (who, found) in [(&t.kim, true), (&t.lee, false)] {
        for page in ["scripts", "signed"] {
            let seen = t.page(who, &format!("/{page}?q={print}")).await;
            assert_eq!(seen.contains("Payslips.ps1"), found, "{page}");
        }
    }
    t.close().await;
}
impl Teams {
    /// Somebody else who sends files for Payroll.
    async fn admin_as_author(&self) -> Who {
        team(&self.f, "max", &[(Role::Submitter, self.payroll)]).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_02_an_approval_counts_while_they_have_the_role_there() {
    let t = Teams::new(2).await;
    let omar = role_session(&t.f, "omar", vec![Role::Approver]).await;
    let nora = team(
        &t.f,
        "nora",
        &[(Role::Approver, t.payroll), (Role::Submitter, t.payroll)],
    )
    .await;
    // Nobody approves their own, in their own team either.
    let (own, _) = t.sent(&nora, t.payroll, "Own.ps1", "RISKY own").await;
    assert_eq!(t.decides(&nora, own).await, 403);
    // One from the team and one for the whole organisation are two.
    let (file, _) = t.sent(&t.pat, t.payroll, "Two.ps1", "RISKY two").await;
    assert!(t.decides(&t.kim, file).await < 300);
    assert_eq!(t.status(file).await, "awaiting_approval");
    assert!(t.decides(&omar, file).await < 300);
    assert_eq!(settle(&t.f, &omar, file).await["status"], "signed");
    // Kim loses the role after the first approval. It stops counting, and somebody else is asked.
    let (file, _) = t.sent(&t.pat, t.payroll, "Three.ps1", "RISKY three").await;
    assert!(t.decides(&t.kim, file).await < 300);
    t.lose("kim").await;
    assert!(t.decides(&omar, file).await < 300);
    assert_eq!(t.status(file).await, "awaiting_approval");
    let log = t.all().audit_page(0, 1000).await.unwrap();
    let lapsed = log.iter().find(|e| e.action == "approval.lapsed").unwrap();
    assert_eq!(
        (&lapsed.details["approver"], &lapsed.details["reason"]),
        (&json!("kim"), &json!("no_role"))
    );
    // A role in another project doesn't bring it back.
    t.all()
        .set_project_roles("priya", "kim", &[(Role::Approver, t.finance)])
        .await
        .unwrap();
    let facts = t.all().fixed_facts(file).await.unwrap().unwrap().1;
    assert!(facts.contains(&("kim".into(), true, true)), "{facts:?}");
    t.all()
        .set_project_roles("priya", "kim", &[(Role::Approver, t.payroll)])
        .await
        .unwrap();
    let facts = t.all().fixed_facts(file).await.unwrap().unwrap().1;
    assert!(facts.contains(&("kim".into(), true, false)), "{facts:?}");
    // Their session ended when the role was taken away in Brigalow. With a group, the next request notices by itself.
    assert_eq!(
        t.get(&t.kim, &format!("/orgs/{}/requests", t.org)).await.0,
        401
    );
    t.lose("nora").await;
    assert_eq!(
        t.get(&nora, &format!("/orgs/{}/requests", t.org)).await.0,
        403
    );
    assert_eq!(
        t.sends(&nora, t.payroll, "Late.ps1", "RISKY late").await.0,
        403
    );
    t.close().await;
}

/// B is in Finance, A in Payroll, and both have exactly the same file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_03_a_stop_covers_every_copy_and_says_nothing_about_the_others() {
    let t = Teams::new(1).await;
    let (org, secret) = (t.org, "Wipes the payroll server");
    let auditor = role_session(&t.f, "ash", vec![Role::Auditor]).await;
    let (theirs, now) = t
        .sent(&t.pat, t.payroll, "Same.ps1", "Get-Date # one")
        .await;
    assert_eq!(now, "signed");
    let (ours, now) = t
        .sent(&t.fay, t.finance, "Other.ps1", "Get-Date # one")
        .await;
    assert_eq!(now, "signed");
    let stop = |id: Uuid| format!("/orgs/{org}/scripts/{id}/stop");
    let stopped = || async {
        let all = t.all();
        let found = |id| all.found_later(brigalow_store::again::Which::One(id));
        [
            found(theirs).await.unwrap().len(),
            found(ours).await.unwrap().len(),
        ]
    };
    // Fay could stop her own, if there weren't another copy. She doesn't hear that there is.
    let form = format!("csrf={}&reason=Not+needed+now", t.fay.1);
    let sent = Request::builder()
        .method("POST")
        .uri(stop(ours))
        .header("origin", "https://brigalow.test")
        .header("cookie", &t.fay.0)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let answer = t.f.router.clone().oneshot(sent).await.unwrap();
    assert_eq!(answer.status(), 422);
    let said = answer.into_body().collect().await.unwrap().to_bytes();
    let said = String::from_utf8_lossy(&said).into_owned();
    assert!(
        said.contains("You can\u{2019}t stop this one") && said.contains("Ask an administrator")
    );
    assert!(
        !said.contains("same file") && !said.contains("copy of it"),
        "{said}"
    );
    assert_eq!(stopped().await, [0, 0]);
    // An administrator stops one, and that's both.
    assert_eq!(
        change(&t.f, &t.admin, &stop(theirs), &[("reason", secret)]).await,
        303
    );
    assert_eq!(stopped().await, [1, 1]);
    for id in [theirs, ours] {
        let who = if id == ours { &t.fay } else { &t.pat };
        assert_eq!(
            t.get(who, &format!("/orgs/{org}/scripts/{id}/download"))
                .await
                .0,
            409
        );
    }
    // A search is an answer too. Finance's people can't find out who it was by guessing: a right guess finds as much as a wrong one.
    t.all()
        .remember_person(
            "priya",
            "Priya Shah",
            Some("priya@example.test"),
            &[Role::OrgAdmin],
        )
        .await
        .unwrap();
    for list in ["/signed", "/signed/export"] {
        for (who, guess, ours_shows, theirs_shows) in [
            (&t.fay, "priya%20sh", false, false),
            (&t.lee, "priya%20sh", false, false),
            (&t.lee, "PRIYA@example", false, false),
            (&t.lee, "somebody%20else", false, false),
            (&t.lee, "other.ps", true, false),
            (&t.pat, "priya%20sh", false, true),
            (&t.kim, "priya@example", false, true),
            (&auditor, "priya%20sh", true, true),
        ] {
            let seen = t.page(who, &format!("{list}?read=blocked&q={guess}")).await;
            let found = (seen.contains("Other.ps1"), seen.contains("Same.ps1"));
            assert_eq!(found, (ours_shows, theirs_shows), "{list} {guess}");
            let count = usize::from(ours_shows) + usize::from(theirs_shows);
            let says = [">0 files<", ">1 file<", ">2 files<"][count];
            assert!(
                list.ends_with("export") || seen.contains(says),
                "{guess}: {says}"
            );
        }
    }
    // Whoever can open the one that was stopped reads why. Nobody else does, and they hear that there's more to know.
    let page = |id: Uuid| format!("/scripts/{id}");
    for (who, id, reads) in [
        (&t.pat, theirs, true),
        (&t.kim, theirs, true),
        (&auditor, ours, true),
        (&t.fay, ours, false),
        (&t.lee, ours, false),
    ] {
        let seen = t.page(who, &page(id)).await;
        assert!(seen.contains("has been stopped"));
        assert_eq!(seen.contains(secret), reads);
        assert_eq!(seen.contains("Ask an administrator why"), !reads);
    }
    let sheet = t.page(&t.lee, "/signed/export").await;
    assert!(
        sheet.contains("This same file was stopped")
            && !sheet.contains(secret)
            && !sheet.contains("Same.ps1")
    );
    assert!(t.page(&auditor, "/signed/export").await.contains(secret));
    // The same file again isn't signed, and what's kept with it says nothing about the other one.
    let (again, now) = t
        .sent(&t.fay, t.finance, "Third.ps1", "Get-Date # one")
        .await;
    assert_eq!(now, "blocked");
    let api = t
        .get(&t.fay, &format!("/v1/orgs/{org}/scripts/{again}"))
        .await
        .1;
    assert!(
        api.contains("This same file was signed before, and then someone stopped it")
            && !api.contains(secret)
    );
    let kept: String =
        sqlx::query_scalar("SELECT record::text FROM brigalow.script_intakes WHERE id=$1")
            .bind(again)
            .fetch_one(&t.f.admin)
            .await
            .unwrap();
    assert!(!kept.contains(secret));
    assert!(!t.page(&t.fay, &page(again)).await.contains(secret));
    assert!(t.page(&auditor, &page(again)).await.contains(secret));
    // One that was written down by an older version loses the words when it's read.
    let old = format!(
        "This same file was signed before, and then someone stopped it. They said: {secret}"
    );
    sqlx::query("UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{verdict,reasons,0,detail}',to_jsonb($2::text)) WHERE id=$1")
        .bind(again)
        .bind(&old)
        .execute(&t.f.admin)
        .await
        .unwrap();
    for path in [
        format!("/v1/orgs/{org}/scripts/{again}"),
        format!("/orgs/{org}/scripts"),
        format!("/orgs/{org}{}", page(again)),
    ] {
        assert!(!t.get(&t.fay, &path).await.1.contains(secret), "{path}");
    }
    // A file with all of its code. Finance has a stopped copy of its own, so Lee hears about that one, and not what was said.
    let like = || async {
        let sent = t.sent(&t.fay, t.finance, "Like.ps1", "Get-Date # one\nRISKY");
        let (like, now) = sent.await;
        assert_eq!(now, "awaiting_approval");
        like
    };
    let of_ours = like().await;
    let seen = t.page(&t.lee, &page(of_ours)).await;
    assert!(seen.contains("Someone stopped a file with this code") && seen.contains("Other.ps1"));
    assert!(seen.contains("This same file was stopped after it was signed"));
    let hides = |seen: &str| {
        !seen.contains(secret) && !seen.contains("Same.ps1") && !seen.contains(&theirs.to_string())
    };
    assert!(hides(&seen));
    // Without one, Lee hears that there is one somewhere, and not which.
    let forget = "DELETE FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=ANY($2)";
    sqlx::query(forget)
        .bind(org)
        .bind([ours, again])
        .execute(&t.f.admin)
        .await
        .unwrap();
    let like = like().await;
    let seen = t.page(&t.lee, &page(like)).await;
    assert!(
        seen.contains("Someone stopped a file with this code")
            && seen.contains("You can\u{2019}t open that file")
    );
    assert!(hides(&seen));
    let seen = t.page(&auditor, &page(like)).await;
    assert!(seen.contains(secret) && seen.contains("It was called"));
    // The next page starts after a file. Somebody else's is like one that never was, or it would say which of the two came first.
    let sam = role_session(&t.f, "sam", vec![Role::Submitter]).await;
    let (_, now) = t.sent(&sam, t.payroll, "Sams.ps1", "Get-Host # sam").await;
    assert_eq!(now, "signed");
    let (later, now) = t
        .sent(&t.pat, t.payroll, "Later.ps1", "Get-Host # later")
        .await;
    assert_eq!(now, "signed");
    for after in [later, Uuid::new_v4()] {
        let seen = t.page(&sam, &format!("/signed?after={after}")).await;
        assert!(!seen.contains("Sams.ps1"));
    }
    assert!(t.page(&sam, "/signed").await.contains("Sams.ps1"));
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_04_what_has_no_project_is_closed_and_the_rest_is_theirs() {
    let t = Teams::new(1).await;
    let org = t.org;
    let ana = team(
        &t.f,
        "ana",
        &[(Role::Auditor, t.payroll), (Role::Approver, t.finance)],
    )
    .await;
    let pia = team(&t.f, "pia", &[(Role::ProjectAdmin, t.payroll)]).await;
    let (pay, _) = t
        .sent(&t.pat, t.payroll, "Payslips.ps1", "Get-Date # pay")
        .await;
    let (fin, _) = t
        .sent(&t.fay, t.finance, "Ledger.ps1", "Get-Date # fin")
        .await;
    // Somebody from a team opens a page that reads the rules first, as after a restart. An auditor still gets all of them.
    t.page(&ana, &format!("/scripts/{pay}")).await;
    let closed = [
        "audit",
        "audit/export?format=csv",
        "threats",
        "retention",
        "siem",
        "email",
        "users",
        "users/export",
        "signed/block-list",
    ];
    let home = t.page(&ana, "").await;
    for page in closed {
        assert_eq!(
            t.get(&ana, &format!("/orgs/{org}/{page}")).await.0,
            403,
            "{page}"
        );
        assert!(
            !home.contains(&format!("href=\"/orgs/{org}/{page}\"")),
            "{page}"
        );
    }
    assert!(home.contains("Auditor in project") && home.contains("Approver in Finance"));
    // The numbers are about Payroll, where she audits, and not about Finance, where she only approves.
    let who = |page: String| (page.contains("pat Example"), page.contains("fay Example"));
    assert_eq!(
        t.get(&ana, &format!("/orgs/{org}/signed/numbers")).await.0,
        200
    );
    assert_eq!(
        t.get(&t.lee, &format!("/orgs/{org}/signed/numbers"))
            .await
            .0,
        403
    );
    assert_eq!(
        t.get(&ana, &format!("/orgs/{org}/scripts/{pay}/downloads"))
            .await
            .0,
        200
    );
    assert_eq!(
        t.get(&ana, &format!("/orgs/{org}/scripts/{fin}/downloads"))
            .await
            .0,
        403
    );
    assert_eq!(who(t.page(&ana, "/signed").await), (true, true));
    assert_eq!(who(t.page(&t.kim, "/signed").await), (true, false));
    // Keys and policies: their own project's, and the others aren't there.
    for who in [&ana, &pia] {
        let keys = t.page(who, "/keys").await;
        assert!(keys.contains(&t.keys[0].to_string()) && !keys.contains(&t.keys[1].to_string()));
        let policies = t.page(who, "/policies").await;
        // Ana's own role there is on every page.
        let policies = policies.replace("Approver in Finance", "");
        assert!(!policies.contains("Finance"), "a project that isn't theirs");
        assert_eq!(
            t.get(who, &format!("/orgs/{org}/keys/{}", t.keys[0]))
                .await
                .0,
            200
        );
        assert_eq!(
            t.get(who, &format!("/orgs/{org}/keys/{}", t.keys[1]))
                .await
                .0,
            404
        );
    }
    let all = t.all();
    let policy = |project| all.policy_named(project, "team-review");
    let (ours, other) = (
        policy(t.payroll).await.unwrap().unwrap(),
        policy(t.finance).await.unwrap().unwrap(),
    );
    let v1 = |rest: String| format!("/v1/orgs/{org}/{rest}");
    for (rest, known) in [
        (format!("projects/{}", t.payroll), true),
        (format!("projects/{}", t.finance), false),
        (format!("keys/{}", t.keys[0]), true),
        (format!("keys/{}", t.keys[1]), false),
        (format!("policies/{}", ours.id), true),
        (format!("policies/{}", other.id), false),
        (format!("projects/{}/policies/team-review", t.payroll), true),
        (
            format!("projects/{}/policies/team-review", t.finance),
            false,
        ),
    ] {
        let status = t.get(&pia, &v1(rest.clone())).await.0;
        assert_eq!(status, if known { 200 } else { 404 }, "{rest}");
    }
    // She makes policies for Payroll only, and no project.
    let new = |key: Uuid, name: &str| json!({"name":name,"key":key,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":null});
    for (project, key, status) in [
        (t.payroll, t.keys[0], 201),
        (t.finance, t.keys[1], 404),
        (Uuid::new_v4(), t.keys[1], 404),
    ] {
        let made = json_as(
            &t.f,
            &v1(format!("projects/{project}/policies")),
            &pia,
            new(key, "hers"),
        )
        .await;
        assert_eq!(made.0.as_u16(), status);
    }
    let project = json!({"name":"Hers","request_id":Uuid::new_v4()});
    assert_eq!(
        json_as(&t.f, &v1("projects".into()), &pia, project).await.0,
        403
    );
    // Without the role for it, she's told so about her own project's key. Another team's isn't there, like one that never was.
    for (key, status) in [(t.keys[0], 403), (t.keys[1], 404), (Uuid::new_v4(), 404)] {
        let window = json!({"name":"x","starts_at":1,"ends_at":2,"cap":null});
        let made = json_as(&t.f, &v1(format!("keys/{key}/windows")), &pia, window).await;
        assert_eq!(made.0.as_u16(), status);
    }
    // An administrator who has every role still sees what they always did.
    let all = t.page(&t.admin, "/keys").await;
    assert!(t.keys.iter().all(|k| all.contains(&k.to_string())));
    t.close().await;
}

/// A request that `brig` sends is listed for everybody with a role for the whole organisation, as it always was. In a team, only the
/// ones that are theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_05_requests_from_the_command_line_stay_in_their_project() {
    let t = Teams::new(1).await;
    let sam = role_session(&t.f, "sam", vec![Role::Submitter]).await;
    let custodian = role_session(&t.f, "cara", vec![Role::KeyCustodian]).await;
    let new = json!({"algorithm":"rsa3072","purpose":"test","offline":false});
    let keys = format!("/v1/orgs/{}/projects/{}/keys", t.org, t.payroll);
    let key: Value = serde_json::from_str(&json_as(&t.f, &keys, &custodian, new).await.2).unwrap();
    let key = key["key"]["id"].as_str().unwrap().to_string();
    let activate = format!("/v1/orgs/{}/keys/{key}/activate", t.org);
    let _ = json_as(&t.f, &activate, &custodian, json!({})).await;
    let policy = json!({"name":"team-cli","key":key,"purpose":"test","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled",
        "approval":{"approvers":["role:approver"],"required":1,"ttl_seconds":600}});
    let policies = format!("/v1/orgs/{}/projects/{}/policies", t.org, t.payroll);
    let made = json_as(&t.f, &policies, &t.admin, policy).await;
    assert_eq!(made.0, 201, "{}", made.2);
    let policy: Value = serde_json::from_str(&made.2).unwrap();
    let id = Uuid::new_v4();
    let request = json!({"request_id":id,"policy":policy["id"],"digest_alg":"sha256","digest":vec![7;32],"artifact_name":"payroll-service.exe","format":"raw","metadata":{}});
    let submit = |project: Uuid| format!("/v1/orgs/{}/projects/{project}/sign-requests", t.org);
    // Not in somebody else's project, and that's the same answer as for one that isn't there.
    for project in [t.payroll, Uuid::new_v4()] {
        assert_eq!(
            json_as(&t.f, &submit(project), &t.fay, request.clone())
                .await
                .0,
            404
        );
    }
    let sent = json_as(&t.f, &submit(t.payroll), &t.pat, request).await;
    assert_eq!(sent.0, 202, "{}", sent.2);
    for (who, sees) in [
        (&t.pat, true),
        (&t.kim, true),
        (&sam, true),
        (&t.fay, false),
        (&t.lee, false),
    ] {
        assert_eq!(
            t.page(who, "/requests")
                .await
                .contains("payroll-service.exe"),
            sees
        );
        let api = t
            .get(who, &format!("/v1/orgs/{}/requests/{id}", t.org))
            .await
            .0;
        assert_eq!(api, if sees { 200 } else { 404 });
    }
    // A role in Finance takes nothing of that away from somebody with a role for everything. And it gives them no file of Payroll's.
    let (file, now) = t
        .sent(&t.pat, t.payroll, "Payslips.ps1", "RISKY payslips")
        .await;
    assert_eq!(now, "awaiting_approval");
    for (actor, wide) in [("sue", Role::Submitter), ("cora", Role::KeyCustodian)] {
        let who = with_both(&t.f, actor, &[wide], &[(Role::Auditor, t.finance)]).await;
        let list = t.page(&who, "/requests").await;
        assert!(list.contains("payroll-service.exe"), "{actor}");
        assert!(!list.contains("Payslips.ps1"), "{actor}");
        t.page(&who, &format!("/requests/{id}")).await;
        for (id, status) in [(id, 200), (file, 404)] {
            let path = format!("/v1/orgs/{}/requests/{id}", t.org);
            assert_eq!(t.get(&who, &path).await.0, status, "{actor}");
        }
        let path = format!("/orgs/{}/scripts/{file}", t.org);
        assert_eq!(t.get(&who, &path).await.0, 404, "{actor}");
    }
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_06_nobody_gets_an_email_about_another_team() {
    let mut t = Teams::new(1).await;
    let outside = Outside::start();
    let mailer = tokio::task::block_in_place(|| outside.mailer(t.org));
    t.all()
        .remember_person(
            "priya",
            "priya Example",
            Some("priya@example.test"),
            &[Role::OrgAdmin],
        )
        .await
        .unwrap();
    for (who, project, name, file) in [
        (&t.pat, t.payroll, "Payslips.ps1", "RISKY pay"),
        (&t.fay, t.finance, "Ledger.ps1", "RISKY fin"),
    ] {
        assert_eq!(
            t.sent(who, project, name, file).await.1,
            "awaiting_approval"
        );
    }
    let (signed, _) = t
        .sent(&t.pat, t.payroll, "Wages.ps1", "Get-Date # wages")
        .await;
    let stop = format!("/orgs/{}/scripts/{signed}/stop", t.org);
    assert_eq!(
        change(&t.f, &t.admin, &stop, &[("reason", "Wrong month in it")]).await,
        303
    );
    let mut state = super::alerts::sending(&t.f, &mailer);
    let bindings = [t.payroll, t.finance].map(|project| {
        let one = json!({"org":t.org,"project":project,"auto_policy":"team-auto","review_policy":"team-review"});
        serde_json::from_value(one).unwrap()
    });
    state.intake = Some(Service::new(bindings.into(), scanner().await, 3, 5).unwrap());
    t.f.router = application(state.clone());
    let all = t.all();
    mailer.plan(&state, &all).await.unwrap();
    mailer.deliver(&state, &all, 0).await.unwrap();
    let sent = outside.sent();
    let to = |who: &str| -> String {
        let theirs = sent.iter().filter(|m| m.0 == format!("{who}@example.test"));
        theirs.map(|m| format!("{} {}", m.1, m.2)).collect()
    };
    assert!(to("kim").contains("Payslips") && to("lee").contains("Ledger"));
    assert!(to("pat").contains("Wages"));
    for who in ["kim", "pat"] {
        assert!(
            !to(who).contains("Ledger") && !to(who).contains("fay Example"),
            "{who}"
        );
    }
    for who in ["lee", "fay"] {
        let got = to(who);
        for word in ["Payslips", "Wages", "pat Example", "Wrong month"] {
            assert!(!got.contains(word), "{who} heard about {word}");
        }
    }
    // Somebody who only has a role in a project isn't waiting for access.
    assert!(
        !to("priya").contains("waiting for access"),
        "{}",
        to("priya")
    );
    t.close().await;
}

/// A message about something from before. Vera downloaded a file in Payroll and works for Finance now. Nick sent one and has no role any
/// more. Both hear that something happened, and neither who it was nor what they said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_21_whoever_left_a_project_isnt_told_who_or_why() {
    let mut t = Teams::new(1).await;
    let outside = Outside::start();
    let mailer = tokio::task::block_in_place(|| outside.mailer(t.org));
    let vera = team(&t.f, "vera", &[(Role::Approver, t.payroll)]).await;
    let nick = team(&t.f, "nick", &[(Role::Submitter, t.payroll)]).await;
    let (wages, now) = t
        .sent(&t.pat, t.payroll, "Wages.ps1", "Get-Date # wages")
        .await;
    assert_eq!(now, "signed");
    let copy = format!("/orgs/{}/scripts/{wages}/download", t.org);
    assert_eq!(t.get(&vera, &copy).await.0, 200);
    let (bonus, now) = t.sent(&nick, t.payroll, "Bonus.ps1", "RISKY bonus").await;
    assert_eq!(now, "awaiting_approval");
    let decide = format!("/v1/orgs/{}/requests/{bonus}/decisions", t.org);
    let no = json!({"decision":"deny","reason":"Pays the wrong people"});
    assert_eq!(json_as(&t.f, &decide, &t.kim, no).await.0, 200);

    t.all()
        .set_project_roles("somebody-else", "vera", &[(Role::Submitter, t.finance)])
        .await
        .unwrap();
    t.lose("nick").await;
    let stop = format!("/orgs/{}/scripts/{wages}/stop", t.org);
    let why = [("reason", "Wrong month in it")];
    assert_eq!(change(&t.f, &t.kim, &stop, &why).await, 303);
    let state = super::alerts::sending(&t.f, &mailer);
    t.f.router = application(state.clone());
    let all = t.all();
    mailer.plan(&state, &all).await.unwrap();
    mailer.deliver(&state, &all, 0).await.unwrap();
    let sent = outside.sent();
    let to = |who: &str| -> String {
        let theirs = sent.iter().filter(|m| m.0 == format!("{who}@example.test"));
        theirs.map(|m| format!("{} {}", m.1, m.2)).collect()
    };
    // Whoever can still open it reads both.
    let pat = to("pat");
    assert!(
        pat.contains("kim Example") && pat.contains("Wrong month"),
        "{pat}"
    );
    for (who, file, says) in [
        ("vera", "Wages", "Somebody stopped this file"),
        ("nick", "Bonus", "Rejected"),
    ] {
        let got = to(who);
        assert!(got.contains(file) && got.contains(says), "{got}");
        assert!(got.to_lowercase().contains("ask an administrator"), "{got}");
        for word in ["kim Example", "Wrong month", "wrong people"] {
            assert!(!got.contains(word), "{who} was sent {word}");
        }
    }
    t.close().await;
}

/// Somebody with a role for everything keeps all of it when they get another one in a project, and gets nothing else with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_17_another_role_takes_nothing_away_and_adds_only_its_own() {
    let t = Teams::new(1).await;
    let (org, f) = (t.org, &t.f);
    let v1 = |rest: String| format!("/v1/orgs/{org}/{rest}");
    // Cora looks after every key, and audits Payroll. She makes one for Finance, and turns it off when something is wrong.
    let cora = with_both(
        f,
        "cora",
        &[Role::KeyCustodian],
        &[(Role::Auditor, t.payroll)],
    )
    .await;
    let plain = role_session(f, "carl", vec![Role::KeyCustodian]).await;
    let key = upload_key_in(f, &cora, t.finance).await;
    let window = json!({"name":"x","starts_at":1,"ends_at":2,"cap":null});
    let opens = v1(format!("keys/{key}/windows"));
    let answers = [&cora, &plain].map(|who| json_as(f, &opens, who, window.clone()));
    let [hers, his] = futures_util::future::join_all(answers)
        .await
        .try_into()
        .unwrap();
    assert!(hers.0 == his.0 && hers.0 != 404, "{} {}", hers.0, his.0);
    let off = json_as(f, &v1(format!("keys/{key}/disable")), &cora, json!({})).await;
    assert_eq!(off.0, 200, "{}", off.2);

    // Omar approves for everybody, and audits Payroll. The numbers are about Payroll.
    let omar = with_both(f, "omar", &[Role::Approver], &[(Role::Auditor, t.payroll)]).await;
    for (who, by, project, name) in [
        (&t.pat, &t.kim, t.payroll, "Payslips.ps1"),
        (&t.fay, &t.lee, t.finance, "Ledger.ps1"),
    ] {
        let (id, now) = t.sent(who, project, name, &format!("RISKY {name}")).await;
        assert_eq!(now, "awaiting_approval");
        assert!(t.decides(by, id).await < 300);
    }
    assert!(t.page(&omar, "/signed").await.contains("Ledger.ps1"));
    for page in ["/signed/numbers", "/signed/reviewers"] {
        let seen = t.page(&omar, page).await;
        assert!(seen.contains("kim Example"), "{page}");
        assert!(
            !seen.contains("lee Example") && !seen.contains("fay Example"),
            "{page}"
        );
        let status = t.get(&t.lee, &format!("/orgs/{org}{page}")).await.0;
        assert_eq!(status, 403);
    }

    // Ana audits Payroll and approves in Finance. Both have the same file, and she only sees who has Payroll's.
    let ana = team(
        f,
        "ana",
        &[(Role::Auditor, t.payroll), (Role::Approver, t.finance)],
    )
    .await;
    let auditor = role_session(f, "ash", vec![Role::Auditor]).await;
    let mut ids = vec![];
    for (who, project) in [(&t.pat, t.payroll), (&t.fay, t.finance)] {
        let (id, now) = t.sent(who, project, "Same.ps1", "Get-Date # both").await;
        assert_eq!(now, "signed");
        let copy = format!("/orgs/{org}/scripts/{id}/download");
        assert_eq!(t.get(who, &copy).await.0, 200);
        ids.push(id);
    }
    let page = format!("/scripts/{}/downloads", ids[0]);
    let seen = t.page(&ana, &page).await;
    assert!(seen.contains("pat Example") && !seen.contains("fay Example"));
    assert!(t.page(&auditor, &page).await.contains("fay Example"));
    t.close().await;
}

/// A policy can't ask somebody from another team, or its files would wait until they expire. The form always refused it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_18_a_policy_only_asks_people_who_can_answer() {
    let t = Teams::new(1).await;
    let path = format!("/v1/orgs/{}/projects/{}/policies", t.org, t.payroll);
    for (n, (who, status)) in [
        ("lee", 422),
        ("fay", 422),
        ("kim", 201),
        // Nobody knows yet what somebody who never signed in will be.
        ("somebody-new", 201),
    ]
    .into_iter()
    .enumerate()
    {
        let rule = json!({"approvers":[who],"required":1,"ttl_seconds":600});
        let new = json!({"name":format!("asks-{n}"),"key":t.keys[0],"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":rule});
        let made = json_as(&t.f, &path, &t.admin, new).await;
        assert_eq!(made.0.as_u16(), status, "{who}: {}", made.2);
    }
    t.close().await;
}
