//! AT-TEAM-10..12: how people get into a team, and what an administrator sees of it. Inside `roles.rs`, which has the two teams.
use super::*;
use brigalow_store::access::ProjectRole;

impl Teams {
    fn user(&self, actor: &str) -> String {
        format!("/orgs/{}/users/{}", self.org, auth::hash(actor))
    }
    /// What the form on somebody's page sends.
    async fn saves(&self, actor: &str, fields: &[(&str, &str)]) -> u16 {
        let all = [&[("do", "save"), ("type", "ps1")], fields].concat();
        change(&self.f, &self.admin, &self.user(actor), &all).await
    }
    /// Their roles in projects, each with whether it's from a group.
    async fn has(&self, actor: &str) -> Vec<(Role, Uuid, bool)> {
        let all = self.all().project_roles(actor).await.unwrap();
        let one = |r: &ProjectRole| (r.role, r.project, r.from_group);
        all.iter().map(one).collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_10_an_administrator_gives_and_takes_roles_in_projects() {
    let mut t = Teams::new(1).await;
    let outside = Outside::start();
    let mailer = tokio::task::block_in_place(|| outside.mailer(t.org));
    let admin = Some("priya@example.test");
    for who in ["priya", "ruth"] {
        let login = format!("{who}@example.test");
        let known = t
            .all()
            .remember_person(
                who,
                &format!("{who} Example"),
                Some(&login),
                &[Role::OrgAdmin],
            )
            .await;
        known.unwrap();
    }
    assert!(admin.is_some());
    let mut state = super::super::alerts::sending(&t.f, &mailer);
    let uploads = [t.payroll, t.finance].map(|project| {
        let one = json!({"org":t.org,"project":project,"auto_policy":"team-auto","review_policy":"team-review"});
        serde_json::from_value(one).unwrap()
    });
    state.intake = Some(Service::new(uploads.into(), scanner().await, 3, 5).unwrap());
    t.f.router = application(state.clone());

    // Different roles in two projects, in one save. It counts at once: whoever it's about is signed out.
    let jo = team(&t.f, "jo", &[(Role::Auditor, t.payroll)]).await;
    let (pay, fin) = (t.payroll.to_string(), t.finance.to_string());
    let (approves, sends) = (format!("{pay}:approver"), format!("{fin}:submitter"));
    let both = [
        ("projects", "chosen"),
        ("project_role", approves.as_str()),
        ("project_role", sends.as_str()),
    ];
    assert_eq!(t.get(&jo, &format!("/orgs/{}", t.org)).await.0, 200);
    assert_eq!(t.saves("jo", &both).await, 303);
    assert_eq!(t.get(&jo, &format!("/orgs/{}", t.org)).await.0, 401);
    let now = t.has("jo").await;
    assert_eq!(now.len(), 2);
    for one in [
        (Role::Approver, t.payroll, false),
        (Role::Submitter, t.finance, false),
    ] {
        assert!(now.contains(&one), "{now:?}");
    }
    // The page says so, in both places.
    let list = t.page(&t.admin, "/users").await;
    for text in [
        "Approver in project",
        "Submitter in Finance",
        "Given in Brigalow",
    ] {
        assert!(list.contains(text), "{text}");
    }
    let page = t.get(&t.admin, &t.user("jo")).await.1;
    assert!(page.contains(
        "They see every file in project, and files that they sent themselves. Nothing else."
    ));
    assert!(page.contains("They can send files for Finance."));
    assert!(page.contains(&format!("value=\"{approves}\" checked")));
    // By project. One that isn't here says so, as for any other page.
    let only = t.page(&t.admin, &format!("/users?project={fin}")).await;
    assert!(only.contains("jo Example</a>") && only.contains("lee Example</a>"));
    assert!(!only.contains("kim Example</a>"));
    let nowhere = format!("/orgs/{}/users?project={}", t.org, Uuid::new_v4());
    assert_eq!(t.get(&t.admin, &nowhere).await.0, 404);
    // A page from an older version, or a program that never heard of this, leaves those roles alone.
    assert_eq!(t.saves("jo", &[]).await, 303);
    assert_eq!(t.has("jo").await, now);

    // Somebody who approves everything, and audits one project. Nothing of the wider role is lost by it.
    let omar = [("role", "approver"), ("projects", "chosen")];
    let omar_audits = format!("{pay}:auditor");
    role_session(&t.f, "omar", vec![Role::Approver]).await;
    let forget = "UPDATE brigalow.people SET group_roles='{}' WHERE org_id=$1 AND actor='omar'";
    sqlx::query(forget)
        .bind(t.org)
        .execute(&t.f.admin)
        .await
        .unwrap();
    let wide = [&omar[..], &[("project_role", omar_audits.as_str())]].concat();
    assert_eq!(t.saves("omar", &wide).await, 303);
    let page = t.get(&t.admin, &t.user("omar")).await.1;
    assert!(page.contains("They see the files of every project, because they have Approver for the whole organisation."));
    let session = role_session(&t.f, "omar", vec![Role::Approver]).await;
    let home = t.page(&session, "").await;
    assert!(home.contains("Approver everywhere, Auditor in project"));
    let (file, _) = t.sent(&t.fay, t.finance, "Wide.ps1", "RISKY wide").await;
    assert!(t.decides(&session, file).await < 300);

    // The list above the people has whoever still sees everything, and the spreadsheet has the same.
    let list = t.page(&t.admin, "/users").await;
    let everything = list.split("id=\"everything\"").nth(1).unwrap();
    let everything = everything.split("</details>").next().unwrap();
    assert!(everything.contains("omar") && everything.contains("priya Example"));
    assert!(!everything.contains("jo Example") && !everything.contains("kim Example"));
    let sheet = t.page(&t.admin, "/users/export").await;
    let row = |who: &str| {
        sheet
            .lines()
            .find(|l| l.starts_with(&format!("\"{who}")))
            .unwrap()
    };
    assert!(row("jo")
        .contains("\"Approver in project; Submitter in Finance\",\"project, and their own\""));
    // Jo can upload, also if that's only in one project.
    assert!(row("jo").contains("Scripts (.ps1)"));
    assert!(row("omar").ends_with("\"Auditor in project\",\"Every project\""));

    // Nothing is half saved. One wrong tick, and the other roles stay as they were too.
    let access = t.all().access("jo").await.unwrap();
    for (wrong, status) in [
        (format!("{pay}:org_admin"), 400),
        (format!("{pay}:key_custodian"), 400),
        ("nonsense".into(), 400),
        (format!("{}:approver", Uuid::new_v4()), 404),
    ] {
        let fields = [
            ("role", "auditor"),
            ("projects", "chosen"),
            ("project_role", wrong.as_str()),
        ];
        assert_eq!(t.saves("jo", &fields).await, status, "{wrong}");
        assert_eq!(t.all().access("jo").await.unwrap(), access);
        assert_eq!(t.has("jo").await, now);
    }
    // Somebody who only uploads to one project needs a type of file too.
    let none = [
        ("do", "save"),
        ("projects", "chosen"),
        ("project_role", sends.as_str()),
    ];
    assert_eq!(change(&t.f, &t.admin, &t.user("jo"), &none).await, 422);
    // Nobody changes their own, and somebody in a team changes nobody's.
    let own = [&[("do", "save"), ("type", "ps1")], &both[..]].concat();
    assert_eq!(change(&t.f, &t.admin, &t.user("priya"), &own).await, 403);
    assert_eq!(change(&t.f, &t.kim, &t.user("jo"), &own).await, 403);

    // Moving Omar to Payroll: one save takes the wide role and gives the other. The log has both, and isn't broken.
    let moved = [("projects", "chosen"), ("project_role", approves.as_str())];
    assert_eq!(t.saves("omar", &moved).await, 303);
    assert!(t.all().access("omar").await.unwrap().roles.is_empty());
    let log = t.all().audit_page(0, 1000).await.unwrap();
    let mut chain = Verifier::default();
    log.iter().for_each(|e| chain.push(e).unwrap());
    let about: Vec<_> = log.iter().filter(|e| e.subject == "omar").collect();
    let [.., first, second] = about.as_slice() else {
        panic!("{about:?}")
    };
    assert_eq!(
        (&*first.action, &*second.action),
        ("access.changed", "access.projects_changed")
    );
    assert_eq!(second.details["roles"][0]["name"], "project");
    let shown = t.page(&t.admin, "/audit?show=access").await;
    assert!(shown.contains("Was: Auditor in project. Now: Approver in project"));

    // Every administrator hears who can approve somewhere new. Moving from everywhere to one project is nothing new.
    let all = t.all();
    mailer.plan(&state, &all).await.unwrap();
    mailer.deliver(&state, &all, 0).await.unwrap();
    let sent = outside.sent();
    let mail: String = sent
        .iter()
        .filter(|m| m.0 == "ruth@example.test")
        .map(|m| format!("{} {}", m.1, m.2))
        .collect();
    assert!(
        mail.contains("jo Example was given more access") && mail.contains("Approver in project")
    );
    assert_eq!(
        mail.matches("omar was given more access").count(),
        1,
        "{mail}"
    );
    t.close().await;
}

/// AT-USR-03: two administrators with the same person's page open. The one who saves last doesn't undo what the other did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_usr_03_an_old_page_never_gives_a_role_back() {
    let t = Teams::new(1).await;
    let ruth = role_session(&t.f, "ruth", vec![Role::OrgAdmin]).await;
    let roles = [(Role::Approver, t.payroll), (Role::Auditor, t.finance)];
    with_both(&t.f, "jo", &[], &roles).await;
    let opened = || async {
        let path = format!("/users/{}", auth::hash("jo"));
        let page = t.page(&t.admin, &path).await;
        let value = page.split("name=\"as_opened\" value=\"").nth(1).unwrap();
        value.split('"').next().unwrap().to_string()
    };
    let old = opened().await;
    // Ruth takes Approver in Payroll away. She has only that in her form, and it goes by what she saw as well.
    let audits = format!("{}:auditor", t.finance);
    let less = [
        ("do", "save"),
        ("as_opened", old.as_str()),
        ("type", "ps1"),
        ("type", "psm1"),
        ("projects", "chosen"),
        ("project_role", audits.as_str()),
    ];
    assert_eq!(change(&t.f, &ruth, &t.user("jo"), &less).await, 303);
    let now = t.has("jo").await;
    assert_eq!(now, [(Role::Auditor, t.finance, false)]);

    // Priya has had the page open since before, and only wants another type of file.
    let approves = format!("{}:approver", t.payroll);
    let stale = [
        ("as_opened", old.as_str()),
        ("projects", "chosen"),
        ("project_role", approves.as_str()),
        ("project_role", audits.as_str()),
    ];
    let access = t.all().access("jo").await.unwrap();
    let entries = t.all().audit_page(0, 1000).await.unwrap().len();
    assert_eq!(t.saves("jo", &stale).await, 409);
    assert_eq!(t.has("jo").await, now);
    assert_eq!(t.all().access("jo").await.unwrap(), access);
    assert_eq!(t.all().audit_page(0, 1000).await.unwrap().len(), entries);
    // Both in the same moment: the database decides, with the one that came second still looking at what was there.
    let seen = t.all().users().await.unwrap();
    let seen = seen.into_iter().find(|u| u.actor == "jo").unwrap();
    for (wanted, saved) in [(vec![], true), (roles.to_vec(), false)] {
        let all = t.all();
        let done = all.set_everything("ruth", "jo", &access, Some(&wanted), Some(&seen));
        assert_eq!(done.await.is_ok(), saved);
    }
    assert!(t.has("jo").await.is_empty());
    // With the page opened again, it's saved.
    let fresh = opened().await;
    let again = [
        ("as_opened", fresh.as_str()),
        ("projects", "chosen"),
        ("project_role", audits.as_str()),
    ];
    assert_eq!(t.saves("jo", &again).await, 303);

    // One entry for what changed, and none for what didn't.
    let actions = || async {
        let log = t.all().audit_page(0, 1000).await.unwrap();
        let about = log.into_iter().filter(|e| e.subject == "jo");
        about.collect::<Vec<_>>()
    };
    let before = actions().await.len();
    let _ = role_session(&t.f, "jo", vec![]).await;
    let only_projects = [("projects", "chosen"), ("project_role", approves.as_str())];
    assert_eq!(t.saves("jo", &only_projects).await, 303);
    let log = actions().await;
    assert_eq!(log.len(), before + 1);
    assert_eq!(log[before].action, "access.projects_changed");
    assert_eq!(log[before].details["sessions_ended"], 1);
    assert_eq!(t.saves("jo", &only_projects).await, 303);
    assert_eq!(actions().await.len(), before + 1, "nothing changed");
    // They're signed out all the same, as the page says.
    let _ = role_session(&t.f, "jo", vec![]).await;
    assert_eq!(t.saves("jo", &only_projects).await, 303);
    assert_eq!(actions().await[before + 1].action, "access.signed_out");
    t.close().await;
}
/// A server that reads groups from the test sign-in service.
fn with_groups(t: &Teams, groups: Value) -> Router {
    let human = json!({"client_id":"cli-app","scope":"openid profile","authorization_url":format!("{}/authorize", t.f.issuer),
        "token_url":format!("{}/token", t.f.issuer),"subject_claim":"oid","cli":{"scope":"cli","clients":["azure-cli"]},
        "group_roles":{"admins":"org_admin","approvers":"approver"},"group_projects":groups});
    let config = json!({"public_url":"https://brigalow.test","ca_file":std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap(),
        "authorities":[{"org_id":t.org,"name":"entra","issuer":t.f.issuer,"jwks_url":format!("{}/jwks", t.f.issuer),"human":human}]});
    let identity = Identity::new(serde_json::from_value(config).unwrap(), Mode::Lab).unwrap();
    application(AppState {
        intake: None,
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: None,
        keys: Some(t.f.keys.clone()),
        store: t.f.store.clone(),
        mode: Mode::Lab,
        identity: Some(identity),
    })
}
/// Signs somebody in with these claims. Returns the status, their session and what the answer said.
async fn signs_in(t: &Teams, who: &str, claims: Value) -> (u16, Who, Value) {
    let mut all = json!({"aud":"cli-app","azp":"azure-cli","scp":"cli","sub":"pairwise","oid":who,"name":who});
    for (name, value) in claims.as_object().unwrap() {
        all[name] = value.clone();
    }
    let token = mint(&t.f, all, false, "RS256").await;
    let request = Request::builder()
        .method("POST")
        .uri(format!("/auth/{}/entra/cli", t.org))
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let answer = t.f.router.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let cookie = answer.headers().get("set-cookie");
    let cookie = cookie.map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string());
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let csrf = body["csrf"].as_str().unwrap_or_default().to_string();
    (status, (cookie.unwrap_or_default(), csrf), body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_11_a_group_gives_a_role_in_one_project_until_the_next_sign_in() {
    let mut t = Teams::new(1).await;
    let lost = Uuid::new_v4();
    let groups = json!([
        {"group":"pay-approvers","role":"approver","project":t.payroll},
        {"group":"pay-team","role":"submitter","project":t.payroll},
        {"group":"fin-auditors","role":"auditor","project":t.finance},
        {"group":"nowhere","role":"approver","project":lost},
    ]);
    t.f.router = with_groups(&t, groups);
    let t = t;
    let (status, kim, said) = signs_in(
        &t,
        "gina",
        json!({"groups":["pay-approvers","pay-team","strangers"]}),
    )
    .await;
    assert_eq!(status, 200);
    // Never among the roles for everything: not in the answer, not with the session, and not where an older version reads them.
    assert_eq!(said["roles"], json!([]));
    assert_eq!(said["project_roles"][0]["project"], json!(t.payroll));
    let actor = said["actor"].as_str().unwrap().to_string();
    let wide: (Vec<String>, i64) = sqlx::query_as(
        "SELECT p.group_roles, (SELECT count(*) FROM brigalow.credentials c WHERE c.org_id=p.org_id AND c.principal->>'actor'=p.actor
             AND c.principal->'roles'<>'[]'::jsonb) FROM brigalow.people p WHERE p.org_id=$1 AND p.actor=$2",
    )
    .bind(t.org)
    .bind(&actor)
    .fetch_one(&t.f.admin)
    .await
    .unwrap();
    assert_eq!(wide, (vec![], 0));
    let mut has = t.has(&actor).await;
    has.sort_by_key(|r| r.0.as_str());
    assert_eq!(
        has,
        [
            (Role::Approver, t.payroll, true),
            (Role::Submitter, t.payroll, true)
        ]
    );
    assert!(t.page(&kim, "").await.contains("Approver in project"));

    // An administrator gives one more. The next sign-in replaces what came from the groups, and leaves that alone.
    let given = [(Role::Auditor, t.finance)];
    t.all()
        .set_project_roles("priya", &actor, &given)
        .await
        .unwrap();
    assert_eq!(
        signs_in(&t, "gina", json!({"groups":["fin-auditors"]}))
            .await
            .0,
        200
    );
    let mut has = t.has(&actor).await;
    has.sort_by_key(|r| r.2);
    assert_eq!(
        has,
        [
            (Role::Auditor, t.finance, false),
            (Role::Auditor, t.finance, true)
        ]
    );
    // In so many groups that the service leaves them out: none of them counts, and what was given still does.
    let too_many = json!({"_claim_names":{"groups":"src1"}});
    assert_eq!(signs_in(&t, "gina", too_many.clone()).await.0, 200);
    assert_eq!(t.has(&actor).await, [(Role::Auditor, t.finance, false)]);
    t.all()
        .set_project_roles("priya", &actor, &[])
        .await
        .unwrap();
    assert_eq!(signs_in(&t, "gina", too_many).await.0, 403);

    // An administrator reads which groups let everybody in them see everything, whether or not anybody has signed in yet.
    let (_, admin, _) = signs_in(&t, "ada", json!({"groups":["admins"]})).await;
    let users = t.page(&admin, "/users").await;
    for text in [
        " every project\u{2019}s files, and so does everybody in 2 groups</h2>",
        "<td data-label=\"Group\">approvers</td><td data-label=\"Role\">Approver</td>",
    ] {
        assert!(users.contains(text), "{text}");
    }
    // Both kinds of group. The wider role counts.
    let (_, wide, said) = signs_in(&t, "wes", json!({"groups":["approvers","pay-team"]})).await;
    assert_eq!(said["roles"], json!(["approver"]));
    assert!(t
        .page(&wide, "")
        .await
        .contains("Approver everywhere, Submitter in project"));

    // A project that isn't here gives nobody anything, and an administrator reads why.
    assert_eq!(
        signs_in(&t, "nils", json!({"groups":["nowhere"]})).await.0,
        403
    );
    let users = t.page(&t.admin, "/users").await;
    assert!(users.contains(&format!(
        "a role in project {lost}, and there\u{2019}s no such project"
    )));
    assert!(users.contains("No such project") && users.contains("pay-approvers"));
    assert!(users.contains("In too many groups to list"));
    // One that a group gives has no tick box of its own.
    let page = t
        .get(&t.admin, &t.user(said["actor"].as_str().unwrap()))
        .await
        .1;
    assert!(page.contains("From a group") && page.contains("<small>pay-team</small>"));
    assert!(!page.contains(&format!("value=\"{}:submitter\"", t.payroll)));
    t.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_team_12_only_administrators_and_auditors_read_in_a_list_why_the_same_file_was_stopped()
{
    let t = Teams::new(1).await;
    let secret = "Wipes the payroll server";
    let whole = |roles: &[Role]| roles.to_vec();
    let ash = role_session(&t.f, "ash", whole(&[Role::Auditor])).await;
    let omar = role_session(&t.f, "omar", whole(&[Role::Approver])).await;
    let (theirs, now) = t
        .sent(&t.pat, t.payroll, "Same.ps1", "Get-Date # one")
        .await;
    assert_eq!(now, "signed");
    let stop = format!("/orgs/{}/scripts/{theirs}/stop", t.org);
    assert_eq!(
        change(&t.f, &t.admin, &stop, &[("reason", secret)]).await,
        303
    );
    let (again, now) = t
        .sent(&t.fay, t.finance, "Third.ps1", "Get-Date # one")
        .await;
    assert_eq!(now, "blocked");
    for page in ["/scripts", "/scripts?show=stopped", ""] {
        for who in [&t.admin, &ash] {
            let seen = t.page(who, page).await;
            assert!(
                seen.contains("Third.ps1") && seen.contains(secret),
                "{page}"
            );
        }
        // Everybody else reads that it was stopped. An approver of every project finds the reason on its page.
        for who in [&omar, &t.fay, &t.lee] {
            let seen = t.page(who, page).await;
            assert!(
                seen.contains("Third.ps1") && !seen.contains(secret),
                "{page}"
            );
        }
    }
    let page = format!("/scripts/{again}");
    assert!(t.page(&omar, &page).await.contains(secret));
    assert!(!t.page(&t.lee, &page).await.contains(secret));
    t.close().await;
}
