//! AT-APR-09: directory groups as approvers in a policy.
use super::alerts::{sending, Outside};
use super::builds::{scanner, upload_key_in};
use super::intake::{fetch, settle};
use super::operate::change;
use super::*;
use brigalow_core::{
    approvals::{group_key, MAX_GROUP_CHARS},
    intake::WithoutReview,
    policy::RequestState,
    rbac::Role,
};
use brigalow_server::intake::{Binding, Service};
use brigalow_store::Why;

type Who = (String, String);

/// A group of the sign-in service that the tests have, as it's kept for a person and as a policy names it.
fn key_of(f: &Fixture, id: &str) -> String {
    group_key(&f.issuer, id)
}
fn entry_of(f: &Fixture, id: &str) -> String {
    format!("group:{}", key_of(f, id))
}
/// What's really in the table.
async fn kept(f: &Fixture, actor: &str) -> Vec<String> {
    sqlx::query_scalar("SELECT groups FROM brigalow.people WHERE org_id=$1 AND actor=$2")
        .bind(f.orgs[0])
        .bind(actor)
        .fetch_one(&f.admin)
        .await
        .unwrap()
}
/// An upload policy through the API, with what the answer was.
async fn policy(
    f: &Fixture,
    who: &Who,
    project: Uuid,
    key: Uuid,
    name: &str,
    approval: Value,
) -> u16 {
    let path = format!("/v1/orgs/{}/projects/{project}/policies", f.orgs[0]);
    let policy = json!({"name": name, "key": key, "purpose": "intake", "claims": {}, "algorithms": ["rsa3072"],
        "timestamp": "disabled", "approval": approval});
    json_as(f, &path, who, policy).await.0.as_u16()
}
/// A server that takes files for this project, and has these two policies for them.
async fn takes_files(
    f: &Fixture,
    mut state: AppState,
    project: Uuid,
    auto: &str,
    review: &str,
) -> AppState {
    let binding = Binding {
        org: f.orgs[0],
        project,
        auto_policy: auto.into(),
        review_policy: review.into(),
        macro_policy: None,
        program_policy: None,
        macros: false,
        programs: false,
        without_review: WithoutReview::Plain,
    };
    state.intake = Some(Service::new(vec![binding], scanner().await, 3, 5).unwrap());
    state
}
/// Somebody presses a button on a page. Returns the page they get.
async fn presses(f: &Fixture, who: &Who, path: &str, fields: &str) -> (u16, String) {
    let form = Request::builder()
        .method("POST")
        .uri(path)
        .header("cookie", &who.0)
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!("csrf={}&{fields}", who.1)))
        .unwrap();
    let answer = f.router.clone().oneshot(form).await.unwrap();
    let status = answer.status().as_u16();
    let page = answer.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(page.to_vec()).unwrap())
}
async fn sees(f: &Fixture, who: &Who, path: &str) -> String {
    String::from_utf8(fetch(f, who, path).await.2).unwrap()
}

/// Creates a browser session for `actor` with `wide` roles, `inside` project roles, and directory `groups`.
async fn member(
    f: &Fixture,
    org: Uuid,
    actor: &str,
    wide: &[Role],
    inside: &[(Role, Uuid)],
    groups: &[&str],
    groups_left_out: bool,
) -> Who {
    let all = f.store.whole(org, Why::Tests);
    let login = format!("{actor}@example.test");
    // One that's from another service comes whole.
    let whole = |g: &&str| match g.starts_with('[') {
        true => g.to_string(),
        false => key_of(f, g),
    };
    let group_vec: Vec<String> = groups.iter().map(whole).collect();
    all.remember_sign_in(
        actor,
        &format!("{actor} Example"),
        true,
        Some(&login),
        (wide, inside),
        &group_vec,
        groups_left_out,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();
    let secret = auth::random_secret();
    let csrf = auth::random_secret();
    let principal = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: actor.into(),
        roles: wide.to_vec(),
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    all.issue_credential(
        &auth::hash(&secret),
        &principal,
        Some(&csrf),
        auth::now() + 600,
        "fixture",
    )
    .await
    .unwrap();
    (format!("__Host-brigalow={org}.{secret}"), csrf)
}

async fn sends(f: &Fixture, org: Uuid, who: &Who, project: Uuid, name: &str, file: &str) -> Uuid {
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
    assert_eq!(answer.status(), StatusCode::ACCEPTED);
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    let id: Uuid = parsed["id"].as_str().unwrap().parse().unwrap();
    let now = settle(f, who, id).await;
    assert_eq!(now["status"], "awaiting_approval");
    id
}

async fn decides(f: &Fixture, org: Uuid, who: &Who, id: Uuid) -> u16 {
    let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
    json_as(f, &decide, who, json!({"decision": "approve"}))
        .await
        .0
        .as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_apr_09_directory_groups_as_policy_approvers() {
    let mut f = fixture().await;
    let (org, payroll) = (f.orgs[0], f.objects[0][0]);
    let all = f.store.whole(org, Why::Tests);
    let finance = all.create_project("fixture", "Finance").await.unwrap();
    let admin = role_session(&f, "priya", vec![Role::OrgAdmin]).await;
    let custodian = role_session(&f, "cara", vec![Role::KeyCustodian]).await;
    let key = upload_key_in(&f, &custodian, payroll).await;

    // Create automatic policy via API and group-approver review policy via the web form.
    let policies_api = format!("/v1/orgs/{org}/projects/{payroll}/policies");
    let auto = json!({
        "name": "grp-auto",
        "key": key,
        "purpose": "intake",
        "claims": {},
        "algorithms": ["rsa3072"],
        "timestamp": "disabled",
        "approval": null
    });
    assert_eq!(json_as(&f, &policies_api, &admin, auto).await.0, 201);

    // Form validation: conflict when groups entered under "anyone", empty groups, double-prefix `group:`,
    // >MAX_GROUP_CHARS, disguise chars, and valid "groups".
    let policies_form = format!("/orgs/{org}/policies");
    let key_str = key.to_string();
    let too_long_group = "x".repeat(MAX_GROUP_CHARS + 1);
    for (name, review, group_text) in [
        ("bad-conflict", "anyone", "sec-approvers"),
        ("bad-empty", "groups", "   "),
        ("bad-prefix", "groups", "group:sec-approvers"),
        ("bad-disguise", "groups", "sec\u{200b}approvers"),
        ("bad-long", "groups", too_long_group.as_str()),
        ("bad-comma", "named", "sec-approvers"),
    ] {
        assert_eq!(
            change(
                &f,
                &admin,
                &policies_form,
                &[
                    ("name", name),
                    ("key", &key_str),
                    ("timestamp", "disabled"),
                    ("review", review),
                    ("approver_groups", group_text),
                    ("required", "2"),
                    ("hours", "24"),
                ],
            )
            .await,
            422,
            "expected 422 for {name}"
        );
    }
    // A made-up form can't get a group in as if it were a person, or a box for a group that isn't from here.
    let (as_a_person, elsewhere) = (
        entry_of(&f, "sec-approvers"),
        format!("group:{}", group_key("https://elsewhere.test", "x")),
    );
    for (review, field, value) in [
        ("named", "approver", &as_a_person),
        ("groups", "approver_group", &elsewhere),
        ("groups", "approver_group", &"sec-approvers".to_string()),
    ] {
        let fields = [
            ("name", "made-up"),
            ("key", key_str.as_str()),
            ("timestamp", "disabled"),
            ("review", review),
            (field, value.as_str()),
            ("required", "1"),
            ("hours", "24"),
        ];
        let made = change(&f, &admin, &policies_form, &fields).await;
        assert_eq!(made, 422, "{review} {field} {value}");
    }
    assert_eq!(
        change(
            &f,
            &admin,
            &policies_form,
            &[
                ("name", "grp-review"),
                ("key", &key_str),
                ("timestamp", "disabled"),
                ("review", "groups"),
                ("approver_groups", "sec-approvers"),
                ("required", "2"),
                ("hours", "24"),
            ],
        )
        .await,
        303
    );

    // Negative API policy creation: invalid group entries, duplicates, >32 groups, >MAX_GROUP_CHARS, disguise chars.
    let group_entry = |id: &str| entry_of(&f, id);
    let too_many_groups: Vec<String> = (0..33).map(|i| group_entry(&format!("g-{i}"))).collect();
    for (name, approvers) in [
        ("api-empty-grp", vec!["group:".to_string()]),
        ("api-space-grp", vec!["group: leading".to_string()]),
        ("api-disguise-grp", vec!["group:bad\u{200b}id".to_string()]),
        ("api-long-grp", vec![group_entry(&too_long_group)]),
        ("api-bare-grp", vec!["group:sec-approvers".to_string()]),
        ("api-no-name-grp", vec![group_entry("")]),
        ("api-space-in-grp", vec![group_entry(" leading")]),
        ("api-hidden-in-grp", vec![group_entry("bad\u{200b}id")]),
        (
            "api-elsewhere-grp",
            vec![format!(
                "group:{}",
                group_key("https://elsewhere.test", "sec-approvers")
            )],
        ),
        ("api-dup-grp", vec![group_entry("dup"), group_entry("dup")]),
        // Everybody with the role could approve, and the group would mean nothing.
        (
            "api-anyone-too",
            vec!["role:approver".into(), group_entry("sec-approvers")],
        ),
        ("api-33-grps", too_many_groups),
    ] {
        let bad = json!({
            "name": name,
            "key": key,
            "purpose": "intake",
            "claims": {},
            "algorithms": ["rsa3072"],
            "timestamp": "disabled",
            "approval": {"approvers": approvers, "required": 1, "ttl_seconds": 3600}
        });
        assert_eq!(
            json_as(&f, &policies_api, &admin, bad).await.0,
            422,
            "expected 422 for {name}"
        );
    }

    // Also verify the API accepts "group:..." directly.
    let api_grp = json!({
        "name": "grp-api",
        "key": key,
        "purpose": "intake",
        "claims": {},
        "algorithms": ["rsa3072"],
        "timestamp": "disabled",
        "approval": {"approvers": [group_entry("sec-approvers")], "required": 2, "ttl_seconds": 3600}
    });
    assert_eq!(json_as(&f, &policies_api, &admin, api_grp).await.0, 201);

    // Policies page displays the group rule clearly.
    let (_, _, policies_html) = fetch(&f, &admin, &policies_form).await;
    let policies_html = String::from_utf8(policies_html).unwrap();
    assert!(
        policies_html.contains("2 approvers from group sec-approvers"),
        "{policies_html}"
    );

    let outside = Outside::start();
    let mailer = tokio::task::block_in_place(|| outside.mailer(org));
    let mut app_state = sending(&f, &mailer);
    app_state.intake = Some(
        Service::new(
            vec![Binding {
                org,
                project: payroll,
                auto_policy: "grp-auto".into(),
                review_policy: "grp-review".into(),
                macro_policy: None,
                program_policy: None,
                macros: false,
                programs: false,
                without_review: WithoutReview::Plain,
            }],
            scanner().await,
            3,
            5,
        )
        .unwrap(),
    );
    f.router = application(app_state.clone());

    // Set up participants:
    // - requester: Submitter + Approver in Payroll, ALSO in sec-approvers (must NOT approve own request)
    // - member_a: Approver in Payroll, in sec-approvers
    // - member_b: Approver everywhere, in sec-approvers
    // - member_f: Approver in Payroll, in sec-approvers
    // - non_member_c: Approver in Payroll, NOT in sec-approvers
    // - submitter_d: Submitter only (no Approver role), in sec-approvers
    // - custodian_e: KeyCustodian + Approver, in sec-approvers
    // - other_proj_g: Approver ONLY in Finance (not Payroll), in sec-approvers
    let requester = member(
        &f,
        org,
        "req-a",
        &[],
        &[(Role::Submitter, payroll), (Role::Approver, payroll)],
        &["sec-approvers"],
        false,
    )
    .await;
    let member_a = member(
        &f,
        org,
        "mem-a",
        &[],
        &[(Role::Approver, payroll)],
        &["sec-approvers"],
        false,
    )
    .await;
    let member_b = member(
        &f,
        org,
        "mem-b",
        &[Role::Approver],
        &[],
        &["sec-approvers"],
        false,
    )
    .await;
    let member_f = member(
        &f,
        org,
        "mem-f",
        &[],
        &[(Role::Approver, payroll)],
        &["sec-approvers"],
        false,
    )
    .await;
    let non_member_c = member(
        &f,
        org,
        "non-c",
        &[],
        &[(Role::Approver, payroll)],
        &["other-group"],
        false,
    )
    .await;
    let submitter_d = member(
        &f,
        org,
        "sub-d",
        &[],
        &[(Role::Submitter, payroll)],
        &["sec-approvers"],
        false,
    )
    .await;
    let auditor_d = member(
        &f,
        org,
        "aud-d",
        &[],
        &[(Role::Submitter, payroll), (Role::Auditor, payroll)],
        &["sec-approvers"],
        false,
    )
    .await;
    let custodian_e = member(
        &f,
        org,
        "cus-e",
        &[Role::KeyCustodian, Role::Approver],
        &[],
        &["sec-approvers"],
        false,
    )
    .await;
    let other_proj_g = member(
        &f,
        org,
        "fin-g",
        &[],
        &[(Role::Approver, finance)],
        &["sec-approvers"],
        false,
    )
    .await;

    let file = sends(&f, org, &requester, payroll, "Payroll.ps1", "RISKY payroll").await;

    // Review emails for Payroll.ps1 go ONLY to eligible members of sec-approvers in Payroll (mem-a, mem-b, mem-f).
    mailer.plan(&app_state, &all).await.unwrap();
    mailer.deliver(&app_state, &all, 0).await.unwrap();
    let review_recipients: Vec<String> = outside
        .sent()
        .into_iter()
        .filter(|(_, subject, body)| {
            subject.contains("Payroll.ps1") || body.contains("Payroll.ps1")
        })
        .map(|(to, _, _)| to)
        .collect();
    for expected in [
        "mem-a@example.test",
        "mem-b@example.test",
        "mem-f@example.test",
    ] {
        assert!(
            review_recipients.iter().any(|r| r == expected),
            "expected review email to {expected}, got {review_recipients:?}"
        );
    }
    for excluded in [
        "req-a@example.test",
        "non-c@example.test",
        "sub-d@example.test",
        "aud-d@example.test",
        "cus-e@example.test",
        "fin-g@example.test",
    ] {
        assert!(
            !review_recipients.iter().any(|r| r == excluded),
            "unexpected review email to {excluded}: {review_recipients:?}"
        );
    }

    // All ineligible people are refused (403, or 404 where project/file RLS hides the file first).
    assert_eq!(decides(&f, org, &non_member_c, file).await, 403);
    assert_eq!(decides(&f, org, &auditor_d, file).await, 403);
    assert!(matches!(
        decides(&f, org, &submitter_d, file).await,
        403 | 404
    ));
    assert_eq!(decides(&f, org, &custodian_e, file).await, 403);
    assert_eq!(decides(&f, org, &requester, file).await, 403);
    assert!(matches!(
        decides(&f, org, &other_proj_g, file).await,
        403 | 404
    ));

    // Member A approves -> stays awaiting_approval (needs 2).
    assert_eq!(decides(&f, org, &member_a, file).await, 200);
    let req = all.sign_request(file).await.unwrap().unwrap();
    assert_eq!(req.state, RequestState::AwaitingApproval);

    // Member A signs in again WITHOUT sec-approvers (keeps Approver role in Payroll, NOT overage!).
    all.remember_sign_in(
        "mem-a",
        "mem-a Example",
        true,
        Some("mem-a@example.test"),
        (&[], &[(Role::Approver, payroll)]),
        &[key_of(&f, "other-group")],
        false,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();

    // Member A (left group, without overage) can no longer approve, and the page says why.
    assert_eq!(decides(&f, org, &member_a, file).await, 403);
    let button = format!("/orgs/{org}/scripts/{file}/decisions");
    let (status, page) = presses(&f, &member_a, &button, "decision=approve").await;
    assert_eq!(status, 403);
    for words in [
        "You can\u{2019}t decide about this one",
        "Nothing was decided.",
        "only lets people in group sec-approvers approve it, and you weren\u{2019}t in it when you last signed in",
    ] {
        assert!(page.contains(words), "{words}: {page}");
    }
    assert!(!page.contains(&f.issuer) && !page.contains("You can\u{2019}t do that"));

    // Member B approves -> Member A's earlier approval LAPSES with `left_group`, request stays pending!
    assert_eq!(decides(&f, org, &member_b, file).await, 200);
    let req = all.sign_request(file).await.unwrap().unwrap();
    assert_eq!(req.state, RequestState::AwaitingApproval);
    let log = all.audit_page(0, 1000).await.unwrap();
    let lapsed = log
        .iter()
        .find(|e| e.action == "approval.lapsed" && e.subject == file.to_string())
        .expect("expected approval.lapsed entry");
    assert_eq!(
        (&lapsed.details["approver"], &lapsed.details["reason"]),
        (&json!("mem-a"), &json!("left_group"))
    );

    // Member A signs in with Entra group overage (`groups_left_out: true`) -> cannot approve even if raw groups had it!
    all.remember_sign_in(
        "mem-a",
        "mem-a Example",
        true,
        Some("mem-a@example.test"),
        (&[], &[(Role::Approver, payroll)]),
        &[key_of(&f, "sec-approvers")],
        true,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();
    assert_eq!(decides(&f, org, &member_a, file).await, 403);

    // Member F approves -> reaches quorum (mem-b + mem-f) and signs!
    assert!(decides(&f, org, &member_f, file).await < 300);
    assert_eq!(settle(&f, &member_b, file).await["status"], "signed");

    // Non-member C and Member A (left group, without overage) cannot stop the signed file; Member B CAN stop it!
    all.remember_sign_in(
        "mem-a",
        "mem-a Example",
        true,
        Some("mem-a@example.test"),
        (&[], &[(Role::Approver, payroll)]),
        &[key_of(&f, "other-group")],
        false,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();
    let stop_path = format!("/orgs/{org}/scripts/{file}/stop");
    assert_eq!(
        change(
            &f,
            &non_member_c,
            &stop_path,
            &[("reason", "Testing stop by outsider")]
        )
        .await,
        403
    );
    assert_eq!(
        change(
            &f,
            &member_a,
            &stop_path,
            &[("reason", "Testing stop after leaving group")]
        )
        .await,
        403
    );
    assert_eq!(
        change(
            &f,
            &member_b,
            &stop_path,
            &[("reason", "Found a bug in payroll script")]
        )
        .await,
        303
    );

    // Leaving a group suppresses an already-queued review email at `deliver()` time.
    all.remember_sign_in(
        "mem-a",
        "mem-a Example",
        true,
        Some("mem-a@example.test"),
        (&[], &[(Role::Approver, payroll)]),
        &[key_of(&f, "sec-approvers")],
        false,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();
    let _file_mail = sends(&f, org, &requester, payroll, "Queued.ps1", "RISKY queued").await;
    mailer.plan(&app_state, &all).await.unwrap();
    all.remember_sign_in(
        "mem-a",
        "mem-a Example",
        true,
        Some("mem-a@example.test"),
        (&[], &[(Role::Approver, payroll)]),
        &[key_of(&f, "other-group")],
        false,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();
    let before_count = outside.sent().len();
    mailer.deliver(&app_state, &all, 0).await.unwrap();
    let queued_recipients: Vec<String> = outside
        .sent()
        .into_iter()
        .skip(before_count)
        .filter(|(_, subject, body)| subject.contains("Queued.ps1") || body.contains("Queued.ps1"))
        .map(|(to, _, _)| to)
        .collect();
    assert!(
        queued_recipients.iter().any(|r| r == "mem-b@example.test"),
        "expected member_b to receive Queued.ps1 email, got {queued_recipients:?}"
    );
    assert!(
        !queued_recipients.iter().any(|r| r == "mem-a@example.test"),
        "already-queued Queued.ps1 email to mem-a should have been suppressed after leaving group: {queued_recipients:?}"
    );

    // Direct DB / pre-sign `fixed_facts` check: if an approver leaves the group before signing, fixed_facts marks gone=true.
    let file2 = sends(
        &f,
        org,
        &requester,
        payroll,
        "Payroll2.ps1",
        "RISKY payroll 2",
    )
    .await;
    assert_eq!(decides(&f, org, &member_b, file2).await, 200);
    let facts_before = all.fixed_facts(file2).await.unwrap().unwrap().1;
    assert!(
        facts_before.contains(&("mem-b".into(), true, false)),
        "{facts_before:?}"
    );
    all.remember_sign_in(
        "mem-b",
        "mem-b Example",
        true,
        Some("mem-b@example.test"),
        (&[Role::Approver], &[]),
        &[],
        false,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();
    let facts_after = all.fixed_facts(file2).await.unwrap().unwrap().1;
    assert!(
        facts_after.contains(&("mem-b".into(), true, true)),
        "{facts_after:?}"
    );

    f.store.close().await;
    f.admin.close().await;
}

/// AT-APR-09 (part 2): real test IdP OIDC sign-in -> `people.groups` -> `Principal.groups` (with groups,
/// without groups, Entra overage `_claim_names`/`hasgroups`, and >200 groups), `second_person = true` with
/// ticked `approver_group` checkbox, and cross-team isolation of `approver_groups_for` on the Policies page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_apr_09_oidc_second_person_and_cross_team_groups() {
    let mut f = fixture().await;
    let (org, payroll) = (f.orgs[0], f.objects[0][0]);
    let all = f.store.whole(org, Why::Tests);
    let finance = all.create_project("fixture", "Finance").await.unwrap();

    // Configure an IdP authority with project-scoped approver groups (payroll-grp, finance-grp) + CLI sign-in.
    let identity = Identity::new(
        IdentityConfig {
            public_url: "https://brigalow.test".into(),
            ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
            authorities: vec![Authority {
                org_id: org,
                name: "entra".into(),
                issuer: f.issuer.clone(),
                jwks_url: format!("{}/jwks", f.issuer),
                human: Some(HumanConfig {
                    client_id: "grp-app".into(),
                    scope: "openid profile".into(),
                    authorization_url: format!("{}/authorize", f.issuer),
                    token_url: format!("{}/token", f.issuer),
                    logout_url: None,
                    group_roles: BTreeMap::from([("admins".into(), Role::OrgAdmin)]),
                    group_projects: vec![
                        auth::GroupProject {
                            group: "payroll-grp".into(),
                            role: Role::Approver,
                            project: payroll,
                        },
                        auth::GroupProject {
                            group: "finance-grp".into(),
                            role: Role::Approver,
                            project: finance,
                        },
                    ],
                    subject_claim: "oid".into(),
                    cli: Some(auth::CliConfig {
                        scope: "cli".into(),
                        clients: vec!["azure-cli".into()],
                    }),
                }),
                workloads: vec![],
            }],
        },
        Mode::Lab,
    )
    .unwrap();

    let admin1 = role_session(&f, "priya", vec![Role::OrgAdmin]).await;
    let admin2 = role_session(&f, "ruth", vec![Role::OrgAdmin]).await;
    let custodian = role_session(&f, "cara", vec![Role::KeyCustodian]).await;
    let pay_key = upload_key_in(&f, &custodian, payroll).await;
    let _fin_key = upload_key_in(&f, &custodian, finance).await;

    // Create automatic policy via API while second_person is off.
    let policies_api = format!("/v1/orgs/{org}/projects/{payroll}/policies");
    let auto = json!({
        "name": "oidc-auto",
        "key": pay_key,
        "purpose": "intake",
        "claims": {},
        "algorithms": ["rsa3072"],
        "timestamp": "disabled",
        "approval": null
    });
    assert_eq!(json_as(&f, &policies_api, &admin1, auto).await.0, 201);

    // Enable `second_person = true` and attach the identity config + intake service.
    let portal = brigalow_server::portal::Portal {
        second_person: true,
        ..Default::default()
    };
    f.router = application(AppState {
        intake: Some(
            Service::new(
                vec![Binding {
                    org,
                    project: payroll,
                    auto_policy: "oidc-auto".into(),
                    review_policy: "oidc-review".into(),
                    macro_policy: None,
                    program_policy: None,
                    macros: false,
                    programs: false,
                    without_review: WithoutReview::Plain,
                }],
                scanner().await,
                3,
                5,
            )
            .unwrap(),
        ),
        portal,
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: Some(f.tsa.clone()),
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(identity),
    });

    // Cross-team isolation of `approver_groups_for`: Finance ProjectAdmin sees finance-grp, NOT payroll-grp.
    let fin_admin = member(
        &f,
        org,
        "fin-pa",
        &[],
        &[(Role::ProjectAdmin, finance)],
        &[],
        false,
    )
    .await;
    let pay_admin = member(
        &f,
        org,
        "pay-pa",
        &[],
        &[(Role::ProjectAdmin, payroll)],
        &[],
        false,
    )
    .await;
    let policies_form = format!("/orgs/{org}/policies");
    let (status, _, fin_html) = fetch(&f, &fin_admin, &policies_form).await;
    assert_eq!(status, 200);
    let fin_html = String::from_utf8(fin_html).unwrap();
    let ticks = |id: &str| format!("value=\"{}\"", entry_of(&f, id).replace('"', "&#34;"));
    assert!(fin_html.contains(&ticks("finance-grp")), "{fin_html}");
    assert!(!fin_html.contains("payroll-grp"), "{fin_html}");

    let (status, _, pay_html) = fetch(&f, &pay_admin, &policies_form).await;
    assert_eq!(status, 200);
    let pay_html = String::from_utf8(pay_html).unwrap();
    assert!(pay_html.contains(&ticks("payroll-grp")), "{pay_html}");
    assert!(!pay_html.contains("finance-grp"), "{pay_html}");

    // `second_person = true`: propose group policy via ticked `approver_group` checkbox, verify waiting view,
    // proposer refused on confirm, second admin confirms, policy becomes active!
    let key_str = pay_key.to_string();
    let payroll_grp = entry_of(&f, "payroll-grp");
    assert_eq!(
        change(
            &f,
            &admin1,
            &policies_form,
            &[
                ("name", "oidc-review"),
                ("key", &key_str),
                ("timestamp", "disabled"),
                ("review", "groups"),
                ("approver_group", &payroll_grp),
                ("required", "1"),
                ("hours", "24"),
            ],
        )
        .await,
        303
    );
    assert!(all
        .policy_named(payroll, "oidc-review")
        .await
        .unwrap()
        .is_none());
    let proposals = all.proposals().await.unwrap();
    let prop_id = proposals
        .iter()
        .find(|p| p.policy.name == "oidc-review")
        .expect("waiting proposal")
        .policy
        .id;
    let (_, _, waiting_html) = fetch(&f, &admin2, &policies_form).await;
    let waiting_html = String::from_utf8(waiting_html).unwrap();
    assert!(
        waiting_html.contains("1 approver from group payroll-grp"),
        "{waiting_html}"
    );
    assert!(
        !waiting_html.contains("Group: payroll-grp"),
        "single-group proposal must not repeat group ID"
    );

    let done = format!("{policies_form}?policy={prop_id}&done=proposed");
    let proposed = sees(&f, &admin1, &done).await;
    assert!(proposed.contains("Policy proposed") && proposed.contains("sign out and in again"));

    let confirm_path = format!("/orgs/{org}/policies/{prop_id}/confirm");
    let (status, page) = presses(&f, &admin1, &confirm_path, "").await;
    assert!(status == 422 && page.contains("another administrator has to confirm it"));
    assert_eq!(change(&f, &admin2, &confirm_path, &[]).await, 303);
    assert!(all
        .policy_named(payroll, "oidc-review")
        .await
        .unwrap()
        .is_some());

    // Real test IdP OIDC sign-in flow: mint real RS256 JWTs signed by the test IdP and exchange via `/auth/{org}/entra/cli`.
    let cli_path = format!("/auth/{org}/entra/cli");
    let mint_and_sign_in = |extra: Value| {
        let mut claims = json!({
            "aud": "grp-app",
            "azp": "azure-cli",
            "scp": "cli",
            "sub": "oidc-reviewer-sub",
            "oid": "oidc-reviewer-oid",
            "name": "OIDC Reviewer",
            "preferred_username": "oidc-rev@example.test",
            "iat": auth::now(),
            "exp": auth::now() + 600,
        });
        for (k, v) in extra.as_object().unwrap() {
            if v.is_null() {
                claims.as_object_mut().unwrap().remove(k);
            } else {
                claims[k] = v.clone();
            }
        }
        let http = f.http.clone();
        let issuer = f.issuer.clone();
        let router = f.router.clone();
        let cli_path = cli_path.clone();
        async move {
            let minted: Value = http
                .post(format!("{issuer}/mint"))
                .json(&json!({"claims": claims, "bad": false}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let token = minted["token"].as_str().unwrap();
            let resp = router
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(&cli_path)
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let cookie = resp
                .headers()
                .get("set-cookie")
                .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let body: Value = serde_json::from_slice(&bytes).unwrap_or_default();
            (status, cookie, body)
        }
    };

    let oidc_actor = serde_json::to_string(&(&f.issuer, "oidc-reviewer-oid")).unwrap();
    let sender = member(
        &f,
        org,
        "oidc-sender",
        &[],
        &[(Role::Submitter, payroll)],
        &[],
        false,
    )
    .await;

    // 1. Real IdP token with `payroll-grp`: populates `people.groups` -> `Principal.groups`, approves file1!
    let (st, cookie, body) =
        mint_and_sign_in(json!({"groups": ["payroll-grp", "extra-grp"]})).await;
    assert_eq!(st, 200);
    assert_eq!(
        all.person_groups(&oidc_actor).await.unwrap(),
        [key_of(&f, "payroll-grp")]
    );
    // The other one is nobody's business, and isn't in the table either.
    assert_eq!(kept(&f, &oidc_actor).await, [key_of(&f, "payroll-grp")]);
    let rev_session: Who = (cookie.unwrap(), body["csrf"].as_str().unwrap().to_string());
    let file1 = sends(&f, org, &sender, payroll, "Oidc1.ps1", "RISKY oidc 1").await;
    assert!(decides(&f, org, &rev_session, file1).await < 300);
    assert_eq!(settle(&f, &rev_session, file1).await["status"], "signed");

    // Give `oidc_actor` Approver in Payroll directly too, so they can still sign in when removed from `payroll-grp`
    // or when overage occurs, proving the group check itself (not just missing role) blocks them!
    all.set_project_roles("priya", &oidc_actor, &[(Role::Approver, payroll)])
        .await
        .unwrap();

    // 2. Real IdP token WITHOUT `payroll-grp`: updates `people.groups`, session gets 403 on approve!
    let (st, cookie, body) = mint_and_sign_in(json!({"groups": ["other-grp"]})).await;
    assert_eq!(st, 200);
    assert!(kept(&f, &oidc_actor).await.is_empty());
    let rev_without: Who = (cookie.unwrap(), body["csrf"].as_str().unwrap().to_string());
    let file2 = sends(&f, org, &sender, payroll, "Oidc2.ps1", "RISKY oidc 2").await;
    assert_eq!(decides(&f, org, &rev_without, file2).await, 403);

    // 3. Real IdP token with Entra overage `_claim_names.groups` -> `groups_left_out = true`, `people.groups` empty, 403!
    let (st, cookie, body) = mint_and_sign_in(json!({
        "groups": null,
        "_claim_names": {"groups": "src1"},
        "_claim_sources": {"src1": {"endpoint": "https://graph.example.test/getMemberObjects"}}
    }))
    .await;
    assert_eq!(st, 200);
    assert!(all.person_groups(&oidc_actor).await.unwrap().is_empty());
    let user = all
        .users()
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.actor == oidc_actor)
        .unwrap();
    assert!(user.groups_left_out);
    let rev_overage: Who = (cookie.unwrap(), body["csrf"].as_str().unwrap().to_string());
    assert_eq!(decides(&f, org, &rev_overage, file2).await, 403);

    // 4. Real IdP token with Entra overage `hasgroups: true` -> `groups_left_out = true`, `people.groups` empty, 403!
    let (st, cookie, body) = mint_and_sign_in(json!({
        "groups": null,
        "hasgroups": true
    }))
    .await;
    assert_eq!(st, 200);
    assert!(all.person_groups(&oidc_actor).await.unwrap().is_empty());
    let rev_hasgroups: Who = (cookie.unwrap(), body["csrf"].as_str().unwrap().to_string());
    assert_eq!(decides(&f, org, &rev_hasgroups, file2).await, 403);

    // 5. Real IdP token with 250 groups, which is the whole list: every one gives its role, as in 1.122, and the policy's group counts.
    all.set_project_roles("priya", &oidc_actor, &[])
        .await
        .unwrap();
    let mut many: Vec<String> = (0..248).map(|i| format!("g-{i:03}")).collect();
    many.extend(["payroll-grp".into(), "admins".into()]);
    let (st, cookie, body) = mint_and_sign_in(json!({"groups": many})).await;
    assert_eq!(st, 200);
    let users = all.users().await.unwrap();
    let user = users.into_iter().find(|u| u.actor == oidc_actor).unwrap();
    assert!(!user.groups_left_out);
    assert_eq!(user.group_roles, [Role::OrgAdmin]);
    assert!(user.approves_in().eq([payroll]));
    assert_eq!(kept(&f, &oidc_actor).await, [key_of(&f, "payroll-grp")]);
    let rev_250: Who = (cookie.unwrap(), body["csrf"].as_str().unwrap().to_string());
    assert!(decides(&f, org, &rev_250, file2).await < 300);
    assert_eq!(settle(&f, &rev_250, file2).await["status"], "signed");

    // 6. Blocked, nothing is kept, and trying to sign in again doesn't bring it back.
    let blocked = brigalow_store::access::Access {
        blocked: true,
        ..Default::default()
    };
    all.set_access("priya", &oidc_actor, &blocked)
        .await
        .unwrap();
    assert!(kept(&f, &oidc_actor).await.is_empty());
    let (st, ..) = mint_and_sign_in(json!({"groups": ["payroll-grp"]})).await;
    assert_eq!(st, 403);
    assert!(kept(&f, &oidc_actor).await.is_empty());

    f.store.close().await;
    f.admin.close().await;
}

/// AT-APR-09 (part 3): an organisation with two sign-in services that each have a group called `reviewers`. Only the one that the
/// policy means counts: on the page, for a decision, for stopping a file, and in the database just before signing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_apr_09_a_group_belongs_to_its_own_sign_in_service() {
    const OTHER: &str = "https://okta.example.test";
    let mut f = fixture().await;
    let (org, payroll) = (f.orgs[0], f.objects[0][0]);
    let all = f.store.whole(org, Why::Tests);
    let admin = role_session(&f, "priya", vec![Role::OrgAdmin]).await;
    let custodian = role_session(&f, "cara", vec![Role::KeyCustodian]).await;
    let key = upload_key_in(&f, &custodian, payroll).await;
    assert_eq!(
        policy(&f, &admin, payroll, key, "two-auto", Value::Null).await,
        201
    );

    let service = |name: &str, issuer: &str| Authority {
        org_id: org,
        name: name.into(),
        issuer: issuer.into(),
        jwks_url: format!("{issuer}/jwks"),
        human: Some(HumanConfig {
            client_id: "two".into(),
            scope: "openid".into(),
            authorization_url: format!("{issuer}/authorize"),
            token_url: format!("{issuer}/token"),
            logout_url: None,
            group_roles: BTreeMap::from([("reviewers".into(), Role::Approver)]),
            group_projects: vec![],
            subject_claim: "sub".into(),
            cli: None,
        }),
        workloads: vec![],
    };
    let config = IdentityConfig {
        public_url: "https://brigalow.test".into(),
        ca_file: Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into()),
        authorities: vec![service("entra", &f.issuer), service("okta", OTHER)],
    };
    let outside = Outside::start();
    let mailer = tokio::task::block_in_place(|| outside.mailer(org));
    let mut state = sending(&f, &mailer);
    state.identity = Some(Identity::new(config, Mode::Lab).unwrap());
    let state = takes_files(&f, state, payroll, "two-auto", "two-review").await;
    f.router = application(state);

    // The form asks which service a typed group is from, and both are there to tick.
    let form = format!("/orgs/{org}/policies");
    let html = sees(&f, &admin, &form).await;
    for words in [
        "reviewers (entra)",
        "reviewers (okta)",
        "Where the groups you typed are from",
    ] {
        assert!(html.contains(words), "{words}");
    }
    let key_text = key.to_string();
    for (from, expected) in [("", 422), ("nowhere", 422), (OTHER, 422), ("entra", 303)] {
        let fields = [
            ("name", "two-review"),
            ("key", key_text.as_str()),
            ("timestamp", "disabled"),
            ("review", "groups"),
            ("approver_groups", "reviewers"),
            ("approver_service", from),
            ("required", "1"),
            ("hours", "24"),
        ];
        assert_eq!(change(&f, &admin, &form, &fields).await, expected, "{from}");
    }
    let made = all
        .policy_named(payroll, "two-review")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        made.approval.unwrap().approvers,
        [entry_of(&f, "reviewers")]
    );
    // A comma is part of a name, and a line is one group.
    let fields = [
        ("name", "two-commas"),
        ("key", key_text.as_str()),
        ("timestamp", "disabled"),
        ("review", "groups"),
        (
            "approver_groups",
            "CN=Reviewers,OU=Groups,DC=corp\r\nsecond\r\n",
        ),
        ("approver_service", "okta"),
        ("required", "1"),
        ("hours", "24"),
    ];
    assert_eq!(change(&f, &admin, &form, &fields).await, 303);
    let made = all
        .policy_named(payroll, "two-commas")
        .await
        .unwrap()
        .unwrap();
    let okta = |id: &str| format!("group:{}", group_key(OTHER, id));
    assert_eq!(
        made.approval.unwrap().approvers,
        [okta("CN=Reviewers,OU=Groups,DC=corp"), okta("second")]
    );
    let html = sees(
        &f,
        &admin,
        &format!("{form}?policy={}&done=policy", made.id),
    )
    .await;
    assert!(html.contains("sign out and in again") && html.contains("group reviewers (entra)"));
    // The API has both in one, however the JSON is spaced, and nothing from a service that isn't here.
    let spaced = format!("group:[\"{OTHER}\", \"reviewers\"]");
    for (name, group, expected) in [
        ("two-api", spaced, 201),
        (
            "two-elsewhere",
            format!("group:{}", group_key("https://elsewhere.test", "reviewers")),
            422,
        ),
    ] {
        let approval = json!({"approvers": [group], "required": 1, "ttl_seconds": 3600});
        assert_eq!(
            policy(&f, &admin, payroll, key, name, approval).await,
            expected,
            "{name}"
        );
    }
    let made = all.policy_named(payroll, "two-api").await.unwrap().unwrap();
    assert_eq!(made.approval.unwrap().approvers, [okta("reviewers")]);

    // Each is an approver, and in the `reviewers` of their own service.
    let there = group_key(OTHER, "reviewers");
    let approver = [Role::Approver];
    let sam = member(&f, org, "sam-two", &[Role::Submitter], &[], &[], false).await;
    let ann = member(&f, org, "ann-entra", &approver, &[], &["reviewers"], false).await;
    let ola = member(&f, org, "ola-okta", &approver, &[], &[&there], false).await;
    assert_eq!(kept(&f, "ola-okta").await, std::slice::from_ref(&there));
    let file = sends(&f, org, &sam, payroll, "Two.ps1", "RISKY two").await;
    let page = format!("/orgs/{org}/scripts/{file}");
    let button = format!("{page}/decisions");
    let theirs = sees(&f, &ola, &page).await;
    assert!(!theirs.contains(&button), "she can't decide");
    assert!(sees(&f, &ann, &page).await.contains(&button));
    assert_eq!(decides(&f, org, &ola, file).await, 403);
    let (status, refused) = presses(&f, &ola, &button, "decision=approve").await;
    assert_eq!(status, 403);
    assert!(refused.contains("group reviewers (entra)"), "{refused}");
    for text in [&theirs, &refused] {
        assert!(!text.contains(&f.issuer) && !text.contains(OTHER));
    }

    // In the database, also if her approval gets in some other way.
    assert!(decides(&f, org, &ann, file).await < 300);
    assert_eq!(settle(&f, &sam, file).await["status"], "signed");
    sqlx::query("INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision) VALUES ($1,$2,'ola-okta','approve')")
        .bind(org)
        .bind(file)
        .execute(&f.admin)
        .await
        .unwrap();
    let mut facts = all.fixed_facts(file).await.unwrap().unwrap().1;
    facts.sort();
    assert_eq!(
        facts,
        [
            ("ann-entra".into(), true, false),
            ("ola-okta".into(), true, true)
        ]
    );

    let stop = format!("{page}/stop");
    let why = [("reason", "Found a bug in it")];
    assert_eq!(change(&f, &ola, &stop, &why).await, 403);
    assert_eq!(change(&f, &ann, &stop, &why).await, 303);
    f.store.close().await;
    f.admin.close().await;
}

/// AT-APR-09 (part 4): a group with too few people in it. **Users** says so before anything waits, administrators get an email that
/// says what to do once something does, and a file that was approved isn't signed if somebody left the group meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_apr_09_a_group_with_too_few_people() {
    let mut f = fixture().await;
    let (org, payroll) = (f.orgs[0], f.objects[0][0]);
    let all = f.store.whole(org, Why::Tests);
    let admin = member(&f, org, "priya-few", &[Role::OrgAdmin], &[], &[], false).await;
    let custodian = role_session(&f, "cara", vec![Role::KeyCustodian]).await;
    let key = upload_key_in(&f, &custodian, payroll).await;
    assert_eq!(
        policy(&f, &admin, payroll, key, "few-auto", Value::Null).await,
        201
    );
    // Two from the group, or Nia, who's named beside it and never signed in with the role.
    member(&f, org, "nia-named", &[Role::Submitter], &[], &[], false).await;
    let approval = json!({"approvers": [entry_of(&f, "night-shift"), "nia-named"], "required": 2, "ttl_seconds": 3600});
    assert_eq!(
        policy(&f, &admin, payroll, key, "few-review", approval).await,
        201
    );
    let outside = Outside::start();
    let mailer = tokio::task::block_in_place(|| outside.mailer(org));
    let state = takes_files(&f, sending(&f, &mailer), payroll, "few-auto", "few-review").await;
    f.router = application(state.clone());

    let users = format!("/orgs/{org}/users");
    let said = sees(&f, &admin, &users).await;
    assert!(
        said.contains("Nobody can approve under the policy few-review"),
        "{said}"
    );
    assert!(said.contains("people in group night-shift") && !said.contains(&f.issuer));
    let approver = [Role::Approver];
    let ann = member(&f, org, "ann-few", &approver, &[], &["night-shift"], false).await;
    let said = sees(&f, &admin, &users).await;
    assert!(
        said.contains("Only one person can approve under the policy few-review, and it needs 2"),
        "{said}"
    );

    let sam = member(&f, org, "sam-few", &[Role::Submitter], &[], &[], false).await;
    let file = sends(&f, org, &sam, payroll, "Few.ps1", "RISKY few").await;
    assert_eq!(decides(&f, org, &ann, file).await, 200);
    mailer.plan(&state, &all).await.unwrap();
    mailer.deliver(&state, &all, 0).await.unwrap();
    let sent = outside.sent();
    // It may be together with other news, and then the subject is about all of it.
    let about = |(to, _, body): &&(String, String, String)| {
        to == "priya-few@example.test" && body.contains("Nobody can approve this")
    };
    let heard: Vec<_> = sent.iter().map(|(to, subject, _)| (to, subject)).collect();
    let (.., body) = sent
        .iter()
        .find(about)
        .unwrap_or_else(|| panic!("{heard:?}"));
    for words in [
        "somebody in group night-shift, or nia-named Example",
        "They need the Approver role too",
    ] {
        assert!(body.contains(words), "{words}: {body}");
    }
    assert!(!body.contains(&f.issuer));

    // Ben joins, and now it's enough. With a third there's nothing left to say.
    let ben = member(&f, org, "ben-few", &approver, &[], &["night-shift"], false).await;
    assert!(sees(&f, &admin, &users)
        .await
        .contains("Only 2 people can approve under the policy few-review"));
    member(&f, org, "cat-few", &approver, &[], &["night-shift"], false).await;
    assert!(!sees(&f, &admin, &users)
        .await
        .contains("under the policy few-review"));
    assert!(decides(&f, org, &ben, file).await < 300);
    assert_eq!(settle(&f, &sam, file).await["status"], "signed");

    // Both approve another one. Ann leaves the group before the signer gets to it.
    let late = sends(&f, org, &sam, payroll, "Late.ps1", "RISKY late").await;
    let approve = brigalow_core::approvals::Decision::Approve;
    for who in ["ann-few", "ben-few"] {
        let p = brigalow_core::rbac::Principal {
            org_id: org,
            credential_owner: None,
            actor: who.into(),
            roles: vec![Role::Approver],
            scope: None,
            human: true,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: vec![key_of(&f, "night-shift")],
        };
        // Only the decision, so that nothing starts signing yet.
        all.decide(&p, late, approve, None, true).await.unwrap();
    }
    member(&f, org, "ann-few", &approver, &[], &[], false).await;
    brigalow_server::signing::recover_jobs(&state, org)
        .await
        .unwrap();
    let done = finished(&f, org, late).await;
    assert_eq!(done.state, RequestState::Failed);
    assert_eq!(done.failure.as_deref(), Some("approver_blocked"));
    assert!(done.output.is_none());
    f.store.close().await;
    f.admin.close().await;
}
