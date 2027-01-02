//! AT-APR-09: directory groups as approvers in a policy.
use super::alerts::{sending, Outside};
use super::builds::{scanner, upload_key_in};
use super::intake::{fetch, settle};
use super::operate::change;
use super::*;
use brigalow_core::{
    approvals::{group_entry, MAX_GROUPS, MAX_GROUP_CHARS},
    intake::WithoutReview,
    policy::RequestState,
    rbac::Role,
};
use brigalow_server::intake::{Binding, Service};
use brigalow_store::Why;

type Who = (String, String);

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
    let group_vec: Vec<String> = groups.iter().map(|g| (*g).to_string()).collect();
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
    let too_many_groups: Vec<String> = (0..33).map(|i| group_entry(&format!("g-{i}"))).collect();
    for (name, approvers) in [
        ("api-empty-grp", vec!["group:".to_string()]),
        ("api-space-grp", vec!["group: leading".to_string()]),
        ("api-disguise-grp", vec!["group:bad\u{200b}id".to_string()]),
        ("api-long-grp", vec![group_entry(&too_long_group)]),
        ("api-dup-grp", vec![group_entry("dup"), group_entry("dup")]),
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
        &["other-group".into()],
        false,
        i64::from(i32::MAX),
    )
    .await
    .unwrap();

    // Member A (left group, without overage) can no longer approve.
    assert_eq!(decides(&f, org, &member_a, file).await, 403);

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
        &["sec-approvers".into()],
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
        &["other-group".into()],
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
        &["sec-approvers".into()],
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
        &["other-group".into()],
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
    let mut portal = brigalow_server::portal::Portal::default();
    portal.second_person = true;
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
    assert!(fin_html.contains("value=\"finance-grp\""), "{fin_html}");
    assert!(!fin_html.contains("payroll-grp"), "{fin_html}");

    let (status, _, pay_html) = fetch(&f, &pay_admin, &policies_form).await;
    assert_eq!(status, 200);
    let pay_html = String::from_utf8(pay_html).unwrap();
    assert!(pay_html.contains("value=\"payroll-grp\""), "{pay_html}");
    assert!(!pay_html.contains("finance-grp"), "{pay_html}");

    // `second_person = true`: propose group policy via ticked `approver_group` checkbox, verify waiting view,
    // proposer refused on confirm, second admin confirms, policy becomes active!
    let key_str = pay_key.to_string();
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
                ("approver_group", "payroll-grp"),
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

    let confirm_path = format!("/orgs/{org}/policies/{prop_id}/confirm");
    assert_eq!(change(&f, &admin1, &confirm_path, &[]).await, 403);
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
        vec!["extra-grp", "payroll-grp"]
    );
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
    assert_eq!(
        all.person_groups(&oidc_actor).await.unwrap(),
        vec!["other-grp"]
    );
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

    // 5. Real IdP token with > MAX_GROUPS (201 groups) -> fails closed as `groups_left_out = true`, `people.groups` empty, 403!
    let mut over_200: Vec<String> = (0..MAX_GROUPS).map(|i| format!("g-{i:03}")).collect();
    over_200.push("payroll-grp".into());
    let (st, cookie, body) = mint_and_sign_in(json!({"groups": over_200})).await;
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
    let rev_201: Who = (cookie.unwrap(), body["csrf"].as_str().unwrap().to_string());
    assert_eq!(decides(&f, org, &rev_201, file2).await, 403);

    f.store.close().await;
    f.admin.close().await;
}
