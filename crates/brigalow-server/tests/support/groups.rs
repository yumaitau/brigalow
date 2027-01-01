//! AT-APR-09: directory groups as approvers in a policy.
use super::alerts::{sending, Outside};
use super::builds::{scanner, upload_key_in};
use super::intake::{fetch, settle};
use super::operate::change;
use super::*;
use brigalow_core::{
    approvals::group_entry, intake::WithoutReview, policy::RequestState, rbac::Role,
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

    // Form validation: conflict when groups entered under "anyone", empty groups, valid "groups".
    let policies_form = format!("/orgs/{org}/policies");
    let key_str = key.to_string();
    assert_eq!(
        change(
            &f,
            &admin,
            &policies_form,
            &[
                ("name", "bad-conflict"),
                ("key", &key_str),
                ("timestamp", "disabled"),
                ("review", "anyone"),
                ("approver_groups", "sec-approvers"),
                ("required", "2"),
                ("hours", "24"),
            ],
        )
        .await,
        422
    );
    assert_eq!(
        change(
            &f,
            &admin,
            &policies_form,
            &[
                ("name", "bad-empty"),
                ("key", &key_str),
                ("timestamp", "disabled"),
                ("review", "groups"),
                ("approver_groups", "   "),
                ("required", "2"),
                ("hours", "24"),
            ],
        )
        .await,
        422
    );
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

    // Member A signs in again WITHOUT sec-approvers (keeps Approver role in Payroll!).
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

    // Non-member C cannot stop the signed file; Member B (in sec-approvers) CAN stop it!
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
            &member_b,
            &stop_path,
            &[("reason", "Found a bug in payroll script")]
        )
        .await,
        303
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
