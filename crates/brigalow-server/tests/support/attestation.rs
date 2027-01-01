//! AT-ATT-02: signed build records (in-toto / SLSA DSSE provenance) for uploaded files.
use super::builds::{scanner, upload_key};
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::{intake::WithoutReview, keys::KeyRecord};
use brigalow_server::intake::{Binding, Service};
use sha2::{Digest, Sha256};

type Who = (String, String);

const GH_ISSUER: &str = "https://token.actions.githubusercontent.com";
const GL_ISSUER: &str = "https://gitlab.example";
const ADO_ORG: &str = "0ca3ddd9-f0b0-4635-a98c-5866526961b6";
const ADO_ISSUER: &str = "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6";
const COMMIT_GH: &str = "4f1d2c7a9b3e5d6f8a0b1c2d3e4f5a6b7c8d9e0f";
const COMMIT_GL: &str = "c291ea713801eb300054d353d279e7b02331f671";
const COMMIT_ADO: &str = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b";

struct Site {
    f: Fixture,
    custodian: Who,
    admin: Who,
    author: Who,
    reviewer: Who,
    sign_key: KeyRecord,
    auto_attest: KeyRecord,
    review_attest: KeyRecord,
    auto_policy: Uuid,
}

async fn make_attestation_key(f: &Fixture, custodian: &Who, alg: &str) -> KeyRecord {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let made = json_as(
        f,
        &keys,
        custodian,
        json!({"algorithm": alg, "purpose": "attestation", "offline": false}),
    )
    .await;
    assert_eq!(made.0, 201, "{}", made.2);
    let key: KeyRecord = serde_json::from_str(&made.2).unwrap();
    let act = json_as(
        f,
        &format!("/v1/orgs/{org}/keys/{}/activate", key.key.id),
        custodian,
        json!({}),
    )
    .await;
    assert_eq!(act.0, 200, "{}", act.2);
    key
}

async fn build_site(digest: &str) -> Site {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let custodian = role_session(&f, "att-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "att-admin", vec![Role::OrgAdmin]).await;
    let author = role_session(&f, "att-author", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "att-reviewer", vec![Role::Approver]).await;

    let sign_key_id = upload_key(&f, &custodian).await;
    let sign_key: KeyRecord = serde_json::from_str(
        &request(
            &f,
            "GET",
            &format!("/v1/orgs/{org}/keys/{sign_key_id}"),
            Some(&custodian.0),
            None,
            None,
            Value::Null,
        )
        .await
        .2,
    )
    .unwrap();
    let auto_attest = make_attestation_key(&f, &custodian, "p256").await;
    let review_attest = make_attestation_key(&f, &custodian, "p256").await;

    let review = json!({"approvers": ["att-reviewer"], "required": 1, "ttl_seconds": 600});
    let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
    let mut policy_ids = vec![];
    for (name, approval, att_key) in [
        ("att-auto", Value::Null, auto_attest.key.id),
        ("att-review", review, review_attest.key.id),
    ] {
        let made = json_as(
            &f,
            &policies,
            &admin,
            json!({
                "name": name,
                "key": sign_key_id,
                "purpose": "intake",
                "claims": {},
                "algorithms": ["rsa3072"],
                "timestamp": "disabled",
                "approval": approval,
                "attestation": true,
                "attestation_key": att_key,
                "digest": digest,
            }),
        )
        .await;
        assert_eq!(made.0, 201, "{name}: {}", made.2);
        let made: Value = serde_json::from_str(&made.2).unwrap();
        policy_ids.push(made["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }

    let binding = Binding {
        org,
        project,
        auto_policy: "att-auto".into(),
        review_policy: "att-review".into(),
        macro_policy: None,
        program_policy: None,
        macros: false,
        programs: false,
        without_review: WithoutReview::Plain,
    };
    let service = Service::new(vec![binding], scanner().await, 3, 5).unwrap();

    let mut trusted = f.identity.config.clone();
    let base = trusted.authorities[0].clone();
    let add_auth = |name: &str, issuer: &str, claims: Value| Authority {
        name: name.into(),
        issuer: issuer.into(),
        human: None,
        workloads: vec![WorkloadRule {
            project,
            policy: policy_ids[0],
            claims: serde_json::from_value(claims).unwrap(),
        }],
        ..base.clone()
    };
    trusted.authorities.push(add_auth(
        "github",
        GH_ISSUER,
        json!({"repository": "acme/scripts", "ref": "refs/heads/main"}),
    ));
    trusted.authorities.push(add_auth(
        "gitlab",
        GL_ISSUER,
        json!({
            "project_path": "acme/scripts",
            "ref": "main",
            "ref_type": "branch",
            "ref_protected": "true",
            "pipeline_source": "push"
        }),
    ));
    trusted.authorities.push(add_auth(
        "azure-devops",
        ADO_ISSUER,
        json!({
            "org_id": ADO_ORG,
            "prj_id": "11111111-1111-4111-8111-111111111111",
            "def_id": "12",
            "rpo_id": "22222222-2222-4222-8222-222222222222",
            "rpo_ref": "refs/heads/main"
        }),
    ));
    f.identity = Identity::new(trusted, Mode::Lab).unwrap();
    f.router = application(super::intake::state(&f, service));

    Site {
        f,
        custodian,
        admin,
        author,
        reviewer,
        sign_key,
        auto_attest,
        review_attest,
        auto_policy: policy_ids[0],
    }
}

async fn api_get(f: &Fixture, token: &str, path: &str) -> (u16, HeaderMap, Vec<u8>) {
    let req = Request::builder()
        .method("GET")
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let res = f.router.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, body)
}

async fn api_upload(f: &Fixture, token: &str, query: &str, content: &[u8]) -> Uuid {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let req = Request::builder()
        .method("POST")
        .uri(format!("/v1/orgs/{org}/projects/{project}/scripts?{query}"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/octet-stream")
        .body(Body::from(content.to_vec()))
        .unwrap();
    let res = f.router.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let body = res.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(status, 202, "{}", String::from_utf8_lossy(&body));
    let val: Value = serde_json::from_slice(&body).unwrap();
    val["id"].as_str().unwrap().parse().unwrap()
}

/// Independently reconstructs DSSE PAE with Python and verifies the signature with OpenSSL.
fn verify_dsse_with_openssl(
    envelope: &Value,
    attest_key: &KeyRecord,
    wrong_key: &KeyRecord,
) -> Value {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    assert_eq!(envelope["payloadType"], "application/vnd.in-toto+json");
    assert_eq!(
        envelope["signatures"][0]["keyid"],
        attest_key.key.id.to_string()
    );
    std::fs::write(
        d.join("envelope.json"),
        serde_json::to_vec(envelope).unwrap(),
    )
    .unwrap();
    let py = std::process::Command::new("python3")
        .arg("-c")
        .arg("import json,base64,pathlib; e=json.loads(pathlib.Path('envelope.json').read_text()); t=e['payloadType'].encode(); p=base64.b64decode(e['payload']); pathlib.Path('pae').write_bytes(b'DSSEv1 '+str(len(t)).encode()+b' '+t+b' '+str(len(p)).encode()+b' '+p)")
        .current_dir(d)
        .status()
        .unwrap();
    assert!(py.success());
    let sig = STANDARD
        .decode(envelope["signatures"][0]["sig"].as_str().unwrap())
        .unwrap();
    std::fs::write(d.join("signature"), sig).unwrap();
    let verify = |pub_der: &[u8]| {
        std::fs::write(d.join("public.der"), pub_der).unwrap();
        std::process::Command::new("openssl")
            .current_dir(d)
            .args([
                "dgst",
                "-sha256",
                "-verify",
                "public.der",
                "-keyform",
                "DER",
                "-signature",
                "signature",
                "pae",
            ])
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(
        !verify(&wrong_key.public_key),
        "signing key must not verify DSSE"
    );
    assert!(
        verify(&attest_key.public_key),
        "attestation key must verify DSSE"
    );
    // Tampering with the envelope payload breaks verification.
    let mut pae = std::fs::read(d.join("pae")).unwrap();
    *pae.last_mut().unwrap() ^= 0x01;
    std::fs::write(d.join("pae"), pae).unwrap();
    assert!(
        !verify(&attest_key.public_key),
        "tampered PAE must fail verification"
    );

    let payload = STANDARD
        .decode(envelope["payload"].as_str().unwrap())
        .unwrap();
    serde_json::from_slice(&payload).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_02_build_records_for_uploaded_files() {
    // Use SHA-384 to also verify that non-SHA-256 intake policies produce SHA-256 signed-file build records.
    let s = build_site("sha384").await;
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);

    let ci_cases = [
        (
            "github",
            json!({
                "iss": GH_ISSUER,
                "aud": format!("brigalow:{org}"),
                "sub": "repo:acme/scripts:ref:refs/heads/main",
                "repository": "acme/scripts",
                "ref": "refs/heads/main",
                "ref_protected": "true",
                "sha": COMMIT_GH,
                "workflow": "Sign scripts",
                "run_id": "1001"
            }),
            GH_ISSUER,
            "acme/scripts",
            COMMIT_GH,
            "Sign scripts",
            "refs/heads/main",
            "Clean-GH.ps1",
            b"Write-Output 'github'\r\n".as_slice(),
        ),
        (
            "gitlab",
            json!({
                "iss": GL_ISSUER,
                "aud": format!("brigalow:{org}"),
                "sub": "project_path:acme/scripts:ref_type:branch:ref:main",
                "project_path": "acme/scripts",
                "ref": "main",
                "ref_type": "branch",
                "ref_protected": "true",
                "pipeline_source": "push",
                "sha": COMMIT_GL,
                "ci_config_ref_uri": "gitlab.example/acme/scripts//.gitlab-ci.yml@refs/heads/main",
                "pipeline_id": "2002"
            }),
            GL_ISSUER,
            "acme/scripts",
            COMMIT_GL,
            "gitlab.example/acme/scripts//.gitlab-ci.yml@refs/heads/main",
            "main",
            "Clean-GL.ps1",
            b"Write-Output 'gitlab'\r\n".as_slice(),
        ),
        (
            "azure-devops",
            json!({
                "iss": ADO_ISSUER,
                "aud": "api://AzureADTokenExchange",
                "sub": "p://example/Internal tools/Sign scripts",
                "org_id": ADO_ORG,
                "prj_id": "11111111-1111-4111-8111-111111111111",
                "def_id": "12",
                "rpo_id": "22222222-2222-4222-8222-222222222222",
                "rpo_uri": "https://example@dev.azure.com/example/Internal%20tools/_git/scripts",
                "rpo_ref": "refs/heads/main",
                "rpo_ver": COMMIT_ADO,
                "run_id": "3003"
            }),
            ADO_ISSUER,
            "https://dev.azure.com/example/Internal%20tools/_git/scripts",
            COMMIT_ADO,
            "Sign scripts",
            "refs/heads/main",
            "Clean-ADO.ps1",
            b"Write-Output 'ado'\r\n".as_slice(),
        ),
    ];

    let mut signed_ids = vec![];
    for (label, claims, exp_issuer, exp_repo, exp_sha, exp_wf, exp_ref, filename, original) in
        ci_cases
    {
        let token = mint(&s.f, claims, false, "RS256").await;
        let id = api_upload(&s.f, &token, &format!("name={filename}"), original).await;
        let settled = settle(&s.f, &s.admin, id).await;
        assert_eq!(settled["status"], "signed", "{label}: {settled}");
        assert_eq!(settled["has_attestation"], true, "{label}: {settled}");

        let (st, _, signed_bytes) =
            api_get(&s.f, &token, &format!("/v1/orgs/{org}/scripts/{id}/signed")).await;
        assert_eq!(st, 200, "{label} signed download");

        let (st, headers, att_api_bytes) = api_get(
            &s.f,
            &token,
            &format!("/v1/orgs/{org}/scripts/{id}/attestation"),
        )
        .await;
        assert_eq!(st, 200, "{label} attestation API");
        assert_eq!(headers["content-type"], "application/json");
        assert_eq!(
            headers["content-disposition"],
            format!("attachment; filename*=UTF-8''{filename}.dsse.json")
        );

        let (st_page, headers_page, att_page_bytes) = fetch(
            &s.f,
            &s.admin,
            &format!("/orgs/{org}/scripts/{id}/attestation"),
        )
        .await;
        assert_eq!(st_page, 200, "{label} attestation browser");
        assert_eq!(headers_page["content-type"], "application/json");
        assert_eq!(att_api_bytes, att_page_bytes);

        let envelope: Value = serde_json::from_slice(&att_api_bytes).unwrap();
        let statement = verify_dsse_with_openssl(&envelope, &s.auto_attest, &s.sign_key);
        let expected_signed_sha = format!("{:x}", Sha256::digest(&signed_bytes));
        let expected_unsigned_sha = format!("{:x}", Sha256::digest(original));
        assert_eq!(statement["subject"][0]["name"], filename);
        assert_eq!(
            statement["subject"][0]["digest"]["sha256"],
            expected_signed_sha
        );
        // Changing one byte of the downloaded signed file breaks subject digest match.
        let mut tampered_file = signed_bytes.clone();
        tampered_file[0] ^= 0xff;
        assert_ne!(
            format!("{:x}", Sha256::digest(&tampered_file)),
            statement["subject"][0]["digest"]["sha256"]
                .as_str()
                .unwrap()
        );
        let bd = &statement["predicate"]["buildDefinition"];
        assert_eq!(bd["externalParameters"]["repository"], exp_repo);
        assert_eq!(bd["externalParameters"]["commit"], exp_sha);
        assert_eq!(bd["externalParameters"]["workflow"], exp_wf);
        assert_eq!(bd["externalParameters"]["ref"], exp_ref);
        assert_eq!(
            bd["internalParameters"]["unsignedSha256"],
            expected_unsigned_sha
        );
        assert_eq!(
            statement["predicate"]["runDetails"]["builder"]["id"],
            exp_issuer
        );

        // Browser page shows download link and key link only for users who can see keys.
        let (st_html, _, html_admin) =
            fetch(&s.f, &s.admin, &format!("/orgs/{org}/scripts/{id}")).await;
        assert_eq!(st_html, 200);
        let html_admin = String::from_utf8(html_admin).unwrap();
        assert!(html_admin.contains("Download build record"));
        assert!(html_admin.contains(&format!("/orgs/{org}/scripts/{id}/attestation")));
        assert!(html_admin.contains(&format!("/orgs/{org}/keys/{}", s.auto_attest.key.id)));

        let (st_rev, _, html_rev) =
            fetch(&s.f, &s.reviewer, &format!("/orgs/{org}/scripts/{id}")).await;
        assert_eq!(st_rev, 200);
        let html_rev = String::from_utf8(html_rev).unwrap();
        assert!(html_rev.contains("Download build record"));
        assert!(!html_rev.contains(&format!("/orgs/{org}/keys/{}", s.auto_attest.key.id)));

        signed_ids.push((id, token));
    }

    // Human upload under the SAME attestation policy signs cleanly, with no build record (404).
    let (st, loc, _) = upload(
        &s.f,
        &s.author,
        &[("Human-Clean.ps1", b"Write-Output 'human'\r\n")],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let human_id = id_from(&loc);
    let human_status = settle(&s.f, &s.author, human_id).await;
    assert_eq!(human_status["status"], "signed");
    assert_eq!(human_status["has_attestation"], false);
    assert_eq!(
        fetch(
            &s.f,
            &s.author,
            &format!("/orgs/{org}/scripts/{human_id}/attestation")
        )
        .await
        .0,
        404
    );
    let (st_html, _, html_human) =
        fetch(&s.f, &s.author, &format!("/orgs/{org}/scripts/{human_id}")).await;
    assert_eq!(st_html, 200);
    assert!(!String::from_utf8(html_human)
        .unwrap()
        .contains("Download build record"));

    // API token upload under the SAME policy also signs cleanly with no build record (404).
    let issued = json_as(
        &s.f,
        &format!("/v1/orgs/{org}/tokens"),
        &s.admin,
        json!({
            "project": project,
            "policy": s.auto_policy,
            "expires_at": auth::now() + 3600
        }),
    )
    .await;
    assert_eq!(issued.0, 201, "{}", issued.2);
    let api_token = serde_json::from_str::<Value>(&issued.2).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_string();
    let tok_id = api_upload(
        &s.f,
        &api_token,
        "name=Token-Clean.ps1",
        b"Write-Output 'token'\r\n",
    )
    .await;
    let tok_status = settle(&s.f, &s.admin, tok_id).await;
    assert_eq!(tok_status["status"], "signed");
    assert_eq!(tok_status["has_attestation"], false);
    assert_eq!(
        api_get(
            &s.f,
            &api_token,
            &format!("/v1/orgs/{org}/scripts/{tok_id}/attestation")
        )
        .await
        .0,
        404
    );

    // Verified build missing required claims (`sha` or `workflow`) fails closed.
    for (name, missing) in [("Missing-Sha.ps1", "sha"), ("Missing-Wf.ps1", "workflow")] {
        let mut claims = json!({
            "iss": GH_ISSUER,
            "aud": format!("brigalow:{org}"),
            "sub": "repo:acme/scripts:ref:refs/heads/main",
            "repository": "acme/scripts",
            "ref": "refs/heads/main",
            "ref_protected": "true",
            "sha": COMMIT_GH,
            "workflow": "Sign scripts",
            "run_id": "1099"
        });
        claims.as_object_mut().unwrap().remove(missing);
        let bad_token = mint(&s.f, claims, false, "RS256").await;
        let bad_id = api_upload(
            &s.f,
            &bad_token,
            &format!("name={name}&reference=sha:{COMMIT_GH}"),
            b"Write-Output 'incomplete'\r\n",
        )
        .await;
        let bad_status = settle(&s.f, &s.admin, bad_id).await;
        assert_ne!(bad_status["status"], "signed", "missing {missing}");
        assert_eq!(bad_status["failure"], "attestation_claims_required");
        assert_eq!(bad_status["has_attestation"], false);
        assert_eq!(
            api_get(
                &s.f,
                &bad_token,
                &format!("/v1/orgs/{org}/scripts/{bad_id}/signed")
            )
            .await
            .0,
            409
        );
        assert_eq!(
            api_get(
                &s.f,
                &bad_token,
                &format!("/v1/orgs/{org}/scripts/{bad_id}/attestation")
            )
            .await
            .0,
            409
        );
    }

    // Risky build upload goes to a reviewer, and once approved gets a build record signed with the review policy's attestation key.
    let gh_token_for_review = &signed_ids[0].1;
    let risky_id = api_upload(
        &s.f,
        gh_token_for_review,
        "name=Risky-GH.ps1",
        b"RISKY write\r\n",
    )
    .await;
    let waiting = settle(&s.f, &s.reviewer, risky_id).await;
    assert_eq!(waiting["status"], "awaiting_approval");
    assert_eq!(waiting["has_attestation"], false);
    assert_eq!(
        api_get(
            &s.f,
            gh_token_for_review,
            &format!("/v1/orgs/{org}/scripts/{risky_id}/attestation")
        )
        .await
        .0,
        409
    );
    let approve = json_as(
        &s.f,
        &format!("/v1/orgs/{org}/requests/{risky_id}/decisions"),
        &s.reviewer,
        json!({"decision": "approve"}),
    )
    .await;
    assert_eq!(approve.0, 201, "{}", approve.2);
    let approved = settle(&s.f, &s.reviewer, risky_id).await;
    assert_eq!(approved["status"], "signed");
    assert_eq!(approved["has_attestation"], true);
    let (st, _, risky_signed) = api_get(
        &s.f,
        gh_token_for_review,
        &format!("/v1/orgs/{org}/scripts/{risky_id}/signed"),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, risky_att_bytes) = api_get(
        &s.f,
        gh_token_for_review,
        &format!("/v1/orgs/{org}/scripts/{risky_id}/attestation"),
    )
    .await;
    assert_eq!(st, 200);
    let risky_env: Value = serde_json::from_slice(&risky_att_bytes).unwrap();
    let risky_stmt = verify_dsse_with_openssl(&risky_env, &s.review_attest, &s.auto_attest);
    assert_eq!(
        risky_stmt["subject"][0]["digest"]["sha256"],
        format!("{:x}", Sha256::digest(&risky_signed))
    );

    // Stopped signed file -> /attestation returns 409 (same as /signed), and has_attestation is false.
    let (gh_id, gh_token) = &signed_ids[0];
    let stop_req = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{org}/scripts/{gh_id}/stop"))
        .header("cookie", &s.admin.0)
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrf={}&reason=Found+a+bug+after+signing",
            s.admin.1
        )))
        .unwrap();
    let stop_res = s.f.router.clone().oneshot(stop_req).await.unwrap();
    assert_eq!(stop_res.status(), 303);
    assert_eq!(
        api_get(
            &s.f,
            gh_token,
            &format!("/v1/orgs/{org}/scripts/{gh_id}/attestation")
        )
        .await
        .0,
        409
    );
    assert_eq!(
        fetch(
            &s.f,
            &s.admin,
            &format!("/orgs/{org}/scripts/{gh_id}/attestation")
        )
        .await
        .0,
        409
    );
    let stopped_status: Value = serde_json::from_slice(
        &api_get(&s.f, gh_token, &format!("/v1/orgs/{org}/scripts/{gh_id}"))
            .await
            .2,
    )
    .unwrap();
    assert_eq!(stopped_status["has_attestation"], false);

    // Disabling the attestation key fails build signing closed, while human signing still succeeds.
    assert_eq!(
        json_as(
            &s.f,
            &format!("/v1/orgs/{org}/keys/{}/disable", s.auto_attest.key.id),
            &s.custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let fail_build_id = api_upload(
        &s.f,
        gh_token,
        "name=No-Attest-Key.ps1",
        b"Write-Output 'no-att-key'\r\n",
    )
    .await;
    let fail_build_status = settle(&s.f, &s.admin, fail_build_id).await;
    assert_eq!(fail_build_status["status"], "failed");
    assert_eq!(
        api_get(
            &s.f,
            gh_token,
            &format!("/v1/orgs/{org}/scripts/{fail_build_id}/signed")
        )
        .await
        .0,
        409
    );

    let (st, loc, _) = upload(
        &s.f,
        &s.author,
        &[("Human-After-Att-Off.ps1", b"Write-Output 'still-works'\r\n")],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let human2_id = id_from(&loc);
    assert_eq!(settle(&s.f, &s.author, human2_id).await["status"], "signed");

    // Disabling the signing key makes /attestation return 409 on previously signed files too.
    let (gl_id, gl_token) = &signed_ids[1];
    assert_eq!(
        json_as(
            &s.f,
            &format!("/v1/orgs/{org}/keys/{}/disable", s.sign_key.key.id),
            &s.custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    assert_eq!(
        api_get(
            &s.f,
            gl_token,
            &format!("/v1/orgs/{org}/scripts/{gl_id}/attestation")
        )
        .await
        .0,
        409
    );
    assert_eq!(
        fetch(
            &s.f,
            &s.admin,
            &format!("/orgs/{org}/scripts/{gl_id}/attestation")
        )
        .await
        .0,
        409
    );
    let keyoff_status: Value = serde_json::from_slice(
        &api_get(&s.f, gl_token, &format!("/v1/orgs/{org}/scripts/{gl_id}"))
            .await
            .2,
    )
    .unwrap();
    assert_eq!(keyoff_status["has_attestation"], false);

    s.f.store.close().await;
    s.f.admin.close().await;
}
