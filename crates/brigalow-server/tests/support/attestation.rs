//! AT-ATT-02: signed build records (in-toto / SLSA DSSE provenance) for uploaded files.
use super::builds::{scanner, upload_key};
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use brigalow_core::{intake::WithoutReview, keys::KeyRecord};
use brigalow_server::intake::{Binding, Service};
use sha2::{Digest, Sha256};

#[path = "record_keys.rs"]
mod record_keys;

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
    server: AppState,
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
    site_with(fixture().await, digest, true).await
}
/// The same, with keys in a vault that can be turned off there. `open` is whether its policies let people and API tokens in.
async fn vault_site(open: bool) -> (Site, std::sync::Arc<record_keys::Vault>) {
    let mut f = fixture().await;
    let vault = record_keys::Vault::new(f.keys.backend.clone());
    f.keys.backend = vault.clone();
    (site_with(f, "sha256", open).await, vault)
}
async fn site_with(mut f: Fixture, digest: &str, open: bool) -> Site {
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
        let mut new = json!({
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
        });
        if open {
            new["people_and_tokens"] = json!(true);
        }
        let made = json_as(&f, &policies, &admin, new).await;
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
    let server = super::intake::state(&f, service);
    f.router = application(server.clone());

    Site {
        f,
        server,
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
    // GET /v1/orgs/{org}/requests/{id} must also strip output, timestamp, and attestation once stopped.
    let (st_req, _, stopped_req_body) = request(
        &s.f,
        "GET",
        &format!("/v1/orgs/{org}/requests/{gh_id}"),
        Some(&s.admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st_req, 200);
    let stopped_req: Value = serde_json::from_str(&stopped_req_body).unwrap();
    assert!(stopped_req["output"].is_null());
    assert!(stopped_req["timestamp"].is_null());
    assert!(stopped_req["attestation"].is_null());

    // Disabling the attestation key fails new build signing closed, stops serving its existing build records,
    // strips attestation from /requests/{id}, hides the download button, flags Policies, while human signing still succeeds.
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
    let (gl_id, gl_token) = &signed_ids[1];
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
    // The signed file itself is still downloadable because the signing key is still active.
    assert_eq!(
        api_get(
            &s.f,
            gl_token,
            &format!("/v1/orgs/{org}/scripts/{gl_id}/signed")
        )
        .await
        .0,
        200
    );
    let att_off_status: Value = serde_json::from_slice(
        &api_get(&s.f, gl_token, &format!("/v1/orgs/{org}/scripts/{gl_id}"))
            .await
            .2,
    )
    .unwrap();
    assert_eq!(att_off_status["has_attestation"], false);
    let (st_req, _, att_off_req_body) = request(
        &s.f,
        "GET",
        &format!("/v1/orgs/{org}/requests/{gl_id}"),
        Some(&s.admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st_req, 200);
    let att_off_req: Value = serde_json::from_str(&att_off_req_body).unwrap();
    assert!(att_off_req["attestation"].is_null());
    assert!(!att_off_req["output"].is_null());
    let (st_html, _, html_att_off) =
        fetch(&s.f, &s.admin, &format!("/orgs/{org}/scripts/{gl_id}")).await;
    assert_eq!(st_html, 200);
    assert!(!String::from_utf8(html_att_off)
        .unwrap()
        .contains("Download build record"));
    let (st_pol, _, html_policies) = fetch(&s.f, &s.admin, &format!("/orgs/{org}/policies")).await;
    assert_eq!(st_pol, 200);
    assert!(String::from_utf8(html_policies)
        .unwrap()
        .contains("Build-record key: disabled"));

    let fail_build_id = api_upload(
        &s.f,
        gh_token,
        "name=No-Attest-Key.ps1",
        b"Write-Output 'no-att-key'\r\n",
    )
    .await;
    let fail_build_status = settle(&s.f, &s.admin, fail_build_id).await;
    assert_eq!(fail_build_status["status"], "failed");
    assert_eq!(fail_build_status["failure"], "key_off");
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

    // Disabling the signing key makes /attestation return 409 and strips output/attestation on /requests/{id}.
    let (ado_id, ado_token) = &signed_ids[2];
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
            ado_token,
            &format!("/v1/orgs/{org}/scripts/{ado_id}/attestation")
        )
        .await
        .0,
        409
    );
    assert_eq!(
        fetch(
            &s.f,
            &s.admin,
            &format!("/orgs/{org}/scripts/{ado_id}/attestation")
        )
        .await
        .0,
        409
    );
    let keyoff_status: Value = serde_json::from_slice(
        &api_get(&s.f, ado_token, &format!("/v1/orgs/{org}/scripts/{ado_id}"))
            .await
            .2,
    )
    .unwrap();
    assert_eq!(keyoff_status["has_attestation"], false);
    let (st_req, _, keyoff_req_body) = request(
        &s.f,
        "GET",
        &format!("/v1/orgs/{org}/requests/{ado_id}"),
        Some(&s.admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    assert_eq!(st_req, 200);
    let keyoff_req: Value = serde_json::from_str(&keyoff_req_body).unwrap();
    assert!(keyoff_req["output"].is_null());
    assert!(keyoff_req["attestation"].is_null());

    s.f.store.close().await;
    s.f.admin.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_att_02_web_form_timestamps_macros_and_retention() {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let custodian = role_session(&f, "att2-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "att2-admin", vec![Role::OrgAdmin]).await;
    let author = role_session(&f, "att2-author", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "att2-reviewer", vec![Role::Approver]).await;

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

    // 1. Create a SHA-384 timestamped upload policy with an attestation key through the Web UI form.
    let post_policy = |form_body: String| {
        let router = f.router.clone();
        let cookie = admin.0.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri(format!("/orgs/{org}/policies"))
                .header("cookie", cookie)
                .header("origin", "https://brigalow.test")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .unwrap();
            let res = router.oneshot(req).await.unwrap();
            let status = res.status().as_u16();
            let body =
                String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec())
                    .unwrap();
            (status, body)
        }
    };
    let (st, body) = post_policy(format!(
        "csrf={}&name=web-att-auto&key={sign_key_id}&timestamp=required&digest=sha384&review=none&people_and_tokens=yes&attestation_key={}",
        admin.1, auto_attest.key.id
    ))
    .await;
    assert_eq!(st, 303, "{body}");

    // Bound attestation key is no longer offered in the Web UI dropdown, and reusing it returns an accurate error.
    let (st_pol, _, pol_html) = fetch(&f, &admin, &format!("/orgs/{org}/policies")).await;
    assert_eq!(st_pol, 200);
    let pol_html = String::from_utf8(pol_html).unwrap();
    assert!(!pol_html.contains(&format!("value=\"{}\"", auto_attest.key.id)));
    assert!(pol_html.contains(&format!("value=\"{}\"", review_attest.key.id)));

    let (st_dup, dup_body) = post_policy(format!(
        "csrf={}&name=web-att-dup&key={sign_key_id}&timestamp=disabled&digest=sha256&review=none&attestation_key={}",
        admin.1, auto_attest.key.id
    ))
    .await;
    assert_eq!(st_dup, 422);
    assert!(
        dup_body.contains("already bound to another policy"),
        "{dup_body}"
    );

    // Create the review policy via the Web UI form too (for macros + waiting build/human checks).
    let (st, body) = post_policy(format!(
        "csrf={}&name=web-att-review&key={sign_key_id}&timestamp=disabled&digest=sha256&review=anyone&required=1&hours=24&people_and_tokens=yes&attestation_key={}",
        admin.1, review_attest.key.id
    ))
    .await;
    assert_eq!(st, 303, "{body}");

    let auto_pol: brigalow_core::policy::Policy = serde_json::from_str(
        &request(
            &f,
            "GET",
            &format!("/v1/orgs/{org}/projects/{project}/policies/web-att-auto"),
            Some(&admin.0),
            None,
            None,
            Value::Null,
        )
        .await
        .2,
    )
    .unwrap();

    // Without the tick, the policy is only for builds, and nothing about that is kept.
    assert!(auto_pol.people_and_tokens);
    let strict_attest = make_attestation_key(&f, &custodian, "p256").await;
    let (st, body) = post_policy(format!(
        "csrf={}&name=web-att-strict&key={sign_key_id}&timestamp=disabled&digest=sha256&review=none&attestation_key={}",
        admin.1, strict_attest.key.id
    ))
    .await;
    assert_eq!(st, 303, "{body}");
    let strict: Value = sqlx::query_scalar(
        "SELECT record::jsonb FROM brigalow.policies WHERE org_id=$1 AND name='web-att-strict'",
    )
    .bind(org)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert!(strict["attestation"] == true && strict.get("people_and_tokens").is_none());

    // Duplicate attestation key is also rejected by propose_policy (two-person mode).
    let mut dup_prop = auto_pol.clone();
    dup_prop.id = Uuid::new_v4();
    dup_prop.name = "web-att-dup-prop".into();
    let prop_err = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .propose_policy("att2-admin", &dup_prop, true)
        .await;
    assert!(matches!(prop_err, Err(brigalow_store::Error::Conflict)));

    let binding = Binding {
        org,
        project,
        auto_policy: "web-att-auto".into(),
        review_policy: "web-att-review".into(),
        macro_policy: None,
        program_policy: None,
        macros: true,
        programs: false,
        without_review: WithoutReview::Plain,
    };
    let service = Service::new(vec![binding], scanner().await, 3, 5).unwrap();
    let mut trusted = f.identity.config.clone();
    let base = trusted.authorities[0].clone();
    trusted.authorities.push(Authority {
        name: "github".into(),
        issuer: GH_ISSUER.into(),
        human: None,
        workloads: vec![WorkloadRule {
            project,
            policy: auto_pol.id,
            claims: serde_json::from_value(
                json!({"repository": "acme/scripts", "ref": "refs/heads/main"}),
            )
            .unwrap(),
        }],
        ..base
    });
    f.identity = Identity::new(trusted, Mode::Lab).unwrap();
    // Its first policy needs a timestamp.
    f.router = application(AppState {
        tsa: Some(f.tsa.clone()),
        ..super::intake::state(&f, service)
    });

    let gh_token = mint(
        &f,
        json!({
            "iss": GH_ISSUER,
            "aud": format!("brigalow:{org}"),
            "sub": "repo:acme/scripts:ref:refs/heads/main",
            "repository": "acme/scripts",
            "ref": "refs/heads/main",
            "ref_protected": "true",
            "sha": COMMIT_GH,
            "workflow": "Sign scripts",
            "run_id": "4004"
        }),
        false,
        "RS256",
    )
    .await;

    // 2. Timestamp-enabled (`timestamp: required`) SHA-384 build upload -> signed bytes match subject sha256.
    let ts_orig = b"Write-Output 'timestamped'\r\n";
    let ts_id = api_upload(&f, &gh_token, "name=Stamped.ps1", ts_orig).await;
    let ts_settled = settle(&f, &admin, ts_id).await;
    assert_eq!(ts_settled["status"], "signed", "{ts_settled}");
    assert_eq!(ts_settled["has_attestation"], true);
    let (_, _, ts_req_body) = request(
        &f,
        "GET",
        &format!("/v1/orgs/{org}/requests/{ts_id}"),
        Some(&admin.0),
        None,
        None,
        Value::Null,
    )
    .await;
    let ts_req: Value = serde_json::from_str(&ts_req_body).unwrap();
    assert!(
        !ts_req["timestamp"].is_null(),
        "expected RFC 3161 timestamp on signed request"
    );
    let (st, _, ts_signed) = api_get(
        &f,
        &gh_token,
        &format!("/v1/orgs/{org}/scripts/{ts_id}/signed"),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, ts_att) = api_get(
        &f,
        &gh_token,
        &format!("/v1/orgs/{org}/scripts/{ts_id}/attestation"),
    )
    .await;
    assert_eq!(st, 200);
    let ts_stmt = verify_dsse_with_openssl(
        &serde_json::from_slice(&ts_att).unwrap(),
        &auto_attest,
        &sign_key,
    );
    assert_eq!(
        ts_stmt["subject"][0]["digest"]["sha256"],
        format!("{:x}", Sha256::digest(&ts_signed))
    );
    assert_eq!(
        ts_stmt["predicate"]["buildDefinition"]["internalParameters"]["unsignedSha256"],
        format!("{:x}", Sha256::digest(ts_orig))
    );

    // 3. Non-PS1 file (.xlsm macro workbook) -> reviewer approves -> signed bytes match subject sha256.
    let xlsm = brigalow_crypto::office::sample::Sample::new(
        "xlsm",
        "Sub Run()\r\n    MsgBox 1\r\nEnd Sub\r\n",
    )
    .build();
    let xlsm_id = api_upload(&f, &gh_token, "name=Report.xlsm", &xlsm).await;
    assert_eq!(
        settle(&f, &reviewer, xlsm_id).await["status"],
        "awaiting_approval"
    );
    let approve = json_as(
        &f,
        &format!("/v1/orgs/{org}/requests/{xlsm_id}/decisions"),
        &reviewer,
        json!({"decision": "approve"}),
    )
    .await;
    assert_eq!(approve.0, 201, "{}", approve.2);
    let (st, _, xlsm_signed) = api_get(
        &f,
        &gh_token,
        &format!("/v1/orgs/{org}/scripts/{xlsm_id}/signed"),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _, xlsm_att) = api_get(
        &f,
        &gh_token,
        &format!("/v1/orgs/{org}/scripts/{xlsm_id}/attestation"),
    )
    .await;
    assert_eq!(st, 200);
    let xlsm_stmt = verify_dsse_with_openssl(
        &serde_json::from_slice(&xlsm_att).unwrap(),
        &review_attest,
        &sign_key,
    );
    assert_eq!(xlsm_stmt["subject"][0]["name"], "Report.xlsm");
    assert_eq!(
        xlsm_stmt["subject"][0]["digest"]["sha256"],
        format!("{:x}", Sha256::digest(&xlsm_signed))
    );
    assert_eq!(
        xlsm_stmt["predicate"]["buildDefinition"]["internalParameters"]["unsignedSha256"],
        format!("{:x}", Sha256::digest(&xlsm))
    );

    // 4. Retention deletion -> /attestation returns 410 Gone and status_api has_attestation is false.
    // The database refuses to delete a file before its time, so this goes around that.
    let mut early = f.admin.begin().await.unwrap();
    sqlx::query("SET LOCAL session_replication_role = replica")
        .execute(&mut *early)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE brigalow.script_intakes SET content = NULL, deleted_at = clock_timestamp() WHERE org_id = $1 AND id = $2",
    )
    .bind(org)
    .bind(ts_id)
    .execute(&mut *early)
    .await
    .unwrap();
    early.commit().await.unwrap();
    assert_eq!(
        api_get(
            &f,
            &gh_token,
            &format!("/v1/orgs/{org}/scripts/{ts_id}/attestation")
        )
        .await
        .0,
        410
    );
    assert_eq!(
        fetch(
            &f,
            &admin,
            &format!("/orgs/{org}/scripts/{ts_id}/attestation")
        )
        .await
        .0,
        410
    );
    let del_status: Value = serde_json::from_slice(
        &api_get(&f, &gh_token, &format!("/v1/orgs/{org}/scripts/{ts_id}"))
            .await
            .2,
    )
    .unwrap();
    assert_eq!(del_status["has_attestation"], false);
    let path = format!("/v1/orgs/{org}/requests/{ts_id}");
    let (st, _, del_req) = fetch(&f, &admin, &path).await;
    assert_eq!(st, 200);
    let del_req: Value = serde_json::from_slice(&del_req).unwrap();
    assert!(del_req["attestation"].is_null() && !del_req["output"].is_null());

    // 5. Waiting build vs waiting human when review policy's attestation key is disabled.
    let wait_build_id = api_upload(&f, &gh_token, "name=Wait-Build.ps1", b"RISKY build\r\n").await;
    assert_eq!(
        settle(&f, &reviewer, wait_build_id).await["status"],
        "awaiting_approval"
    );
    let (st, loc, _) = upload(&f, &author, &[("Wait-Human.ps1", b"RISKY human\r\n")]).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let wait_human_id = id_from(&loc);
    assert_eq!(
        settle(&f, &reviewer, wait_human_id).await["status"],
        "awaiting_approval"
    );

    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/keys/{}/disable", review_attest.key.id),
            &custodian,
            json!({})
        )
        .await
        .0,
        200
    );
    let (st_b, _, html_build_wait) = fetch(
        &f,
        &reviewer,
        &format!("/orgs/{org}/scripts/{wait_build_id}"),
    )
    .await;
    assert_eq!(st_b, 200);
    assert!(String::from_utf8(html_build_wait)
        .unwrap()
        .contains("turned off the build-record key"));

    let (st_h, _, html_human_wait) = fetch(
        &f,
        &reviewer,
        &format!("/orgs/{org}/scripts/{wait_human_id}"),
    )
    .await;
    assert_eq!(st_h, 200);
    assert!(!String::from_utf8(html_human_wait)
        .unwrap()
        .contains("turned off the build-record key"));
    // Human waiting request still approves and signs cleanly even with the attestation key off.
    let approve_human = json_as(
        &f,
        &format!("/v1/orgs/{org}/requests/{wait_human_id}/decisions"),
        &reviewer,
        json!({"decision": "approve"}),
    )
    .await;
    assert_eq!(approve_human.0, 201, "{}", approve_human.2);

    f.store.close().await;
    f.admin.close().await;
}
