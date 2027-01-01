//! AT-ID-11: whoever decides on a file that a build sent sees which commit it came from, and only what the build system signed.
use super::intake::{fetch, id_from, sandbox, settle, upload};
use super::versions::rows;
use super::*;
use axum::routing::post;
use brigalow_core::{intake::WithoutReview, keys::KeyRecord};
use brigalow_server::{
    intake::{Binding, Service},
    scanner::{Scanner, Target},
};

type Who = (String, String);
const FIRST: &str = "c291ea713801eb300054d353d279e7b02331f671";
const SECOND: &str = "4f1d2c7a9b3e5d6f8a0b1c2d3e4f5a6b7c8d9e0f";
struct Site {
    f: Fixture,
    author: Who,
    reviewer: Who,
    admin: Who,
    policy: Uuid,
}
/// A key for uploads, with a certificate, that signs.
pub(super) async fn upload_key(f: &Fixture, custodian: &Who) -> Uuid {
    upload_key_in(f, custodian, f.objects[0][0]).await
}
pub(super) async fn upload_key_in(f: &Fixture, custodian: &Who, project: Uuid) -> Uuid {
    let org = f.orgs[0];
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let new = json!({"algorithm":"rsa3072","purpose":"intake","offline":false});
    let key = json_as(f, &keys, custodian, new).await;
    let key: KeyRecord = serde_json::from_str(&key.2).unwrap();
    let key_path = format!("/v1/orgs/{org}/keys/{}", key.key.id);
    let subject = json!({"subject":"CN=Build test"});
    let csr = json_as(f, &format!("{key_path}/csr"), custodian, subject).await;
    let csr: Value = serde_json::from_str(&csr.2).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    std::fs::write(temp.path().join("csr"), csr["csr"].as_str().unwrap()).unwrap();
    std::fs::write(temp.path().join("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    let (ca, ca_key) = (secrets.join("ca.crt"), secrets.join("ca.key"));
    let args = "x509 -req -in csr -days 1 -extfile ext -outform DER -out leaf.der -set_serial 99";
    let signed = std::process::Command::new("openssl")
        .current_dir(temp.path())
        .args(args.split(' '))
        .arg("-CA")
        .arg(ca)
        .arg("-CAkey")
        .arg(ca_key)
        .output()
        .unwrap();
    assert!(signed.status.success());
    let chain = json!({"chain":[std::fs::read(temp.path().join("leaf.der")).unwrap()]});
    for (what, body) in [("certificate", chain), ("activate", json!({}))] {
        let done = json_as(f, &format!("{key_path}/{what}"), custodian, body).await;
        assert_eq!(done.0, 200, "{what}");
    }
    key.key.id
}
/// The checks, without a sandbox.
pub(super) async fn scanner() -> Scanner {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let app = Router::new().route("/scan", post(sandbox));
        axum::serve(listener, app).await.unwrap();
    });
    tokio::task::spawn_blocking(move || {
        Scanner::new(Target::Http {
            url: url.parse().unwrap(),
            windows: None,
            token: "sandbox-token".to_string().into(),
        })
        .unwrap()
    })
    .await
    .unwrap()
}
/// A site that takes uploads, and trusts one pipeline of this build system.
async fn site(issuer: &str, rule: Value) -> Site {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let custodian = role_session(&f, "build-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "build-admin", vec![Role::OrgAdmin]).await;
    let author = role_session(&f, "build-author", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "build-reviewer", vec![Role::Approver]).await;
    let key = upload_key(&f, &custodian).await;
    let review = json!({"approvers":["build-reviewer"],"required":1,"ttl_seconds":600});
    let mut ids = vec![];
    for (name, approval) in [("builds-auto", Value::Null), ("builds-review", review)] {
        let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
        let new = json!({"name":name,"key":key,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":approval});
        let made = json_as(&f, &policies, &admin, new).await;
        assert_eq!(made.0, 201, "{}", made.2);
        let made: Value = serde_json::from_str(&made.2).unwrap();
        ids.push(made["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }
    let binding = Binding {
        org,
        project,
        auto_policy: "builds-auto".into(),
        review_policy: "builds-review".into(),
        macro_policy: None,
        program_policy: None,
        macros: false,
        programs: true,
        without_review: WithoutReview::Plain,
    };
    let service = Service::new(vec![binding], scanner().await, 3, 5).unwrap();
    let mut trusted = f.identity.config.clone();
    trusted.authorities.push(Authority {
        name: "builds".into(),
        issuer: issuer.into(),
        human: None,
        workloads: vec![WorkloadRule {
            project,
            policy: ids[0],
            claims: serde_json::from_value(rule).unwrap(),
        }],
        ..trusted.authorities[0].clone()
    });
    f.identity = Identity::new(trusted, Mode::Lab).unwrap();
    f.router = application(super::intake::state(&f, service));
    Site {
        f,
        author,
        reviewer,
        admin,
        policy: ids[0],
    }
}
impl Site {
    /// Asks the API with a token, and says what it answers.
    async fn ask(&self, token: &str, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_vec()))
            .unwrap();
        let answer = self.f.router.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }
    fn scripts(&self, query: &str) -> String {
        let (org, project) = (self.f.orgs[0], self.f.objects[0][0]);
        format!("/v1/orgs/{org}/projects/{project}/scripts?{query}")
    }
    async fn sends(&self, token: &str, query: &str, body: &[u8]) -> (Uuid, Value) {
        let (status, sent) = self.ask(token, "POST", &self.scripts(query), body).await;
        assert_eq!(status, 202, "{sent}");
        let id = sent["id"].as_str().unwrap().parse().unwrap();
        (id, sent["build"].clone())
    }
    async fn html(&self, who: &Who, path: &str) -> String {
        let path = format!("/orgs/{}/{path}", self.f.orgs[0]);
        let (status, _, body) = fetch(&self.f, who, &path).await;
        assert_eq!(status, 200, "{path}");
        String::from_utf8(body).unwrap()
    }
    async fn page(&self, id: Uuid) -> String {
        self.html(&self.reviewer, &format!("scripts/{id}")).await
    }
    async fn close(self) {
        self.f.store.close().await;
        self.f.admin.close().await;
    }
}
/// What everybody should see about one build.
struct Expected<'a> {
    system: &'a str,
    /// The commit's page, without the commit.
    link: &'a str,
    /// In the spreadsheet: repository, branch or tag, environment and workflow.
    cells: [&'a str; 4],
    /// On the file's page.
    rows: &'a [&'a str],
}
/// Two builds of one pipeline and a person all send the same bytes. Each page names its own build, or none.
async fn the_exact_commit_is_shown(
    s: &Site,
    claims: impl Fn(&str, &str) -> Value,
    e: Expected<'_>,
) {
    let org = s.f.orgs[0];
    let script = b"RISKY from a build";
    let mut sent = vec![];
    for (commit, run) in [(FIRST, "77"), (SECOND, "78")] {
        let token = mint(&s.f, claims(commit, run), false, "RS256").await;
        let (id, build) = s.sends(&token, "name=Build.ps1", script).await;
        assert_eq!(
            settle(&s.f, &s.reviewer, id).await["status"],
            "awaiting_approval"
        );
        let status = format!("/v1/orgs/{org}/scripts/{id}");
        let (_, status) = s.ask(&token, "GET", &status, b"").await;
        assert_eq!(status["build"], build);
        assert_eq!(build["system"], e.system);
        assert_eq!(
            (&build["commit"], &build["run"]),
            (&json!(commit), &json!(run))
        );
        assert_eq!(build["commit_url"], format!("{}{commit}", e.link));
        sent.push((id, commit, run));
    }
    let same = upload(&s.f, &s.author, &[("Build.ps1", script)]).await.1;
    let same = id_from(&same);
    let status = settle(&s.f, &s.reviewer, same).await;
    assert_eq!(
        (&status["status"], &status["build"]),
        (&json!("awaiting_approval"), &Value::Null)
    );
    let person = s.page(same).await;
    assert!(!person.contains("build-heading") && !person.contains("vouches"));
    for ((id, commit, run), other) in sent.iter().zip([SECOND, FIRST]) {
        let page = s.page(*id).await;
        let short = format!("commit {}, run {run}.", &commit[..12]);
        let link = format!("<a href=\"{}{commit}\" rel=\"noreferrer\">", e.link);
        for said in [&link, &format!("{} vouches for these", e.system), &short] {
            assert!(page.contains(said.as_str()), "{said}\n{page}");
        }
        for row in e.rows {
            assert!(page.contains(row), "{row}\n{page}");
        }
        assert!(!page.contains(other) && !person.contains(commit), "{page}");
        // Whoever only uploads still can't open what a build sent, or learn its repository.
        for path in [
            format!("/orgs/{org}/scripts/{id}"),
            format!("/v1/orgs/{org}/scripts/{id}"),
        ] {
            assert_eq!(fetch(&s.f, &s.author, &path).await.0, 404);
        }
        let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
        let done = json_as(&s.f, &decide, &s.reviewer, json!({"decision":"approve"})).await;
        assert!(done.0.is_success(), "{}", done.2);
        assert_eq!(settle(&s.f, &s.reviewer, *id).await["status"], "signed");
    }
    let clean = upload(&s.f, &s.author, &[("Person.ps1", b"harmless")])
        .await
        .1;
    settle(&s.f, &s.author, id_from(&clean)).await;

    let list = s.html(&s.reviewer, "signed").await;
    for (_, commit, run) in &sent {
        assert!(list.contains(&format!("commit {}, run {run}</small>", &commit[..12])));
    }
    let sheet = s.html(&s.reviewer, "signed/export").await;
    // New columns go at the end, so that nothing that reads the others has to change.
    let first = sheet.lines().next().unwrap();
    let build = "\"Checked by\",\"Build system\",\"Repository\",\"Branch or tag\",\"Commit\",\"Environment\",\"Workflow or pipeline\",\"Run number\",";
    let (_, after) = first.split_once(build).unwrap();
    assert_eq!(after, "\"Owner\",\"Look at it again by (UTC)\",\"Last answer\",\"Answered by\",\"Answered (UTC)\"");
    let sheet = rows(&sheet);
    assert_eq!(sheet.len(), 3);
    for row in &sheet {
        let of = sent
            .iter()
            .find(|(id, ..)| row["Link"].ends_with(&id.to_string()));
        let [repository, branch, environment, workflow] = e.cells;
        let wanted = match of {
            Some((_, commit, run)) => [
                e.system,
                repository,
                branch,
                commit,
                environment,
                workflow,
                run,
            ],
            None => [""; 7],
        };
        let names = [
            "Build system",
            "Repository",
            "Branch or tag",
            "Commit",
            "Environment",
            "Workflow or pipeline",
            "Run number",
        ];
        assert_eq!(names.map(|n| row[n].as_str()), wanted);
    }

    let log =
        s.f.store
            .whole(org, brigalow_store::Why::Tests)
            .audit_page(0, 1000)
            .await
            .unwrap();
    let logged = |id: Uuid| {
        let mine = |e: &&brigalow_core::audit::Entry| {
            e.action == "script.uploaded" && e.subject == id.to_string()
        };
        log.iter().find(mine).unwrap().details["build"].clone()
    };
    for (id, commit, run) in &sent {
        let build = logged(*id);
        assert_eq!(
            (&build["commit"], &build["run"]),
            (&json!(commit), &json!(run))
        );
    }
    assert!(logged(same).is_null());
    let found = s.html(&s.admin, &format!("audit?q={SECOND}")).await;
    assert!(found.contains(&format!("Commit {SECOND} of ")) && !found.contains(FIRST));
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_id_11_a_github_build_says_which_commit() {
    let issuer = "https://token.actions.githubusercontent.com";
    let rule = json!({"repository":"acme/scripts","ref":"refs/heads/main"});
    let s = site(issuer, rule).await;
    let org = s.f.orgs[0];
    let claims = |commit: &str, run: &str| {
        json!({
            "iss": issuer, "aud": format!("brigalow:{org}"),
            "sub": "repo:acme/scripts:environment:production",
            "repository": "acme/scripts", "ref": "refs/heads/main", "ref_type": "branch", "ref_protected": "true",
            "sha": commit, "environment": "production", "workflow": "Release", "run_id": run,
            "job_workflow_ref": "acme/scripts/.github/workflows/release.yml@refs/heads/main",
        })
    };
    let file = "acme/scripts/.github/workflows/release.yml@refs/heads/main";
    let expected = Expected {
        system: "GitHub",
        link: "https://github.com/acme/scripts/commit/",
        cells: [
            "acme/scripts",
            "main (branch)",
            "production",
            &format!("Release, {file}"),
        ],
        rows: &[
            "<dt>Repository</dt><dd><code>acme/scripts</code>",
            "<dt>Branch or tag</dt><dd><code>main</code> (branch, protected)",
            "<dt>Environment</dt><dd><code>production</code>",
            "<dt>Workflow</dt><dd><code>Release</code>",
            "It came from acme/scripts on GitHub: main, ",
        ],
    };
    the_exact_commit_is_shown(&s, claims, expected).await;
    facts_cant_be_typed(&s).await;

    // A file that was blocked never gets a signing request, so its upload is all that the log has.
    let token = mint(&s.f, claims(FIRST, "79"), false, "RS256").await;
    let (blocked, _) = s.sends(&token, "name=Blocked.ps1", b"FETCHES").await;
    assert_eq!(
        settle(&s.f, &s.reviewer, blocked).await["status"],
        "blocked"
    );
    assert!(s.page(blocked).await.contains(FIRST));

    a_folder_names_one_build(&s, &token, claims).await;

    // Kept before Brigalow kept any of this.
    sqlx::query("UPDATE brigalow.script_intakes SET record=record #- '{principal,claims}' WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(blocked)
        .execute(&s.f.admin)
        .await
        .unwrap();
    let old = s.page(blocked).await;
    assert!(old.contains("Brigalow doesn\u{2019}t know which one") && !old.contains(FIRST));
    s.close().await;
}
/// A rule can ask GitHub whether the branch is protected. One from before goes on working without that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_id_12_a_github_build_from_an_unprotected_branch_is_refused() {
    let issuer = "https://token.actions.githubusercontent.com";
    let file = "acme/scripts/.github/workflows/sign.yml@refs/heads/main";
    let before = json!({"repository":"acme/scripts","repository_id":"42","ref":"refs/heads/main","workflow_ref":file});
    let mut asks = before.clone();
    asks["ref_protected"] = "true".into();
    for (rule, trusts_any) in [(asks, false), (before, true)] {
        let s = site(issuer, rule).await;
        let org = s.f.orgs[0];
        let cases = [
            (json!("true"), true, ""),
            (json!(true), true, ""),
            (
                json!("false"),
                false,
                "says that nothing protects its branch or tag",
            ),
            (
                Value::Null,
                false,
                "say whether its branch or tag is protected",
            ),
        ];
        for (n, (protected, good, why)) in cases.into_iter().enumerate() {
            let claims = json!({
                "iss": issuer, "aud": format!("brigalow:{org}"), "sub": "repo:acme/scripts:ref:refs/heads/main",
                "repository": "acme/scripts", "repository_id": "42", "ref": "refs/heads/main", "ref_type": "branch",
                "ref_protected": protected, "workflow_ref": file, "sha": FIRST, "run_id": format!("90{n}"),
            });
            let token = mint(&s.f, claims, false, "RS256").await;
            let path = s.scripts(&format!("name=Build-{n}.ps1"));
            let text = format!("RISKY {n}");
            let status = s.ask(&token, "POST", &path, text.as_bytes()).await.0;
            let expected = if good || trusts_any { 202 } else { 401 };
            assert_eq!(status, expected, "{protected}");
            if expected == 401 {
                let log = s.html(&s.admin, "audit?show=access").await;
                assert!(
                    log.contains(why) && log.contains(&format!("Run 90{n}")),
                    "{log}"
                );
            }
        }
        s.close().await;
    }
}
/// Somebody types a commit wherever they can. Nothing shows it as checked.
async fn facts_cant_be_typed(s: &Site) {
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let new = json!({"project":project,"policy":s.policy,"expires_at":auth::now() + 600});
    let made = json_as(&s.f, &format!("/v1/orgs/{org}/tokens"), &s.admin, new).await;
    let made: Value = serde_json::from_str(&made.2).unwrap();
    let token = made["token"].as_str().unwrap();
    let typed = format!("name=Typed.ps1&reference=repository%20acme%2Fscripts%20sha%20{SECOND}&origin=commit%20{SECOND}");
    let (id, build) = s.sends(token, &typed, b"RISKY and typed").await;
    assert!(build.is_null());
    let status = settle(&s.f, &s.reviewer, id).await;
    assert!(status["build"].is_null() && status["reference"].as_str().unwrap().contains(SECOND));
    let page = s.page(id).await;
    assert!(page.contains("This came through an API token") && !page.contains("build-heading"));
    // There's nowhere to type them as if they'd been checked, for a token or for a build.
    for name in ["build", "sha", "repository", "commit"] {
        let path = s.scripts(&format!("name=Typed.ps1&{name}={SECOND}"));
        let refused = s.ask(token, "POST", &path, b"RISKY").await.0;
        assert_eq!(refused, 400, "{name}");
    }
    // A sign-in service can say anything about a person, such as which repository they like.
    let person = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: json!([
            "https://token.actions.githubusercontent.com",
            "repo:acme/scripts"
        ])
        .to_string(),
        roles: vec![Role::Submitter],
        scope: None,
        human: true,
        claims: BTreeMap::from([
            ("repository".into(), "acme/scripts".into()),
            ("sha".into(), SECOND.into()),
        ]),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let (secret, csrf) = (auth::random_secret(), auth::random_secret());
    let tenant = s.f.store.whole(org, brigalow_store::Why::Tests);
    let ends = auth::now() + 600;
    tenant
        .issue_credential(&auth::hash(&secret), &person, Some(&csrf), ends, "fixture")
        .await
        .unwrap();
    let person = (format!("__Host-brigalow={org}.{secret}"), csrf);
    let sent = upload(&s.f, &person, &[("Liked.ps1", b"RISKY and liked")])
        .await
        .1;
    let id = id_from(&sent);
    assert!(settle(&s.f, &s.reviewer, id).await["build"].is_null());
    let page = s.page(id).await;
    assert!(!page.contains("build-heading") && !page.contains(SECOND));
}
/// It's said once for the whole folder, and not at all once a second build has added to it.
async fn a_folder_names_one_build(s: &Site, token: &str, claims: impl Fn(&str, &str) -> Value) {
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let new = json!({"name":"tools, build 79","files":2}).to_string();
    let path = format!("/v1/orgs/{org}/projects/{project}/folders");
    let (status, folder) = s.ask(token, "POST", &path, new.as_bytes()).await;
    assert_eq!(status, 201);
    let files = format!(
        "/v1/orgs/{org}/folders/{}/files?path=",
        folder["id"].as_str().unwrap()
    );
    for name in ["A.ps1", "B.ps1"] {
        let body = format!("RISKY {name}");
        let path = format!("{files}{name}");
        let sent = s.ask(token, "POST", &path, body.as_bytes());
        assert_eq!(sent.await.1["result"], "sent");
    }
    let of = |name: &'static str| async move {
        let id: Uuid = sqlx::query_scalar(
            "SELECT id FROM brigalow.script_intakes WHERE org_id=$1 AND folder_path=$2",
        )
        .bind(org)
        .bind(name)
        .fetch_one(&s.f.admin)
        .await
        .unwrap();
        settle(&s.f, &s.reviewer, id).await;
        s.page(id).await
    };
    let whole = "All 2 files that Brigalow checked in";
    for name in ["A.ps1", "B.ps1"] {
        let page = of(name).await;
        assert!(page.contains(whole) && page.contains(FIRST), "{name}");
    }
    let list = format!("folders/{}", folder["id"].as_str().unwrap());
    let page = s.html(&s.reviewer, &list).await;
    assert!(page.contains("build-heading") && page.matches(FIRST).count() == 2);
    let later = mint(&s.f, claims(SECOND, "80"), false, "RS256").await;
    let path = format!("{files}C.ps1");
    let sent = s.ask(&later, "POST", &path, b"RISKY C");
    assert_eq!(sent.await.1["result"], "sent");
    let page = s.html(&s.reviewer, &list).await;
    assert!(!page.contains("build-heading") && !page.contains(FIRST));
    for (name, commit, other) in [("A.ps1", FIRST, SECOND), ("C.ps1", SECOND, FIRST)] {
        let page = of(name).await;
        assert!(!page.contains("files that Brigalow checked in"), "{name}");
        assert!(page.contains(commit) && !page.contains(other), "{name}");
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_id_11_a_gitlab_build_says_which_commit() {
    let issuer = "https://gitlab.example";
    let rule = json!({"project_path":"tools/print/scripts","ref":"v2.4","ref_type":"tag"});
    let s = site(issuer, rule).await;
    let org = s.f.orgs[0];
    let file = "gitlab.example/tools/print/scripts//.gitlab-ci.yml@refs/tags/v2.4";
    let claims = |commit: &str, run: &str| {
        json!({
            "iss": issuer, "aud": format!("brigalow:{org}"),
            "sub": "project_path:tools/print/scripts:ref_type:tag:ref:v2.4",
            "project_path": "tools/print/scripts", "namespace_path": "tools/print",
            "ref": "v2.4", "ref_type": "tag", "ref_protected": "true", "pipeline_source": "push",
            "environment": "production", "environment_protected": "true",
            "ci_config_ref_uri": file, "pipeline_id": run, "job_id": "88901", "sha": commit,
        })
    };
    let expected = Expected {
        system: "GitLab",
        link: "https://gitlab.example/tools/print/scripts/-/commit/",
        cells: ["tools/print/scripts", "v2.4 (tag)", "production", file],
        rows: &[
            "<dt>Repository</dt><dd><code>tools/print/scripts</code>",
            "<dt>Branch or tag</dt><dd><code>v2.4</code> (tag, protected)",
            "<dt>Environment</dt><dd><code>production</code>",
            "<dt>Workflow file</dt><dd><code>gitlab.example/",
        ],
    };
    the_exact_commit_is_shown(&s, claims, expected).await;
    s.close().await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_id_11_an_azure_devops_build_says_which_commit_and_what_is_not_known() {
    const ORGANISATION: &str = "0ca3ddd9-f0b0-4635-a98c-5866526961b6";
    let issuer = format!("https://vstoken.dev.azure.com/{ORGANISATION}");
    let rule = json!({"org_id":ORGANISATION,"prj_id":"271ef6f7-5998-4b0f-86fb-4b54d9129990","def_id":"12",
        "rpo_id":"5c1f0d5e-3f0b-4a57-9d0e-0f4c9c1f7a10","rpo_ref":"refs/heads/main"});
    let s = site(&issuer, rule.clone()).await;
    let claims = |commit: &str, run: &str| {
        let mut claims = json!({
            "iss": issuer, "aud": "api://AzureADTokenExchange",
            "sub": "p://example/Internal tools/Sign scripts",
            "rpo_uri": "https://example@dev.azure.com/example/Internal%20tools/_git/scripts",
            "rpo_ver": commit, "run_id": run,
        });
        for (name, value) in rule.as_object().unwrap() {
            claims[name] = value.clone();
        }
        claims
    };
    let repository = "https://dev.azure.com/example/Internal%20tools/_git/scripts";
    let expected = Expected {
        system: "Azure DevOps",
        link: &format!("{repository}/commit/"),
        cells: [
            repository,
            "main (branch)",
            "Not known",
            "Sign scripts, number 12",
        ],
        rows: &[
            "<dt>Branch or tag</dt><dd><code>main</code> (branch)",
            "<dt>Environment</dt><dd>Not known</dd>",
            "<dt>Pipeline</dt><dd><code>Sign scripts</code> (number 12)",
            "means that Azure DevOps didn\u{2019}t say",
        ],
    };
    the_exact_commit_is_shown(&s, claims, expected).await;
    s.close().await;
}
