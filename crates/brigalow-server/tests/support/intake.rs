//! AT-SCR-02..05 against real Postgres, sessions and signing, with a scripted sandbox.
use super::*;
use axum::{routing::post, Json};
use brigalow_core::{intake::WithoutReview, keys::KeyRecord};
use brigalow_server::{
    intake::{Binding, Service},
    scanner::{Scanner, Target},
};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// What the sandbox finds when it looks again, by the file's name, and which rules it has now.
pub(crate) static NEWS: std::sync::Mutex<(u32, Vec<(&str, &str)>)> =
    std::sync::Mutex::new((1, vec![]));
async fn look_again(headers: HeaderMap, Json(input): Json<Value>) -> (StatusCode, Json<Value>) {
    use base64::Engine;
    assert_eq!(headers["authorization"], "Bearer sandbox-token");
    let (kit, news) = NEWS.lock().unwrap().clone();
    let files = input["files"].as_array().unwrap();
    if news.contains(&("", "old")) {
        return (StatusCode::NOT_FOUND, Json(json!({})));
    }
    let crash = |f: &Value| news.iter().any(|(n, w)| f["name"] == *n && *w == "crash");
    if files.iter().any(crash) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
    }
    let look = |file: &Value| {
        let content = base64::engine::general_purpose::STANDARD
            .decode(file["content"].as_str().unwrap())
            .unwrap();
        let name = file["name"].as_str().unwrap();
        let found = |what: &str| news.iter().any(|(n, w)| *n == name && *w == what);
        let mut findings = vec![];
        for (what, detail) in [
            ("risky", "Runs Something"),
            ("riskier", "Runs Something-Else"),
        ] {
            if found(what) || (what == "risky" && found("riskier")) {
                findings
                    .push(json!({"rule":"a-rule","severity":"medium","detail":detail,"line":1}));
            }
        }
        // What today's rules say about a script that an older check only half described.
        let text = String::from_utf8_lossy(&content).to_string();
        if let Some(other) = text.split("STARTS ").nth(1) {
            let other = other.lines().next().unwrap_or_default();
            for detail in [
                OLD_START,
                &format!("Starts another copy of PowerShell: {other}"),
            ] {
                findings
                    .push(json!({"rule":"a-rule","severity":"medium","detail":detail,"line":1}));
            }
        }
        json!({
            "id":file["id"],"sha256":format!("{:x}",Sha256::digest(&content)),"completed":!found("slow"),
            "infected":found("virus").then_some("Later.Virus"),"findings":findings,"not_exercised":[],"windows_reads":[]
        })
    };
    let files: Vec<Value> = files.iter().map(look).collect();
    let mut answer =
        json!({"version":1,"nonce":input["nonce"],"kit":format!("rules {kit}"),"files":files});
    if input["rules"] == true && !news.contains(&("", "no rules")) {
        answer["rules"] = json!({"id":format!("later{kit}"),"starts":2});
    }
    (StatusCode::OK, Json(answer))
}
const OLD_START: &str =
    "Runs Start-Process, which isn't on the list of commands known to be harmless";
/// Behaves according to markers in the uploaded script.
pub(crate) async fn sandbox(
    headers: HeaderMap,
    Json(input): Json<Value>,
) -> (StatusCode, Json<Value>) {
    use base64::Engine;
    assert_eq!(headers["authorization"], "Bearer sandbox-token");
    let content = base64::engine::general_purpose::STANDARD
        .decode(input["content"].as_str().unwrap())
        .unwrap();
    // In a script that uses two bytes for a letter, every other one is nothing.
    let text = String::from_utf8_lossy(&content).replace('\0', "");
    if text.contains("CRASH") {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
    }
    if text.contains("SLOW") {
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let nonce = if text.contains("REPLAY") {
        json!(Uuid::new_v4())
    } else {
        input["nonce"].clone()
    };
    let findings = if text.contains("RISKY") {
        json!([{"rule":"can-change-things","severity":"medium","detail":"<img src=x> changes things","line":1}])
    } else if let Some(other) = text.split("RUNS ").nth(1) {
        let other = other.lines().next().unwrap_or_default();
        let detail = format!("Runs another file, {other}. It isn't part of this one, so it can change after this is approved");
        json!([{"rule":"can-change-things","severity":"medium","detail":detail,"line":1}])
    } else if text.contains("STARTS ") {
        json!([{"rule":"can-change-things","severity":"medium","detail":OLD_START,"line":1}])
    } else if text.contains("FETCHES") {
        json!([{"rule":"download-and-run","severity":"high","detail":"Downloads code and runs it","line":1}])
    } else {
        json!([])
    };
    // An image from before 1.103 doesn't know what this is.
    let old = text.contains("STARTS ") || input["rules"] != true;
    let mut report = json!({
        "version":1,"nonce":nonce,"sha256":format!("{:x}",Sha256::digest(&content)),
        "antivirus":{"engine":"stub","completed":true,"infected":text.contains("VIRUS").then_some("Test.Virus")},
        "findings":findings,
        "detonation":{"completed":true,"timed_out":false,"exit_code":0,"events":[],"not_exercised":[],
            "windows_reads":if text.contains("READS") { json!(["Get-Service"]) } else { json!([]) }}
    });
    if !old {
        report["rules"] = json!({"id":"first1","starts":2});
    }
    (StatusCode::OK, Json(report))
}
/// The same, on Windows. The marker says how the run went.
async fn windows(headers: HeaderMap, Json(input): Json<Value>) -> (StatusCode, Json<Value>) {
    use base64::Engine;
    assert_eq!(headers["authorization"], "Bearer sandbox-token");
    let content = base64::engine::general_purpose::STANDARD
        .decode(input["content"].as_str().unwrap())
        .unwrap();
    let text = String::from_utf8_lossy(&content).to_string();
    if text.contains("NO-WINDOWS") {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
    }
    let events = match text.contains("BUSY") {
        true => json!([{"kind":"process","detail":"cmd.exe /c <b>dir</b>"}]),
        false => json!([]),
    };
    let run = json!({"completed":true,"timed_out":false,"exit_code":0,"events":events,"tried":["Get-Service"],
        "commands":["Get-Service -Name \"<i>Spooler</i>\""],"system":"Windows Server 10.0.20348.0"});
    let hash = format!("{:x}", Sha256::digest(&content));
    let answer = json!({"version":1,"nonce":input["nonce"],"sha256":hash,"windows":run});
    (StatusCode::OK, Json(answer))
}
pub(crate) async fn upload(
    f: &Fixture,
    who: &(String, String),
    files: &[(&str, &[u8])],
) -> (StatusCode, HeaderMap, String) {
    upload_as(f, who, &who.1, "https://brigalow.test", files).await
}
/// An upload that says where its files came from.
pub(crate) async fn upload_from(
    f: &Fixture,
    who: &(String, String),
    from: &str,
    files: &[(&str, &[u8])],
) -> (StatusCode, HeaderMap, String) {
    send(f, who, &who.1, "https://brigalow.test", Some(from), files).await
}
async fn upload_as(
    f: &Fixture,
    who: &(String, String),
    csrf: &str,
    origin: &str,
    files: &[(&str, &[u8])],
) -> (StatusCode, HeaderMap, String) {
    send(f, who, csrf, origin, None, files).await
}
async fn send(
    f: &Fixture,
    who: &(String, String),
    csrf: &str,
    origin: &str,
    from: Option<&str>,
    files: &[(&str, &[u8])],
) -> (StatusCode, HeaderMap, String) {
    let mut body = vec![];
    let from = from.map(|v| ("origin", v.to_string()));
    let fields = [
        ("csrf", csrf.to_string()),
        ("project", f.objects[0][0].to_string()),
    ];
    for (name, value) in fields.into_iter().chain(from) {
        body.extend(
            format!("--B\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n")
                .bytes(),
        );
    }
    for (name, content) in files {
        body.extend(format!("--B\r\ncontent-disposition: form-data; name=\"file\"; filename=\"{name}\"\r\ncontent-type: text/plain\r\n\r\n").bytes());
        body.extend(*content);
        body.extend(b"\r\n");
    }
    body.extend(b"--B--\r\n");
    let response = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/orgs/{}/scripts", f.orgs[0]))
                .header("origin", origin)
                .header("cookie", &who.0)
                .header("content-type", "multipart/form-data; boundary=B")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
}
pub(crate) async fn fetch(
    f: &Fixture,
    who: &(String, String),
    path: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let response = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri(path)
                .header("cookie", &who.0)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, headers) = (response.status(), response.headers().clone());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, headers, bytes.to_vec())
}
pub(crate) async fn settle(f: &Fixture, who: &(String, String), id: Uuid) -> Value {
    // Long enough for a busy computer. One that's been lost never settles, however long this waits.
    let started = std::time::Instant::now();
    let mut last = Value::Null;
    while started.elapsed() < Duration::from_secs(90) {
        let (status, _, body) =
            fetch(f, who, &format!("/v1/orgs/{}/scripts/{id}", f.orgs[0])).await;
        assert_eq!(status, 200);
        let value: Value = serde_json::from_slice(&body).unwrap();
        if !matches!(
            value["status"].as_str().unwrap(),
            "scanning" | "signing" | "gating"
        ) {
            if started.elapsed() > Duration::from_secs(10) {
                eprintln!(
                    "{} took {:?} to settle, last {}",
                    value["name"],
                    started.elapsed(),
                    last["status"]
                );
            }
            return value;
        }
        last = value;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "{} is still {} after 90 seconds",
        last["name"], last["status"]
    );
}
pub(crate) fn id_from(headers: &HeaderMap) -> Uuid {
    headers["location"]
        .to_str()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_scr_02_05_upload_scan_review_sign_and_download() {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let custodian = role_session(&f, "script-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "script-admin", vec![Role::OrgAdmin]).await;
    let author = role_session(&f, "script-author", vec![Role::Submitter]).await;
    let other = role_session(&f, "script-other", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "script-reviewer", vec![Role::Approver]).await;

    // Off by default: no page, no API.
    assert_eq!(
        fetch(&f, &author, &format!("/orgs/{org}/scripts")).await.0,
        404
    );

    let created = json_as(
        &f,
        &format!("/v1/orgs/{org}/projects/{project}/keys"),
        &custodian,
        json!({"algorithm":"rsa3072","purpose":"intake","offline":false}),
    )
    .await;
    assert_eq!(created.0, 201);
    let key: KeyRecord = serde_json::from_str(&created.2).unwrap();
    let key_path = format!("/v1/orgs/{org}/keys/{}", key.key.id);
    let csr = json_as(
        &f,
        &format!("{key_path}/csr"),
        &custodian,
        json!({"subject":"CN=Script test"}),
    )
    .await;
    let csr: Value = serde_json::from_str(&csr.2).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    std::fs::write(temp.path().join("csr"), csr["csr"].as_str().unwrap()).unwrap();
    std::fs::write(temp.path().join("ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    assert!(std::process::Command::new("openssl")
        .current_dir(temp.path())
        .args([
            "x509",
            "-req",
            "-in",
            "csr",
            "-days",
            "1",
            "-extfile",
            "ext",
            "-outform",
            "DER",
            "-out",
            "leaf.der",
            "-set_serial",
            "77",
            "-CA"
        ])
        .arg(secrets.join("ca.crt"))
        .arg("-CAkey")
        .arg(secrets.join("ca.key"))
        .output()
        .unwrap()
        .status
        .success());
    let chain = json!({"chain":[std::fs::read(temp.path().join("leaf.der")).unwrap()]});
    assert_eq!(
        json_as(&f, &format!("{key_path}/certificate"), &custodian, chain)
            .await
            .0,
        200
    );
    assert_eq!(
        json_as(&f, &format!("{key_path}/activate"), &custodian, json!({}))
            .await
            .0,
        200
    );
    let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
    let mut ids = vec![];
    for (name, approval) in [
        ("scripts-auto", Value::Null),
        (
            "scripts-review",
            json!({"approvers":["script-reviewer","script-author"],"required":1,"ttl_seconds":600}),
        ),
    ] {
        let result = json_as(&f, &policies, &admin, json!({"name":name,"key":key.key.id,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":approval})).await;
        assert_eq!(result.0, 201, "{}", result.2);
        ids.push(
            serde_json::from_str::<Value>(&result.2).unwrap()["id"]
                .as_str()
                .unwrap()
                .parse::<Uuid>()
                .unwrap(),
        );
    }
    // An intake key cannot be bound to an ordinary policy.
    assert_ne!(json_as(&f, &policies, &admin, json!({"name":"sneaky","key":key.key.id,"purpose":"test","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled"})).await.0, 201);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let big = axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024);
        axum::serve(
            listener,
            Router::new()
                .route("/scan", post(sandbox))
                .route("/windows", post(windows))
                .route("/again", post(look_again))
                .layer(big),
        )
        .await
        .unwrap();
    });
    let on_windows = url.clone();
    let scanner = tokio::task::spawn_blocking(move || {
        Scanner::new(Target::Http {
            url: url.parse().unwrap(),
            windows: None,
            token: "sandbox-token".to_string().into(),
        })
        .unwrap()
    })
    .await
    .unwrap();
    let service = Service::new(
        vec![Binding {
            org,
            project,
            auto_policy: "scripts-auto".into(),
            review_policy: "scripts-review".into(),
            macro_policy: None,
            program_policy: None,
            macros: true,
            programs: true,
            without_review: WithoutReview::Plain,
        }],
        scanner,
        3,
        5,
    )
    .unwrap();
    let mut trusted = f.identity.config.clone();
    for authority in &mut trusted.authorities {
        if authority.org_id == org && authority.name == "valid" {
            authority.workloads.push(WorkloadRule {
                project,
                policy: ids[0],
                claims: BTreeMap::from([
                    ("repository".into(), "acme/scripts".into()),
                    ("ref".into(), "refs/heads/main".into()),
                ]),
            });
        }
    }
    let identity = Identity::new(trusted, Mode::Lab).unwrap();
    f.router = application(AppState {
        intake: Some(service.clone()),
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: None,
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(identity),
    });

    // AT-SCR-04: the same key refuses a digest that skipped scanning.
    let direct = json!({"request_id":Uuid::new_v4(),"policy":ids[0],"digest_alg":"sha256","digest":vec![7;32],"artifact_name":"x.ps1","format":"raw"});
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/projects/{project}/sign-requests"),
            &author,
            direct
        )
        .await
        .0,
        403
    );
    // A cross-project submission naming an intake policy stays a uniform 404.
    let wrong_project = json!({"request_id":Uuid::new_v4(),"policy":ids[0],"digest_alg":"sha256","digest":vec![7;32],"artifact_name":"x.ps1","format":"raw"});
    assert_eq!(
        json_as(
            &f,
            &format!("/v1/orgs/{org}/projects/{}/sign-requests", Uuid::new_v4()),
            &author,
            wrong_project
        )
        .await
        .0,
        404
    );

    // AT-SCR-02: clean script is signed and the download still contains the exact upload.
    let clean = b"Write-Output 'hello'\r\n";
    let (status, headers, _) = upload(&f, &author, &[("Hello World.ps1", clean)]).await;
    assert_eq!(status, 303);
    let signed_id = id_from(&headers);
    assert_eq!(settle(&f, &author, signed_id).await["status"], "signed");
    let download = format!("/orgs/{org}/scripts/{signed_id}/download");
    let (status, headers, bytes) = fetch(&f, &author, &download).await;
    assert_eq!(status, 200);
    assert_eq!(
        headers["content-disposition"],
        "attachment; filename*=UTF-8''Hello%20World.ps1"
    );
    assert!(bytes.starts_with(clean));
    // An administrator can see who has it, and the fingerprint to look for. Nobody else can.
    let look_for = format!("{:x}", Sha256::digest(&bytes));
    let who = download.replace("/download", "/downloads");
    let (status, _, page) = fetch(&f, &admin, &who).await;
    let page = String::from_utf8(page).unwrap();
    assert!(status == 200 && page.contains(&look_for) && page.contains("1 download<"));
    // This account has no name on record, so it's known by a short ID.
    assert!(page.contains("script-autho\u{2026}"));
    for other in [&author, &reviewer] {
        assert_eq!(fetch(&f, other, &who).await.0, 403);
    }
    // Someone else uploads the same file, and gets their own copy. That's one to look for as well.
    let same = upload(&f, &other, &[("Same.ps1", clean)]).await.1;
    let same = id_from(&same);
    assert_eq!(settle(&f, &other, same).await["status"], "signed");
    let theirs = fetch(&f, &other, &format!("/orgs/{org}/scripts/{same}/download")).await;
    let theirs = format!("{:x}", Sha256::digest(&theirs.2));
    let page = String::from_utf8(fetch(&f, &admin, &who).await.2).unwrap();
    assert!(page.contains(&look_for) && page.contains(&theirs));
    assert!(page.contains("2 downloads<") && page.contains("script-other"));
    let link = format!("{who}\">See who downloaded it<");
    let its = download.trim_end_matches("/download");
    for (person, there) in [(&admin, true), (&author, false)] {
        let page = String::from_utf8(fetch(&f, person, its).await.2).unwrap();
        assert_eq!(page.contains(&link), there);
    }
    assert!(String::from_utf8(bytes)
        .unwrap()
        .trim_end()
        .ends_with("# SIG # End signature block"));

    // AT-SCR-10: line endings that break a signature are pointed out, and nothing about the script is changed.
    const ENDINGS: &str = "Mac or Linux line endings";
    let read = |path: String, who: &(String, String)| {
        let (f, who) = (&f, who.clone());
        async move { String::from_utf8(fetch(f, &who, &path).await.2).unwrap() }
    };
    assert!(!read(format!("/orgs/{org}/scripts/{signed_id}"), &author)
        .await
        .contains(ENDINGS));
    let unix = b"Write-Output 'hello'\n";
    let (status, headers, _) = upload(&f, &author, &[("Mac.ps1", unix)]).await;
    assert_eq!(status, 303);
    let mac = id_from(&headers);
    assert_eq!(settle(&f, &author, mac).await["status"], "signed");
    let page = read(format!("/orgs/{org}/scripts/{mac}"), &author).await;
    assert!(page.contains(ENDINGS) && page.contains("Saving the signed copy can stop it running"));
    let (_, _, bytes) = fetch(&f, &author, &format!("/orgs/{org}/scripts/{mac}/download")).await;
    assert!(bytes.starts_with(unix));
    // Several at once go to the list, which names only the ones it's about, and only to whoever uploaded them.
    let both: [(&str, &[u8]); 2] = [("Fine.ps1", clean), ("Linux.ps1", unix)];
    let (status, headers, _) = upload(&f, &author, &both).await;
    assert_eq!(status, 303);
    let list = headers["location"].to_str().unwrap().to_string();
    let page = read(list.clone(), &author).await;
    assert!(page.contains("Saving the signed copy could stop 1 script running"));
    assert!(page.contains("<li>Linux.ps1</li>") && !page.contains("<li>Fine.ps1</li>"));
    assert!(!read(list, &admin).await.contains(ENDINGS));
    let made_up = format!("/orgs/{org}/scripts?endings=nonsense,{}", Uuid::new_v4());
    assert!(!read(made_up, &author).await.contains(ENDINGS));
    let (status, _, page) = upload(&f, &author, &[("Linux.ps1", unix), ("notes.txt", b"x")]).await;
    assert!(status == 422 && page.contains("<li>Linux.ps1</li>"));
    // What they typed is still there, with its characters made safe.
    let from = "https://example.test/build/7 <b>";
    let (status, _, page) = upload_from(&f, &author, from, &[("notes.txt", b"x")]).await;
    assert!(status == 422 && page.contains("https://example.test/build/7 &#60;b&#62;"));

    // Other submitters and tenants cannot tell it exists.
    for path in [
        format!("/orgs/{org}/scripts/{signed_id}"),
        download.clone(),
        format!("/v1/orgs/{org}/scripts/{signed_id}"),
        format!("/v1/orgs/{org}/scripts/{signed_id}/signed"),
    ] {
        assert_eq!(fetch(&f, &other, &path).await.0, 404, "{path}");
    }
    let listing =
        String::from_utf8(fetch(&f, &other, &format!("/orgs/{org}/scripts")).await.2).unwrap();
    assert!(!listing.contains("Hello World.ps1"));

    // AT-SCR-03: risky scripts wait for someone other than the author, with escaped evidence.
    let id = id_from(
        &upload(
            &f,
            &author,
            &[("risky.ps1", b"RISKY # <script>alert(1)</script>")],
        )
        .await
        .1,
    );
    assert_eq!(settle(&f, &author, id).await["status"], "awaiting_approval");
    assert_eq!(
        fetch(&f, &author, &format!("/orgs/{org}/scripts/{id}/download"))
            .await
            .0,
        409
    );
    let page = String::from_utf8(
        fetch(&f, &reviewer, &format!("/orgs/{org}/scripts/{id}"))
            .await
            .2,
    )
    .unwrap();
    assert!(
        page.contains("Approve this script")
            && !page.contains("<script>alert")
            && !page.contains("<img")
    );
    // Each person is told where they stand: a button for the reviewer, a reason for the author.
    let html = |who: &(String, String), path: String| {
        let (f, who) = (&f, who.clone());
        async move { String::from_utf8(fetch(f, &who, &path).await.2).unwrap() }
    };
    let queue = html(&reviewer, format!("/orgs/{org}/requests")).await;
    let link = format!("href=\"/orgs/{org}/scripts/{id}\"");
    let yours = queue.split("Waiting for someone else").next().unwrap();
    assert!(yours.contains("Waiting for you") && yours.contains(&link));
    assert!(html(&reviewer, format!("/orgs/{org}"))
        .await
        .contains("1 request needs your decision"));
    let both = role_session(&f, "script-author", vec![Role::Submitter, Role::Approver]).await;
    let queue = html(&both, format!("/orgs/{org}/requests")).await;
    let (yours, others) = queue.split_once("others-heading").unwrap();
    assert!(!yours.contains(&link) && others.contains(&link));
    let page = html(&both, format!("/orgs/{org}/scripts/{id}")).await;
    assert!(page.contains("This is your own request") && page.contains("script-revie"));
    assert!(!page.contains("value=\"approve\""));
    let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
    let own = role_session(&f, "script-author", vec![Role::Submitter, Role::Approver]).await;
    assert_eq!(
        json_as(&f, &decide, &own, json!({"decision":"approve"}))
            .await
            .0,
        403
    );
    assert!(
        json_as(&f, &decide, &reviewer, json!({"decision":"approve"}))
            .await
            .0
            .is_success()
    );
    assert_eq!(settle(&f, &author, id).await["status"], "signed");

    // Someone else's request is private too, on its own page and through the API.
    for path in [
        format!("/orgs/{org}/requests/{id}"),
        format!("/v1/orgs/{org}/requests/{id}"),
    ] {
        assert_eq!(fetch(&f, &other, &path).await.0, 404, "{path}");
        assert_eq!(fetch(&f, &author, &path).await.0, 200, "{path}");
        assert_eq!(fetch(&f, &reviewer, &path).await.0, 200, "{path}");
    }

    // In a function of its own: everything in one would be too much for the test's stack.
    Box::pin(pipelines_send_scripts(
        &f, project, &ids, &admin, &reviewer, signed_id,
    ))
    .await;

    // AT-SCR-07: a rejection needs a reason, and everyone who sees the script sees why, who and when.
    let id = id_from(
        &upload(&f, &author, &[("reject.ps1", b"RISKY again")])
            .await
            .1,
    );
    assert_eq!(settle(&f, &author, id).await["status"], "awaiting_approval");
    let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
    for reason in [json!(null), json!(" \r\n\u{200b}"), json!("x".repeat(1001))] {
        let body = json!({"decision":"deny","reason":reason});
        assert_eq!(json_as(&f, &decide, &reviewer, body).await.0, 422);
    }
    let reject = |reason: &str| {
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("csrf", &reviewer.1)
            .append_pair("decision", "deny")
            .append_pair("reason", reason)
            .finish();
        let request = Request::builder()
            .method("POST")
            .uri(format!("/orgs/{org}/requests/{id}/decisions"))
            .header("origin", "https://brigalow.test")
            .header("cookie", &reviewer.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        f.router.clone().oneshot(request)
    };
    let refused = reject("  ").await.unwrap();
    assert_eq!(refused.status(), 422);
    let refused = refused.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&refused).contains("Your reason is missing"));
    assert_eq!(settle(&f, &author, id).await["status"], "awaiting_approval");
    let done = reject("Name the <b>servers</b>.\r\nNot all of them.")
        .await
        .unwrap();
    assert_eq!(done.status(), 303);
    let status = settle(&f, &author, id).await;
    assert_eq!(status["status"], "rejected");
    assert_eq!(status["failure"], Value::Null);
    let decision = &status["decisions"][0];
    assert_eq!(
        decision["reason"],
        "Name the <b>servers</b>.\nNot all of them."
    );
    assert!(decision["at"].as_i64().unwrap() > auth::now() - 60);
    let page = html(&author, format!("/orgs/{org}/scripts/{id}")).await;
    for text in [
        "rejected this script",
        "servers",
        "Not all of them.",
        "<dt>Rejected by</dt><dd>script-revie",
        "<dt>When</dt><dd><time datetime=",
    ] {
        assert!(page.contains(text), "{text}");
    }
    assert!(!page.contains("<b>servers"));
    let list = html(&author, format!("/orgs/{org}/scripts?show=stopped")).await;
    assert!(list.contains("reject.ps1") && list.contains("Not all of them."));
    assert!(!list.contains("Hello World.ps1"));
    // The first answer stands.
    assert_eq!(
        json_as(&f, &decide, &reviewer, json!({"decision":"approve"}))
            .await
            .0,
        409
    );

    // AT-SCR-05: malware, scanner failure and replayed reports never produce a signature.
    for (name, body, expected) in [
        ("virus.ps1", "VIRUS", "blocked"),
        ("crash.ps1", "CRASH", "failed"),
        ("replay.ps1", "REPLAY", "failed"),
    ] {
        let id = id_from(&upload(&f, &author, &[(name, body.as_bytes())]).await.1);
        assert_eq!(settle(&f, &author, id).await["status"], expected, "{name}");
        assert_eq!(
            fetch(&f, &author, &format!("/orgs/{org}/scripts/{id}/download"))
                .await
                .0,
            409
        );
        assert!(f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .sign_request(id)
            .await
            .unwrap()
            .is_none());
    }
    // Bulk upload keeps good files and explains bad ones.
    let (status, _, page) = upload(
        &f,
        &author,
        &[
            ("ok.ps1", clean),
            ("notes.txt", b"hello"),
            ("latin.ps1", b"\xe9"),
        ],
    )
    .await;
    assert_eq!(status, 422);
    assert!(
        page.contains("ok.ps1")
            && page.contains("Only PowerShell files")
            && page.contains("1 file is being checked")
            && page.contains("UTF-8 with BOM")
    );
    // Forged requests and wrong roles are refused.
    assert_eq!(
        upload_as(
            &f,
            &author,
            "wrong",
            "https://brigalow.test",
            &[("a.ps1", clean)]
        )
        .await
        .0,
        403
    );
    assert_eq!(
        upload_as(
            &f,
            &author,
            &author.1,
            "https://evil.test",
            &[("a.ps1", clean)]
        )
        .await
        .0,
        403
    );
    assert_eq!(upload(&f, &reviewer, &[("a.ps1", clean)]).await.0, 403);

    // Scripts well over 1 MB work, and one over the limit is refused with a reason.
    let big = [
        b"# ".to_vec(),
        vec![b'x'; 3_000_000],
        b"\r\nGet-Date\r\n".to_vec(),
    ]
    .concat();
    let (status, headers, _) = upload(&f, &author, &[("Big Script.ps1", &big)]).await;
    assert_eq!(status, 303);
    let big_id = id_from(&headers);
    assert_eq!(settle(&f, &author, big_id).await["status"], "signed");
    let page = html(&author, format!("/orgs/{org}/scripts/{big_id}")).await;
    assert!(page.contains("more characters on this line") && page.len() < 100_000);
    let original = fetch(
        &f,
        &author,
        &format!("/orgs/{org}/scripts/{big_id}/original"),
    )
    .await;
    assert!(original.0.is_success() && original.2 == big);
    assert!(original.1["content-disposition"]
        .to_str()
        .unwrap()
        .ends_with(".ps1.txt"));
    let huge = vec![b'#'; 20 * 1_048_576 + 1];
    let (status, _, page) = upload(&f, &author, &[("Huge.ps1", &huge)]).await;
    assert!(status == 422 && page.contains("too big. One like this can be 20 MB at most"));
    let (status, _, page) = upload(&f, &author, &[("Nothing.ps1", b"")]).await;
    assert!(status == 422 && page.contains("This file is empty"));
    // Search looks at every upload, not just the page of recent ones.
    let list = html(&author, format!("/orgs/{org}/scripts?q=big%20scr")).await;
    assert!(list.contains("Big Script.ps1") && !list.contains("reject.ps1"));
    // An administrator can limit someone to certain types of file.
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    tenant
        .remember_person("script-author", "Sam Riley", Some("sam@example.test"), &[])
        .await
        .unwrap();
    // Someone who can see everyone's files can find them by who uploaded them, by name or login.
    let theirs = |id: Uuid| format!("/scripts/{id}\"");
    for q in ["sam%20ril", "SAM@example"] {
        for list in ["scripts", "signed"] {
            let page = html(&reviewer, format!("/orgs/{org}/{list}?q={q}")).await;
            assert!(page.contains(&theirs(signed_id)), "{list} {q}");
            assert!(!page.contains(&theirs(same)), "{list} {q}");
        }
    }
    // A pipeline is known by its repository, whichever branch it ran on.
    for list in ["scripts", "signed"] {
        for (q, there) in [("ACME%2Fscr", true), ("refs%2Fheads", false)] {
            let page = html(&reviewer, format!("/orgs/{org}/{list}?q={q}")).await;
            assert_eq!(page.contains(">Identity.ps1<"), there, "{list} {q}");
            assert!(!page.contains(&theirs(signed_id)));
        }
    }
    let access = brigalow_store::access::Access {
        file_types: Some(vec!["psm1".into()]),
        ..Default::default()
    };
    tenant
        .set_access("someone-else", "script-author", &access)
        .await
        .unwrap();
    assert_eq!(
        fetch(&f, &author, &format!("/orgs/{org}/scripts")).await.0,
        401
    );
    let limited = role_session(&f, "script-author", vec![Role::Submitter]).await;
    let (status, _, page) = upload(&f, &limited, &[("a.ps1", clean), ("b.psm1", clean)]).await;
    assert_eq!(status, 422);
    assert!(
        page.contains("allowed to upload .ps1 files") && page.contains("1 file is being checked")
    );
    tenant
        .set_access("someone-else", "script-author", &Default::default())
        .await
        .unwrap();
    let author = role_session(&f, "script-author", vec![Role::Submitter]).await;

    let entries = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 1000)
        .await
        .unwrap();
    for action in [
        "script.uploaded",
        "script.scanned",
        "script.downloaded",
        "script.read",
        "request.signed",
    ] {
        assert!(entries.iter().any(|e| e.action == action), "{action}");
    }
    reviewers_see_what_changed(&f, &author, &other, &reviewer).await;
    the_organisation_chooses_what_people_read(&f, &service, &author).await;
    scripts_are_tried_on_windows(&f, &service, &author, on_windows).await;
    every_signed_file_is_listed(&f, &author, &other, &reviewer).await;
    signed_files_are_looked_at_again(&f, &service, &author, &reviewer).await;
    a_swapped_fingerprint_is_not_signed(&f, &service, &author).await;
    a_file_waits_while_a_service_is_away(&f, &service, &author, &other, &reviewer, &admin).await;
    a_restart_loses_nothing(&f, &service, &author).await;
    the_overview_has_the_daily_check(&f, &author, &admin).await;
    let uploads = state(&f, service.clone());
    folders::a_folder_is_only_a_list(&f, &author, &other, &reviewer, &admin, &uploads).await;
    let server = state(&f, service.clone());
    let sender = role_session(&f, "script-author", vec![Role::Submitter]).await;
    let reader = role_session(&f, "script-reviewer", vec![Role::Approver]).await;
    folders::an_older_check_can_be_done_again(&f, &server, &sender, &reader).await;
    let colleague = role_session(&f, "script-colleague", vec![Role::Submitter]).await;
    let another = role_session(&f, "script-colleague-2", vec![Role::Submitter]).await;
    // The policy names these two.
    let second = role_session(&f, "script-author", vec![Role::Approver]).await;
    let both = [&reader, &second];
    folders::a_busy_week_for_reviewers(&f, &colleague, &another, both, &admin).await;
    // Signing in as a reviewer gave this one another name, and what comes later goes by the first.
    let sam = Some("sam@example.test");
    let named = tenant.remember_person("script-author", "Sam Riley", sam, &[]);
    named.await.unwrap();
    folders::an_author_can_take_one_back(&f, &author, &other, &reviewer, &admin).await;
    formatting_files_need_a_person(&f, &author, &reviewer).await;
    macros::office_files_need_a_person(&mut f, &service, &author, &reviewer).await;
    Box::pin(macros::a_slide_show_is_signed(&f, &author, &reviewer)).await;
    programs::programs_need_a_person(&mut f, &service, &author, &reviewer).await;
    // On the heap: everything in one test would be too much for its stack.
    Box::pin(hashes::a_policy_chooses_the_hash(
        &mut f, &service, &author, &reviewer,
    ))
    .await;
    retention::old_files_are_deleted_and_nothing_else(&f, &author, &admin).await;
    alerts::a_feed_changes_what_can_be_signed(&mut f, service, &author, &reviewer, &admin).await;

    versions::old_and_stopped_versions_need_a_person(&f, &reviewer, &admin).await;
    let reader = role_session(&f, "script-reviewer", vec![Role::Approver]).await;
    versions::a_changed_helper_needs_a_person(&f, &reader).await;
    Box::pin(versions::an_older_one_is_marked_after_the_newer_is_signed(
        &f, &author, &reader,
    ))
    .await;
    each_part_of_the_list_goes_all_the_way_back(&f, &reviewer).await;

    // Two that need a person, for when there's no key to sign them with.
    let risky = b"RISKY and waiting";
    let mut stuck = vec![];
    for name in ["Stuck-A.ps1", "Stuck-B.ps1"] {
        let id = id_from(&upload(&f, &author, &[(name, risky)]).await.1);
        assert_eq!(settle(&f, &author, id).await["status"], "awaiting_approval");
        stuck.push(id);
    }
    let read = |who: &(String, String), page: String| {
        let (f, who) = (&f, who.clone());
        async move {
            let (status, _, body) = fetch(f, &who, &page).await;
            assert_eq!(status, 200, "{page}");
            String::from_utf8(body).unwrap()
        }
    };
    let decide = read(&reviewer, format!("/orgs/{org}/scripts/{}", stuck[0])).await;
    assert!(decide.contains("needs your decision") && decide.contains("value=\"approve\""));
    let folder = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .folders(None, None, &[])
        .await
        .unwrap()
        .into_iter()
        .find(|fl| fl.name == "Finance scripts")
        .unwrap()
        .id;
    let warned = |who: &(String, String)| {
        let who = who.clone();
        async move {
            let paths = [
                format!("/orgs/{org}/scripts"),
                format!("/orgs/{org}/folders"),
                format!("/orgs/{org}/folders/{folder}"),
            ];
            let pages =
                futures_util::future::join_all(paths.into_iter().map(|p| read(&who, p))).await;
            pages
                .iter()
                .filter(|p| p.contains("Nothing can be signed right now"))
                .count()
        }
    };
    assert_eq!(warned(&author).await, 0);

    // Once the certificate has expired, nothing more can be signed. People hear that before they upload or review.
    let key_id: Uuid = key_path.rsplit('/').next().unwrap().parse().unwrap();
    let chain = |chain: Value| {
        sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{chain}',$3) WHERE org_id=$1 AND id=$2")
            .bind(org)
            .bind(key_id)
            .bind(chain)
            .execute(&f.admin)
    };
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let current = json!(tenant.key(key_id).await.unwrap().unwrap().chain);
    let ended = alerts::cert_der(auth::now() - 86_400, auth::now() - 60);
    chain(json!([ended])).await.unwrap();
    assert_eq!(warned(&author).await, 3);
    let list = read(&author, format!("/orgs/{org}/scripts")).await;
    assert!(list.contains("A signing certificate has expired."));
    let decide = read(&reviewer, format!("/orgs/{org}/scripts/{}", stuck[0])).await;
    assert!(decide.contains("The signing certificate it needs has expired."));
    assert!(decide.contains("value=\"deny\"") && !decide.contains("value=\"approve\""));
    let approvals = read(&reviewer, format!("/orgs/{org}/requests")).await;
    assert!(approvals.contains("Key off or expired"));
    // What it signed before can still be downloaded.
    assert_eq!(fetch(&f, &author, &download).await.0, 200);
    // If one is approved or uploaded all the same, the page and the tools get the real reason.
    let late = id_from(&upload(&f, &author, &[("Stuck-C.ps1", risky)]).await.1);
    settle(&f, &author, late).await;
    let approve = format!("/v1/orgs/{org}/requests/{late}/decisions");
    json_as(&f, &approve, &reviewer, json!({"decision":"approve"})).await;
    let new = id_from(&upload(&f, &author, &[("Expired.ps1", clean)]).await.1);
    for id in [late, new] {
        let status = settle(&f, &author, id).await;
        assert_eq!(
            (&status["status"], &status["failure"]),
            (&json!("failed"), &json!("certificate_expired"))
        );
        let page = read(&author, format!("/orgs/{org}/scripts/{id}")).await;
        assert!(
            page.contains("The signing certificate has expired."),
            "{page}"
        );
    }
    chain(current).await.unwrap();
    assert_eq!(warned(&author).await, 0);

    // Disabling the key stops further downloads.
    assert_eq!(
        json_as(&f, &format!("{key_path}/disable"), &custodian, json!({}))
            .await
            .0,
        200
    );
    assert_eq!(fetch(&f, &author, &download).await.0, 409);
    // The page says so too, instead of offering a download that fails.
    let off = fetch(&f, &author, download.trim_end_matches("/download")).await;
    assert_eq!(off.0, 200);
    let off = String::from_utf8(off.2).unwrap();
    assert!(off.contains("Downloads of this script have stopped"));
    assert!(off.contains("turned off the key that signed it"));
    // The list and the spreadsheet say so too, or the report on a file server would call these files current.
    let listed = read(&reviewer, format!("/orgs/{org}/signed")).await;
    assert!(listed.contains("Key turned off"));
    let sheet = read(&reviewer, format!("/orgs/{org}/signed/export")).await;
    assert!(sheet.contains("\"Key turned off\",\"The key that signed it has been turned off."));
    marking::every_row(&uploads, &reviewer, &format!("/orgs/{org}/signed/export")).await;
    assert!(!off.contains("The signed copy is ready") && !off.contains(&download));
    // So do the pages people upload from, before they wait for checks that can't end in a signature.
    assert_eq!(warned(&author).await, 3);
    // Reviewers who don't upload don't see an upload warning.
    assert_eq!(warned(&reviewer).await, 0);
    // A reviewer hears about it before they read a file nobody can sign. They can still take it off their list.
    let decide = read(&reviewer, format!("/orgs/{org}/scripts/{}", stuck[0])).await;
    assert!(decide.contains("This script can\u{2019}t be signed"));
    assert!(decide.contains("turned off the key it needs") && decide.contains("value=\"deny\""));
    assert!(!decide.contains("value=\"approve\"") && !decide.contains("needs your decision"));
    let own = read(&author, format!("/orgs/{org}/scripts/{}", stuck[0])).await;
    assert!(own.contains("When your organisation has a new key") && !own.contains("Reject it"));
    // Approving one anyway signs nothing, and the page gives the real reason. So does a new upload.
    let approve = format!("/v1/orgs/{org}/requests/{}/decisions", stuck[1]);
    json_as(&f, &approve, &reviewer, json!({"decision":"approve"})).await;
    let new = id_from(&upload(&f, &author, &[("Too-Late.ps1", clean)]).await.1);
    for id in [stuck[1], new] {
        // `Send-ForSigning.ps1` turns this code into words, so the server has to send it.
        let status = settle(&f, &author, id).await;
        assert_eq!(
            (&status["status"], &status["failure"]),
            (&json!("failed"), &json!("key_off"))
        );
        let page = read(&author, format!("/orgs/{org}/scripts/{id}")).await;
        assert!(page.contains("turned off the signing key"), "{page}");
    }

    // The overview counts the same uploads, and a script can be approved only from its own page.
    let overview = fetch(&f, &reviewer, &format!("/orgs/{org}")).await;
    assert_eq!(overview.0, 200);
    let overview = String::from_utf8(overview.2).unwrap();
    assert!(overview.contains("Recent uploads") && overview.contains("Too-Late.ps1"));
    let request_page = fetch(&f, &reviewer, &format!("/orgs/{org}/requests/{signed_id}")).await;
    let request_page = String::from_utf8(request_page.2).unwrap();
    assert!(request_page.contains("Open the file and findings"));
    assert!(!request_page.contains("value=\"approve\""));

    // Signing out ends the session and lands on a page, not an empty response.
    let response = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/orgs/{org}/logout"))
                .header("origin", "https://brigalow.test")
                .header("cookie", &author.0)
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf={}", author.1)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), 303);
    assert_eq!(
        response.headers()["location"],
        format!("/orgs/{org}/signed-out")
    );
    assert!(response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .contains("Max-Age=0"));
    assert_eq!(
        fetch(&f, &author, &format!("/orgs/{org}/scripts")).await.0,
        401
    );
    f.store.close().await;
    f.admin.close().await;
}

/// What build systems send, with an API token and with their own identity.
async fn pipelines_send_scripts(
    f: &Fixture,
    project: Uuid,
    ids: &[Uuid],
    admin: &(String, String),
    reviewer: &(String, String),
    signed_id: Uuid,
) {
    let org = f.orgs[0];
    let html = |who: &(String, String), path: String| {
        let who = who.clone();
        async move { String::from_utf8(fetch(f, &who, &path).await.2).unwrap() }
    };
    // AT-SCR-09: a pipeline's risky script waits for a person, and its token can then fetch it.
    let bearer = |token: &str, method: &str, path: String, body: &'static [u8]| {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();
        f.router.clone().oneshot(request)
    };
    let mut tokens = vec![];
    for policy in [ids[0], ids[1], f.objects[0][2]] {
        let issued = json_as(
            f,
            &format!("/v1/orgs/{org}/tokens"),
            admin,
            json!({"project":project,"policy":policy,"expires_at":auth::now() + 600}),
        )
        .await;
        assert_eq!(issued.0, 201, "{}", issued.2);
        let issued: Value = serde_json::from_str(&issued.2).unwrap();
        tokens.push(issued["token"].as_str().unwrap().to_string());
    }
    for (token, script, expected) in [
        (
            &tokens[0],
            &b"RISKY from a pipeline"[..],
            "awaiting_approval",
        ),
        (&tokens[1], b"harmless from a pipeline", "signed"),
        // Another policy's token can't borrow the portal's key.
        (&tokens[2], b"wrong token", "failed"),
    ] {
        let upload = format!("/v1/orgs/{org}/projects/{project}/scripts?name=Pipeline.ps1");
        let sent = bearer(token, "POST", upload, script).await.unwrap();
        assert!(sent.status().is_success());
        let sent = sent.into_body().collect().await.unwrap().to_bytes();
        let sent: Value = serde_json::from_slice(&sent).unwrap();
        assert_eq!(sent["warnings"], json!([]));
        let id: Uuid = sent["id"].as_str().unwrap().parse().unwrap();
        assert_eq!(settle(f, reviewer, id).await["status"], expected);
        let signed = || format!("/v1/orgs/{org}/scripts/{id}/signed");
        if expected == "awaiting_approval" {
            let early = bearer(token, "GET", signed(), b"").await.unwrap();
            assert_eq!(early.status(), 409);
            let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
            let done = json_as(f, &decide, reviewer, json!({"decision":"approve"})).await;
            assert!(done.0.is_success(), "{}", done.2);
            assert_eq!(settle(f, reviewer, id).await["status"], "signed");
        }
        let fetched = bearer(token, "GET", signed(), b"").await.unwrap();
        let wanted = if expected == "failed" { 409 } else { 200 };
        assert_eq!(fetched.status(), wanted);
        // A build that collects its copy starts the time it's kept again. A person downloading one doesn't.
        let collected = |id: Uuid| {
            sqlx::query_scalar::<_, bool>("SELECT collected_at IS NOT NULL FROM brigalow.script_intakes WHERE org_id=$1 AND id=$2")
                .bind(org)
                .bind(id)
                .fetch_one(&f.admin)
        };
        assert_eq!(collected(id).await.unwrap(), wanted == 200);
        assert!(!collected(signed_id).await.unwrap());
    }

    folders::a_token_can_send_one(f, [&tokens[1], &tokens[0]], reviewer).await;

    // AT-SCR-10: a pipeline hears about line endings when it uploads, and the script is still signed as it is.
    for (name, script, codes) in [
        ("Linux.ps1", &b"Get-Date\n"[..], vec!["unix-line-endings"]),
        (
            "Mixed.psm1",
            b"Get-Date\r\nGet-Date\n",
            vec!["unix-line-endings"],
        ),
        ("Windows.ps1", b"Get-Date\r\n", vec![]),
    ] {
        let upload = format!("/v1/orgs/{org}/projects/{project}/scripts?name={name}");
        let sent = bearer(&tokens[1], "POST", upload, script).await.unwrap();
        assert_eq!(sent.status(), 202);
        let sent = sent.into_body().collect().await.unwrap().to_bytes();
        let sent: Value = serde_json::from_slice(&sent).unwrap();
        let warnings = sent["warnings"].as_array().unwrap();
        let said: Vec<_> = warnings
            .iter()
            .map(|w| w["code"].as_str().unwrap())
            .collect();
        assert_eq!(said, codes, "{name}");
        assert!(warnings.iter().all(|w| w["message"]
            .as_str()
            .unwrap()
            .contains("Windows line endings")));
        let id: Uuid = sent["id"].as_str().unwrap().parse().unwrap();
        assert_eq!(settle(f, reviewer, id).await["status"], "signed");
        let signed = format!("/v1/orgs/{org}/scripts/{id}/signed");
        let signed = bearer(&tokens[1], "GET", signed, b"").await.unwrap();
        let signed = signed.into_body().collect().await.unwrap().to_bytes();
        assert!(signed.starts_with(script));
    }

    // AT-SCR-11: a build system's own short-lived identity works instead of an API token.
    let claims = |repository: &str, branch: &str, pipeline: &str| {
        json!({"aud":format!("brigalow:{org}"),"repository":repository,
            "ref":format!("refs/heads/{branch}"),"sub":pipeline,"run_id":"4242"})
    };
    let address = |name: &str| format!("/v1/orgs/{org}/projects/{project}/scripts?name={name}");
    let ours = claims(
        "acme/scripts",
        "main",
        "repo:acme/scripts:ref:refs/heads/main",
    );
    for (name, script, expected, signed) in [
        (
            "Identity.ps1",
            &b"harmless with an identity"[..],
            "signed",
            200,
        ),
        (
            "Risky.ps1",
            b"RISKY with an identity",
            "awaiting_approval",
            409,
        ),
    ] {
        let expires = auth::now() + 5;
        let mut brief = ours.clone();
        brief["exp"] = json!(expires);
        let brief = mint(f, brief, false, "RS256").await;
        let sent = bearer(&brief, "POST", address(name), script).await;
        let sent = sent.unwrap();
        assert_eq!(sent.status(), 202, "{name}");
        let sent = sent.into_body().collect().await.unwrap().to_bytes();
        let sent: Value = serde_json::from_slice(&sent).unwrap();
        let id: Uuid = sent["id"].as_str().unwrap().parse().unwrap();
        assert_eq!(settle(f, reviewer, id).await["status"], expected);
        // The first one runs out, which doesn't stop the signing. A new one carries on from there.
        while auth::now() <= expires {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let status = || format!("/v1/orgs/{org}/scripts/{id}");
        let copy = || format!("/v1/orgs/{org}/scripts/{id}/signed");
        let late = bearer(&brief, "GET", status(), b"").await.unwrap();
        assert_eq!(late.status(), 401);
        let fresh = mint(f, ours.clone(), false, "RS256").await;
        let found = bearer(&fresh, "GET", status(), b"").await.unwrap();
        let found = found.into_body().collect().await.unwrap().to_bytes();
        let found: Value = serde_json::from_slice(&found).unwrap();
        assert_eq!(found["status"], expected);
        let found = bearer(&fresh, "GET", copy(), b"").await.unwrap();
        assert_eq!(found.status(), signed, "{name}");
        if signed == 200 {
            let found = found.into_body().collect().await.unwrap().to_bytes();
            assert!(found.starts_with(script));
            // A later run finds it already signed and sends nothing, so the log is all that says it has a copy.
            let mut later = ours.clone();
            later["run_id"] = json!("4343");
            let later = mint(f, later, false, "RS256").await;
            // It says what it's for, and nothing it says there can stop it. An older server ignores that.
            for ticket in ["CHG%2042%0A%E2%80%8B", "%0A", "x&more=1"] {
                let path = format!("{}?reference={ticket}", copy());
                let again = bearer(&later, "GET", path, b"").await.unwrap();
                assert_eq!(again.status(), 200, "{ticket}");
            }
            let log = f
                .store
                .whole(org, brigalow_store::Why::Tests)
                .audit_page(0, 1000)
                .await
                .unwrap();
            let runs: Vec<_> = log
                .iter()
                .filter(|e| e.action == "script.downloaded" && e.subject == id.to_string())
                .map(|e| e.details["run_id"].as_str().unwrap_or("none"))
                .collect();
            assert_eq!(runs, ["4242", "4343", "4343", "4343"]);
            let tickets: Vec<_> = log
                .iter()
                .filter(|e| e.action == "script.downloaded" && e.subject == id.to_string())
                .map(|e| e.details["reference"].as_str().unwrap_or("none"))
                .collect();
            assert_eq!(tickets, ["none", "CHG 42", "none", "x"]);
            // Somebody who starts from the ticket finds it.
            let found = html(admin, format!("/orgs/{org}/audit?q=CHG%2042")).await;
            assert!(found.contains("Ticket CHG 42. Run 4343"));
            let page = html(admin, format!("/orgs/{org}/scripts/{id}/downloads")).await;
            assert!(page.contains(", run 4343, for ticket CHG 42</td>"));
        }
        // Another trusted pipeline can't see it.
        let other = claims(
            "acme/scripts",
            "main",
            "repo:acme/scripts:environment:other",
        );
        let other = mint(f, other, false, "RS256").await;
        for path in [status(), copy()] {
            let hidden = bearer(&other, "GET", path, b"").await.unwrap();
            assert_eq!(hidden.status(), 404);
        }
    }
    // AT-SCR-21: a build asks what it's already sent, so nothing goes twice and nobody approves the same version twice.
    let known = |who: Value, project: Uuid, files: Value| async move {
        let token = mint(f, who, false, "RS256").await;
        let request = Request::builder()
            .method("POST")
            .uri(format!("/v1/orgs/{org}/projects/{project}/scripts/known"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(json!({ "files": files }).to_string()))
            .unwrap();
        let answer = f.router.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&body).unwrap_or_default();
        let mut files: Vec<(String, String)> = body["files"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|f| {
                (
                    f["name"].as_str().unwrap().into(),
                    f["status"].as_str().unwrap().into(),
                )
            })
            .collect();
        files.sort();
        (status, files)
    };
    let one = |name: &str, content: &[u8]| json!({"name":name,"sha256":format!("{:x}", Sha256::digest(content))});
    let files = json!([
        one("Identity.ps1", b"harmless with an identity"),
        one("Risky.ps1", b"RISKY with an identity"),
        one("Risky.ps1", b"RISKY and changed"),
        one("Renamed.ps1", b"harmless with an identity"),
    ]);
    let found = |name: &str, status: &str| (name.to_string(), status.to_string());
    assert_eq!(
        known(ours.clone(), project, files.clone()).await,
        (
            200,
            vec![
                found("Identity.ps1", "signed"),
                found("Risky.ps1", "awaiting_approval")
            ]
        )
    );
    // Two jobs of one build sent the same file at the same moment. Whichever a reviewer approves, the build has its copy.
    let mut twins = vec![];
    for _ in 0..2 {
        let token = mint(f, ours.clone(), false, "RS256").await;
        let sent = bearer(&token, "POST", address("Twin.ps1"), b"RISKY in two jobs").await;
        let sent = sent.unwrap().into_body().collect().await.unwrap();
        let sent: Value = serde_json::from_slice(&sent.to_bytes()).unwrap();
        twins.push(sent["id"].as_str().unwrap().parse::<Uuid>().unwrap());
    }
    for id in &twins {
        let now = settle(f, reviewer, *id).await;
        assert_eq!(now["status"], "awaiting_approval");
    }
    let twin = json!([one("Twin.ps1", b"RISKY in two jobs")]);
    let answer = known(ours.clone(), project, twin.clone()).await;
    assert_eq!(answer, (200, vec![found("Twin.ps1", "awaiting_approval")]));
    // The older one, because the newest is the one that used to count.
    assert_eq!(approve_in_browser(f, reviewer, twins[0]).await.0, 303);
    settle(f, reviewer, twins[0]).await;
    let answer = known(ours.clone(), project, twin).await;
    assert_eq!(answer, (200, vec![found("Twin.ps1", "signed")]));
    // Another trusted pipeline isn't told about files that aren't its own. Nor is one that isn't trusted.
    let theirs = claims(
        "acme/scripts",
        "main",
        "repo:acme/scripts:environment:other",
    );
    assert_eq!(known(theirs, project, files.clone()).await, (200, vec![]));
    let stranger = claims(
        "acme/scripts",
        "feature",
        "repo:acme/scripts:ref:refs/heads/main",
    );
    assert_eq!(known(stranger, project, files.clone()).await.0, 401);
    assert_ne!(
        known(ours.clone(), Uuid::new_v4(), files.clone()).await.0,
        200
    );
    let many: Vec<Value> = (0..501).map(|n| one(&format!("{n}.ps1"), b"x")).collect();
    assert_eq!(known(ours.clone(), project, json!(many)).await.0, 422);
    // Any other repository or branch is refused, even though its identity is real.
    for (repository, branch) in [("acme/scripts", "feature"), ("someone/scripts", "main")] {
        let stranger = claims(repository, branch, "repo:acme/scripts:ref:refs/heads/main");
        let stranger = mint(f, stranger, false, "RS256").await;
        let sent = bearer(&stranger, "POST", address("Stranger.ps1"), b"harmless").await;
        assert_eq!(sent.unwrap().status(), 401, "{repository} {branch}");
    }
    let everything = html(reviewer, format!("/orgs/{org}/scripts")).await;
    assert!(everything.contains("Identity.ps1") && !everything.contains("Stranger.ps1"));

    // AT-SCR-12: the audit log says which pipelines were refused and why, once each.
    let refusals = || async {
        let entries = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .audit_page(0, 1000)
            .await
            .unwrap();
        let ours = entries
            .into_iter()
            .filter(|e| e.action.starts_with("pipeline."));
        ours.map(|e| (e.action, e.subject, e.details))
            .collect::<Vec<_>>()
    };
    let refused = |subject: &str, details: Value| {
        ("pipeline.refused".to_string(), subject.to_string(), details)
    };
    let mut expected = vec![
        refused("identity", json!({"reason":"expired","run_id":"4242"})),
        refused(
            "identity",
            json!({"reason":"not_trusted","claims":{"ref":"refs/heads/feature"},"run_id":"4242"}),
        ),
        refused(
            "identity",
            json!({"reason":"not_trusted","claims":{"repository":"someone/scripts"},"run_id":"4242"}),
        ),
    ];
    // Made for another organisation, or too long-lived. Both match the rule, so that isn't the reason given.
    for (change, value, reason) in [
        (
            "aud",
            json!(format!("brigalow:{}", Uuid::new_v4())),
            "audience",
        ),
        ("exp", json!(auth::now() + 7200), "lifetime"),
    ] {
        let mut wrong = ours.clone();
        wrong[change] = value;
        let wrong = mint(f, wrong, false, "RS256").await;
        let sent = bearer(&wrong, "POST", address("Stranger.ps1"), b"harmless").await;
        assert_eq!(sent.unwrap().status(), 401, "{reason}");
        expected.push(refused(
            "identity",
            json!({"reason":reason,"run_id":"4242"}),
        ));
    }
    // Trying again in another run adds nothing.
    let mut again = claims(
        "acme/scripts",
        "feature",
        "repo:acme/scripts:ref:refs/heads/main",
    );
    again["run_id"] = json!("4243");
    let again = mint(f, again, false, "RS256").await;
    // Neither does an identity or a token that nobody issued, because anyone could have sent it.
    let forged = mint(f, ours.clone(), true, "RS256").await;
    let invented = format!("brg_{org}.{}", auth::random_secret());
    for token in [&again, &forged, &invented] {
        let sent = bearer(token, "POST", address("Stranger.ps1"), b"harmless").await;
        assert_eq!(sent.unwrap().status(), 401);
    }
    assert_eq!(refusals().await, expected);
    // A token that was turned off is one of ours, so it's recorded.
    let issued = json!({"project":project,"policy":ids[1],"expires_at":auth::now() + 600});
    let issued = json_as(f, &format!("/v1/orgs/{org}/tokens"), admin, issued).await;
    let issued: Value = serde_json::from_str(&issued.2).unwrap();
    let id = issued["id"].as_str().unwrap();
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let off = tenant.revoke_credential(id.parse().unwrap(), "script-admin");
    assert!(off.await.unwrap());
    let off = issued["token"].as_str().unwrap();
    let sent = bearer(off, "POST", address("Stranger.ps1"), b"harmless").await;
    assert_eq!(sent.unwrap().status(), 401);
    expected.push(refused(id, json!({"reason":"token_revoked"})));
    assert_eq!(refusals().await, expected);
    let page = html(admin, format!("/orgs/{org}/audit?show=access")).await;
    assert!(page.contains("trust its branch or tag (refs/heads/feature). Run 4242"));
    // Nobody can fill the log. One last entry says there were more, and they're still refused.
    for n in 0..50 {
        let stranger = claims(
            "someone/else",
            "main",
            &format!("repo:someone/else:ref:{n}"),
        );
        let stranger = mint(f, stranger, false, "RS256").await;
        let sent = bearer(&stranger, "POST", address("Stranger.ps1"), b"harmless").await;
        assert_eq!(sent.unwrap().status(), 401);
    }
    let recorded = refusals().await;
    assert_eq!(recorded.len(), 51);
    assert_eq!(recorded[50].0, "pipeline.refusals_suppressed");
    assert!(recorded[..50].iter().all(|r| r.0 == "pipeline.refused"));
}

/// AT-SCR-25. Someone who can write to the database gives a waiting upload an approval and another file's fingerprint. It isn't
/// signed: the upload can't be changed, so its fingerprint no longer matches.
async fn a_swapped_fingerprint_is_not_signed(
    f: &Fixture,
    service: &Service,
    author: &(String, String),
) {
    let org = f.orgs[0];
    let (status, headers, _) =
        upload(f, author, &[("Swap.ps1", b"RISKY swap me\r\n" as &[u8])]).await;
    assert_eq!(status, 303);
    let id = id_from(&headers);
    assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    sqlx::query("INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision) VALUES ($1,$2,'script-reviewer','approve')")
        .bind(org)
        .bind(id)
        .execute(&f.admin)
        .await
        .unwrap();
    sqlx::query("UPDATE brigalow.sign_requests SET state='signing', record=jsonb_set(jsonb_set(record,'{state}','\"signing\"'),'{submission,digest}',$3), dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(id)
        .bind(json!(vec![7; 32]))
        .execute(&f.admin)
        .await
        .unwrap();
    let state = AppState {
        intake: Some(service.clone()),
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: None,
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
    };
    brigalow_server::signing::recover_jobs(&state, org)
        .await
        .unwrap();
    let done = finished(f, org, id).await;
    assert_eq!(done.failure.as_deref(), Some("record_changed"));
    assert!(done.output.is_none());
}
/// Counts how often it's asked to sign. If it's away, it never answers.
struct Watched {
    keys: std::sync::Arc<dyn brigalow_crypto::KeyBackend>,
    away: bool,
    asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}
impl brigalow_crypto::KeyBackend for Watched {
    fn generate(
        &self,
        algorithm: brigalow_crypto::Algorithm,
        purpose: brigalow_core::Purpose,
    ) -> brigalow_crypto::Result<brigalow_crypto::Key> {
        self.keys.generate(algorithm, purpose)
    }
    fn public_key(&self, key: &brigalow_crypto::Key) -> brigalow_crypto::Result<Vec<u8>> {
        self.keys.public_key(key)
    }
    fn sign_digest(
        &self,
        key: &brigalow_crypto::Key,
        algorithm: brigalow_crypto::DigestAlgorithm,
        digest: &[u8],
    ) -> brigalow_crypto::Result<Vec<u8>> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        match self.away {
            true => Err(brigalow_crypto::Error::Backend),
            false => self.keys.sign_digest(key, algorithm, digest),
        }
    }
    fn disable(&self, key: &brigalow_crypto::Key) -> brigalow_crypto::Result<()> {
        self.keys.disable(key)
    }
    fn is_lab(&self) -> bool {
        self.keys.is_lab()
    }
}
/// AT-SIGN-05. An approved file keeps its approval and its place while the timestamp service is away, and is signed when
/// it's back. After a day, it fails, so somebody looks.
async fn a_file_waits_while_a_service_is_away(
    f: &Fixture,
    service: &Service,
    author: &(String, String),
    other: &(String, String),
    reviewer: &(String, String),
    admin: &(String, String),
) {
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let server = |tsa, keys| AppState {
        intake: Some(service.clone()),
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: Some(tsa),
        keys: Some(keys),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
    };
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let watched = |away| {
        let mut keys = f.keys.clone();
        keys.backend = std::sync::Arc::new(Watched {
            keys: f.keys.backend.clone(),
            away,
            asked: asked.clone(),
        });
        keys
    };
    use super::timestamps::{address, services};
    let away = server(services(&[address("down")], 0), watched(false));
    let both_away = services(&[address("down"), address("down")], 0);
    let both_away = server(both_away, watched(false));
    let no_key = server(f.tsa.clone(), watched(true));
    let back = server(f.tsa.clone(), f.keys.clone());
    let run = |sql: &'static str, id: Uuid| sqlx::query(sql).bind(org).bind(id).execute(&f.admin);
    // Approved a moment ago, or longer ago than Brigalow keeps trying.
    let approve = |id: Uuid, ago: &'static str| async move {
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
        sqlx::query("INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision,decided_at) VALUES ($1,$2,'script-reviewer','approve',clock_timestamp()-$3::interval)")
            .bind(org).bind(id).bind(ago).execute(&f.admin).await.unwrap();
        run(
            "UPDATE brigalow.policies SET record=jsonb_set(record,'{timestamp}','\"required\"')
             WHERE org_id=$1 AND id=(SELECT policy_id FROM brigalow.sign_requests WHERE id=$2)",
            id,
        )
        .await
        .unwrap();
        run("UPDATE brigalow.sign_requests SET state='signing', dispatch_at=clock_timestamp(),
                 record=jsonb_set(jsonb_set(record,'{state}','\"signing\"'),'{policy,timestamp}','\"required\"')
             WHERE org_id=$1 AND id=$2", id).await.unwrap();
        id
    };
    let approved = |name: &'static str, ago: &'static str| async move {
        let content = format!("RISKY {name}\r\n");
        let sent = upload(f, author, &[(name, content.as_bytes())]).await;
        approve(id_from(&sent.1), ago).await
    };
    let id = approved("Wait-Here.ps1", "1 minute").await;
    // It was checked long ago. The day counts from the approval.
    run("UPDATE brigalow.script_intakes SET checked_at=clock_timestamp()-interval '26 hours' WHERE org_id=$1 AND id=$2", id).await.unwrap();
    let waiting = "SELECT r.state='signing' AND NOT r.dispatched AND r.claim IS NULL AND r.dispatch_at>clock_timestamp()
            AND r.record->>'failure'=$3 AND r.record->>'output' IS NULL
            AND 1=(SELECT count(*) FROM brigalow.audit_entries a WHERE a.org_id=$1 AND a.entry->>'action'='request.waiting' AND a.entry->>'subject'=$2::text)
        FROM brigalow.sign_requests r WHERE r.org_id=$1 AND r.id=$2";
    // The second time, it's still away, and so is another service. It waits again, and the log doesn't fill up with that.
    for away in [&away, &both_away] {
        brigalow_server::signing::recover_jobs(away, org)
            .await
            .unwrap();
        let mut left = 100;
        while !sqlx::query_scalar::<_, bool>(waiting)
            .bind(org)
            .bind(id)
            .bind("timestamp_unavailable")
            .fetch_one(&f.admin)
            .await
            .unwrap()
        {
            left -= 1;
            assert!(left > 0, "it isn't waiting");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let (_, _, page) = fetch(f, author, &format!("/orgs/{org}/scripts/{id}")).await;
        let page = String::from_utf8_lossy(&page);
        assert!(
            page.contains("Waiting to sign this script")
                && page.contains("Nobody has to approve it again"),
            "{page}"
        );
        // The key was used once. After that, the timestamp service has to answer first.
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        // A build isn't kept waiting for it.
        let (_, _, said) = fetch(f, author, &format!("/v1/orgs/{org}/scripts/{id}")).await;
        let said: Value = serde_json::from_slice(&said).unwrap();
        assert_eq!(said["status"], "awaiting_approval");
        let why = "The timestamp service isn\u{2019}t available.";
        assert_eq!(said["waiting_for"], why);
        assert_eq!(
            tenant.daily().await.unwrap().waiting,
            [(id, "Wait-Here.ps1".to_string())]
        );
        run("UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2", id).await.unwrap();
    }
    // By now the first answers wrongly, and a second one answers well. That comes out when Brigalow asks whether they're back,
    // before it uses the key. The audit log still names the first.
    let wrong = services(&[address("bad-signature"), address("")], 0);
    let name = |n: usize| wrong.names()[n].clone();
    let expected =
        json!({"reason":null,"timestamp_service":name(1),"timestamp_untrusted":[name(0)]});
    brigalow_server::signing::recover_jobs(&server(wrong, f.keys.clone()), org)
        .await
        .unwrap();
    let done = finished(f, org, id).await;
    assert_eq!(
        (done.state, done.failure),
        (brigalow_core::policy::RequestState::Signed, None)
    );
    assert!(done.output.is_some() && done.timestamp.is_some());
    assert!(tenant.daily().await.unwrap().waiting.is_empty());
    let logged: Value = sqlx::query_scalar("SELECT entry->'details' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'action'='request.signed' AND entry->>'subject'=$2::text")
        .bind(org).bind(id).fetch_one(&f.admin).await.unwrap();
    assert_eq!(logged, expected);

    // The same when it's the signing key that can't be reached.
    let id = approved("Wait-For-Key.ps1", "1 minute").await;
    brigalow_server::signing::recover_jobs(&no_key, org)
        .await
        .unwrap();
    let mut left = 100;
    while !sqlx::query_scalar::<_, bool>(waiting)
        .bind(org)
        .bind(id)
        .bind("signing_unavailable")
        .fetch_one(&f.admin)
        .await
        .unwrap()
    {
        left -= 1;
        assert!(left > 0, "it isn't waiting for the key");
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    run(
        "UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
        id,
    )
    .await
    .unwrap();
    brigalow_server::signing::recover_jobs(&back, org)
        .await
        .unwrap();
    let done = finished(f, org, id).await;
    assert_eq!(
        (done.state, done.failure),
        (brigalow_core::policy::RequestState::Signed, None)
    );

    // Builds ask about files they've sent before, and about whole folders. Neither answer keeps them waiting.
    let project = f.objects[0][0];
    let (_, made) = folders::create(f, author, &author.1, project, "Waiting").await;
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let content: &[u8] = b"RISKY and in a folder\r\n";
    let (_, sent) = folders::add(f, author, folder, "Wait-Folder.ps1", Ok(content)).await;
    assert_eq!(sent["result"], "sent");
    assert_eq!(folders::progress(f, author, folder, None).await, 200);
    let files = tenant.folder_files(folder).await.unwrap();
    let (id, sha256) = files[0]
        .file
        .as_ref()
        .map(|l| (l.intake.id, l.intake.sha256.clone()))
        .ok()
        .unwrap();
    approve(id, "1 minute").await;
    run("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{failure}','\"timestamp_unavailable\"'),
        dispatch_at=clock_timestamp()+interval '1 hour' WHERE org_id=$1 AND id=$2", id).await.unwrap();
    let why = "The timestamp service isn\u{2019}t available.";
    let (_, _, all) = fetch(f, author, &format!("/v1/orgs/{org}/folders/{folder}")).await;
    let all: Value = serde_json::from_slice(&all).unwrap();
    assert_eq!(
        (&all["counts"]["busy"], &all["counts"]["review"]),
        (&json!(0), &json!(1)),
        "{all}"
    );
    assert_eq!(all["files"][0]["status"], "awaiting_approval");
    assert_eq!(all["files"][0]["waiting_for"], why);
    let ask = json!({"files":[{"name":"Wait-Folder.ps1","sha256":sha256}]});
    let path = format!("/v1/orgs/{org}/projects/{project}/scripts/known");
    let known: Value = serde_json::from_str(&json_as(f, &path, author, ask).await.2).unwrap();
    assert_eq!(known["files"][0]["status"], "awaiting_approval", "{known}");
    assert_eq!(known["files"][0]["waiting_for"], why);
    // When both are due, new work goes before what has waited since yesterday.
    let fresh = approve(
        id_from(
            &upload(f, author, &[("Urgent.ps1", b"RISKY and urgent\r\n")])
                .await
                .1,
        ),
        "1 second",
    )
    .await;
    for (due, id) in [("1 hour", id), ("0 hours", fresh)] {
        sqlx::query("UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp()-$3::interval WHERE org_id=$1 AND id=$2")
            .bind(org).bind(id).bind(due).execute(&f.admin).await.unwrap();
    }
    assert_eq!(tenant.due_signing_jobs().await.unwrap(), [fresh, id]);
    brigalow_server::signing::recover_jobs(&back, org)
        .await
        .unwrap();
    for id in [fresh, id] {
        let done = finished(f, org, id).await;
        assert_eq!(done.state, brigalow_core::policy::RequestState::Signed);
    }
    let id = approved("Wait-Stop.ps1", "1 minute").await;
    run("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{failure}','\"timestamp_unavailable\"') WHERE org_id=$1 AND id=$2", id).await.unwrap();
    tenant
        .stop_waiting("script-reviewer", id, "Only a test")
        .await
        .unwrap();

    let cut_off = "UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{failure}','\"timestamp_unavailable\"'),
        dispatched=true, claim=gen_random_uuid(), dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2";
    // An approver who was only taken out of the group: Brigalow can't know, but nobody has confirmed them for 12 hours. The
    // file goes back to the reviewers instead of being signed. An hour less, and the approval still counts.
    let name = "script-reviewer";
    for (hours, signed) in [(11, true), (13, false)] {
        let file = format!("Wait-Left-{hours}.ps1");
        let sent = upload(f, author, &[(&file, b"RISKY while someone leaves\r\n")]).await;
        let id = id_from(&sent.1);
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
        run("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{policy,timestamp}','\"required\"') WHERE org_id=$1 AND id=$2", id).await.unwrap();
        let decided = tenant
            .decide(
                &brigalow_core::rbac::Principal {
                    actor: name.into(),
                    roles: [Role::Approver].into(),
                    ..tenant.intake(id).await.unwrap().unwrap().0.intake.principal
                },
                id,
                brigalow_core::approvals::Decision::Approve,
                None,
                true,
            )
            .await
            .unwrap();
        assert_eq!(decided.state, brigalow_core::policy::RequestState::Signing);
        run(cut_off, id).await.unwrap();
        // It was sent, checked and approved long ago, and the reviewers' time to decide has gone.
        run("UPDATE brigalow.script_intakes SET checked_at=clock_timestamp()-interval '30 hours' WHERE org_id=$1 AND id=$2", id).await.unwrap();
        run("UPDATE brigalow.approval_decisions SET decided_at=clock_timestamp()-interval '30 hours' WHERE org_id=$1 AND request_id=$2", id).await.unwrap();
        run("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{approval,expires_at}','1000000') WHERE org_id=$1 AND id=$2", id).await.unwrap();
        let seen = "UPDATE brigalow.people SET seen_at=clock_timestamp()-make_interval(hours=>$3) WHERE org_id=$1 AND actor=$2";
        sqlx::query(seen)
            .bind(org)
            .bind(name)
            .bind(hours)
            .execute(&f.admin)
            .await
            .unwrap();
        // Another one they approved waits for its own time, much later.
        let other = match signed {
            true => None,
            false => {
                let sent =
                    upload(f, author, &[("Wait-Too.ps1", b"RISKY and theirs too\r\n")]).await;
                let other = id_from(&sent.1);
                settle(f, author, other).await;
                run("UPDATE brigalow.sign_requests SET state='signing', dispatch_at=clock_timestamp()+interval '1 hour',
                         record=jsonb_set(jsonb_set(jsonb_set(record,'{state}','\"signing\"'),'{failure}','\"timestamp_unavailable\"'),
                             '{approval,decisions}','{\"script-reviewer\":\"approve\"}') WHERE org_id=$1 AND id=$2", other).await.unwrap();
                Some(other)
            }
        };
        brigalow_server::signing::recover_jobs(&back, org)
            .await
            .unwrap();
        let mut after = settle(f, author, id).await;
        for _ in 0..100 {
            if after["failure"].is_null() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            after = settle(f, author, id).await;
        }
        assert_eq!(
            after["status"],
            if signed {
                "signed"
            } else {
                "awaiting_approval"
            },
            "{after}"
        );
        if signed {
            continue;
        }
        assert_eq!(
            (&after["failure"], &after["waiting_for"]),
            (&Value::Null, &Value::Null)
        );
        let why: Value = sqlx::query_scalar("SELECT entry->'details' FROM brigalow.audit_entries WHERE org_id=$1 AND entry->>'subject'=$2::text AND entry->>'action'='approval.lapsed'")
            .bind(org).bind(id).fetch_one(&f.admin).await.unwrap();
        assert_eq!(why, json!({"approver":name,"reason":"not_confirmed"}));
        // It's looked at now as well, so the reviewers hear about both together.
        let other = other.unwrap();
        assert!(tenant.due_signing_jobs().await.unwrap().contains(&other));
        run("UPDATE brigalow.sign_requests SET state='expired', dispatch_at=NULL, closed_at=clock_timestamp(), record=jsonb_set(record,'{state}','\"expired\"') WHERE org_id=$1 AND id=$2", other).await.unwrap();
        // They're still an approver after all, and say so again.
        sqlx::query(seen)
            .bind(org)
            .bind(name)
            .bind(0)
            .execute(&f.admin)
            .await
            .unwrap();
        assert_eq!(approve_in_browser(f, reviewer, id).await.0, 303);
        // The server behind that page has no timestamp service.
        for _ in 0..100 {
            if !settle(f, author, id).await["waiting_for"].is_null() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        run("UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2", id).await.unwrap();
        brigalow_server::signing::recover_jobs(&back, org)
            .await
            .unwrap();
        let done = finished(f, org, id).await;
        assert_eq!(done.state, brigalow_core::policy::RequestState::Signed);
    }

    // A server that stopped in the middle of another try changes nothing.
    let id = approved("Wait-Restart.ps1", "1 minute").await;
    run(cut_off, id).await.unwrap();
    brigalow_server::signing::recover_jobs(&back, org)
        .await
        .unwrap();
    let done = finished(f, org, id).await;
    assert_eq!(done.state, brigalow_core::policy::RequestState::Signed);

    // Nor does one that stopped during the first try, once. A second time, somebody has to look: it may be this file.
    for (failure, state) in [("null", "signed"), ("\"signing_interrupted\"", "failed")] {
        let id = approved("Wait-First-Try.ps1", "1 minute").await;
        sqlx::query("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{failure}',$3::text::jsonb),
                         dispatched=true, claim=gen_random_uuid(), dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2")
            .bind(org).bind(id).bind(failure).execute(&f.admin).await.unwrap();
        brigalow_server::signing::recover_jobs(&back, org)
            .await
            .unwrap();
        let done = finished(f, org, id).await;
        assert_eq!(done.state.as_str(), state);
        let why = (state == "failed").then_some("signing_outcome_unknown");
        assert_eq!(done.failure.as_deref(), why);
    }

    // While it waits, it can still be stopped, even in the middle of another try. Then nothing signs it. The same goes for one
    // whose server stopped during the first try: the next server signs it, minutes later.
    let first_try = "UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{failure}','null'),
        dispatched=true, claim=gen_random_uuid(), dispatch_at=clock_timestamp() WHERE org_id=$1 AND id=$2";
    for (who, name, why, how) in [
        (reviewer, "Wait-Stopped.ps1", "approval_denied", cut_off),
        (author, "Wait-Taken-Back.ps1", "withdrawn", cut_off),
        (reviewer, "Wait-First.ps1", "approval_denied", first_try),
    ] {
        let id = approved(name, "2 minutes").await;
        run(how, id).await.unwrap();
        let page = format!("/orgs/{org}/scripts/{id}");
        let stop = |who: &(String, String)| {
            let (who, path) = (who.clone(), format!("{page}/stop"));
            async move {
                let body = format!("csrf={}&reason=Wrong+server", who.1);
                let kind = "application/x-www-form-urlencoded";
                folders::post(f, &who, &path, "https://brigalow.test", kind, body.into())
                    .await
                    .0
            }
        };
        let (_, _, shown) = fetch(f, who, &page).await;
        let shown = String::from_utf8_lossy(&shown).into_owned();
        assert!(
            shown.contains("Why shouldn\u{2019}t this be signed?")
                && shown.contains("Stop this file"),
            "{shown}"
        );
        assert!([403, 404].contains(&stop(other).await));
        assert_eq!(stop(who).await, 303);
        brigalow_server::signing::recover_jobs(&back, org)
            .await
            .unwrap();
        let done = finished(f, org, id).await;
        assert_eq!(
            (done.state, done.failure.as_deref()),
            (brigalow_core::policy::RequestState::Rejected, Some(why))
        );
        assert!(done.output.is_none());
        // A second time, there's nothing left to stop.
        assert_eq!(stop(admin).await, 422);
        let (_, _, shown) = fetch(f, who, &page).await;
        assert!(String::from_utf8_lossy(&shown).contains("Wrong server"));
    }

    let id = approved("Wait-Too-Long.ps1", "25 hours").await;
    run("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{approval,expires_at}','1000000') WHERE org_id=$1 AND id=$2", id).await.unwrap();
    run("UPDATE brigalow.script_intakes SET checked_at=clock_timestamp()-interval '26 hours' WHERE org_id=$1 AND id=$2", id).await.unwrap();
    brigalow_server::signing::recover_jobs(&away, org)
        .await
        .unwrap();
    let done = finished(f, org, id).await;
    assert_eq!(done.failure.as_deref(), Some("timestamp_unavailable"));
    assert_eq!(done.state, brigalow_core::policy::RequestState::Failed);
    run(
        "UPDATE brigalow.policies SET record=jsonb_set(record,'{timestamp}','\"disabled\"')
         WHERE org_id=$1 AND id=(SELECT policy_id FROM brigalow.sign_requests WHERE id=$2)",
        id,
    )
    .await
    .unwrap();
}
/// AT-SCR-15: files a server had in hand when it stopped are checked by the next one, from the start.
async fn a_restart_loses_nothing(f: &Fixture, service: &Service, author: &(String, String)) {
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    // Another copy of the server, with its own list of what it has in hand.
    let server = || {
        let fresh = Service {
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(3)),
            folder_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            program_turn: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            working: Default::default(),
            ..service.clone()
        };
        AppState {
            intake: Some(fresh),
            portal: Default::default(),
            workers: Default::default(),
            rate_limit: ROOMY,
            gates: Default::default(),
            notifications: Default::default(),
            tsa: None,
            keys: Some(f.keys.clone()),
            store: f.store.clone(),
            mode: Mode::Lab,
            identity: Some(f.identity.clone()),
        }
    };
    let resume = |state: AppState| async move {
        brigalow_server::intake::resume(&state, org).await.unwrap();
        state.intake.unwrap().working()
    };
    // Nobody has said anything about this file for a while.
    let quiet = |id: Uuid, starts: i16| async move {
        sqlx::query("UPDATE brigalow.script_intakes SET seen_at=clock_timestamp()-interval '3 minutes', starts=$3 WHERE org_id=$1 AND id=$2")
            .bind(org).bind(id).bind(starts).execute(&f.admin).await.unwrap();
    };
    let status = |id: Uuid| async move {
        let path = format!("/v1/orgs/{org}/scripts/{id}");
        let (_, _, body) = fetch(f, author, &path).await;
        serde_json::from_slice::<Value>(&body).unwrap()["status"].clone()
    };
    let every = service.checks_at_once;
    let stuck = service.slots.clone().acquire_many_owned(every).await;
    let (_, headers, _) = upload(f, author, &[("Resume.ps1", b"Get-Date\r\n")]).await;
    let id = id_from(&headers);

    // While its server keeps saying it has it, no other one takes it, however long it waits.
    sqlx::query("UPDATE brigalow.script_intakes SET created_at=created_at-interval '1 hour' WHERE org_id=$1 AND id=$2")
        .bind(org).bind(id).execute(&f.admin).await.unwrap();
    while !service.working().contains(&id) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tenant.keep_intakes(&service.working()).await.unwrap();
    assert!(!resume(server()).await.contains(&id));
    assert_eq!(status(id).await, "scanning");

    // That server stops without a word. Two minutes later another one checks the file and it's signed.
    quiet(id, 1).await;
    assert_eq!(resume(server()).await, [id]);
    assert_eq!(settle(f, author, id).await["status"], "signed");
    // If the first one wasn't really gone, it finds there's nothing left to do.
    drop(stuck);
    while service.working().contains(&id) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status(id).await, "signed");
    let log = tenant.audit_page(0, 5000).await.unwrap();
    let said = |action: &str, id: Uuid| {
        let about = log.iter().filter(|e| e.subject == id.to_string());
        about.filter(|e| e.action == action).count()
    };
    assert_eq!(
        (said("script.resumed", id), said("script.scanned", id)),
        (1, 1)
    );

    // One that's told to stop hands its files over, so nobody waits two minutes.
    let stopping = server();
    let slots = &stopping.intake.as_ref().unwrap().slots;
    let stuck = slots.clone().acquire_many_owned(3).await;
    let stuck_here = service.slots.clone().acquire_many_owned(every).await;
    let (_, headers, _) = upload(f, author, &[("Handed-Over.ps1", b"Get-Host\r\n")]).await;
    let id = id_from(&headers);
    let handed_over = id;
    quiet(id, 0).await;
    assert_eq!(resume(stopping.clone()).await, [id]);
    assert!(resume(server()).await.is_empty());
    brigalow_server::intake::let_go(&stopping).await;
    drop(stuck);
    assert_eq!(resume(server()).await, [id]);
    assert_eq!(settle(f, author, id).await["status"], "signed");

    // A file whose checks have been cut off three times might be the reason, so it isn't tried again.
    let (_, headers, _) = upload(f, author, &[("Trouble.ps1", b"Get-Item .\r\n")]).await;
    let id = id_from(&headers);
    quiet(id, 3).await;
    assert!(resume(server()).await.is_empty());
    tenant.expire_intakes(&[]).await.unwrap();
    assert_eq!(settle(f, author, id).await["status"], "failed");
    drop(stuck_here);

    // Stopped after deciding but before signing. The checks start again, instead of trusting half a job.
    let stuck_here = service.slots.clone().acquire_many_owned(every).await;
    let (_, headers, _) = upload(f, author, &[("Halfway.ps1", b"Get-Culture\r\n")]).await;
    let half = id_from(&headers);
    let done = tenant
        .intake_only(handed_over)
        .await
        .unwrap()
        .unwrap()
        .intake;
    let result = (
        done.report.unwrap(),
        done.verdict.unwrap(),
        done.compared.unwrap(),
    );
    tenant.finish_scan(half, Ok(result), None).await.unwrap();
    assert_eq!(status(half).await, "signing");
    assert!(resume(server()).await.is_empty());
    quiet(half, 1).await;
    assert_eq!(resume(server()).await, [half]);
    assert_eq!(settle(f, author, half).await["status"], "signed");
    drop(stuck_here);
    let log = tenant.audit_page(0, 5000).await.unwrap();
    let scans = log
        .iter()
        .filter(|e| e.subject == half.to_string() && e.action == "script.scanned");
    assert_eq!(scans.count(), 2);
}

/// AT-SCR-16: a reviewer sees what's different since the last version that was signed, and whether one was rejected,
/// but only from versions they may see. None of it hides the rest of the script.
async fn reviewers_see_what_changed(
    f: &Fixture,
    author: &(String, String),
    other: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let send = |who: (String, String), text: &'static [u8]| async move {
        let (_, headers, _) = upload(f, &who, &[("Get-Backups.ps1", text)]).await;
        let id = id_from(&headers);
        (id, settle(f, &who, id).await["status"].clone())
    };
    let page = |who: (String, String), id: Uuid| async move {
        let (status, _, body) = fetch(f, &who, &format!("/orgs/{org}/scripts/{id}")).await;
        assert_eq!(status, 200);
        String::from_utf8(body).unwrap()
    };
    let decide = |id: Uuid, how: Value| async move {
        let path = format!("/v1/orgs/{org}/requests/{id}/decisions");
        json_as(f, &path, reviewer, how).await.0.is_success()
    };
    let (changes, refused) = ("id=\"changes-heading\"", "id=\"refused-heading\"");
    let to = |id: Uuid| format!("/scripts/{id}\">the version signed");
    let (first, status) = send(author.clone(), b"Get-Date\r\nGet-ChildItem D:\\Backups\r\n").await;
    assert_eq!(status, "signed");
    assert!(!page(reviewer.clone(), first).await.contains(changes));

    let risky = b"Get-Date\r\nGet-ChildItem D:\\Backups\r\n# RISKY now\r\n";
    let (second, status) = send(author.clone(), risky).await;
    assert_eq!(status, "awaiting_approval");
    let seen = page(reviewer.clone(), second).await;
    for part in [
        "What changed since it was last signed",
        "1 line added, and none removed",
        "signed automatically",
        "Nobody has read that version.",
        ">New</span>",
        "href=\"#changes-heading\"",
        "data-mark=\"added\" value=\"3\"",
        // The whole script is still there.
        "id=\"L1\"",
        &to(first),
    ] {
        assert!(seen.contains(part), "{part}");
    }

    // A newer version sent while this one waits, so nobody approves the wrong one. The same file again isn't newer, and
    // nor is somebody else's.
    let newer = "id=\"newer-heading\"";
    let (again, _) = send(author.clone(), risky).await;
    send(other.clone(), b"Get-Date\r\n# RISKY, from someone else\r\n").await;
    assert!(!page(reviewer.clone(), second).await.contains(newer));
    let (better, status) = send(author.clone(), b"Get-Date\r\n# RISKY, but better\r\n").await;
    assert_eq!(status, "awaiting_approval");
    let link = format!("/orgs/{org}/scripts/{better}\">See the newer file");
    for old in [second, again] {
        let seen = page(reviewer.clone(), old).await;
        assert!(
            seen.contains(&link) && seen.contains("The same uploader has since sent another file")
        );
        let seen = page(author.clone(), old).await;
        assert!(seen.contains(&link) && seen.contains("You’ve since sent another file"));
    }
    assert!(!page(reviewer.clone(), better).await.contains(newer));
    // Going back to what it was makes the first one current again.
    let (back, _) = send(author.clone(), risky).await;
    assert!(!page(reviewer.clone(), second).await.contains(newer));
    assert!(page(reviewer.clone(), better).await.contains(newer));
    for id in [again, better, back] {
        assert!(decide(id, json!({"decision":"deny","reason":"Only a test."})).await);
    }

    // Rejected, then sent again. The next reviewer is told, and it's still compared with what was signed.
    let no = json!({"decision":"deny","reason":"Say which folder it lists."});
    assert!(decide(second, no).await);
    assert!(!page(reviewer.clone(), second).await.contains(newer));
    let approved = b"Get-Date\r\nGet-ChildItem E:\\Backups\r\n# RISKY\r\n";
    let (third, _) = send(author.clone(), approved).await;
    let seen = page(reviewer.clone(), third).await;
    assert!(
        seen.contains(refused)
            && seen.contains("Say which folder it lists.")
            && seen.contains(&to(first))
    );
    // Once a person approves one, that's what the next is compared with, and the rejection is history.
    // Times are to the second, and a tie counts as rejected.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(decide(third, json!({"decision":"approve"})).await);
    assert_eq!(settle(f, author, third).await["status"], "signed");
    let (fourth, _) = send(author.clone(), risky).await;
    let seen = page(reviewer.clone(), fourth).await;
    assert!(seen.contains(&to(third)) && seen.contains("approved by you"));
    assert!(!seen.contains(refused) && !seen.contains("Nobody has read"));

    // Someone else who sends a file with that name isn't told what's in the others, or that there are any.
    let (theirs, _) = send(other.clone(), risky).await;
    let seen = page(other.clone(), theirs).await;
    assert!(!seen.contains(changes) && !seen.contains(refused));
    assert!(page(reviewer.clone(), theirs).await.contains(changes));

    // In a folder, a file is compared with what was in the same place, whatever came by itself since. A file from
    // somewhere else in a folder is never used.
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let project = f.objects[0][0];
    let owner = tenant
        .intake_only(first)
        .await
        .unwrap()
        .unwrap()
        .intake
        .principal
        .actor;
    let folder = tenant
        .create_folder(&owner, project, "Tools", None, 9)
        .await
        .unwrap();
    let place = |id: Uuid, path: &'static str| async move {
        sqlx::query("UPDATE brigalow.script_intakes SET folder_id=$3, folder_path=$4 WHERE org_id=$1 AND id=$2")
            .bind(org).bind(id).bind(folder).bind(path).execute(&f.admin).await.unwrap();
    };
    place(first, "Nightly/Get-Backups.ps1").await;
    place(fourth, "nightly/get-backups.ps1").await;
    assert!(page(reviewer.clone(), fourth).await.contains(&to(first)));
    place(first, "Weekly/Get-Backups.ps1").await;
    assert!(page(reviewer.clone(), fourth).await.contains(&to(third)));

    // Once the approved copy is deleted, its record still says who approved it. A file with the same fingerprint is
    // that file, and any other is new. Either way, a person decides.
    let copy = |content: Option<&'static [u8]>| async move {
        let mut tx = f.admin.begin().await.unwrap();
        sqlx::query("SET LOCAL session_replication_role=replica")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE brigalow.script_intakes SET content=$2, deleted_at=CASE WHEN $2 IS NULL THEN clock_timestamp() END WHERE id=$1")
            .bind(third).bind(content).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    };
    copy(None).await;
    let seen = page(reviewer.clone(), fourth).await;
    for part in [
        &to(third),
        "approved by you",
        "it can\u{2019}t show what changed",
    ] {
        assert!(seen.contains(part), "{part}");
    }
    assert!(!seen.contains("approved before"));
    let (fifth, status) = send(author.clone(), approved).await;
    assert_eq!(status, "awaiting_approval");
    // One sent by itself may replace one that came in a folder. One from somewhere else in a folder doesn't.
    assert!(page(reviewer.clone(), fourth).await.contains(newer));
    place(fifth, "Weekly/Get-Backups.ps1").await;
    assert!(!page(reviewer.clone(), fourth).await.contains(newer));
    sqlx::query("UPDATE brigalow.script_intakes SET folder_id=NULL, folder_path=NULL WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(fifth)
        .execute(&f.admin)
        .await
        .unwrap();
    let seen = page(reviewer.clone(), fifth).await;
    assert_eq!(
        seen.matches("This exact file was approved before").count(),
        2
    );
    assert!(seen.contains(&to(third)) && seen.contains("kept its fingerprint"));
    let (theirs, _) = send(other.clone(), approved).await;
    assert!(!page(other.clone(), theirs)
        .await
        .contains("approved before"));
    copy(Some(approved)).await;
}

/// AT-SCR-17: the organisation chooses what's signed without a person: nothing, plain scripts, or Windows reports too.
async fn the_organisation_chooses_what_people_read(
    f: &Fixture,
    service: &Service,
    author: &(String, String),
) {
    let report = b"READS Get-Service\r\n";
    let (_, headers, _) = upload(f, author, &[("Get-Stopped.ps1", report)]).await;
    let asked = settle(f, author, id_from(&headers)).await;
    assert_eq!(asked["status"], "awaiting_approval");
    let signed = decided(f, service, author, report, WithoutReview::Reports).await;
    assert_eq!(signed["status"], "signed");
    assert!(signed["verdict"]["reasons"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("Only reads Windows details with Get-Service"));
    // With nothing signed unread, even the plainest script waits, and its page says why.
    let read = decided(f, service, author, b"Get-Date\r\n", WithoutReview::Nothing).await;
    assert_eq!(read["status"], "awaiting_approval");
    let path = format!(
        "/orgs/{}/scripts/{}",
        f.orgs[0],
        read["id"].as_str().unwrap()
    );
    let page = String::from_utf8(fetch(f, author, &path).await.2).unwrap();
    assert!(page.contains("Your organisation has a person read every script"));
    // A dangerous one is still blocked, whatever was chosen.
    let blocked = decided(f, service, author, b"VIRUS", WithoutReview::Nothing).await;
    assert_eq!(blocked["status"], "blocked");
    // Editors and pipelines are told how to fix what can be fixed, as the file's page says.
    assert_eq!(blocked["fixes"], json!([]));
    let fetches = decided(f, service, author, b"FETCHES", WithoutReview::Plain).await;
    assert_eq!(fetches["status"], "blocked");
    let fix = "Download that code yourself, read it, put it in your script and upload the result.";
    assert_eq!(
        fetches["fixes"],
        json!([{"rule":"download-and-run","line":1,"fix":fix}])
    );
    assert_eq!(read["fixes"], json!([]));
}
/// AT-WIN-02: with a Windows sandbox, a script that only reads Windows details is tried there. If it does nothing else, it
/// doesn't need a person. Everything that goes wrong leaves it to one, as before.
async fn scripts_are_tried_on_windows(
    f: &Fixture,
    service: &Service,
    author: &(String, String),
    url: String,
) {
    let scanner = tokio::task::spawn_blocking(move || {
        Scanner::new(Target::Http {
            url: url.parse().unwrap(),
            windows: Some(url.parse().unwrap()),
            token: "sandbox-token".to_string().into(),
        })
        .unwrap()
    })
    .await
    .unwrap();
    let service = Service {
        scanner: std::sync::Arc::new(scanner),
        ..service.clone()
    };
    let plain = WithoutReview::Plain;
    let tried = decided(f, &service, author, b"READS Get-Service\r\n#1\r\n", plain).await;
    assert_eq!(tried["status"], "signed");
    assert_eq!(tried["report"]["windows"]["tried"], json!(["Get-Service"]));
    slow_on_windows_is_not_stuck(f, author, tried["id"].as_str().unwrap().parse().unwrap()).await;
    let said = tried["verdict"]["reasons"][0]["detail"].as_str().unwrap();
    assert!(
        said.contains("Tried on Windows, where these only read details: Get-Service"),
        "{said}"
    );
    // The page shows what it ran, and nothing in that can become part of the page.
    let path = format!(
        "/orgs/{}/scripts/{}",
        f.orgs[0],
        tried["id"].as_str().unwrap()
    );
    let page = String::from_utf8(fetch(f, author, &path).await.2).unwrap();
    assert!(page.contains("What it ran on Windows") && !page.contains("<i>Spooler"));
    // The daily look knows it was tried, so it doesn't ask for a reviewer the next day.
    let id: Uuid = tried["id"].as_str().unwrap().parse().unwrap();
    let kept: Value = sqlx::query_scalar(
        "SELECT record->'report'->'windows'->'tried' FROM brigalow.script_intakes WHERE org_id=$1 AND id=$2",
    )
    .bind(f.orgs[0])
    .bind(id)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(kept, json!(["Get-Service"]));
    for (script, choice, why) in [
        // It started a program.
        (
            &b"READS BUSY\r\n"[..],
            plain,
            "Started a process on Windows: cmd.exe",
        ),
        // The Windows sandbox broke, so nothing is known.
        (
            b"READS NO-WINDOWS\r\n",
            plain,
            "couldn\u{2019}t be tested in the sandbox: Get-Service",
        ),
        // The code rules found something, and behaving on Windows doesn't clear that.
        (b"READS RISKY\r\n", plain, "changes things"),
        // People read everything here, whatever happened.
        (
            b"READS #2\r\n",
            WithoutReview::Nothing,
            "has a person read every script",
        ),
    ] {
        let asked = decided(f, &service, author, script, choice).await;
        assert_eq!(asked["status"], "awaiting_approval", "{why}");
        let reasons = asked["verdict"]["reasons"].to_string();
        assert!(reasons.contains(why), "{why}: {reasons}");
    }
    // One that fails is bad luck. Three in a row, and the Overview says so, until one works again.
    let down = || async {
        f.store
            .whole(f.orgs[0], brigalow_store::Why::Tests)
            .daily()
            .await
            .unwrap()
            .windows_down
    };
    for n in 1..=3 {
        assert!(!down().await, "{n}");
        let script = format!("READS NO-WINDOWS #{n}\r\n");
        decided(f, &service, author, script.as_bytes(), plain).await;
    }
    assert!(down().await);
    decided(f, &service, author, b"READS #4\r\n", plain).await;
    assert!(!down().await);
    // One with nothing Windows-only in it isn't sent there.
    let simple = decided(f, &service, author, b"Get-Date #3\r\n", plain).await;
    assert_eq!(simple["status"], "signed");
    assert!(simple["report"].get("windows").is_none());
}
/// Windows takes far longer than the other checks, so a script that's there isn't called stuck until 45 minutes have gone.
async fn slow_on_windows_is_not_stuck(f: &Fixture, author: &(String, String), id: Uuid) {
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let set = |sql: &'static str| sqlx::query(sql).bind(org).bind(id).execute(&f.admin);
    let slow = || async {
        let daily = tenant.daily().await.unwrap();
        daily.slow.iter().any(|(file, _)| *file == id)
    };
    let sent: bool = sqlx::query_scalar(
        "SELECT windows_at IS NOT NULL FROM brigalow.script_intakes WHERE org_id=$1 AND id=$2",
    )
    .bind(org)
    .bind(id)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert!(sent && !tenant.on_windows(id).await.unwrap());
    // As if it were still being checked. This server has it in hand, so nothing else takes it.
    set("UPDATE brigalow.script_intakes SET state='scanning', record=jsonb_set(record,'{state}','\"scanning\"'), seen_at=clock_timestamp()+interval '1 hour',
         created_at=created_at-interval '20 minutes' WHERE org_id=$1 AND id=$2").await.unwrap();
    assert!(tenant.on_windows(id).await.unwrap() && !slow().await);
    let page = fetch(f, author, &format!("/orgs/{org}/scripts/{id}"))
        .await
        .2;
    let page = String::from_utf8(page).unwrap();
    assert!(
        page.contains("being tried on Windows") && !page.contains("usually takes a few minutes")
    );
    set("UPDATE brigalow.script_intakes SET windows_at=windows_at-interval '46 minutes' WHERE org_id=$1 AND id=$2").await.unwrap();
    assert!(slow().await);
    set("UPDATE brigalow.script_intakes SET windows_at=NULL WHERE org_id=$1 AND id=$2")
        .await
        .unwrap();
    assert!(slow().await && !tenant.on_windows(id).await.unwrap());
    set("UPDATE brigalow.script_intakes SET state='submitted', record=jsonb_set(record,'{state}','\"submitted\"'), seen_at=clock_timestamp(),
         created_at=created_at+interval '20 minutes', windows_at=clock_timestamp() WHERE org_id=$1 AND id=$2").await.unwrap();
}
/// AT-SCR-20: PowerShell won't load a module until these are signed too. The code in them runs whenever someone uses it.
async fn formatting_files_need_a_person(
    f: &Fixture,
    author: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let file = b"<Types><Type><Name>A</Name><Members><ScriptProperty><Name>B</Name><GetScriptBlock>$this.C * 2</GetScriptBlock></ScriptProperty></Members></Type></Types>\r\n";
    let (_, headers, _) = upload(f, author, &[("Demo.types.ps1xml", file)]).await;
    let id = id_from(&headers);
    // Nothing was found, and a harmless script would be signed by now.
    assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    let page = fetch(f, reviewer, &format!("/orgs/{org}/scripts/{id}"))
        .await
        .2;
    let page = String::from_utf8(page).unwrap();
    assert!(
        page.contains("A person approves every formatting file") && page.contains("$this.C * 2")
    );
    assert!(page.contains("Not run. PowerShell only runs the code in it when it shows something"));
    let decide = |who: &(String, String)| {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/orgs/{org}/requests/{id}/decisions"))
            .header("origin", "https://brigalow.test")
            .header("cookie", &who.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={}&decision=approve", who.1)))
            .unwrap();
        async move { f.router.clone().oneshot(request).await.unwrap().status() }
    };
    assert_eq!(decide(author).await, StatusCode::FORBIDDEN);
    decide(reviewer).await;
    assert_eq!(settle(f, author, id).await["status"], "signed");
    let signed = fetch(f, author, &format!("/orgs/{org}/scripts/{id}/download"))
        .await
        .2;
    assert!(
        signed.starts_with(file) && signed.ends_with(b"<!-- SIG # End signature block -->\r\n")
    );
    // A signed one can't be sent back in, and neither can one that isn't whole.
    for (name, content, why) in [
        ("Demo.types.ps1xml", signed.as_slice(), "already signed"),
        ("Half.ps1xml", b"<Types><Type>".as_slice(), "complete XML"),
        ("Script.ps1xml", b"Get-Date\r\n", "complete XML"),
        (
            "Entity.ps1xml",
            b"<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>",
            "complete XML",
        ),
    ] {
        let (status, _, html) = upload(f, author, &[(name, content)]).await;
        assert!(status == 422 && html.contains(why), "{name}");
    }
}
/// Another server for the same database.
pub(crate) fn state(f: &Fixture, service: Service) -> AppState {
    AppState {
        intake: Some(service),
        portal: Default::default(),
        workers: Default::default(),
        rate_limit: ROOMY,
        gates: Default::default(),
        notifications: Default::default(),
        tsa: None,
        keys: Some(f.keys.clone()),
        store: f.store.clone(),
        mode: Mode::Lab,
        identity: Some(f.identity.clone()),
    }
}
/// Uploads a script, and has it checked by a server with this choice made.
async fn decided(
    f: &Fixture,
    service: &Service,
    author: &(String, String),
    script: &[u8],
    choice: WithoutReview,
) -> Value {
    let bindings = service.bindings.iter().cloned().map(|b| Binding {
        without_review: choice,
        ..b
    });
    // The usual server is too busy to start on it.
    let every = service.checks_at_once;
    let stuck = service.slots.clone().acquire_many_owned(every).await;
    let (_, headers, _) = upload(f, author, &[("Get-Running.ps1", script)]).await;
    let id = id_from(&headers);
    sqlx::query("UPDATE brigalow.script_intakes SET seen_at=clock_timestamp()-interval '3 minutes' WHERE org_id=$1 AND id=$2")
        .bind(f.orgs[0]).bind(id).execute(&f.admin).await.unwrap();
    let chosen = state(
        f,
        Service {
            bindings: std::sync::Arc::new(bindings.collect()),
            slots: std::sync::Arc::new(tokio::sync::Semaphore::new(3)),
            working: Default::default(),
            ..service.clone()
        },
    );
    brigalow_server::intake::resume(&chosen, f.orgs[0])
        .await
        .unwrap();
    let result = settle(f, author, id).await;
    drop(stuck);
    result
}

/// AT-REG-01: every signed file can be found, with who approved it, or that nobody read it.
async fn every_signed_file_is_listed(
    f: &Fixture,
    author: &(String, String),
    other: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let read = |who: &(String, String), query: String| {
        let who = who.clone();
        async move {
            let (status, _, page) = fetch(f, &who, &format!("/orgs/{org}/signed{query}")).await;
            assert_eq!(status, 200, "{query}");
            String::from_utf8(page).unwrap()
        }
    };
    /// The file, whether a person approved it, and the key.
    type Signed = (Uuid, bool, Option<Uuid>);
    let expect: Vec<Signed> = sqlx::query_as(
        "SELECT r.id, jsonb_typeof(r.record->'approval')='object', (r.record->'policy'->>'key')::uuid
         FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
         WHERE r.org_id=$1 AND r.state='signed' ORDER BY r.closed_at DESC, r.id DESC",
    )
    .bind(org)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let unread = expect.iter().filter(|e| !e.1).count();
    assert!(
        unread > 0 && unread < expect.len(),
        "{unread} of {}",
        expect.len()
    );
    let listed = |page: &str| -> Vec<Uuid> {
        let links = page.split("class=\"cell-link\" href=\"").skip(1);
        links
            .map(|l| {
                l.split('"')
                    .next()
                    .unwrap()
                    .rsplit('/')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap()
            })
            .collect()
    };
    // Someone who finds a signed copy on a computer has its fingerprint, which isn't the original's.
    let mine: (Uuid, String) = sqlx::query_as(
        "SELECT i.id, i.record->>'sha256' FROM brigalow.script_intakes i JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
         LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
         WHERE i.org_id=$1 AND r.state='signed' AND i.submitter='script-author' AND c.stopped_reason IS NULL AND i.content IS NOT NULL
         ORDER BY r.closed_at DESC LIMIT 1",
    )
    .bind(org)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    let (status, _, copy) = fetch(
        f,
        author,
        &format!("/orgs/{org}/scripts/{}/download", mine.0),
    )
    .await;
    assert_eq!(status, 200);
    let of_copy = {
        use sha2::Digest;
        format!("{:X}", sha2::Sha256::digest(&copy))
    };
    assert_ne!(of_copy.to_lowercase(), mine.1);
    for (who, print, found) in [
        // PowerShell gives it in capitals.
        (reviewer, of_copy.clone(), true),
        (author, of_copy.to_lowercase(), true),
        (reviewer, mine.1.clone(), true),
        // It isn't theirs, and part of one could be anything.
        (other, of_copy.clone(), false),
        (reviewer, of_copy[..40].to_string(), false),
        (reviewer, "0".repeat(64), false),
    ] {
        let page = read(who, format!("?q={print}")).await;
        assert_eq!(listed(&page).contains(&mine.0), found, "{print}");
        assert_eq!(
            page.contains("has this SHA-256, before or after it was signed"),
            !found && print.len() == 64,
            "{print}"
        );
        let (_, _, scripts) =
            fetch(f, who, &format!("/orgs/{org}/scripts?show=all&q={print}")).await;
        let link = format!("/scripts/{}\"", mine.0);
        assert_eq!(
            String::from_utf8(scripts).unwrap().contains(&link),
            found,
            "{print}"
        );
    }
    // Someone else's might exist, and this can't say so. It says it's possible either way.
    for print in [of_copy.clone(), "0".repeat(64)] {
        let page = read(other, format!("?q={print}")).await;
        assert!(
            page.contains("No signed file of yours has")
                && page.contains("uploaded by someone else")
        );
        assert!(page.contains("See if it was uploaded but not signed"));
    }
    let narrowed = read(reviewer, format!("?read=blocked&q={of_copy}")).await;
    assert!(narrowed.contains("in this list has this SHA-256"));
    assert!(narrowed.contains("Search every signed file"));
    // Every one, newest first, and the two groups split them exactly.
    let ids = |keep: &dyn Fn(&Signed) -> bool| -> Vec<Uuid> {
        expect.iter().filter(|e| keep(e)).map(|e| e.0).collect()
    };
    let all = read(reviewer, String::new()).await;
    assert_eq!(listed(&all), ids(&|_| true));
    assert!(all.contains(&format!("{} files", expect.len())));
    assert_eq!(
        listed(&read(reviewer, "?read=yes".into()).await),
        ids(&|e| e.1)
    );
    let page = read(reviewer, "?read=no".into()).await;
    assert_eq!(listed(&page), ids(&|e| !e.1));
    assert!(page.contains(&format!("{unread} file")));
    // Everything one person approved, for when someone else might have used their account.
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let named = tenant.remember_person(
        "script-reviewer",
        "Rae Viewer",
        Some("rae@example.test"),
        &[Role::Approver],
    );
    named.await.unwrap();
    let approved: Vec<Uuid> = sqlx::query_scalar(
        "SELECT request_id FROM brigalow.approval_decisions WHERE org_id=$1 AND actor='script-reviewer' AND decision='approve'",
    )
    .bind(org)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let theirs = ids(&|e| approved.contains(&e.0));
    assert!(!theirs.is_empty() && theirs.len() < expect.len());
    for q in ["?q=rae%20view", "?q=RAE@example"] {
        assert_eq!(listed(&read(reviewer, q.into()).await), theirs, "{q}");
    }
    // One key's files, for when a key might have been stolen.
    let key = expect[0].2.unwrap();
    let page = read(reviewer, format!("?key={key}")).await;
    assert_eq!(listed(&page), ids(&|e| e.2 == Some(key)));
    let page = read(reviewer, format!("?key={}", Uuid::new_v4())).await;
    assert!(listed(&page).is_empty() && page.contains("Nothing matches"));
    // Files with no timestamp stop working when the certificate expires, so someone has to be able to list them.
    let stamp = |id: Uuid, value: &'static str| {
        sqlx::query("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{timestamp}',$3::jsonb) WHERE org_id=$1 AND id=$2")
            .bind(org)
            .bind(id)
            .bind(value)
            .execute(&f.admin)
    };
    let bare: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM brigalow.sign_requests WHERE org_id=$1 AND jsonb_typeof(record->'timestamp') IS DISTINCT FROM 'array'",
    )
    .bind(org)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let one = ids(&|e| e.2 == Some(key) && bare.contains(&e.0))[0];
    // Its own page says so as well, and stops saying it once there's a timestamp.
    let own = |id: Uuid| {
        let path = format!("/orgs/{org}/scripts/{id}");
        async move { String::from_utf8(fetch(f, reviewer, &path).await.2).unwrap() }
    };
    assert!(own(one).await.contains("It has no timestamp"));
    stamp(one, "[1]").await.unwrap();
    let stamped = own(one).await;
    assert!(stamped.contains("It has a timestamp") && !stamped.contains("Stops working"));
    let page = read(reviewer, "?timestamp=no".into()).await;
    assert_eq!(listed(&page), ids(&|e| bare.contains(&e.0) && e.0 != one));
    assert!(page.contains("Only files with no timestamp"));
    let page = read(reviewer, format!("?key={key}&timestamp=no")).await;
    let left = ids(&|e| e.2 == Some(key) && bare.contains(&e.0) && e.0 != one);
    assert_eq!(listed(&page), left);
    // The key's page has the same number.
    let find = |unstamped| brigalow_store::register::Find {
        key: Some(key),
        unstamped,
        ..Default::default()
    };
    let count = tenant.count_signed(&find(true)).await.unwrap().0;
    assert_eq!(count, left.len() as i64);
    assert!(tenant.count_signed(&find(false)).await.unwrap().0 > count);
    stamp(one, "null").await.unwrap();
    // A page starts after the last one on the page before.
    let page = read(reviewer, format!("?after={}", expect[1].0)).await;
    assert_eq!(listed(&page), ids(&|_| true)[2..]);
    // Dates, and an address somebody made up.
    assert!(listed(&read(reviewer, "?to=2020-01-01".into()).await).is_empty());
    assert_eq!(
        listed(&read(reviewer, "?from=2020-01-01".into()).await).len(),
        expect.len()
    );
    for wrong in [
        "?read=maybe",
        "?timestamp=maybe",
        "?key=nonsense",
        "?after=nonsense",
    ] {
        let (status, ..) = fetch(f, reviewer, &format!("/orgs/{org}/signed{wrong}")).await;
        assert_eq!(status, 400, "{wrong}");
    }
    // People who only upload see their own, in the spreadsheet too. Other organisations see nothing.
    let mine = listed(&read(author, String::new()).await);
    assert!(!mine.is_empty());
    assert!(listed(&read(other, String::new()).await)
        .iter()
        .all(|id| !mine.contains(id)));
    let (status, ..) = fetch(f, reviewer, &format!("/orgs/{}/signed", f.orgs[1])).await;
    assert!(status == 401 || status == 403 || status == 404, "{status}");
    let sheet = |who: &(String, String), query: &str| {
        let (who, path) = (who.clone(), format!("/orgs/{org}/signed/export{query}"));
        async move {
            let (status, headers, bytes) = fetch(f, &who, &path).await;
            assert_eq!(status, 200);
            assert_eq!(headers["content-type"], "text/csv; charset=utf-8");
            String::from_utf8(bytes).unwrap()
        }
    };
    let everything = sheet(reviewer, "").await;
    for (id, ..) in &expect {
        assert!(everything.contains(&format!("/scripts/{id}\"")), "{id}");
    }
    assert_eq!(everything.matches("Automatic checks only").count(), unread);
    assert!(!everything.contains("\"You\""));
    let own = sheet(author, "").await;
    assert_eq!(own.matches("/scripts/").count(), mine.len());
    assert_eq!(
        sheet(reviewer, "?read=no")
            .await
            .matches("/scripts/")
            .count(),
        unread
    );
    let entries = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 5000)
        .await
        .unwrap();
    let taken = entries
        .iter()
        .filter(|e| e.action == "script.register_exported");
    assert_eq!(taken.count(), 3);
}

/// AT-SCR-08: choosing part of the list finds old uploads too, and agrees with what each file's status says.
async fn each_part_of_the_list_goes_all_the_way_back(f: &Fixture, reviewer: &(String, String)) {
    use brigalow_store::intake::Group;
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    // More than one page of files that are still being checked, only for this.
    sqlx::query(
        "INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record)
         SELECT i.org_id, n.id, i.project_id, 'filler', 'x', 'scanning',
                i.record || jsonb_build_object('id',n.id,'state','scanning')
         FROM (SELECT * FROM brigalow.script_intakes WHERE org_id=$1 LIMIT 1) i
         CROSS JOIN (SELECT gen_random_uuid() AS id FROM generate_series(1,101)) n",
    )
    .bind(org)
    .execute(&f.admin)
    .await
    .unwrap();
    let sizes = tenant.group_sizes(None, None).await.unwrap();
    assert!(sizes.iter().any(|(g, n)| *g == Group::Busy && *n >= 101));
    let mut kinds = 0;
    for group in Group::EVERY {
        let listed = tenant.intakes(None, None, Some(group)).await.unwrap();
        let size = sizes.iter().find(|(g, _)| *g == group).map_or(0, |g| g.1);
        assert_eq!(listed.len() as i64, size.min(100), "{group:?}");
        for upload in listed.iter().take(40) {
            let path = format!("/v1/orgs/{org}/scripts/{}", upload.intake.id);
            let answer: Value = serde_json::from_slice(&fetch(f, reviewer, &path).await.2).unwrap();
            let expected = match answer["status"].as_str().unwrap() {
                _ if answer["blocked_since_signed"] == json!(true) => Group::Signed,
                "signed" => Group::Signed,
                "awaiting_approval" => Group::Review,
                "scanning" | "signing" | "gating" => Group::Busy,
                _ => Group::Stopped,
            };
            assert_eq!(expected, group, "{answer}");
            kinds += 1;
        }
    }
    assert!(kinds > 40);
    // The oldest one that wasn't signed is on its own part of the list, though the whole list doesn't go back that far.
    let stopped = tenant
        .intakes(None, None, Some(Group::Stopped))
        .await
        .unwrap();
    assert!(stopped.len() < 100);
    let oldest = stopped.last().unwrap().intake.id;
    let sql = "UPDATE brigalow.script_intakes SET created_at=created_at-interval '1 year' WHERE org_id=$1 AND id=$2";
    let done = sqlx::query(sql).bind(org).bind(oldest).execute(&f.admin);
    assert_eq!(done.await.unwrap().rows_affected(), 1);
    for (show, there) in [("all", false), ("signed", false), ("stopped", true)] {
        let page = fetch(f, reviewer, &format!("/orgs/{org}/scripts?show={show}")).await;
        let page = String::from_utf8(page.2).unwrap();
        assert_eq!(page.contains(&oldest.to_string()), there, "{show}");
        assert!(page.contains(&format!("Not signed <span>{}</span>", stopped.len())));
    }
    let gone =
        sqlx::query("DELETE FROM brigalow.script_intakes WHERE org_id=$1 AND submitter='filler'");
    assert_eq!(
        gone.bind(org)
            .execute(&f.admin)
            .await
            .unwrap()
            .rows_affected(),
        101
    );
}
/// AT-DAY-01: an administrator sees what they'd otherwise go looking for each day.
async fn the_overview_has_the_daily_check(
    f: &Fixture,
    author: &(String, String),
    admin: &(String, String),
) {
    let org = f.orgs[0];
    let count = || async {
        f.store
            .whole(org, brigalow_store::Why::Tests)
            .daily()
            .await
            .unwrap()
    };
    let send = |name: &'static str, text: &'static str| async move {
        let id = id_from(&upload(f, author, &[(name, text.as_bytes())]).await.1);
        settle(f, author, id).await;
        id
    };
    let change = |sql: &'static str, id: Uuid| async move {
        let done = sqlx::query(sql).bind(org).bind(id).execute(&f.admin).await;
        assert_eq!(done.unwrap().rows_affected(), 1);
    };
    let before = count().await;
    let one = send("Daily.ps1", "CRASH").await;
    assert_eq!(count().await.unfinished[0], (one, "Daily.ps1".into()));
    assert_eq!(count().await.unfinished.len(), before.unfinished.len() + 1);
    // It stops counting when someone uploads it again, and after three days.
    send("DAILY.ps1", "Get-Date").await;
    assert_eq!(count().await.unfinished.len(), before.unfinished.len());
    send("Daily-Old.ps1", "CRASH").await;
    let two = send("Daily-Old.ps1", "CRASH again").await;
    assert_eq!(count().await.unfinished.len(), before.unfinished.len() + 1);
    change("UPDATE brigalow.script_intakes SET created_at=created_at-interval '4 days' WHERE org_id=$1 AND id=$2", two).await;
    let after = count().await;
    // The one before it hasn't been uploaded again since, so it counts instead.
    assert_eq!(after.unfinished.len(), before.unfinished.len() + 1);

    // One that's been checking for too long. Files in a folder take turns, so they don't count.
    change("UPDATE brigalow.script_intakes SET state='scanning', record=jsonb_set(record,'{state}','\"scanning\"'), created_at=clock_timestamp()-interval '14 minutes' WHERE org_id=$1 AND id=$2", one).await;
    assert_eq!(count().await.slow.len(), before.slow.len());
    change("UPDATE brigalow.script_intakes SET created_at=clock_timestamp()-interval '16 minutes' WHERE org_id=$1 AND id=$2", one).await;
    assert_eq!(count().await.slow.len(), before.slow.len() + 1);

    // Reviewers get ten minutes here, so a new request isn't close to closing until half of that has gone.
    let risky = send("Daily-Risky.ps1", "RISKY today").await;
    assert_eq!(count().await.closing, before.closing);
    for (allowed, left, counts) in [
        (600, 60, 1),
        (86_400, 80_000, 0),
        (86_400, 40_000, 1),
        (604_800, 90_000, 0),
        (604_800, 80_000, 1),
        (604_800, -5, 0),
        (604_800, 3_600, 1),
    ] {
        let sql = "UPDATE brigalow.sign_requests SET record=jsonb_set(jsonb_set(record,'{approval,rule,ttl_seconds}',to_jsonb($3::bigint)),'{approval,expires_at}',to_jsonb(extract(epoch FROM clock_timestamp())::bigint+$4)) WHERE org_id=$1 AND id=$2";
        let done = sqlx::query(sql)
            .bind(org)
            .bind(risky)
            .bind(allowed)
            .bind(left);
        assert_eq!(done.execute(&f.admin).await.unwrap().rows_affected(), 1);
        let now = count().await.closing;
        assert_eq!(
            now,
            before.closing + counts,
            "{left} seconds left of {allowed}"
        );
    }

    let page = |who: &(String, String)| {
        let who = who.clone();
        async move {
            let page = fetch(f, &who, &format!("/orgs/{org}")).await;
            String::from_utf8(page.2).unwrap()
        }
    };
    // A token that's about to end, for administrators only, until it's turned off.
    let principal = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: format!("api:{}", Uuid::new_v4()),
        roles: vec![Role::Submitter],
        scope: Some(brigalow_core::rbac::Scope {
            project: f.objects[0][0],
            policy: f.objects[0][2],
        }),
        human: false,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let hash = brigalow_server::auth::hash(&principal.actor);
    let ends = brigalow_server::auth::now() + 4 * 86_400;
    let token = tenant
        .issue_credential(&hash, &principal, None, ends, "script-admin")
        .await;
    let token = token.unwrap();
    let said = "1 API token stops working within 5 days";
    assert!(!page(admin).await.contains("working within 5 days"));
    change(
        "UPDATE brigalow.credentials SET made_at=NULL WHERE org_id=$1 AND id=$2",
        token,
    )
    .await;
    assert!(page(admin).await.contains(said));
    assert!(!page(author).await.contains("working within 5 days"));
    tenant
        .revoke_credential(token, "script-admin")
        .await
        .unwrap();
    assert!(!page(admin).await.contains("working within 5 days"));
    // The list of malware only gets newer when someone builds the sandbox again.
    let checked = send("Daily-List.ps1", "Get-Date").await;
    for (days, old) in [(12, true), (3, false)] {
        let sql = "UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{report,antivirus,engine}',
            to_jsonb('ClamAV 1.4.6/28221/'||to_char((clock_timestamp()-make_interval(days=>$3)) AT TIME ZONE 'UTC','Dy Mon DD HH24:MI:SS YYYY')))
            WHERE org_id=$1 AND id=$2";
        let done = sqlx::query(sql).bind(org).bind(checked).bind(days);
        assert_eq!(done.execute(&f.admin).await.unwrap().rows_affected(), 1);
        let said = "The list of known malware is 12 days old";
        assert_eq!(page(admin).await.contains(said), old);
        assert!(!page(author).await.contains(said));
    }
    let headings = ["closing-heading", "slow-heading", "unfinished-heading"];
    let (theirs, ours) = (page(author).await, page(admin).await);
    // It's named, however many uploads there have been since.
    assert!(ours.contains(&format!("/scripts/{one}\">Daily.ps1</a>")));
    assert!(headings
        .iter()
        .all(|h| ours.contains(h) && !theirs.contains(h)));
    change(
        "UPDATE brigalow.script_intakes SET state='failed', record=jsonb_set(record,'{state}','\"failed\"') WHERE org_id=$1 AND id=$2",
        one,
    )
    .await;
    // So later tests don't find them.
    change("UPDATE brigalow.sign_requests SET state='expired', closed_at=clock_timestamp(), record=jsonb_set(record,'{state}','\"expired\"') WHERE org_id=$1 AND id=$2", risky).await;
}
/// AT-AGN-01: signed files are looked at again with newer rules and a newer list of malware.
async fn signed_files_are_looked_at_again(
    f: &Fixture,
    service: &Service,
    author: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let mut ids = vec![];
    for name in [
        "Later-Virus.ps1",
        "Later-Risky.ps1",
        "Later-Slow.ps1",
        "Later-Fine.ps1",
        "Later-Stop.ps1",
    ] {
        let script = format!("Write-Output '{name}'\r\n");
        let (_, headers, _) = upload(f, author, &[(name, script.as_bytes())]).await;
        let id = id_from(&headers);
        assert_eq!(settle(f, author, id).await["status"], "signed");
        ids.push(id);
    }
    let [virus, risky, slow, fine, stop] = ids[..] else {
        panic!()
    };
    let server = state(f, service.clone());
    use brigalow_server::again::Turn;
    let look = || brigalow_server::again::look(&server, org);
    let nothing = Ok(Turn::Nothing);
    // One that didn't finish gets a turn by itself, so a day can take a few.
    let look_at_all = || async {
        assert_eq!(look().await, Ok(Turn::Looked));
        for _ in 0..5 {
            if look().await == Ok(Turn::Nothing) {
                return;
            }
        }
        panic!("it never ran out of files to look at");
    };
    let age = |table: &'static str, column: &'static str, key: &'static str| {
        let ids = ids.clone();
        async move {
            let sql = format!("UPDATE brigalow.{table} SET {column}={column}-interval '1 day' WHERE org_id=$1 AND {key}=ANY($2)");
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(org)
                .bind(ids)
                .execute(&f.admin)
                .await
                .unwrap();
        }
    };
    let page = |who: &(String, String), id: Uuid| {
        let who = who.clone();
        async move {
            let page = fetch(f, &who, &format!("/orgs/{org}/scripts/{id}")).await;
            String::from_utf8(page.2).unwrap()
        }
    };
    let download = |id: Uuid, which: &'static str| async move {
        let path = format!("/orgs/{org}/scripts/{id}/{which}");
        fetch(f, author, &path).await.0
    };
    let news = || async {
        let entries = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .audit_page(0, 5000)
            .await
            .unwrap();
        let of = |action: &str| entries.iter().filter(|e| e.action == action).count();
        [
            of("script.found_later"),
            of("script.cleared_later"),
            of("script.read_later"),
            of("script.stopped"),
        ]
    };
    // Which of the five are in a list.
    let listed = |path: &'static str| {
        let ids = ids.clone();
        async move {
            let list = fetch(f, reviewer, &format!("/orgs/{org}/{path}")).await;
            let list = String::from_utf8(list.2).unwrap();
            let on = ids.iter().map(|id| list.contains(&id.to_string()));
            on.collect::<Vec<_>>()
        }
    };
    let (to_read, blocked) = ("signed?read=review", "signed?read=blocked");
    const NONE: [bool; 5] = [false; 5];
    // They've only just been checked, so there's nothing to do.
    assert_eq!(look().await, nothing);
    let again = |id: Uuid| async move {
        f.store
            .whole(org, brigalow_store::Why::Tests)
            .last_look(id)
            .await
            .unwrap()
    };
    assert!(again(fine).await.is_none() && !page(author, fine).await.contains("Checked again"));
    assert_eq!(
        (listed(to_read).await, listed(blocked).await),
        (NONE.into(), NONE.into())
    );

    // A day later, with a newer sandbox.
    age("sign_requests", "closed_at", "id").await;
    NEWS.lock().unwrap().1 = vec![
        ("Later-Virus.ps1", "virus"),
        ("Later-Risky.ps1", "risky"),
        ("Later-Slow.ps1", "slow"),
        ("Later-Stop.ps1", "risky"),
    ];
    look_at_all().await;
    assert_eq!(news().await, [3, 0, 0, 0]);
    // Its page and the spreadsheet say when, and don't call one that couldn't finish checked.
    assert!(again(fine).await.unwrap().finished && !again(slow).await.unwrap().finished);
    assert!(page(author, fine).await.contains("Checked again <time"));
    let shown = page(author, slow).await;
    assert!(shown.contains("A later check didn\u{2019}t finish <time"));
    assert!(!shown.contains("Checked again"));
    let sheet = fetch(f, reviewer, &format!("/orgs/{org}/signed/export"))
        .await
        .2;
    let sheet = String::from_utf8(sheet).unwrap();
    let line = |id: Uuid| sheet.lines().find(|l| l.contains(&id.to_string())).unwrap();
    let at: String = sqlx::query_scalar(
        "SELECT to_char(to_timestamp($1) AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI')",
    )
    .bind(again(fine).await.unwrap().at)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert!(line(fine).contains(&format!("\"{at}\"")), "{}", line(fine));
    assert!(line(slow).contains("\"Didn\u{2019}t finish 20"));
    assert_eq!(listed(to_read).await, [false, true, false, false, true]);
    assert_eq!(listed(blocked).await, [true, false, false, false, false]);
    // Malware can't be downloaded any more, signed or not, and nobody can say it's fine.
    let shown = page(author, virus).await;
    assert!(shown.contains("This signed script is now blocked") && shown.contains("Later.Virus"));
    assert!(!shown.contains("/original") && !shown.contains("/download"));
    assert_eq!(download(virus, "download").await, StatusCode::CONFLICT);
    assert_eq!(download(virus, "original").await, StatusCode::FORBIDDEN);
    assert_eq!(download(risky, "download").await, StatusCode::OK);
    let list = fetch(f, author, &format!("/orgs/{org}/scripts?q=Later-Virus")).await;
    assert!(String::from_utf8(list.2).unwrap().contains("Now blocked"));
    let press = |who: &(String, String), id: Uuid, form: String| {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/orgs/{org}/scripts/{id}/read"))
            .header("origin", "https://brigalow.test")
            .header("cookie", &who.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form))
            .unwrap();
        async move { f.router.clone().oneshot(request).await.unwrap().status() }
    };
    // What the page sends back: when the thing it showed was found.
    let shown_at = |id: Uuid| async move {
        let page = page(reviewer, id).await;
        let found = page.split("name=\"found\" value=\"").nth(1);
        found.map_or(0, |f| f.split('"').next().unwrap().parse::<i64>().unwrap())
    };
    let answer = |who: &(String, String), found: i64, rest: &str| {
        format!("csrf={}&found={found}&{rest}", who.1)
    };
    let done = StatusCode::SEE_OTHER;
    let (refused, unsaid) = (StatusCode::FORBIDDEN, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(shown_at(virus).await, 0);
    assert_eq!(
        press(reviewer, virus, answer(reviewer, 0, "do=fine")).await,
        unsaid
    );
    assert_eq!(listed(blocked).await, [true, false, false, false, false]);
    // Somebody else has to read the risky one.
    let button = "I\u{2019}ve read it, and it\u{2019}s fine";
    let shown = page(author, risky).await;
    assert!(shown.contains("This signed script needs a reviewer") && !shown.contains(button));
    assert!(page(reviewer, risky).await.contains(button));
    let found = shown_at(risky).await;
    assert!(found > 0);
    let is_fine = "do=fine";
    assert_eq!(
        press(author, risky, answer(author, found, is_fine)).await,
        refused
    );
    assert_eq!(
        press(reviewer, risky, format!("csrf=wrong&found={found}&do=fine")).await,
        refused
    );
    // An approver the project's policy doesn't name can't do it either.
    let stranger = role_session(f, "script-stranger", vec![Role::Approver]).await;
    assert!(!page(&stranger, risky).await.contains(button));
    assert_eq!(
        press(&stranger, risky, answer(&stranger, found, is_fine)).await,
        refused
    );
    // Nor can someone whose own token uploaded it.
    let owner = |who: Value| async move {
        sqlx::query("UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{principal,credential_owner}',$3) WHERE org_id=$1 AND id=$2")
            .bind(org).bind(risky).bind(who).execute(&f.admin).await.unwrap();
    };
    owner(json!("script-reviewer")).await;
    assert!(!page(reviewer, risky).await.contains(button));
    assert_eq!(
        press(reviewer, risky, answer(reviewer, found, is_fine)).await,
        refused
    );
    owner(Value::Null).await;
    // An answer is only about what they were shown.
    assert_eq!(
        press(reviewer, risky, answer(reviewer, found - 9, is_fine)).await,
        unsaid
    );
    assert_eq!(
        press(reviewer, risky, answer(reviewer, found, is_fine)).await,
        done
    );
    assert!(page(author, risky)
        .await
        .contains("read this after it was signed"));
    // Stopping one needs a reason, which whoever uploaded it can see. Then nobody can download it.
    let found = shown_at(stop).await;
    let stop_for = |reason: &str| answer(reviewer, found, &format!("do=stop&reason={reason}"));
    assert_eq!(press(reviewer, stop, stop_for("+")).await, unsaid);
    assert_eq!(download(stop, "download").await, StatusCode::OK);
    assert_eq!(press(reviewer, stop, stop_for("Reads+payroll")).await, done);
    let shown = page(author, stop).await;
    assert!(
        shown.contains("This signed script has been stopped") && shown.contains("Reads payroll")
    );
    assert_eq!(download(stop, "download").await, StatusCode::CONFLICT);
    assert_eq!(download(stop, "original").await, StatusCode::FORBIDDEN);
    // It can't be undone by saying it's fine, and whoever tries is told.
    assert_eq!(
        press(reviewer, stop, answer(reviewer, found, is_fine)).await,
        unsaid
    );
    assert_eq!(listed(to_read).await, NONE);
    assert_eq!(listed(blocked).await, [true, false, false, false, true]);
    assert_eq!(news().await, [3, 0, 1, 1]);
    // Someone who stops a file just after someone else said it's fine still stops it.
    let undo = "UPDATE brigalow.rechecks SET stopped_reason=NULL WHERE org_id=$1 AND intake_id=$2";
    sqlx::query(undo)
        .bind(org)
        .bind(stop)
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(download(stop, "download").await, StatusCode::OK);
    assert_eq!(press(reviewer, stop, stop_for("Reads+payroll")).await, done);
    assert_eq!(download(stop, "download").await, StatusCode::CONFLICT);
    // Pipelines aren't told it's signed, and the signature itself isn't handed out either.
    let (_, _, status) = fetch(f, author, &format!("/v1/orgs/{org}/scripts/{stop}")).await;
    let status: Value = serde_json::from_slice(&status).unwrap();
    assert_eq!(
        (&status["status"], &status["blocked_since_signed"]),
        (&json!("blocked"), &json!(true))
    );
    let request = |id: Uuid| async move {
        let (_, _, body) = fetch(f, reviewer, &format!("/v1/orgs/{org}/requests/{id}")).await;
        serde_json::from_slice::<Value>(&body).unwrap()["output"].is_null()
    };
    assert_eq!((request(stop).await, request(risky).await), (true, false));
    // Whoever reviews it if it's uploaded again is told.
    let (_, headers, _) = upload(f, author, &[("Later-Stop.ps1", b"RISKY again\r\n")]).await;
    let again = id_from(&headers);
    assert_eq!(
        settle(f, author, again).await["status"],
        "awaiting_approval"
    );
    let shown = page(reviewer, again).await;
    assert!(shown.contains("That version is now blocked") && shown.contains("Reads payroll"));
    // One that couldn't be checked isn't called clean, or anything else.
    let kits: Vec<(Uuid, Option<String>)> = sqlx::query_as(
        "SELECT intake_id, kit FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=ANY($2)",
    )
    .bind(org)
    .bind(&ids)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let rules = kits.iter().find_map(|k| k.1.clone()).unwrap();
    assert!(
        rules.starts_with("rules 1, Brigalow ") && rules.len() == 30,
        "{rules}"
    );
    assert!(kits.contains(&(slow, None)) && kits.contains(&(fine, Some(rules))));

    // The next day it looks again, to find out whether anything's newer. The same news isn't news twice.
    age("rechecks", "checked_at", "intake_id").await;
    look_at_all().await;
    assert_eq!(news().await, [3, 0, 1, 2]);
    // Then the malware turns out to be a mistake, and the rules find something else in the one that was read. A file
    // that a person stopped stays stopped, whatever the rules say now.
    age("rechecks", "checked_at", "intake_id").await;
    *NEWS.lock().unwrap() = (2, vec![("Later-Risky.ps1", "riskier")]);
    look_at_all().await;
    assert_eq!(download(virus, "download").await, StatusCode::OK);
    assert_eq!(download(stop, "download").await, StatusCode::CONFLICT);
    assert_eq!(listed(to_read).await, [false, true, false, false, false]);
    assert_eq!(listed(blocked).await, [false, false, false, false, true]);
    assert_eq!(news().await, [4, 1, 1, 2]);

    // Malware counts even if the rest of the check didn't finish, and that never clears anything.
    age("rechecks", "checked_at", "intake_id").await;
    let both = ("Later-Fine.ps1", "virus");
    NEWS.lock().unwrap().1 = vec![
        both,
        ("Later-Fine.ps1", "slow"),
        ("Later-Risky.ps1", "slow"),
    ];
    look_at_all().await;
    assert_eq!(download(fine, "download").await, StatusCode::CONFLICT);
    assert_eq!(listed(to_read).await, [false, true, false, false, false]);
    assert_eq!(listed(blocked).await, [false, false, false, true, true]);
    // A sandbox that fails altogether holds nobody up: each file is tried again later, in smaller groups.
    age("rechecks", "checked_at", "intake_id").await;
    NEWS.lock().unwrap().1 = vec![("Later-Virus.ps1", "crash")];
    assert_eq!(look().await, Err("sandbox_failed"));
    let tries: Vec<(Uuid, i32)> = sqlx::query_as(
        "SELECT intake_id, unfinished FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=ANY($2)",
    )
    .bind(org)
    .bind(&ids)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    assert!(
        tries.contains(&(virus, 1)) && tries.contains(&(fine, 1)),
        "{tries:?}"
    );
    assert_eq!(download(fine, "download").await, StatusCode::CONFLICT);
    // An image that's too old to do this says nothing about the files, so it doesn't count against them.
    age("rechecks", "checked_at", "intake_id").await;
    NEWS.lock().unwrap().1 = vec![("", "old")];
    assert_eq!(look().await, Err("sandbox_too_old"));
    let most: Option<i32> = sqlx::query_scalar(
        "SELECT max(unfinished) FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=ANY($2)",
    )
    .bind(org)
    .bind(&ids)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(most, Some(1));
    // Two servers looked at the same file. The second to finish can't clear what the first found, but it can add to it.
    use brigalow_core::again::{Concern, Later};
    use brigalow_store::again::Look;
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let due = tenant.due_again(100, &[]).await.unwrap();
    let file = due.iter().find(|d| d.id == virus).unwrap();
    let harm = Later {
        concern: Concern::Harmful,
        reasons: vec![brigalow_core::intake::Finding {
            rule: "antivirus".into(),
            severity: brigalow_core::intake::Severity::High,
            detail: "Matched Something.New".into(),
            line: None,
        }],
    };
    let save = |later: Option<Later>| {
        let tenant = &tenant;
        async move {
            let look = Look::Finished("rules 9");
            tenant
                .save_again(file, look, later.as_ref(), None)
                .await
                .unwrap()
        }
    };
    assert!(!save(None).await);
    assert!(save(Some(harm.clone())).await);
    assert_eq!(download(virus, "download").await, StatusCode::CONFLICT);
    assert!(!save(None).await && !save(Some(harm.clone())).await);
    assert_eq!(download(virus, "download").await, StatusCode::CONFLICT);

    // AT-AGN-03: any signed file can be stopped, whoever approved it, and then Windows can be told to refuse it.
    let halt = |who: &(String, String), id: Uuid, reason: &str| {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/orgs/{org}/scripts/{id}/stop"))
            .header("origin", "https://brigalow.test")
            .header("cookie", &who.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={}&reason={reason}", who.1)))
            .unwrap();
        async move { f.router.clone().oneshot(request).await.unwrap().status() }
    };
    let (_, headers, _) = upload(f, author, &[("Later-Approved.ps1", b"RISKY twice\r\n")]).await;
    let approved = id_from(&headers);
    assert_eq!(
        settle(f, author, approved).await["status"],
        "awaiting_approval"
    );
    // Nothing to stop until it's signed.
    assert_eq!(halt(reviewer, approved, "Early").await, unsaid);
    let agree = |id: Uuid| {
        let request = Request::builder()
            .method("POST")
            .uri(format!("/orgs/{org}/requests/{id}/decisions"))
            .header("origin", "https://brigalow.test")
            .header("cookie", &reviewer.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={}&decision=approve", reviewer.1)))
            .unwrap();
        async move { f.router.clone().oneshot(request).await.unwrap() }
    };
    agree(approved).await;
    assert_eq!(settle(f, author, approved).await["status"], "signed");
    assert!(page(author, approved).await.contains("Stop this file"));
    assert_eq!(halt(author, approved, "+").await, unsaid);
    assert_eq!(download(approved, "download").await, StatusCode::OK);
    // Somebody who can't see it can't stop it. Its own author can, because that only takes something away.
    let other = role_session(f, "script-other", vec![Role::Submitter]).await;
    assert_eq!(
        halt(&other, approved, "Mine+now").await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(halt(author, approved, "Wrong+server").await, done);
    assert_eq!(halt(author, approved, "Again").await, unsaid);
    assert_eq!(download(approved, "download").await, StatusCode::CONFLICT);
    let shown = page(reviewer, approved).await;
    assert!(shown.contains("has been stopped") && shown.contains("Wrong server"));
    assert!(!shown.contains("What we found") && !shown.contains("Stop this file"));
    // The list has every blocked file's fingerprint, and nobody else's.
    let auditor = role_session(f, "script-auditor", vec![Role::Auditor]).await;
    let list = format!("/orgs/{org}/signed/block-list");
    assert_eq!(fetch(f, author, &list).await.0, StatusCode::FORBIDDEN);
    let (status, headers, body) = fetch(f, &auditor, &list).await;
    assert_eq!(
        (status, &headers["content-type"]),
        (
            StatusCode::OK,
            &"application/xml; charset=utf-8".parse().unwrap()
        )
    );
    let body = String::from_utf8(body).unwrap();
    let files: Vec<(Uuid, String, Vec<u8>)> = sqlx::query_as(
        "SELECT i.id, i.record->>'name', i.content FROM brigalow.script_intakes i
         JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id WHERE i.org_id=$1 AND r.state='signed' AND i.content IS NOT NULL",
    )
    .bind(org)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let blocked: Vec<Uuid> = tenant
        .blocked_since(&files.iter().map(|d| d.0).collect::<Vec<_>>())
        .await
        .unwrap();
    assert!(blocked.contains(&approved) && blocked.contains(&virus) && !blocked.contains(&risky));
    let mut compared = 0;
    for (id, name, content) in &files {
        // What Windows works out for a script: a hash of its text, two bytes to a letter.
        let Some(text) = std::str::from_utf8(content)
            .ok()
            .filter(|_| name.ends_with(".ps1"))
        else {
            assert!(!blocked.contains(id), "{name}");
            continue;
        };
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let hash = format!("{:X}", Sha256::digest(wide));
        assert_eq!(body.contains(&hash), blocked.contains(id), "{name}");
        compared += 1;
    }
    assert!(compared > blocked.len());
    assert_eq!(body.matches("<Deny ").count(), blocked.len());
    assert!(body.contains(&format!("<PolicyID>{{{}}}", org.to_string().to_uppercase())));
    // Files from before Brigalow kept what Windows knows them by are still on it.
    sqlx::query("DELETE FROM brigalow.fingerprints WHERE org_id=$1")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    let deny = |list: &[u8]| -> Vec<String> {
        let list = String::from_utf8(list.to_vec()).unwrap();
        let lines = list.lines().filter(|l| l.contains("<Deny "));
        lines.map(Into::into).collect()
    };
    let again = fetch(f, &auditor, &list).await.2;
    assert_eq!(deny(&again), deny(body.as_bytes()));

    // Stopping a file stops every signed copy of it, so somebody who uploaded one can't stop someone else's.
    let send = |who: &(String, String), name: &'static str, text: &'static [u8]| {
        let who = who.clone();
        async move { id_from(&upload(f, &who, &[(name, text)]).await.1) }
    };
    let same = b"Write-Output 'the same'\r\n";
    let (mine, theirs) = (
        send(author, "Same-A.ps1", same).await,
        send(&other, "Same-B.ps1", same).await,
    );
    assert_eq!(settle(f, author, mine).await["status"], "signed");
    assert_eq!(settle(f, &other, theirs).await["status"], "signed");
    assert_eq!(halt(author, mine, "Mine").await, unsaid);
    assert_eq!(download(mine, "download").await, StatusCode::OK);
    assert_eq!(halt(reviewer, mine, "Leaks+names").await, done);
    for id in [mine, theirs] {
        assert_eq!(tenant.blocked_since(&[id]).await.unwrap(), [id]);
        assert!(page(reviewer, id).await.contains("Leaks names"));
    }
    // Nor will Brigalow sign it again, whatever it's called.
    let third = send(author, "Same-C.psm1", same).await;
    assert_eq!(settle(f, author, third).await["status"], "blocked");
    let shown = page(author, third).await;
    assert!(shown.contains("This same file was signed before") && shown.contains("Leaks names"));
    assert!(shown.contains("sign this exact file again") && !shown.contains("the lines above"));
    // One that was already waiting for a reviewer is stopped as soon as it's signed.
    let risky = b"RISKY three times\r\n";
    let (first, second) = (
        send(author, "Wait-A.ps1", risky).await,
        send(author, "Wait-B.ps1", risky).await,
    );
    for id in [first, second] {
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    }
    let theirs = send(&other, "Wait-C.ps1", risky).await;
    assert_eq!(
        settle(f, &other, theirs).await["status"],
        "awaiting_approval"
    );
    agree(first).await;
    assert_eq!(settle(f, author, first).await["status"], "signed");
    // That would hold up someone else's, so it isn't up to whoever uploaded this one.
    assert_eq!(halt(author, first, "Not+yet").await, unsaid);
    assert_eq!(halt(reviewer, first, "Not+yet").await, done);
    agree(second).await;
    assert_eq!(settle(f, author, second).await["status"], "blocked");
    assert_eq!(download(second, "download").await, StatusCode::CONFLICT);
    let both = fetch(f, &auditor, &list).await.2;
    assert_eq!(deny(&both).len(), blocked.len() + 4);

    // Copies from before Brigalow kept what Windows knows them by are stopped as soon as it works that out.
    let old = b"Write-Output 'older'\r\n";
    let (one, two) = (
        send(author, "Old-A.ps1", old).await,
        send(author, "Old-B.ps1", old).await,
    );
    for id in [one, two] {
        assert_eq!(settle(f, author, id).await["status"], "signed");
    }
    sqlx::query("DELETE FROM brigalow.fingerprints WHERE org_id=$1 AND intake_id=ANY($2)")
        .bind(org)
        .bind([one, two])
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(halt(author, one, "Too+old").await, done);
    // Stopping a file isn't a check of it.
    assert!(tenant.last_look(one).await.unwrap().is_none());
    assert_eq!(download(two, "download").await, StatusCode::OK);
    let both = fetch(f, &auditor, &list).await.2;
    assert_eq!(deny(&both).len(), blocked.len() + 6);
    assert_eq!(download(two, "download").await, StatusCode::CONFLICT);

    // Malware found in a file after a person stopped it is still news, and it's still stopped.
    let found = |of: Vec<brigalow_store::again::LaterFile>| {
        let file = of.into_iter().next().unwrap();
        (
            file.later.concern,
            file.stopped.is_some(),
            file.read.is_some(),
        )
    };
    let due = brigalow_store::again::Due {
        id: first,
        ..file.clone()
    };
    let at = |id| tenant.found_later(brigalow_store::again::Which::One(id));
    assert_eq!(
        found(at(first).await.unwrap()),
        (Concern::Stopped, true, true)
    );
    let unread = Later {
        concern: Concern::Unread,
        ..harm.clone()
    };
    let look = || Look::Finished("rules 9");
    assert!(!tenant
        .save_again(&due, look(), Some(&unread), None)
        .await
        .unwrap());
    assert!(tenant
        .save_again(&due, look(), Some(&harm), None)
        .await
        .unwrap());
    assert_eq!(
        found(at(first).await.unwrap()),
        (Concern::Harmful, true, true)
    );
    assert!(!tenant.save_again(&due, look(), None, None).await.unwrap());
    assert_eq!(
        found(at(first).await.unwrap()),
        (Concern::Harmful, true, true)
    );
}
