//! AT-FLD-01..05: a folder of files, with real Postgres and signing. Each file is still decided by itself.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use std::io::Read;

type Who = (String, String);

async fn post(
    f: &Fixture,
    who: &Who,
    path: &str,
    origin: &str,
    kind: &str,
    body: Vec<u8>,
) -> (u16, Value) {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("origin", origin)
        .header("cookie", &who.0)
        .header("content-type", kind)
        .body(Body::from(body))
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}
async fn create(f: &Fixture, who: &Who, csrf: &str, project: Uuid, name: &str) -> (u16, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", csrf)
        .append_pair("project", &project.to_string())
        .append_pair("name", name)
        .append_pair("files", "11")
        .append_pair("reference", "CHG0031337")
        .finish();
    let path = format!("/orgs/{}/folders", f.orgs[0]);
    let kind = "application/x-www-form-urlencoded";
    post(f, who, &path, "https://brigalow.test", kind, body.into()).await
}
/// What the browser sends for one file. `Err` is why it couldn't send the contents.
async fn add(
    f: &Fixture,
    who: &Who,
    folder: Uuid,
    path: &str,
    file: Result<&[u8], &str>,
) -> (u16, Value) {
    let mut body = vec![];
    let mut field = |name: &str, value: &[u8]| {
        body.extend(
            format!("--B\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n").bytes(),
        );
        body.extend(value);
        body.extend(b"\r\n");
    };
    field("csrf", who.1.as_bytes());
    field("path", path.as_bytes());
    match file {
        Ok(content) => field("file", content),
        Err(why) => field("skipped", why.as_bytes()),
    }
    body.extend(b"--B--\r\n");
    let url = format!("/orgs/{}/folders/{folder}/files", f.orgs[0]);
    let kind = "multipart/form-data; boundary=B";
    post(f, who, &url, "https://brigalow.test", kind, body).await
}
async fn text(f: &Fixture, who: &Who, path: &str) -> (u16, String) {
    let (status, _, body) = fetch(f, who, path).await;
    (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
}
/// Starts sending again, or says it's finished.
async fn progress(f: &Fixture, who: &Who, folder: Uuid, files: Option<i32>) -> u16 {
    let files = files.map(|n| format!("&files={n}")).unwrap_or_default();
    let body = format!("csrf={}{files}", who.1);
    let path = format!("/orgs/{}/folders/{folder}", f.orgs[0]);
    let kind = "application/x-www-form-urlencoded";
    let origin = "https://brigalow.test";
    post(f, who, &path, origin, kind, body.into()).await.0
}
pub(crate) async fn a_folder_is_only_a_list(
    f: &Fixture,
    author: &Who,
    other: &Who,
    reviewer: &Who,
    admin: &Who,
) {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let tenant = f.store.tenant(org);
    let auditor = role_session(f, "folder-auditor", vec![Role::Auditor]).await;

    // AT-FLD-01: only a submitter can start one, from Brigalow's own page, in a project that takes uploads.
    assert_eq!(create(f, author, "wrong", project, "x").await.0, 403);
    assert_eq!(create(f, &auditor, &auditor.1, project, "x").await.0, 403);
    assert_eq!(
        create(f, author, &author.1, Uuid::new_v4(), "x").await.0,
        404
    );
    let (status, made) = create(f, author, &author.1, project, "Finance scripts").await;
    assert_eq!(status, 201);
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let base = format!("/orgs/{org}/folders/{folder}");

    // Nobody can add to someone else's, and other submitters can't tell it exists.
    let clean: &[u8] = b"Write-Output 'folder'\r\n";
    assert_eq!(add(f, admin, folder, "a.ps1", Ok(clean)).await.0, 403);
    assert_eq!(add(f, other, folder, "a.ps1", Ok(clean)).await.0, 404);
    for path in ["", "/sent", "/report", "/signed?from=a&to=a"] {
        assert_eq!(
            text(f, other, &format!("{base}{path}")).await.0,
            404,
            "{path}"
        );
    }
    let forged = (author.0.clone(), "wrong".to_string());
    assert_eq!(add(f, &forged, folder, "a.ps1", Ok(clean)).await.0, 403);
    assert!(tenant.folder_files(folder).await.unwrap().is_empty());

    // AT-FLD-02: each file is checked by itself. What can't be is listed with a reason, never dropped.
    let risky: &[u8] = b"RISKY one\r\n";
    let signed: &[u8] = b"Get-Date\r\n# SIG # Begin signature block\r\n# x\r\n";
    for (path, file, result) in [
        ("Month end/Get-Total.ps1", Ok(clean), "sent"),
        // The same file twice is one upload, so a reviewer is asked once.
        ("Month end/Old/Get-Total.ps1", Ok(clean), "same"),
        ("Print/Restart-Spooler.ps1", Ok(risky), "sent"),
        ("Bad/Virus.ps1", Ok(b"VIRUS".as_slice()), "sent"),
        ("Vendor/Setup.ps1", Ok(signed), "left_out"),
        ("Budget/Forecast.xls", Err("not_sent"), "left_out"),
        ("Tools/agent.exe", Ok(b"MZ".as_slice()), "left_out"),
        ("Huge.ps1", Err("big"), "left_out"),
        ("Open.ps1", Err("unreadable"), "left_out"),
        ("../../Escape.ps1", Ok(clean), "left_out"),
        ("C:/Windows/Escape.ps1", Ok(clean), "left_out"),
    ] {
        let (status, answer) = add(f, author, folder, path, file).await;
        assert_eq!(
            (status, answer["result"].as_str()),
            (200, Some(result)),
            "{path}"
        );
    }
    let files = tenant.folder_files(folder).await.unwrap();
    assert_eq!(files.len(), 11);
    let id = |path: &str| {
        let found = files.iter().find(|x| x.path == path).unwrap();
        found.file.as_ref().map(|l| l.intake.id).ok()
    };
    let total = id("Month end/Get-Total.ps1").unwrap();
    assert_eq!(id("Month end/Old/Get-Total.ps1"), Some(total));
    let spooler = id("Print/Restart-Spooler.ps1").unwrap();
    assert_eq!(settle(f, author, total).await["status"], "signed");
    assert_eq!(
        settle(f, author, spooler).await["status"],
        "awaiting_approval"
    );
    let virus = id("Bad/Virus.ps1").unwrap();
    assert_eq!(settle(f, author, virus).await["status"], "blocked");
    let counts = tenant.folder(folder).await.unwrap().unwrap().counts;
    let all = (counts.files, counts.signed, counts.review, counts.stopped);
    assert_eq!(all, (11, 2, 1, 1));
    assert_eq!((counts.busy, counts.left_out), (0, 7));
    // Names that could lead somewhere else are only ever shown, never used.
    assert!(files.iter().any(|x| x.path == "_/_/Escape.ps1"));
    assert!(files.iter().any(|x| x.path == "_C_/Windows/Escape.ps1"));
    // It isn't finished until the browser says it got to the end.
    let look = |who: Who| {
        let base = base.clone();
        async move { text(f, &who, &base).await.1 }
    };
    assert!(look(author.clone())
        .await
        .contains("Sending: 11 of 11 so far"));
    assert_eq!(progress(f, admin, folder, None).await, 403);
    assert_eq!(progress(f, other, folder, None).await, 404);
    assert_eq!(progress(f, author, folder, None).await, 200);
    assert!(look(author.clone())
        .await
        .contains("1 waiting for a reviewer"));

    // AT-FLD-03: the reviewer opens each file. The folder's page has nothing to decide with.
    let (status, page) = text(f, reviewer, &format!("{base}?show=review")).await;
    assert!(status == 200 && page.contains(&format!("/scripts/{spooler}")));
    assert!(!page.contains("/decisions") && !page.contains("Send what"));
    let (_, page) = text(f, reviewer, &format!("/orgs/{org}/scripts/{spooler}")).await;
    assert!(page.contains("From Finance scripts/Print/Restart-Spooler.ps1"));
    let approve = |who: Who| async move {
        let path = format!("/orgs/{org}/requests/{spooler}/decisions");
        let body = format!("csrf={}&decision=approve", who.1);
        let kind = "application/x-www-form-urlencoded";
        let origin = "https://brigalow.test";
        post(f, &who, &path, origin, kind, body.into()).await.0
    };
    // While someone's deciding, the file they're reading can't be swapped, or dropped from the folder.
    for (file, result) in [(Ok(clean), "kept"), (Err("unreadable"), "kept")] {
        let (_, answer) = add(f, author, folder, "Print/Restart-Spooler.ps1", file).await;
        assert_eq!(answer["result"], result, "{answer}");
    }
    assert_ne!(approve(author.clone()).await, 303);
    assert_eq!(approve(reviewer.clone()).await, 303);
    assert_eq!(settle(f, author, spooler).await["status"], "signed");

    // AT-FLD-04: the signed copies come back in their folders, and only signed ones.
    let range = "from=Month%20end%2FGet-Total.ps1&to=Print%2FRestart-Spooler.ps1";
    let (status, headers, zip) = fetch(f, author, &format!("{base}/signed?{range}")).await;
    assert_eq!(
        (status.as_u16(), &headers["content-type"]),
        (200, &"application/zip".parse().unwrap())
    );
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
    let mut inside = BTreeMap::new();
    for i in 0..zip.len() {
        let mut file = zip.by_index(i).unwrap();
        let mut bytes = vec![];
        file.read_to_end(&mut bytes).unwrap();
        inside.insert(file.name().unwrap().to_string(), bytes);
    }
    let names: Vec<_> = inside.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "Finance scripts/Month end/Get-Total.ps1",
            "Finance scripts/Month end/Old/Get-Total.ps1",
            "Finance scripts/Print/Restart-Spooler.ps1"
        ]
    );
    let alone = fetch(f, author, &format!("/orgs/{org}/scripts/{total}/download"))
        .await
        .2;
    let signature = b"# SIG # End signature block";
    for (name, original) in [(names[0], clean), (names[2], risky)] {
        let bytes = &inside[name];
        assert!(bytes.starts_with(original) && bytes.windows(27).any(|w| w == signature));
    }
    assert_eq!(inside[names[0]], alone);
    // A blocked file can't be asked for, and neither can anything that was never here.
    for range in ["from=Bad%2FVirus.ps1&to=Bad%2FVirus.ps1", "from=no&to=no"] {
        let path = format!("{base}/signed?{range}");
        assert_eq!(text(f, author, &path).await.0, 404, "{range}");
    }
    let (status, report) = text(f, &auditor, &format!("{base}/report")).await;
    assert_eq!((status, report.lines().count()), (200, 12));
    for part in [
        "\"Print/Restart-Spooler.ps1\",\"Signed\",\"Approved by ",
        "\"Bad/Virus.ps1\",\"Blocked\"",
        "\"Vendor/Setup.ps1\",\"Already signed\"",
        "\"Budget/Forecast.xls\",\"Left out\"",
        "\"Line 1: <img src=x> changes things\"",
    ] {
        assert!(report.contains(part), "{part}\n{report}");
    }

    // AT-FLD-05: choosing it again sends only what's new or changed.
    let sent = |who: Who| {
        let path = format!("{base}/sent");
        async move { serde_json::from_str::<Value>(&text(f, &who, &path).await.1).unwrap() }
    };
    let done = sent(author.clone()).await;
    assert_eq!(done.as_object().unwrap().len(), 4);
    let hash = |bytes: &[u8]| {
        use sha2::Digest;
        format!("{:x}", sha2::Sha256::digest(bytes))
    };
    assert_eq!(done["Bad/Virus.ps1"], hash(b"VIRUS"));
    assert!(done["Vendor/Setup.ps1"].is_null());
    let fixed: &[u8] = b"Write-Output 'fixed'\r\n";
    // Starting again gives left-out files another chance, and forgets nothing that was checked.
    assert_eq!(progress(f, author, folder, Some(12)).await, 200);
    assert_eq!(tenant.folder_files(folder).await.unwrap().len(), 4);
    for (path, file) in [
        ("Vendor/Setup.ps1", Ok(signed)),
        ("Budget/Forecast.xls", Err("not_sent")),
        ("Tools/agent.exe", Err("not_sent")),
        ("Huge.ps1", Err("big")),
        ("Open.ps1", Err("unreadable")),
        ("../../Escape.ps1", Ok(clean)),
        ("C:/Windows/Escape.ps1", Ok(clean)),
    ] {
        assert_eq!(
            add(f, author, folder, path, file).await.1["result"],
            "left_out"
        );
    }
    // Someone who puts the signed copies back where the originals were loses nothing. Nor does a locked file.
    let back = add(
        f,
        author,
        folder,
        names[0].split_once('/').unwrap().1,
        Ok(&inside[names[0]]),
    );
    assert_eq!(back.await.1["result"], "same");
    let locked = add(
        f,
        author,
        folder,
        "Month end/Get-Total.ps1",
        Err("unreadable"),
    )
    .await;
    assert_eq!(locked.1["result"], "kept");
    assert_eq!(sent(author.clone()).await.as_object().unwrap().len(), 4);
    let again = add(f, author, folder, "Bad/Virus.ps1", Ok(fixed)).await;
    assert_eq!(again.1["result"], "sent");
    let files = tenant.folder_files(folder).await.unwrap();
    assert_eq!(files.len(), 11);
    let now = files.iter().find(|x| x.path == "Bad/Virus.ps1").unwrap();
    let now = now.file.as_ref().ok().unwrap().intake.id;
    assert_ne!(now, virus);
    assert_eq!(settle(f, author, now).await["status"], "signed");
    assert_eq!(sent(author.clone()).await["Bad/Virus.ps1"], hash(fixed));
    // The first one is still on record, and still knows where it came from.
    assert_eq!(settle(f, author, virus).await["status"], "blocked");
    let source = &tenant.sources(&[virus]).await.unwrap()[&virus];
    assert_eq!((source.folder, &*source.path), (folder, "Bad/Virus.ps1"));

    // A folder never holds up someone uploading one file.
    let mut slow = vec![];
    for n in 0..4 {
        let content = format!("SLOW {n}\r\n");
        let path = format!("Slow/{n}.ps1");
        let (_, answer) = add(f, author, folder, &path, Ok(content.as_bytes())).await;
        assert_eq!(answer["result"], "sent");
        slow.push(path);
    }
    let quick = upload(f, other, &[("Quick.ps1", b"Get-Date\r\n")]).await;
    let quick = id_from(&quick.1);
    assert_eq!(settle(f, other, quick).await["status"], "signed");
    let busy = tenant.folder(folder).await.unwrap().unwrap().counts.busy;
    assert_eq!(busy, 4, "the folder's files should still be waiting");
    for file in tenant.folder_files(folder).await.unwrap() {
        if slow.contains(&file.path) {
            let id = file.file.ok().unwrap().intake.id;
            assert_eq!(settle(f, author, id).await["status"], "signed");
        }
    }

    // The database keeps folders apart, whatever the website asks for.
    let elsewhere = f.store.tenant(f.orgs[1]);
    assert!(elsewhere.folder(folder).await.unwrap().is_none());
    assert!(elsewhere.folder_files(folder).await.unwrap().is_empty());
    assert!(elsewhere.sources(&[total]).await.unwrap().is_empty());
    let log = tenant.audit_page(0, 5000).await.unwrap();
    let uploaded = log.iter().find(|e| e.subject == spooler.to_string());
    let uploaded = &uploaded.unwrap().details;
    assert_eq!(uploaded["folder"], folder.to_string());
    assert_eq!(uploaded["path"], "Print/Restart-Spooler.ps1");
    assert!(log.iter().any(|e| e.action == "folder.created"));
}

/// AT-FLD-07: a script with a token can send a folder. The rules are the browser's, and only a person decides.
pub(crate) async fn a_token_can_send_one(f: &Fixture, tokens: [&str; 2], reviewer: &Who) {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let ask = |token: String, method: &'static str, path: String, body: Vec<u8>| async move {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        let response = f.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let answer: Value = serde_json::from_slice(&bytes).unwrap_or_default();
        (status, answer, bytes)
    };
    let [ours, other] = tokens.map(str::to_string);
    let make = |token: &str, project: Uuid, new: Value| {
        let path = format!("/v1/orgs/{org}/projects/{project}/folders");
        ask(token.into(), "POST", path, new.to_string().into())
    };
    let good = json!({"name":"Batch 001","files":4,"reference":"CHG0031338"});
    assert_eq!(make("brg_nobody", project, good.clone()).await.0, 401);
    assert_eq!(make(&ours, Uuid::new_v4(), good.clone()).await.0, 404);
    let many = json!({"name":"Batch 001","files":1001});
    assert_eq!(make(&ours, project, many).await.0, 422);
    let (status, made, _) = make(&ours, project, good).await;
    assert_eq!(status, 201);
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let base = format!("/v1/orgs/{org}/folders/{folder}");

    // Another token can't tell that it exists.
    let clean: &[u8] = b"Write-Output 'batch'\r\n";
    let files = |query: &str| format!("{base}/files?{query}");
    for (method, path) in [
        ("GET", base.clone()),
        ("POST", base.clone()),
        ("POST", files("path=a.ps1")),
    ] {
        let answer = ask(other.clone(), method, path, b"{}".into()).await;
        assert_eq!(answer.0, 404, "{method}");
    }
    let too_big = vec![b'#'; 20 * 1024 * 1024 + 1];
    let answer = ask(ours.clone(), "POST", files("path=Big.ps1"), too_big).await;
    assert_eq!(answer.0, 413);
    for (query, content, result) in [
        ("path=Print%2FGet-Batch.ps1", clean, "sent"),
        ("path=Print%2FGet-Batch.ps1", clean, "same"),
        ("path=Restart-Batch.ps1", b"RISKY batch\r\n", "sent"),
        ("path=Big.ps1&skipped=big", b"", "left_out"),
        ("path=..%2FEscape.ps1", clean, "left_out"),
        ("path=Tools%2Fagent.exe", b"MZ", "left_out"),
    ] {
        let (status, answer, _) = ask(ours.clone(), "POST", files(query), content.into()).await;
        assert_eq!(status, 200, "{query}");
        assert_eq!(answer["result"], result, "{query} {answer}");
    }
    let look = || async {
        let (status, all, _) = ask(ours.clone(), "GET", base.clone(), vec![]).await;
        assert_eq!(status, 200);
        all
    };
    let settled = |all: &Value| all["counts"]["busy"] == 0;
    let mut all = look().await;
    assert_eq!(all["all_sent"], false);
    let done = ask(ours.clone(), "POST", base.clone(), b"{}".into()).await;
    assert_eq!(done.0, 200);
    for _ in 0..300 {
        if settled(&all) && all["all_sent"] == true {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        all = look().await;
    }
    let counts = json!({"files":5,"busy":0,"review":1,"signed":1,"blocked_since_signed":0,"stopped":0,"left_out":3});
    assert_eq!(all["counts"], counts, "{all}");
    let file = |all: &Value, path: &str| {
        let files = all["files"].as_array().unwrap();
        files.iter().find(|x| x["path"] == path).unwrap().clone()
    };
    let (signed, risky) = (
        file(&all, "Print/Get-Batch.ps1"),
        file(&all, "Restart-Batch.ps1"),
    );
    assert_eq!(
        (&signed["status"], &risky["status"]),
        (&json!("signed"), &json!("awaiting_approval"))
    );
    assert_eq!(file(&all, "Tools/agent.exe")["status"], "left_out");
    let copy = |file: &Value| {
        format!(
            "/v1/orgs/{org}/scripts/{}/signed",
            file["id"].as_str().unwrap()
        )
    };
    let fetched = ask(ours.clone(), "GET", copy(&signed), vec![]).await;
    assert!(fetched.0 == 200 && fetched.2.starts_with(clean));
    // A person has to read the risky one. The token can't download it, and can't approve it.
    assert_eq!(ask(ours.clone(), "GET", copy(&risky), vec![]).await.0, 409);
    let id: Uuid = risky["id"].as_str().unwrap().parse().unwrap();
    let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
    let approve = json!({"decision":"approve"});
    let tried = ask(
        ours.clone(),
        "POST",
        decide.clone(),
        approve.to_string().into(),
    )
    .await;
    assert_eq!(tried.0, 403);
    let (status, page) = text(f, reviewer, &format!("/orgs/{org}/folders/{folder}")).await;
    assert!(status == 200 && page.contains("Batch 001") && page.contains("Restart-Batch.ps1"));
    assert!(json_as(f, &decide, reviewer, approve).await.0.is_success());
    settle(f, reviewer, id).await;
    assert_eq!(ask(ours, "GET", copy(&risky), vec![]).await.0, 200);
}
