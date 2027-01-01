//! AT-FLD-01..05: a folder of files, with real Postgres and signing. Each file is still decided by itself.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use std::io::Read;

type Who = (String, String);

pub(super) async fn post(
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
pub(super) async fn create(
    f: &Fixture,
    who: &Who,
    csrf: &str,
    project: Uuid,
    name: &str,
) -> (u16, Value) {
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
pub(super) async fn add(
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
pub(super) async fn progress(f: &Fixture, who: &Who, folder: Uuid, files: Option<i32>) -> u16 {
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
    server: &AppState,
) {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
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
    let counts = tenant.folder(folder, &[]).await.unwrap().unwrap().counts;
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
    // AT-FLD-12: both pages wait for the decision, and ask a small question about it until the answer changes.
    let asks = [base.clone(), format!("/orgs/{org}/scripts/{spooler}")];
    let mut before = vec![];
    for page in &asks {
        let html = text(f, author, page).await.1;
        let (status, now) = text(f, author, &format!("{page}/now")).await;
        assert_eq!(status, 200);
        assert!(
            html.contains(&format!("data-now=\"{now}\"")),
            "{page}: {now}"
        );
        assert_eq!(text(f, other, &format!("{page}/now")).await.0, 404);
        before.push(now);
    }
    // It never counts as using the session, whatever it's asked with. Opening the page does.
    let lately = || async {
        let sql = "SELECT bool_or(active_at>clock_timestamp()-interval '1 minute') FROM brigalow.credentials WHERE org_id=$1 AND kind='session'";
        let row = sqlx::query_scalar::<_, Option<bool>>(sql).bind(org);
        row.fetch_one(&f.admin).await.unwrap().unwrap_or_default()
    };
    let sql = "UPDATE brigalow.credentials SET active_at=clock_timestamp()-interval '5 minutes' WHERE org_id=$1 AND kind='session'";
    sqlx::query(sql).bind(org).execute(&f.admin).await.unwrap();
    for page in &asks {
        assert_eq!(text(f, author, &format!("{page}/now")).await.0, 200);
    }
    assert!(
        !lately().await,
        "a page that asks by itself kept a session open"
    );
    text(f, author, &base).await;
    assert!(lately().await);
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
    for (page, before) in asks.iter().zip(before) {
        let now = text(f, author, &format!("{page}/now")).await.1;
        assert_ne!(now, before, "{page}");
    }

    // Anyone sorting out what a build signed can go from the file to the folder, or search for the folder.
    let (_, page) = text(f, author, &format!("/orgs/{org}/signed?q=finance+SCRIPTS")).await;
    assert!(page.contains("Restart-Spooler.ps1") && page.contains("Get-Total.ps1"));
    let link = format!("/folders/{folder}\">Finance scripts</a>");
    assert!(page.contains(&link));
    let (_, page) = text(f, author, &format!("/orgs/{org}/signed?q=another+build")).await;
    assert!(!page.contains("Restart-Spooler.ps1"));
    let (_, sheet) = text(
        f,
        author,
        &format!("/orgs/{org}/signed/export?q=Restart-Spooler"),
    )
    .await;
    assert!(sheet.contains("\"Folder or build\"") && sheet.contains(",\"Finance scripts\""));

    // AT-FLD-04: the signed copies come back in their folders, and only signed ones.
    let range = "from=Month%20end%2FGet-Total.ps1&to=Print%2FRestart-Spooler.ps1";
    let (status, headers, zip) = fetch(f, author, &format!("{base}/signed?{range}")).await;
    assert_eq!(
        (status.as_u16(), &headers["content-type"]),
        (200, &"application/zip".parse().unwrap())
    );
    // Whoever is given only this has to see that it isn't the whole folder.
    let name = headers["content-disposition"].to_str().unwrap();
    assert!(name.contains("only%203%20of%2010%20"), "{name}");
    let whole = name.to_string();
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
    // A page that was opened before the reviewer decided has a link to the first ones only. Its download has them all.
    let old = "from=Month%20end%2FGet-Total.ps1&to=Month%20end%2FOld%2FGet-Total.ps1";
    let (_, headers, all) = fetch(f, author, &format!("{base}/signed?{old}")).await;
    let called = headers["content-disposition"].to_str().unwrap();
    assert_eq!(called, whole, "the same name for something else");
    let all = zip::ZipArchive::new(std::io::Cursor::new(all)).unwrap();
    assert_eq!(all.len(), 3);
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
    marking::every_row(server, &auditor, &format!("{base}/report")).await;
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
    let busy = tenant
        .folder(folder, &[])
        .await
        .unwrap()
        .unwrap()
        .counts
        .busy;
    assert_eq!(busy, 4, "the folder's files should still be waiting");
    for file in tenant.folder_files(folder).await.unwrap() {
        if slow.contains(&file.path) {
            let id = file.file.ok().unwrap().intake.id;
            assert_eq!(settle(f, author, id).await["status"], "signed");
        }
    }

    // The database keeps folders apart, whatever the website asks for.
    let elsewhere = f.store.whole(f.orgs[1], brigalow_store::Why::Tests);
    assert!(elsewhere.folder(folder, &[]).await.unwrap().is_none());
    assert!(elsewhere.folder_files(folder).await.unwrap().is_empty());
    assert!(elsewhere
        .folder_key_off(folder, &[])
        .await
        .unwrap()
        .is_empty());
    assert!(elsewhere.sources(&[total]).await.unwrap().is_empty());
    let log = tenant.audit_page(0, 5000).await.unwrap();
    let uploaded = log.iter().find(|e| e.subject == spooler.to_string());
    let uploaded = &uploaded.unwrap().details;
    assert_eq!(uploaded["folder"], folder.to_string());
    assert_eq!(uploaded["path"], "Print/Restart-Spooler.ps1");
    assert!(log.iter().any(|e| e.action == "folder.created"));
}

/// AT-APR-08: an author takes back one of a folder's files, from its page. Nobody else can, and it isn't sent again.
pub(crate) async fn an_author_can_take_one_back(
    f: &Fixture,
    author: &Who,
    other: &Who,
    reviewer: &Who,
    admin: &Who,
) {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let risky: &[u8] = b"RISKY and wrong\r\n";
    let (_, made) = create(f, author, &author.1, project, "Taken back").await;
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let (_, sent) = add(f, author, folder, "Wrong.ps1", Ok(risky)).await;
    assert_eq!(sent["result"], "sent");
    assert_eq!(progress(f, author, folder, None).await, 200);
    let files = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .folder_files(folder)
        .await
        .unwrap();
    let id = files[0].file.as_ref().map(|l| l.intake.id).ok().unwrap();
    assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    let page = format!("/orgs/{org}/scripts/{id}");
    let button = "popovertarget=\"withdraw\"";
    assert!(text(f, author, &page).await.1.contains(button));
    assert!(!text(f, reviewer, &page).await.1.contains(button));
    let ours = "https://brigalow.test";
    let withdraw = |who: Who, origin: &'static str| {
        let path = format!("{page}/withdraw");
        async move {
            let body = format!("csrf={}&reason=Wrong+server", who.1);
            let kind = "application/x-www-form-urlencoded";
            post(f, &who, &path, origin, kind, body.into()).await.0
        }
    };
    for who in [other, reviewer, admin] {
        assert_eq!(withdraw(who.clone(), ours).await, 404);
    }
    let forged = (author.0.clone(), "wrong".to_string());
    assert_eq!(withdraw(forged, ours).await, 403);
    assert_eq!(withdraw(author.clone(), "https://evil.example").await, 403);
    assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    assert_eq!(withdraw(author.clone(), ours).await, 303);
    // A second tab, still open from before.
    assert_eq!(withdraw(author.clone(), ours).await, 409);

    let (_, shown) = text(f, author, &page).await;
    assert!(shown.contains("You withdrew this script") && shown.contains("Wrong server"));
    let request = format!("/orgs/{org}/requests/{id}");
    let (_, shown) = text(f, reviewer, &request).await;
    assert!(shown.contains("Withdrew it") && !shown.contains(">Rejected<"));
    let one = settle(f, author, id).await;
    assert_eq!(
        (&one["status"], &one["failure"]),
        (&json!("failed"), &json!("withdrawn"))
    );
    // For a script that sends folders, it ended without a signature, and sending the same file again changes nothing.
    let path = format!("/v1/orgs/{org}/folders/{folder}");
    let (_, all) = text(f, author, &path).await;
    let all: Value = serde_json::from_str(&all).unwrap();
    let file = &all["files"][0];
    assert_eq!(
        (&file["status"], &file["settled"]),
        (&json!("rejected"), &json!(true))
    );
    assert!(
        file["message"].as_str().unwrap().contains("withdrew it"),
        "{file}"
    );
    let (_, again) = add(f, author, folder, "Wrong.ps1", Ok(risky)).await;
    assert_eq!(again["result"], "same", "{again}");

    // AT-FLD-10: a signed script that runs it would stop part way, so everything that says it's signed says that too.
    // With a session of its own, because each has only so many requests.
    let author = &role_session(f, "script-author", vec![Role::Submitter]).await;
    let put = |path: &'static str, content: &'static [u8]| async move {
        let sent = add(f, author, folder, path, Ok(content)).await.1;
        assert_eq!(sent["result"], "sent", "{sent}");
        assert_eq!(progress(f, author, folder, None).await, 200);
        let files = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .folder_files(folder)
            .await
            .unwrap();
        let file = files.into_iter().find(|x| x.path == path).unwrap().file;
        file.ok().unwrap().intake.id
    };
    let runs: &'static [u8] = b"# RUNS .\\Wrong.ps1\r\n";
    let deploy = put("Deploy.ps1", runs).await;
    assert_eq!(
        settle(f, author, deploy).await["status"],
        "awaiting_approval"
    );
    let at = format!("/orgs/{org}/folders/{folder}");
    let report = format!("{at}/report");
    let own = format!("/orgs/{org}/scripts/{deploy}");
    let why = "Loads Wrong.ps1, which isn\u{2019}t signed (withdrawn)";
    assert!(!text(f, author, &at).await.1.contains("unmet-heading"));
    let decided = super::approve_in_browser(f, reviewer, deploy).await;
    assert_eq!(decided.0, 303);
    assert_eq!(settle(f, author, deploy).await["status"], "signed");
    for place in [&at, &report, &own, &path] {
        let (status, said) = text(f, author, place).await;
        assert!(status == 200 && said.contains(why), "{place}: {said}");
    }
    // Once the other one is signed, there's nothing left to say.
    let fixed: &'static [u8] = b"Write-Output 'right server'\r\n";
    let fixed = put("Wrong.ps1", fixed).await;
    // AT-SCR-29: an approved script runs it, so a person reads it, although nothing in it is risky.
    assert_eq!(
        settle(f, author, fixed).await["status"],
        "awaiting_approval"
    );
    assert_eq!(super::approve_in_browser(f, reviewer, fixed).await.0, 303);
    assert_eq!(settle(f, author, fixed).await["status"], "signed");
    for place in [&at, &report, &own, &path] {
        let (status, said) = text(f, author, place).await;
        assert!(status == 200 && !said.contains("Loads Wrong"), "{place}");
    }
}
/// AT-FLD-11: an older check only said that a script uses `Start-Process`. The pages say so, and a reviewer can have it read
/// again. Its signature, its approval and what was found first stay as they were.
pub(crate) async fn an_older_check_can_be_done_again(
    f: &Fixture,
    server: &brigalow_server::AppState,
    author: &Who,
    reviewer: &Who,
) {
    use brigalow_server::again::{look, Turn};
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let (_, made) = create(f, author, &author.1, project, "Before the upgrade").await;
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let put = |path: &'static str, content: &'static [u8]| async move {
        let sent = add(f, author, folder, path, Ok(content)).await.1;
        assert_eq!(sent["result"], "sent", "{sent}");
    };
    put("Start.ps1", b"# STARTS .\\Step2.ps1\r\n").await;
    put("Step2.ps1", b"FETCHES step two\r\n").await;
    put("Fine.ps1", b"Write-Output 'fine beside them'\r\n").await;
    assert_eq!(progress(f, author, folder, None).await, 200);
    let files = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .folder_files(folder)
        .await
        .unwrap();
    let id = |path: &str| {
        let file = files.iter().find(|x| x.path == path).unwrap();
        file.file.as_ref().ok().unwrap().intake.id
    };
    let (start, fine) = (id("Start.ps1"), id("Fine.ps1"));
    for path in ["Start.ps1", "Step2.ps1", "Fine.ps1"] {
        settle(f, author, id(path)).await;
    }
    assert_eq!(super::approve_in_browser(f, reviewer, start).await.0, 303);
    assert_eq!(settle(f, author, start).await["status"], "signed");
    let at = format!("/orgs/{org}/folders/{folder}");
    let own = format!("/orgs/{org}/scripts/{start}");
    let api = format!("/v1/orgs/{org}/folders/{folder}");
    let report = format!("{at}/report");
    let says = "An older version of Brigalow checked";
    for place in [&at, &own, &report] {
        for who in [author, reviewer] {
            // The report is only for people who can see the folder, and both can.
            let (status, said) = text(f, who, place).await;
            assert!(status == 200 && said.contains(says), "{place}: {said}");
            assert_eq!(
                said.contains("again now</button>"),
                who.0 == reviewer.0 && *place != report,
                "{place}"
            );
        }
    }
    // It says which version checked a file, and doesn't guess which rules where the sandbox didn't say.
    let version = format!("Brigalow {}", brigalow_server::VERSION);
    assert!(text(f, author, &own).await.1.contains("say which rules"));
    let shown = text(f, author, &format!("/orgs/{org}/scripts/{fine}"))
        .await
        .1;
    assert!(shown.contains(&format!("{version}, with rules first1")));
    let (_, all) = text(f, author, &api).await;
    let all: Value = serde_json::from_str(&all).unwrap();
    let of = |path: &str| {
        let files = all["files"].as_array().unwrap();
        let file = files.iter().find(|x| x["path"] == path).unwrap();
        (
            file["needs_unknown"].clone(),
            file["checked_by_older"].clone(),
        )
    };
    assert_eq!(of("Start.ps1"), (json!(true), json!(true)));
    assert_eq!(of("Fine.ps1"), (json!(false), json!(false)));

    // Only a reviewer can ask, and only from Brigalow's own page.
    let press = |who: &Who, path: &str, csrf: &str| {
        let (who, path, body) = (who.clone(), path.to_string(), format!("csrf={csrf}"));
        async move {
            let kind = "application/x-www-form-urlencoded";
            post(f, &who, &path, "https://brigalow.test", kind, body.into()).await
        }
    };
    let whole = format!("{at}/check-again");
    for path in [&whole, &format!("{own}/check-again")] {
        assert_eq!(press(author, path, &author.1).await.0, 403, "{path}");
        assert_eq!(press(reviewer, path, "wrong").await.0, 403, "{path}");
    }
    let before: (Value, Value) = kept(f, start).await;
    assert_eq!(press(reviewer, &whole, &reviewer.1).await.0, 303);
    // Asked twice, it's still once.
    assert_eq!(press(reviewer, &whole, &reviewer.1).await.0, 303);
    assert!(text(f, author, &at).await.1.contains("Being checked again"));
    let entries = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 5000)
        .await
        .unwrap();
    let asked = entries.iter().filter(|e| e.action == "script.asked_again");
    assert_eq!(asked.count(), 1);

    // If the sandbox is broken, the page says that it didn't work, and there's a button again.
    super::intake::NEWS.lock().unwrap().1 = vec![("Start.ps1", "crash")];
    assert!(look(server, org).await.is_err());
    let said = text(f, reviewer, &at).await.1;
    assert!(said.contains("It didn\u{2019}t finish") && said.contains("again now</button>"));
    // One from before 1.103 reads it, but can't say more than the first one did, and the page says why.
    super::intake::NEWS.lock().unwrap().1 = vec![("", "no rules")];
    assert_eq!(press(reviewer, &whole, &reviewer.1).await.0, 303);
    assert_eq!(look(server, org).await, Ok(Turn::Looked));
    let said = text(f, reviewer, &at).await.1;
    assert!(said.contains("sandbox is older than this version") && said.contains(says));
    super::intake::NEWS.lock().unwrap().1 = vec![];
    assert_eq!(
        press(reviewer, &format!("{own}/check-again"), &reviewer.1)
            .await
            .0,
        303
    );
    assert_eq!(look(server, org).await, Ok(Turn::Looked));

    // Now it's known what the script starts, and nothing else has changed.
    let why = "Loads Step2.ps1, which isn\u{2019}t signed (blocked)";
    for place in [&at, &own, &report, &api] {
        let (status, said) = text(f, author, place).await;
        assert!(status == 200 && said.contains(why), "{place}: {said}");
        assert!(!said.contains(says), "{place}");
    }
    assert_eq!(kept(f, start).await, before);
    // There's nothing left to ask for.
    assert_eq!(press(reviewer, &whole, &reviewer.1).await.0, 303);
    let entries = f
        .store
        .whole(org, brigalow_store::Why::Tests)
        .audit_page(0, 5000)
        .await
        .unwrap();
    let asked = entries.iter().filter(|e| e.action == "script.asked_again");
    assert_eq!(asked.count(), 3);
}
/// AT-SCR-28 and AT-REG-02: two reviewers don't read the same file by accident, a reviewer hears that somebody else sent the
/// same one, and the numbers for a period have every upload once.
pub(crate) async fn a_busy_week_for_reviewers(
    f: &Fixture,
    author: &Who,
    colleague: &Who,
    [first, second]: [&Who; 2],
    admin: &Who,
) {
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let before = tenant.numbers(None, None).await.unwrap();
    let (_, made) = create(f, author, &author.1, project, "A busy week").await;
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    for (path, content) in [
        ("A.ps1", b"RISKY busy a\r\n"),
        ("B.ps1", b"RISKY busy b\r\n"),
    ] {
        assert_eq!(
            add(f, author, folder, path, Ok(content)).await.1["result"],
            "sent"
        );
    }
    assert_eq!(progress(f, author, folder, None).await, 200);
    let files = tenant.folder_files(folder).await.unwrap();
    let ids: Vec<Uuid> = files
        .iter()
        .map(|x| x.file.as_ref().ok().unwrap().intake.id)
        .collect();
    let [a, b] = ids[..] else { panic!() };
    for id in [a, b] {
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    }
    let at = format!("/orgs/{org}/folders/{folder}");
    let page = |id: Uuid| format!("/orgs/{org}/scripts/{id}");
    let next = |who: &Who| {
        let (who, at) = (who.clone(), at.clone());
        async move {
            let said = text(f, &who, &at).await.1;
            let to = said.split("\">Review the next file").next().unwrap();
            let to: Uuid = to[to.len() - 36..].parse().unwrap();
            to
        }
    };
    let reading = "Somebody else may be reading this";
    assert_eq!((next(first).await, next(second).await), (a, a));
    // Opening it again isn't somebody else, and an author's look doesn't count.
    for who in [first, first, author] {
        assert!(!text(f, who, &page(a)).await.1.contains(reading));
    }
    assert_eq!((next(first).await, next(second).await), (a, b));
    // The second one can still open it, and decide.
    assert!(text(f, second, &page(a)).await.1.contains(reading));
    assert!(!text(f, second, &page(b)).await.1.contains(reading));
    // The list says so for a file by itself, and its button goes to one that's free.
    let (_, headers, _) = upload(f, author, &[("Alone.ps1", b"RISKY alone\r\n")]).await;
    let alone = id_from(&headers);
    assert_eq!(
        settle(f, author, alone).await["status"],
        "awaiting_approval"
    );
    let list = format!("/orgs/{org}/requests");
    assert_eq!(text(f, first, &page(alone)).await.0, 200);
    let button = |said: &str| {
        let to = said.split("</a></header>").next().unwrap();
        let to = to.rsplit_once("href=\"").unwrap().1;
        to.contains(&alone.to_string())
    };
    let theirs = text(f, second, &list).await.1;
    let own = text(f, first, &list).await.1;
    assert!(theirs.contains("has it open"));
    assert!(!own.contains("has it open") && !button(&theirs));
    withdraw(f, author, alone).await;
    // With both open, there's still somewhere to go.
    assert!(text(f, first, &page(b)).await.1.contains(reading));
    assert_eq!(next(first).await, a);

    // A colleague sends the same file. Only the reviewers hear about it, because whose it is isn't an author's business.
    let twin: &[u8] = b"RISKY busy a\r\n";
    let (_, headers, _) = upload(f, colleague, &[("A.ps1", twin)]).await;
    let theirs = id_from(&headers);
    assert_eq!(
        settle(f, colleague, theirs).await["status"],
        "awaiting_approval"
    );
    for (id, other) in [(a, theirs), (theirs, a)] {
        let said = text(f, first, &page(id)).await.1;
        assert!(
            said.contains("Somebody else has sent the same file"),
            "{said}"
        );
        assert!(said.contains(&format!("{}\">See the other one", page(other))));
    }
    assert!(!text(f, first, &page(b))
        .await
        .1
        .contains("See the other one"));
    assert_eq!(super::approve_in_browser(f, first, theirs).await.0, 303);
    assert_eq!(settle(f, colleague, theirs).await["status"], "signed");
    let since = "The same file has been signed since, for somebody else";
    assert!(text(f, second, &page(a)).await.1.contains(since));
    assert!(!text(f, author, &page(a))
        .await
        .1
        .contains("See the other one"));
    // It's still a decision of its own.
    assert_eq!(settle(f, author, a).await["status"], "awaiting_approval");
    assert_eq!(super::approve_in_browser(f, second, a).await.0, 303);
    assert_eq!(settle(f, author, a).await["status"], "signed");

    // Four more uploads: two signed after a person approved, one that waits, and one taken back. Everything is counted once.
    let now = tenant.numbers(None, None).await.unwrap();
    let more = |how: &str| {
        let of = |n: &brigalow_store::register::Numbers| n.ended.get(how).copied().unwrap_or(0);
        of(&now) - of(&before)
    };
    assert_eq!(
        (more("approved"), more("waiting"), more("rejected")),
        (2, 1, 0)
    );
    assert_eq!(
        (now.different - before.different, more("withdrawn")),
        (3, 1)
    );
    let all: i64 =
        sqlx::query_scalar("SELECT count(*) FROM brigalow.script_intakes WHERE org_id=$1")
            .bind(org)
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(now.ended.values().sum::<i64>(), all);
    assert!(now.half.unwrap() <= now.longest.unwrap());
    let old = tenant.numbers(None, Some(86_400)).await.unwrap();
    assert_eq!((old.ended.len(), old.different, old.half), (0, 0, None));
    let numbers = format!("/orgs/{org}/signed/numbers");
    for (who, status) in [(author, 403), (first, 403), (admin, 200)] {
        assert_eq!(text(f, who, &numbers).await.0, status);
    }
    let shown = text(f, admin, &numbers).await.1;
    assert!(
        shown.contains(&format!("<strong>{all}</strong> uploads since the start")),
        "{shown}"
    );
    let empty = text(
        f,
        admin,
        &format!("{numbers}?from=2001-01-01&to=2001-01-31"),
    )
    .await
    .1;
    assert!(empty.contains("Nothing was uploaded in that time"));
    withdraw(f, author, b).await;
    let after = tenant.numbers(None, None).await.unwrap();
    assert_eq!(
        after.ended["withdrawn"] - before.ended.get("withdrawn").copied().unwrap_or(0),
        2
    );
}
/// The author takes a waiting file back.
async fn withdraw(f: &Fixture, who: &Who, id: Uuid) {
    let path = format!("/orgs/{}/scripts/{id}/withdraw", f.orgs[0]);
    let kind = "application/x-www-form-urlencoded";
    let body = format!("csrf={}", who.1);
    let done = post(f, who, &path, "https://brigalow.test", kind, body.into()).await;
    assert_eq!(done.0, 303);
}
/// A file's first checks, and its signature with its approval.
async fn kept(f: &Fixture, id: Uuid) -> (Value, Value) {
    let sql = "SELECT i.record - 'starts', to_jsonb(r) FROM brigalow.script_intakes i
         JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id WHERE i.id=$1";
    let row = sqlx::query_as(sql).bind(id);
    row.fetch_one(&f.admin).await.unwrap()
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
        ("path=Stock.accdb&skipped=not_sent", b"", "left_out"),
        // Windows would put one of these on top of the other, whatever is in them.
        ("path=print%2FGET-batch.ps1", b"Get-Date\r\n", "left_out"),
        ("path=PRINT%2FGet-Batch.ps1", clean, "left_out"),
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
    let counts = json!({"files":8,"busy":0,"review":1,"signed":1,"blocked_since_signed":0,"stopped":0,"left_out":6});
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
    let why = file(&all, "Stock.accdb")["message"].to_string();
    assert!(
        why.contains("can\u{2019}t tell whether this one has macros"),
        "{why}"
    );
    for twin in ["print/GET-batch.ps1", "PRINT/Get-Batch.ps1"] {
        let why = file(&all, twin)["message"].to_string();
        assert!(why.contains("apart from capital letters"), "{why}");
    }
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
    // The reviewer sees who's behind the token, and not only its number.
    let script = format!("/orgs/{org}/scripts/{id}");
    sqlx::query(
        "INSERT INTO brigalow.people (org_id,actor,name)
         SELECT DISTINCT org_id, principal->>'credential_owner', 'Kim Token-Maker' FROM brigalow.credentials
         WHERE org_id=$1 AND kind='api' AND principal->>'credential_owner' IS NOT NULL
         ON CONFLICT (org_id,actor) DO UPDATE SET name=excluded.name",
    )
    .bind(org)
    .execute(&f.admin)
    .await
    .unwrap();
    let page = text(f, reviewer, &script).await.1;
    let (_, warned) = page
        .split_once("This came through an API token made by Kim Token-Maker")
        .unwrap();
    let (warned, _) = warned.split_once("</strong>").unwrap();
    assert!(
        warned.ends_with("so Brigalow doesn\u{2019}t know who sent it or wrote it."),
        "{warned}"
    );
    assert!(json_as(f, &decide, reviewer, approve).await.0.is_success());
    settle(f, reviewer, id).await;
    assert_eq!(ask(ours.clone(), "GET", copy(&risky), vec![]).await.0, 200);
    // A page left open since before that says what happened, and that the late choice wasn't used.
    let late = format!("csrf={}&decision=deny&reason=Too+late", reviewer.1);
    let late = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{org}/scripts/{id}/decisions"))
        .header("origin", "https://brigalow.test")
        .header("cookie", &reviewer.0)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(late))
        .unwrap();
    let late = f.router.clone().oneshot(late).await.unwrap();
    assert_eq!(late.status(), StatusCode::CONFLICT);
    let late = late.into_body().collect().await.unwrap().to_bytes();
    let late = String::from_utf8_lossy(&late);
    assert!(
        late.contains("This was already decided") && late.contains("You approved it"),
        "{late}"
    );
    assert_eq!(settle(f, reviewer, id).await["status"], "signed");
    // The list says which files are new versions.
    let list = format!("/orgs/{org}/requests");
    let changed = "Changed since it was last signed";
    assert!(!text(f, reviewer, &list).await.1.contains(changed));
    let again = b"RISKY batch, changed\r\n".to_vec();
    let sent = ask(ours, "POST", files("path=Restart-Batch.ps1"), again).await;
    assert_eq!(sent.1["result"], "sent");
    let mut seen = false;
    for _ in 0..300 {
        seen = text(f, reviewer, &list).await.1.contains(changed);
        if seen {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(seen);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_fld_key_off_hides_zip_and_explains_stopped_downloads() {
    use axum::{routing::post as route_post, Json};
    use base64::Engine;
    use brigalow_core::{intake::WithoutReview, keys::KeyRecord};
    use brigalow_server::{
        intake::{Binding, Service},
        scanner::{Scanner, Target},
    };
    use sha2::{Digest, Sha256};

    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let custodian = role_session(&f, "fld-off-custodian", vec![Role::KeyCustodian]).await;
    let admin = role_session(&f, "fld-off-admin", vec![Role::OrgAdmin]).await;
    let author = role_session(&f, "fld-off-author", vec![Role::Submitter]).await;
    let reviewer = role_session(&f, "fld-off-reviewer", vec![Role::Approver]).await;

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
        json!({"subject":"CN=Folder key off test"}),
    )
    .await;
    let csr: Value = serde_json::from_str(&csr.2).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    std::fs::write(temp.path().join("csr"), csr["csr"].as_str().unwrap()).unwrap();
    std::fs::write(
        temp.path().join("ext"),
        "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n",
    )
    .unwrap();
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
            "88",
            "-CA",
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
    for (name, approval) in [
        ("folder-auto", Value::Null),
        (
            "folder-review",
            json!({"approvers":["fld-off-reviewer","fld-off-author"],"required":1,"ttl_seconds":600}),
        ),
    ] {
        let res = json_as(
            &f,
            &policies,
            &admin,
            json!({"name":name,"key":key.key.id,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":approval}),
        )
        .await;
        assert_eq!(res.0, 201, "{}", res.2);
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let scan = |headers: HeaderMap, Json(input): Json<Value>| async move {
            assert_eq!(headers["authorization"], "Bearer sandbox-token");
            let content = base64::engine::general_purpose::STANDARD
                .decode(input["content"].as_str().unwrap())
                .unwrap();
            let text = String::from_utf8_lossy(&content);
            let findings = if text.contains("RISKY") {
                json!([{"rule":"can-change-things","severity":"medium","detail":"changes things","line":1}])
            } else {
                json!([])
            };
            (
                StatusCode::OK,
                Json(json!({
                    "version":1,
                    "nonce":input["nonce"],
                    "sha256":format!("{:x}", Sha256::digest(&content)),
                    "antivirus":{"engine":"stub","completed":true,"infected":null},
                    "findings":findings,
                    "detonation":{"completed":true,"timed_out":false,"exit_code":0,"events":[],"not_exercised":[],"windows_reads":[]}
                })),
            )
        };
        axum::serve(listener, Router::new().route("/scan", route_post(scan)))
            .await
            .unwrap();
    });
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
            auto_policy: "folder-auto".into(),
            review_policy: "folder-review".into(),
            macro_policy: None,
            program_policy: None,
            macros: false,
            programs: false,
            without_review: WithoutReview::Plain,
        }],
        scanner,
        3,
        5,
    )
    .unwrap();
    let state = AppState {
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
    };
    f.router = application(state.clone());

    let (status, made) = create(&f, &author, &author.1, project, "Key-Off Folder").await;
    assert_eq!(status, 201);
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let base = format!("/orgs/{org}/folders/{folder}");
    assert_eq!(
        add(
            &f,
            &author,
            folder,
            "Clean.ps1",
            Ok(b"Write-Output 'ok'\r\n")
        )
        .await
        .1["result"],
        "sent"
    );
    assert_eq!(
        add(
            &f,
            &author,
            folder,
            "Needs-Review.ps1",
            Ok(b"RISKY script\r\n")
        )
        .await
        .1["result"],
        "sent"
    );
    assert_eq!(progress(&f, &author, folder, None).await, 200);

    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let files = tenant.folder_files(folder).await.unwrap();
    let id_of = |path: &str| {
        files
            .iter()
            .find(|x| x.path == path)
            .unwrap()
            .file
            .as_ref()
            .unwrap()
            .intake
            .id
    };
    let clean_id = id_of("Clean.ps1");
    let risky_id = id_of("Needs-Review.ps1");
    assert_eq!(settle(&f, &author, clean_id).await["status"], "signed");
    assert_eq!(
        settle(&f, &author, risky_id).await["status"],
        "awaiting_approval"
    );

    // Before disabling the key: ZIP download and Review the next file are offered.
    assert!(tenant.folder_key_off(folder, &[]).await.unwrap().is_empty());
    let (status, before_author) = text(&f, &author, &base).await;
    assert_eq!(status, 200);
    assert!(before_author.contains(" signed (.zip)"));
    let (status, before_reviewer) = text(&f, &reviewer, &base).await;
    assert_eq!(status, 200);
    assert!(before_reviewer.contains("Review the next file"));
    let zip_url = format!("{base}/signed?from=Clean.ps1&to=Clean.ps1");
    assert_eq!(fetch(&f, &author, &zip_url).await.0, 200);

    // Disable the signing key.
    assert_eq!(
        json_as(&f, &format!("{key_path}/disable"), &custodian, json!({}))
            .await
            .0,
        200
    );

    // Store helper flags both uploads and keeps tenants isolated.
    let off = tenant.folder_key_off(folder, &[]).await.unwrap();
    assert!(off.contains(&clean_id) && off.contains(&risky_id) && off.len() == 2);
    assert!(f
        .store
        .whole(f.orgs[1], brigalow_store::Why::Tests)
        .folder_key_off(folder, &[])
        .await
        .unwrap()
        .is_empty());

    // Folder page hides the broken ZIP CTA, explains stopped downloads without claiming retention deletion,
    // and skips key-off files in "Review the next file".
    let (status, after_author) = text(&f, &author, &base).await;
    assert_eq!(status, 200);
    assert!(!after_author.contains("/signed?from="));
    assert!(!after_author.contains("Brigalow no longer keeps them"));
    assert!(after_author.contains("Downloads stopped"));
    assert!(after_author.contains(
        "1 signed file can\u{2019}t be downloaded because the signing key was turned off"
    ));
    assert!(after_author.contains("1 file waiting for a reviewer can\u{2019}t be signed because the signing key is off or its certificate has expired"));
    assert!(after_author.contains("Downloads stopped: signing key turned off"));
    assert!(after_author.contains("Can\u{2019}t be signed: signing key off or expired"));

    let (status, after_reviewer) = text(&f, &reviewer, &base).await;
    assert_eq!(status, 200);
    assert!(!after_reviewer.contains("Review the next file"));

    // Direct ZIP link refuses with 404 instead of streaming an empty ZIP with NOT INCLUDED.txt.
    assert_eq!(fetch(&f, &author, &zip_url).await.0, 404);

    // CSV report records stopped downloads and unsignable review items.
    let (status, report) = text(&f, &reviewer, &format!("{base}/report")).await;
    assert_eq!(status, 200);
    assert!(
        report.contains("\"Clean.ps1\",\"Signed\",\"Downloads stopped: signing key turned off\""),
        "{report}"
    );
    assert!(
        report.contains("\"Needs-Review.ps1\",\"Needs review\",\"Can\u{2019}t be signed: signing key off or expired\""),
        "{report}"
    );

    // Nobody has to clear it from a list. It ends by itself, once, and not as if somebody had said no to the file. So
    // sending the same folder again sends it again, with whatever key there is by then.
    let settled = |files: Vec<brigalow_store::folders::FolderFile>| {
        files
            .iter()
            .any(|x| x.path == "Needs-Review.ps1" && x.settled)
    };
    assert!(settled(tenant.folder_files(folder).await.unwrap()));
    brigalow_server::manage::close_unsignable(&state, &tenant, auth::now())
        .await
        .unwrap();
    let closed = tenant.sign_request(risky_id).await.unwrap().unwrap();
    assert_eq!(closed.failure.as_deref(), Some("key_off"));
    assert!(tenant.close_unsignable(&[]).await.unwrap().is_empty());
    assert!(!settled(tenant.folder_files(folder).await.unwrap()));
    assert_eq!(settle(&f, &author, risky_id).await["status"], "failed");
    let page = format!("/orgs/{org}/scripts/{risky_id}");
    let (_, page) = text(&f, &author, &page).await;
    assert!(page.contains("turned off the signing key") && !page.contains("ejected"));
    f.store.close().await;
    f.admin.close().await;
}
