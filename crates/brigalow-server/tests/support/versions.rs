//! AT-VER-01 and AT-AUD-04: which signed file is the current one, not bringing back a stopped or replaced one without a
//! person, and handing over one person's records without everyone else's.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use sha2::{Digest, Sha256};

type Who = (String, String);

async fn send(f: &Fixture, who: &Who, name: &str, content: &[u8]) -> Uuid {
    id_from(&upload(f, who, &[(name, content)]).await.1)
}
/// One upload the way a script or an editor sends it. The answer has its status in it.
async fn send_one(f: &Fixture, who: &Who, path: &str, content: &[u8]) -> Value {
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("origin", "https://brigalow.test")
        .header("cookie", &who.0)
        .header("x-csrf-token", &who.1)
        .header("content-type", "application/octet-stream")
        .body(Body::from(content.to_vec()))
        .unwrap();
    let answer = f.router.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let mut body: Value = serde_json::from_slice(&body).unwrap();
    body["status"] = json!(status);
    body
}
async fn tenant_sha(f: &Fixture, id: Uuid) -> String {
    let file = f
        .store
        .whole(f.orgs[0], brigalow_store::Why::Tests)
        .intake(id)
        .await
        .unwrap();
    file.unwrap().0.intake.sha256
}
/// Takes a request out of the reviewers' list, for the tests that come after.
async fn withdraw_waiting(f: &Fixture, id: Uuid) {
    let late = "UPDATE brigalow.sign_requests SET state='expired', closed_at=clock_timestamp(),
        record=jsonb_set(record,'{state}','\"expired\"') WHERE id=$1";
    sqlx::query(late).bind(id).execute(&f.admin).await.unwrap();
}
/// Each row of a spreadsheet, from its headings.
pub(crate) fn rows(sheet: &str) -> Vec<BTreeMap<String, String>> {
    let cells = |l: &str| -> Vec<String> {
        let l = l.trim_start_matches('\u{feff}');
        // One quote from each end. The last cell may be empty.
        let l = l
            .strip_prefix('"')
            .and_then(|l| l.strip_suffix('"'))
            .unwrap();
        l.split("\",\"").map(String::from).collect()
    };
    let mut lines = sheet.lines();
    let names = cells(lines.next().unwrap());
    let row = |l| names.iter().cloned().zip(cells(l)).collect();
    lines.map(row).collect()
}
/// AT-SCR-29: a file that an approved script loads can't be changed with nobody reading it, and whoever approves the script hears
/// which of its files nobody has read.
pub(crate) async fn a_changed_helper_needs_a_person(f: &Fixture, reviewer: &Who) {
    let org = f.orgs[0];
    let (author, other) = (
        &role_session(f, "helper-author", vec![Role::Submitter]).await,
        &role_session(f, "helper-other", vec![Role::Submitter]).await,
    );
    let read = |who: &Who, id: Uuid| {
        let who = who.clone();
        async move { page_of(f, &who, &format!("/orgs/{org}/scripts/{id}")).await }
    };
    let state = |id: Uuid| async move {
        let state = settle(f, author, id).await["status"].clone();
        state.as_str().unwrap().to_string()
    };
    const NAME: &str = "Get-Folders.ps1";
    let first = send(f, author, NAME, b"Write-Output 'C:\\Temp'\r\n").await;
    assert_eq!(state(first).await, "signed");
    let main = send(
        f,
        author,
        "Remove-Old.ps1",
        b"# RUNS .\\get-folders.PS1\r\n",
    )
    .await;
    assert_eq!(state(main).await, "awaiting_approval");
    // Signed isn't read, and only whoever decides about other people's files hears which one it is.
    let unread = "It uses a file that nobody has read";
    let seen = read(reviewer, main).await;
    assert!(seen.contains(unread) && seen.contains(&format!("scripts/{first}\">{NAME}")));
    assert!(!read(author, main).await.contains(unread));
    // One that changes while its script is being read needs a person too.
    let early = send(f, author, NAME, b"Write-Output 'C:\\Early'\r\n").await;
    assert_eq!(state(early).await, "awaiting_approval");
    withdraw_waiting(f, early).await;
    assert_eq!(approve_in_browser(f, reviewer, main).await.0, 303);
    assert_eq!(state(main).await, "signed");

    // Exactly the same file changes nothing. Another one does, whoever sends it.
    let same = send(f, author, NAME, b"Write-Output 'C:\\Temp'\r\n").await;
    assert_eq!(state(same).await, "signed");
    let changed: &[u8] = b"Write-Output 'C:\\Data'\r\n";
    let used = "Scripts that need approval use a file with this name";
    for who in [other, author] {
        let id = send(f, who, NAME, changed).await;
        assert_eq!(settle(f, who, id).await["status"], "awaiting_approval");
        let seen = read(reviewer, id).await;
        assert!(seen.contains(used) && seen.contains(&format!("scripts/{main}\">Remove-Old.ps1")));
        // The author hears why, and not whose script it is.
        let own = read(who, id).await;
        assert!(own.contains("A change here can change what that script does"));
        assert!(!own.contains(used) && !own.contains("Remove-Old"));
        if who.0 == other.0 {
            withdraw_waiting(f, id).await;
        } else {
            assert_eq!(approve_in_browser(f, reviewer, id).await.0, 303);
            assert_eq!(state(id).await, "signed");
        }
    }
    // A person is asked about each version once, and never about a file that no approved script uses.
    let again = send(f, author, NAME, changed).await;
    assert_eq!(state(again).await, "signed");
    let free = send(f, author, "My-Get-Folders.ps1", b"Write-Output 'mine'\r\n").await;
    assert_eq!(state(free).await, "signed");
    // However the script names it: a settings file, or a module that only a manifest mentions. Nobody has to read the manifest.
    for (file, manifest, main) in [
        (
            "Old-Settings.psd1",
            None,
            &b"RISKY reads .\\Old-Settings.psd1\r\n"[..],
        ),
        (
            "Inner-Paths.psm1",
            Some(&b"@{ NestedModules = 'Inner-Paths.psm1' }\r\n"[..]),
            b"RISKY imports .\\Outer-Paths.psd1\r\n",
        ),
    ] {
        let old = send(f, author, file, b"@{ Path = 'C:\\Temp' }\r\n").await;
        assert_eq!(state(old).await, "signed", "{file}");
        if let Some(manifest) = manifest {
            let outer = send(f, author, "Outer-Paths.psd1", manifest).await;
            assert_eq!(state(outer).await, "signed");
        }
        let main = send(f, author, &format!("Use-{file}.ps1"), main).await;
        assert_eq!(state(main).await, "awaiting_approval");
        let seen = read(reviewer, main).await;
        assert!(seen.contains(&format!("scripts/{old}\">{file}")), "{file}");
        assert_eq!(approve_in_browser(f, reviewer, main).await.0, 303);
        assert_eq!(state(main).await, "signed");
        let new = send(f, author, file, b"@{ Path = 'C:\\Data' }\r\n").await;
        assert_eq!(state(new).await, "awaiting_approval", "{file}");
        withdraw_waiting(f, new).await;
    }
    // Letters with accents, in both ways that Windows writes a script.
    let wide = |text: &str| -> Vec<u8> {
        let mark = [0xff, 0xfe];
        mark.into_iter()
            .chain(text.encode_utf16().flat_map(u16::to_le_bytes))
            .collect()
    };
    let reads = |n: usize| format!("# RISKY reads .\\Gr\u{d6}\u{df}e.psd1, {n}\r\n");
    let mains = [
        format!("\u{feff}{}", reads(0)).into_bytes(),
        wide(&reads(1)),
    ];
    for (n, main) in mains.into_iter().enumerate() {
        let file = "Gr\u{f6}\u{df}e.psd1";
        let old = send(
            f,
            author,
            file,
            format!("@{{ Size = {n}0 }}\r\n").as_bytes(),
        )
        .await;
        // The first of the two scripts is approved by the time the second comes.
        if state(old).await != "signed" {
            assert_eq!(approve_in_browser(f, reviewer, old).await.0, 303);
        }
        let main = send(f, author, &format!("Use-Size{n}.ps1"), &main).await;
        assert_eq!(state(main).await, "awaiting_approval", "{n}");
        assert_eq!(approve_in_browser(f, reviewer, main).await.0, 303);
        assert_eq!(state(main).await, "signed");
        let new = send(
            f,
            author,
            file,
            format!("@{{ Size = {n}1 }}\r\n").as_bytes(),
        )
        .await;
        assert_eq!(state(new).await, "awaiting_approval", "{n}");
        withdraw_waiting(f, new).await;
        f.store
            .whole(org, brigalow_store::Why::Tests)
            .stop_signed("helper-admin", main, "Tried")
            .await
            .unwrap();
    }
    // A file that's signed after the reviewer opened the page isn't one they've read. Rejecting never waits for that.
    let late = send(f, author, "Uses-Late.ps1", b"# RUNS .\\Late-One.ps1\r\n").await;
    assert_eq!(state(late).await, "awaiting_approval");
    let opened = read(reviewer, late).await;
    let seen = |page: &str| {
        let seen = page.split("name=\"seen\" value=\"").nth(1).unwrap();
        seen.split('"').next().unwrap().to_string()
    };
    assert_eq!(seen(&opened), "");
    let one = send(f, author, "Late-One.ps1", b"Write-Output 'late'\r\n").await;
    assert_eq!(state(one).await, "signed");
    let decide = |seen: String| async move {
        let form = format!("csrf={}&decision=approve&seen={seen}", reviewer.1);
        let path = format!("/orgs/{org}/scripts/{late}/decisions");
        let kind = "application/x-www-form-urlencoded";
        super::folders::post(
            f,
            reviewer,
            &path,
            "https://brigalow.test",
            kind,
            form.into(),
        )
        .await
        .0
    };
    assert_eq!(decide(seen(&opened)).await, 409);
    assert_eq!(state(late).await, "awaiting_approval");
    let again = read(reviewer, late).await;
    assert_eq!(seen(&again), one.simple().to_string());
    assert_eq!(decide(seen(&again)).await, 303);
    assert_eq!(state(late).await, "signed");
    // A script that mentions its own name isn't one of its own files.
    for text in ["one", "two"] {
        let id = send(
            f,
            author,
            "Own-Name.ps1",
            format!("# .\\Own-Name.ps1 {text}\r\n").as_bytes(),
        )
        .await;
        assert_eq!(state(id).await, "signed");
    }
    // Something that was signed unread in another folder isn't known in this one.
    let project = f.objects[0][0];
    let put = |folder: Uuid, path: &'static str, content: &'static [u8]| async move {
        let sent = super::folders::add(f, author, folder, path, Ok(content))
            .await
            .1;
        assert_eq!(sent["result"], "sent", "{sent}");
        let files = f
            .store
            .whole(org, brigalow_store::Why::Tests)
            .folder_files(folder)
            .await
            .unwrap();
        let file = files.into_iter().find(|x| x.path == path).unwrap().file;
        let id = file.ok().unwrap().intake.id;
        (id, settle(f, author, id).await["status"].clone())
    };
    let make = |name: &'static str| async move {
        let (_, made) = super::folders::create(f, author, &author.1, project, name).await;
        made["id"].as_str().unwrap().parse::<Uuid>().unwrap()
    };
    let (good, bad): (&[u8], &[u8]) = (
        b"Write-Output 'C:\\Good'\r\n",
        b"Write-Output 'C:\\Bad'\r\n",
    );
    let first = make("Places").await;
    assert_eq!(put(first, "x/Where.ps1", bad).await.1, "signed");
    assert_eq!(put(first, "lib/Where.ps1", good).await.1, "signed");
    let (uses, _) = put(first, "Use-Where.ps1", b"# RUNS .\\lib\\Where.ps1\r\n").await;
    assert_eq!(approve_in_browser(f, reviewer, uses).await.0, 303);
    let next = make("Places again").await;
    assert_eq!(put(next, "lib/Where.ps1", good).await.1, "signed");
    let last = make("Places at last").await;
    let (swapped, status) = put(last, "lib/Where.ps1", bad).await;
    assert_eq!(status, "awaiting_approval");
    withdraw_waiting(f, swapped).await;
    // Nor once nobody should use that script any more.
    let stop = f.store.whole(org, brigalow_store::Why::Tests);
    stop.stop_signed("helper-admin", main, "Not used any more")
        .await
        .unwrap();
    let after = send(f, author, NAME, b"Write-Output 'C:\\Later'\r\n").await;
    assert_eq!(state(after).await, "signed");
}
pub(crate) async fn old_and_stopped_versions_need_a_person(
    f: &Fixture,
    reviewer: &Who,
    admin: &Who,
) {
    let org = f.orgs[0];
    // Sessions of their own, because each has only so many requests, and the tests around this one use the others.
    let (author, other) = (
        &role_session(f, "script-author", vec![Role::Submitter]).await,
        &role_session(f, "script-other", vec![Role::Submitter]).await,
    );
    let read = |who: Who, path: String| async move {
        let (status, _, body) = fetch(f, &who, &path).await;
        assert_eq!(status, 200, "{path}");
        String::from_utf8_lossy(&body).into_owned()
    };
    let page = |who: &Who, id: Uuid| read(who.clone(), format!("/orgs/{org}/scripts/{id}"));
    let first: &[u8] = b"Write-Output 'one'\r\nWrite-Output 'two'\r\nWrite-Output 'three'\r\n";
    let second: &[u8] = b"Write-Output 'one'\r\nWrite-Output 'two'\r\n";
    let old = send(f, author, "Get-Versions.ps1", first).await;
    assert_eq!(settle(f, author, old).await["status"], "signed");
    assert!(!page(author, old)
        .await
        .contains("A newer file with this name"));
    let new = send(f, author, "get-versions.PS1", second).await;
    assert_eq!(settle(f, author, new).await["status"], "signed");

    // The old copy still runs on Windows, so its page says there's a newer one, and so does the spreadsheet. The
    // spreadsheet has the signed copy's own fingerprint, to compare with files on a server.
    let copy = fetch(f, author, &format!("/orgs/{org}/scripts/{old}/download"))
        .await
        .2;
    assert!(page(author, old)
        .await
        .contains("A newer file with this name has been signed"));
    assert!(!page(author, new)
        .await
        .contains("A newer file with this name"));
    // Somebody who can't see the newer one isn't told about it.
    let sheet = read(
        author.clone(),
        format!("/orgs/{org}/signed/export?q=versions"),
    )
    .await;
    let sheet = rows(&sheet);
    let find = |id: Uuid| {
        let ours = |r: &&BTreeMap<String, String>| {
            let link = r.get("Link");
            link.is_some_and(|l| l.ends_with(&id.to_string()))
        };
        sheet
            .iter()
            .find(ours)
            .unwrap_or_else(|| panic!("{sheet:?}"))
    };
    let (prints, newer) = (
        "SHA-256 of the signed copy",
        "A newer file with this name was signed (UTC)",
    );
    assert_eq!(find(old)[prints], format!("{:x}", Sha256::digest(&copy)));
    assert!(!find(old)[newer].is_empty() && find(new)[newer].is_empty());
    assert_eq!(find(new)[prints], "", "nobody has a copy of it yet");
    // Nor are they told who has it.
    assert_eq!(find(old)["Downloaded by"], "");
    // An auditor also needs the rules it was signed under. Whoever only uploads doesn't get them: they'd say what isn't read.
    let ours = [
        "Policy",
        "Approvals needed",
        "What was signed without a person then",
    ];
    assert!(ours.iter().all(|c| find(old)[*c].is_empty()));
    let all = rows(
        &read(
            admin.clone(),
            format!("/orgs/{org}/signed/export?q=versions"),
        )
        .await,
    );
    let one = all.iter().find(|r| r["Link"].ends_with(&old.to_string()));
    let one = one.unwrap();
    assert!(!one["Policy"].is_empty() && one["Approvals needed"].starts_with("None."));
    // Whoever has to tell people about a harmful script gets everybody who has it from this one list.
    assert!(one["Downloaded by"].contains("Sam Riley"), "{one:?}");
    let newer = all.iter().find(|r| r["Link"].ends_with(&new.to_string()));
    assert_eq!(newer.unwrap()["Downloaded by"], "");

    // AT-AUD-07: somebody is made an approver just for one file. Both places an auditor looks say so.
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    role_session(f, "friend", vec![]).await;
    let person = tenant.remember_person("friend", "friend", None, &[]).await;
    person.unwrap();
    for roles in [vec![Role::Approver], vec![]] {
        let access = brigalow_store::access::Access {
            roles,
            ..Default::default()
        };
        let set = tenant.set_access("script-admin", "friend", &access).await;
        set.unwrap();
    }
    let (_, changes) = tenant.role_changes(0).await.unwrap();
    let theirs = changes.iter().filter(|c| c.actor == "friend");
    let theirs: Vec<_> = theirs.map(|c| (c.by.as_str(), c.had, c.has)).collect();
    let expected = [("script-admin", false, true), ("script-admin", true, false)];
    assert_eq!(theirs, expected);
    // The policy here names its reviewer, so the same is written down for them.
    let change = |was: &str, now: &str| {
        let roles = |r: &str| -> Vec<String> { r.split_whitespace().map(String::from).collect() };
        let details =
            json!({"roles":roles(now),"blocked":false,"was":{"roles":roles(was),"blocked":false}});
        let tenant = f.store.whole(org, brigalow_store::Why::Tests);
        async move {
            let by = "script-admin";
            let entry = tenant.record(by, "access.changed", "script-reviewer", details);
            entry.await.unwrap();
        }
    };
    change("", "approver").await;
    let odd = send(f, author, "Copy-Everything.ps1", b"RISKY for a friend\r\n").await;
    assert_eq!(settle(f, author, odd).await["status"], "awaiting_approval");
    assert_eq!(approve_in_browser(f, reviewer, odd).await.0, 303);
    assert_eq!(settle(f, author, odd).await["status"], "signed");
    change("approver", "").await;
    let shown = page(admin, odd).await;
    assert!(
        shown.contains("was given the Approver role in Brigalow less than a minute before")
            && shown.contains("It was taken away"),
        "{shown}"
    );
    assert!(!page(author, odd)
        .await
        .contains("was given the Approver role"));
    assert!(!page(admin, old)
        .await
        .contains("was given the Approver role"));
    let sheet = |who: &Who| {
        read(
            who.clone(),
            format!("/orgs/{org}/signed/export?q=Copy-Everything"),
        )
    };
    let said =
        |sheet: &str| rows(sheet)[0]["Approvers who got or lost the role within a week"].clone();
    assert!(said(&sheet(admin).await).contains("was given the Approver role"));
    assert_eq!(said(&sheet(author).await), "");

    // AT-AUD-06: somebody who's handed a spreadsheet can check it against the audit log. A changed one isn't there.
    for path in [
        "signed/export?q=versions",
        "audit/export?format=csv&q=versions",
        "users/export",
    ] {
        let sheet = read(admin.clone(), format!("/orgs/{org}/{path}")).await;
        // Windows shows it in capitals.
        let print = |text: &str| format!("{:X}", Sha256::digest(text.as_bytes()));
        let look = |print: String| read(admin.clone(), format!("/orgs/{org}/audit?q={print}"));
        let found = look(print(&sheet)).await;
        assert!(found.contains("ade a spreadsheet"), "{path}: {found}");
        // Pasted in groups, or with the rest of the line, it's the same one.
        let whole = print(&sheet);
        let groups: Vec<_> = (0..64).step_by(8).map(|i| &whole[i..i + 8]).collect();
        for pasted in [groups.join("+"), format!("SHA256+{whole}")] {
            let found = look(pasted.clone()).await;
            assert!(found.contains("ade a spreadsheet"), "{path}: {pasted}");
        }
        let altered = look(print(&sheet.replacen('a', "b", 1))).await;
        assert!(
            altered.contains("t show that anybody changed what it says"),
            "{path}"
        );
        assert!(!altered.contains("ade a spreadsheet"), "{path}");
    }

    // Sending the old one again needs a person, even though nothing in it is risky, and they're told what it would do.
    let back = send(f, other, "Get-Versions.ps1", first).await;
    assert_eq!(settle(f, other, back).await["status"], "awaiting_approval");
    let shown = page(reviewer, back).await;
    assert!(
        shown.contains("This is exactly a version that was signed before"),
        "{shown}"
    );

    // Signed under another name before anyone knew, with a comment and a line of its own.
    let more = [b"# Harmless\r\n", first, b"Get-Date\r\n"].concat();
    let elsewhere = send(f, other, "Get-Elsewhere.ps1", &more).await;
    assert_eq!(settle(f, other, elsewhere).await["status"], "signed");
    // Once one is stopped, its other versions are pointed out, because stopping it doesn't stop them.
    let stop = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{org}/scripts/{old}/stop"))
        .header("origin", "https://brigalow.test")
        .header("cookie", &admin.0)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrf={}&reason=Deletes+backups",
            admin.1
        )))
        .unwrap();
    assert_eq!(f.router.clone().oneshot(stop).await.unwrap().status(), 303);
    let shown = page(admin, old).await;
    assert!(
        shown.contains("Another file with this name is still signed"),
        "{shown}"
    );
    // So is the same code under any other name, for whoever has to find every copy.
    let alike = format!("/orgs/{org}/signed?code={old}");
    assert!(shown.contains("Find files with this code") && shown.contains(&alike));
    for who in [admin, reviewer] {
        let list = read(who.clone(), alike.clone()).await;
        for name in ["Get-Elsewhere.ps1", "Get-Versions.ps1", "get-versions.PS1"] {
            assert!(list.contains(&format!(">{name}<")), "{name}");
        }
        assert!(
            list.contains("<h2 id=\"signed-heading\">3 files<"),
            "{list}"
        );
        assert!(list.contains("whatever they") && !list.contains("wasn\u{2019}t time"));
    }
    let sheet = read(admin.clone(), alike.replace("signed?", "signed/export?")).await;
    assert_eq!(rows(&sheet).len(), 3);
    // Its harmful line can be beside other code, which only a search for that line finds.
    let line = 1 + first
        .split(|b| *b == b'\n')
        .position(|l| l.starts_with(b"Write-Output"))
        .unwrap();
    let harm = first.split(|b| *b == b'\n').nth(line - 1).unwrap();
    let beside = [b"$ready = 'yes'\r\nWrite-Output $ready\r\n  ", harm, b"\n"].concat();
    let beside = send(f, other, "Get-Beside.ps1", &beside).await;
    let state = settle(f, other, beside).await["status"].clone();
    if state != "signed" {
        assert_eq!(approve_in_browser(f, reviewer, beside).await.0, 303);
        assert_eq!(settle(f, other, beside).await["status"], "signed");
    }
    let list = read(admin.clone(), alike.clone()).await;
    assert!(!list.contains(">Get-Beside.ps1<") && list.contains("Only these lines"));
    let some = format!("{alike}&lines={line}");
    let list = read(admin.clone(), some.clone()).await;
    for name in ["Get-Beside.ps1", "Get-Elsewhere.ps1", "Get-Versions.ps1"] {
        assert!(list.contains(&format!(">{name}<")), "{name}: {list}");
    }
    // The spreadsheet and the other groups are about the same lines.
    assert!(
        list.contains(&format!("code={old}&#38;lines={line}"))
            || list.contains(&format!("code={old}&amp;lines={line}")),
        "{list}"
    );
    let sheet = read(admin.clone(), some.replace("signed?", "signed/export?")).await;
    assert!(sheet.contains("Get-Beside.ps1"));
    // Lines that can't be looked for never look like good news.
    for odd in ["999", "x", "3-2", &"1,".repeat(60)] {
        let odd = format!("{alike}&lines={odd}");
        let list = read(admin.clone(), odd.clone()).await;
        assert!(
            list.contains("didn\u{2019}t look") && !list.contains("Nothing matches"),
            "{list}"
        );
        assert_eq!(
            fetch(f, admin, &odd.replace("signed?", "signed/export?"))
                .await
                .0,
            400
        );
    }
    // It's not for people who only upload, even for their own.
    assert!(!page(author, old)
        .await
        .contains("Find files with this code"));
    for who in [author, other] {
        assert_eq!(fetch(f, who, &alike).await.0, 404);
    }
    // The copy that was already waiting gets the same warning.
    let shown = page(reviewer, back).await;
    assert!(shown.contains("Someone stopped a file with this code"));
    // The same code with a comment, under another name, isn't let through by itself either.
    let near = [b"# Nothing to see here\r\n", first, b"\r\n"].concat();
    let near = send(f, other, "Get-Innocent.ps1", &near).await;
    assert_eq!(settle(f, other, near).await["status"], "awaiting_approval");
    let shown = page(reviewer, near).await;
    assert!(
        shown.contains("Get-Versions.ps1") && shown.contains("Deletes backups"),
        "{shown}"
    );
    // Whoever sent it may not see that file, so they aren't told what it was called, or why it was stopped.
    let theirs = page(other, near).await;
    assert!(theirs.contains("Has all the code of a file that someone stopped"));
    assert!(
        !theirs.contains("Get-Versions.ps1") && !theirs.contains("Deletes backups"),
        "{theirs}"
    );
    // A reviewer who knows that says it's fine, so the very same file isn't asked about again.
    assert_eq!(approve_in_browser(f, reviewer, near).await.0, 303);
    assert_eq!(settle(f, other, near).await["status"], "signed");
    let again = [b"# Nothing to see here\r\n", first, b"\r\n"].concat();
    let again = send(f, other, "Get-Innocent.ps1", &again).await;
    assert_eq!(settle(f, other, again).await["status"], "signed");
    // A fixed version is still signed by itself.
    let fixed = send(f, author, "Get-Versions.ps1", b"Write-Output 'fixed'\r\n").await;
    assert_eq!(settle(f, author, fixed).await["status"], "signed");

    // The first one had to wait for a service, and was signed after the one that corrects it. It's still the older one.
    let wrong = send(f, author, "Get-Late.ps1", b"Write-Output 'wrong'\r\n").await;
    assert_eq!(settle(f, author, wrong).await["status"], "signed");
    let right = send(f, author, "Get-Late.ps1", b"Write-Output 'right'\r\n").await;
    assert_eq!(settle(f, author, right).await["status"], "signed");
    sqlx::query("UPDATE brigalow.sign_requests SET closed_at=(SELECT closed_at FROM brigalow.sign_requests WHERE id=$2)+interval '2 seconds' WHERE id=$1")
        .bind(wrong).bind(right).execute(&f.admin).await.unwrap();
    let late = page(author, wrong).await;
    assert!(late.contains("A newer file with this name"));
    assert!(late.contains("signed after that, but it was uploaded first"));
    assert!(!page(author, right)
        .await
        .contains("A newer file with this name"));
    let again = send(f, author, "Get-Late.ps1", b"Write-Output 'right'\r\n").await;
    assert_eq!(settle(f, author, again).await["status"], "signed");
    // Someone turned down another version while the last one that was signed still waited. The next reviewer hears why.
    let refused = send(f, author, "Get-Late.ps1", b"RISKY refused\r\n").await;
    assert_eq!(
        settle(f, author, refused).await["status"],
        "awaiting_approval"
    );
    let deny = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{org}/requests/{refused}/decisions"))
        .header("origin", "https://brigalow.test")
        .header("cookie", &reviewer.0)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrf={}&decision=deny&reason=Stops+the+payroll",
            reviewer.1
        )))
        .unwrap();
    let answer = f.router.clone().oneshot(deny).await.unwrap().status();
    assert_eq!(answer, 303);
    sqlx::query(
        "UPDATE brigalow.sign_requests SET closed_at=clock_timestamp()+interval '2 seconds' WHERE id=ANY($1)",
    )
    .bind(vec![right, again])
    .execute(&f.admin)
    .await
    .unwrap();
    let next = send(f, author, "Get-Late.ps1", b"RISKY next\r\n").await;
    assert_eq!(settle(f, author, next).await["status"], "awaiting_approval");
    let compared = page(reviewer, next).await;
    assert!(
        compared.contains("Stops the payroll")
            && compared.contains("&#39;right&#39;")
            && !compared.contains("&#39;wrong&#39;"),
        "{compared}"
    );
    withdraw_waiting(f, next).await;

    // The wrong file is rejected. Only whoever did it can say so. Then the very same file can be sent again, by a build too,
    // and somebody has to decide again. The rejection stays where it was.
    let content: &[u8] = b"RISKY but fine\r\n";
    let wrong = send(f, author, "Get-Mistake.ps1", content).await;
    assert_eq!(
        settle(f, author, wrong).await["status"],
        "awaiting_approval"
    );
    let form = |who: &Who, path: String, fields: &str| {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("origin", "https://brigalow.test")
            .header("cookie", &who.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={}{fields}", who.1)))
            .unwrap();
        let router = f.router.clone();
        async move { router.oneshot(request).await.unwrap().status().as_u16() }
    };
    let mistake = format!("/orgs/{org}/scripts/{wrong}/mistake");
    let why = "&reason=I+meant+Get-Other.ps1";
    assert_eq!(form(reviewer, mistake.clone(), why).await, 409);
    let deny = "&decision=deny&reason=Meant+for+another+script";
    let decide = format!("/orgs/{org}/requests/{wrong}/decisions");
    assert_eq!(form(reviewer, decide.clone(), deny).await, 303);
    let known = format!("/v1/orgs/{org}/projects/{}/scripts/known", f.objects[0][0]);
    let sha256 = tenant_sha(f, wrong).await;
    let ask = || json!({"files":[{"name":"Get-Mistake.ps1","sha256":sha256}]});
    let sent = |body: String| {
        serde_json::from_str::<Value>(&body).unwrap()["files"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(sent(json_as(f, &known, author, ask()).await.2), 1);
    assert!(page(reviewer, wrong).await.contains("It was a mistake"));
    for (who, why, status) in [
        (other, why, 404),
        (author, why, 409),
        (admin, why, 409),
        // The next reviewer and an auditor only have this to go by.
        (reviewer, "", 422),
        (reviewer, "&reason=oops", 422),
        (reviewer, why, 303),
        (reviewer, why, 409),
    ] {
        assert_eq!(form(who, mistake.clone(), why).await, status);
    }
    assert_eq!(sent(json_as(f, &known, author, ask()).await.2), 0);
    let after = page(author, wrong).await;
    assert!(after.contains("rejected it by mistake") && !after.contains("It was a mistake"));
    assert!(after.contains("Meant for another script") && after.contains("I meant Get-Other.ps1"));
    let status = settle(f, author, wrong).await;
    assert_eq!(
        (&status["status"], &status["failure"]),
        (&json!("failed"), &json!("rejected_by_mistake"))
    );
    assert_eq!(status["decisions"][0]["reason"], "Meant for another script");
    assert_eq!(form(reviewer, decide, "&decision=approve").await, 409);
    let again = send(f, author, "Get-Mistake.ps1", content).await;
    assert_eq!(
        settle(f, author, again).await["status"],
        "awaiting_approval"
    );
    // Whoever decides next sees what was said, and that it was taken back.
    let next = page(reviewer, again).await;
    assert!(next.contains("rejected an earlier version by mistake"));
    assert!(next.contains("Meant for another script") && next.contains("I meant Get-Other.ps1"));
    // A rejection that stands isn't hidden by a later one that was taken back.
    let decide = |id: Uuid| format!("/orgs/{org}/requests/{id}/decisions");
    let real = "&decision=deny&reason=Opens+the+payroll+share";
    assert_eq!(form(reviewer, decide(again), real).await, 303);
    let twice = send(f, author, "Get-Mistake.ps1", content).await;
    assert_eq!(
        settle(f, author, twice).await["status"],
        "awaiting_approval"
    );
    assert_eq!(form(reviewer, decide(twice), deny).await, 303);
    let mistake = format!("/orgs/{org}/scripts/{twice}/mistake");
    assert_eq!(form(reviewer, mistake, why).await, 303);
    let last = send(f, author, "Get-Mistake.ps1", content).await;
    assert_eq!(settle(f, author, last).await["status"], "awaiting_approval");
    let next = page(reviewer, last).await;
    assert!(next.contains("Opens the payroll share") && !next.contains("by mistake"));
    withdraw_waiting(f, last).await;

    // Who approves whom is for the people who watch over that, and it says who, not only how often.
    let pairs = format!("/orgs/{org}/signed/reviewers");
    for (who, status) in [(author, 403), (reviewer, 403), (admin, 200)] {
        assert_eq!(fetch(f, who, &pairs).await.0, status);
    }
    let counted = tenant_pairs(f, org).await;
    let shown = page_of(f, admin, &pairs).await;
    for pair in &counted {
        assert!(shown.contains(&format!("data-number>{}</td>", pair.files)));
    }
    assert!(counted
        .iter()
        .any(|p| p.author.contains("script-author") && p.files > 0 && p.quick > 0));

    // A reviewer who approves the correction first, and the file it corrects after that, doesn't make the wrong one the newest.
    let mut sent = vec![];
    for content in [&b"RISKY wrong\r\n"[..], b"RISKY right\r\n"] {
        let id = send(f, author, "Get-Order.ps1", content).await;
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
        sent.push(id);
    }
    for id in [sent[1], sent[0]] {
        assert_eq!(approve_in_browser(f, reviewer, id).await.0, 303);
        assert_eq!(settle(f, author, id).await["status"], "signed");
    }
    // The old one is sent again while a fix waits for a reviewer. The fix is still the newer one, and what it's compared with.
    let old: &[u8] = b"Write-Output 'before the fix'\r\n";
    let first = send(f, author, "Get-Fix.ps1", old).await;
    assert_eq!(settle(f, author, first).await["status"], "signed");
    let fix = send(f, author, "Get-Fix.ps1", b"RISKY fix\r\n").await;
    assert_eq!(settle(f, author, fix).await["status"], "awaiting_approval");
    let again = send(f, author, "Get-Fix.ps1", old).await;
    assert_eq!(settle(f, author, again).await["status"], "signed");
    assert_eq!(approve_in_browser(f, reviewer, fix).await.0, 303);
    assert_eq!(settle(f, author, fix).await["status"], "signed");
    let newer = "A newer file with this name";
    assert!(!page(author, fix).await.contains(newer));
    assert!(page(author, again).await.contains(newer));
    let reverted = send(f, author, "Get-Fix.ps1", old).await;
    assert_eq!(
        settle(f, author, reverted).await["status"],
        "awaiting_approval"
    );
    assert!(page(reviewer, reverted).await.contains("RISKY fix"));
    // The reviewer agrees to go back, so now the old one is the newest.
    assert_eq!(approve_in_browser(f, reviewer, reverted).await.0, 303);
    assert_eq!(settle(f, author, reverted).await["status"], "signed");
    assert!(page(author, fix).await.contains(newer));
    assert!(!page(author, reverted).await.contains(newer));
    let wrong = page(author, sent[0]).await;
    assert!(wrong.contains(newer));
    assert!(!page(author, sent[1]).await.contains(newer));

    // Bringing back a version that nobody stopped is asked about once. After that, only a newer version makes it old again.
    let (a, b): (&[u8], &[u8]) = (b"Write-Output 'a'\r\n", b"Write-Output 'b'\r\n");
    for (content, status) in [
        (a, "signed"),
        (b, "signed"),
        (a, "awaiting_approval"),
        (b, "awaiting_approval"),
        (a, "signed"),
        (b, "signed"),
    ] {
        let id = send(f, author, "Get-Turns.ps1", content).await;
        assert_eq!(settle(f, author, id).await["status"], status);
        if status != "signed" {
            assert_eq!(approve_in_browser(f, reviewer, id).await.0, 303);
            assert_eq!(settle(f, author, id).await["status"], "signed");
        }
    }
    let id = send(f, author, "Get-Turns.ps1", b"Write-Output 'c'\r\n").await;
    assert_eq!(settle(f, author, id).await["status"], "signed");
    let id = send(f, author, "Get-Turns.ps1", a).await;
    assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");

    // AT-AUD-04: everything about one person, including what others did with their files, and nobody else's.
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    tenant
        .remember_person("script-other", "Vera Leaver", None, &[])
        .await
        .unwrap();
    // One word tells nobody what to change, so it isn't taken, and nothing is decided.
    for (reason, status) in [("no", 422), ("-+no+!", 422), ("An+old+one", 303)] {
        let deny = Request::builder()
            .method("POST")
            .uri(format!("/orgs/{org}/requests/{back}/decisions"))
            .header("origin", "https://brigalow.test")
            .header("cookie", &reviewer.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf={}&decision=deny&reason={reason}",
                reviewer.1
            )))
            .unwrap();
        let answer = f.router.clone().oneshot(deny).await.unwrap().status();
        assert_eq!(answer, status, "{reason}");
    }
    let export = |query: &str| read(admin.clone(), format!("/orgs/{org}/audit/export?{query}"));
    let theirs = export("format=csv&q=vera+leaver").await;
    assert!(
        theirs.contains("Get-Innocent.ps1") && theirs.contains("An old one"),
        "{theirs}"
    );
    assert!(!theirs.contains("Retention") && !theirs.contains("Print/Restart-Spooler"));
    let numbers: Vec<u64> = theirs
        .lines()
        .skip(1)
        .map(|l| l.split(',').next().unwrap().parse().unwrap())
        .collect();
    assert!(numbers.is_sorted() && numbers.len() > 5);
    let whole = export("format=csv").await;
    assert!(whole.lines().count() > theirs.lines().count() * 2);
    let decisions = export("format=csv&q=vera+leaver&show=decisions").await;
    assert!(decisions.contains("An old one") && !decisions.contains("Uploaded a file"));
    // The evidence is never cut down, because a part of it can't be checked.
    let evidence = export("format=jsonl&q=vera+leaver").await;
    let numbers = evidence.lines().map(|l| {
        let entry: Value = serde_json::from_str(l).unwrap();
        entry["seq"].as_u64().unwrap()
    });
    assert!(numbers.eq(1..=evidence.lines().count() as u64));
    assert!(evidence.lines().last().unwrap().contains("audit.exported"));
    // One page has at most 1,000 entries, so start near the end.
    let near_end = evidence.lines().count().saturating_sub(20) as i64;
    let log = tenant.audit_page(near_end, 1000).await.unwrap();
    let given = log
        .iter()
        .filter(|e| e.action == "audit.exported" && e.details["search"] == "vera leaver");
    assert_eq!(given.count(), 2);

    // The reviewers' list shows the ticket, in the words of whoever sent it.
    let project = f.objects[0][0];
    let path =
        format!("/v1/orgs/{org}/projects/{project}/scripts?name=Urgent.ps1&reference=INC-2041");
    let sent = send_one(f, author, &path, b"RISKY and urgent\r\n").await;
    let urgent: Uuid = sent["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        settle(f, author, urgent).await["status"],
        "awaiting_approval"
    );
    let list = read(reviewer.clone(), format!("/orgs/{org}/requests")).await;
    assert!(list.contains("Ticket, from the uploader: INC-2041"));
    // When the certificate of the key it needs has ended, it's closed for that reason. Another key's requests aren't.
    let request = tenant.sign_request(urgent).await.unwrap().unwrap();
    let key = request.key.as_ref().map(|k| k.key.id);
    let key = key.or(request.policy.as_ref().map(|p| p.key)).unwrap();
    assert!(tenant
        .close_unsignable(&[Uuid::new_v4()])
        .await
        .unwrap()
        .is_empty());
    // By a clock that's ten years fast, every certificate has ended. Nothing is closed for that, because it can't be undone.
    let state = AppState {
        intake: None,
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
    let wrong = auth::now() + 10 * 365 * 86_400;
    brigalow_server::manage::close_unsignable(&state, &tenant, wrong)
        .await
        .unwrap();
    let still = settle(f, author, urgent).await;
    assert_eq!(still["status"], "awaiting_approval");
    let closed = tenant.close_unsignable(&[key]).await.unwrap();
    assert!(closed.iter().any(|r| r.submission.request_id == urgent));
    assert!(closed
        .iter()
        .all(|r| r.failure.as_deref() == Some("certificate_expired")));
    assert_eq!(
        settle(f, author, urgent).await["failure"],
        "certificate_expired"
    );
    // Uploads have a key that works, so nobody is sent to the administrator to wait for one.
    let page = read(author.clone(), format!("/orgs/{org}/scripts/{urgent}")).await;
    assert!(page.contains("a working signing key now, so upload it again"));
    assert!(page.contains(">Upload again</a>") && !page.contains("Trying again won"));
    let page = read(reviewer.clone(), format!("/orgs/{org}/scripts/{urgent}")).await;
    assert!(page.contains("a working signing key now, so ") && !page.contains(">Upload again</a>"));

    // Nobody can fill the database in a day.
    sqlx::query("UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{size}','5368709120') WHERE id=$1")
        .bind(near)
        .execute(&f.admin)
        .await
        .unwrap();
    let (_, _, full) = upload(f, other, &[("Get-One.ps1", b"Write-Output 1\r\n")]).await;
    assert!(full.contains("in 24 hours, which is 5 GB"), "{full}");
    // In a folder, nothing is wrong with the file, so nobody is told that it can't be signed. It goes again next time.
    let (_, made) = super::folders::create(f, other, &other.1, project, "Too much").await;
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let one: &[u8] = b"Write-Output 1\r\n";
    let (_, left) = super::folders::add(f, other, folder, "Get-One.ps1", Ok(one)).await;
    assert_eq!(left["result"], "left_out");
    let all = read(other.clone(), format!("/v1/orgs/{org}/folders/{folder}")).await;
    let all: Value = serde_json::from_str(&all).unwrap();
    let file = &all["files"][0];
    assert_eq!(
        (&file["status"], &file["settled"]),
        (&json!("failed"), &json!(false))
    );
    // One file by itself gets an answer that nobody goes on asking after, with a code for programs.
    let path = format!("/v1/orgs/{org}/projects/{project}/scripts?name=Get-One.ps1");
    let one = send_one(f, other, &path, one).await;
    assert_eq!(one["status"], 422);
    assert_eq!(one["code"], "daily_limit");
    let fine = send(f, author, "Get-One.ps1", b"Write-Output 1\r\n").await;
    assert_eq!(settle(f, author, fine).await["status"], "signed");
    sqlx::query(
        "UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{size}','90') WHERE id=$1",
    )
    .bind(near)
    .execute(&f.admin)
    .await
    .unwrap();
}
async fn tenant_pairs(f: &Fixture, org: Uuid) -> Vec<brigalow_store::register::Pair> {
    f.store
        .whole(org, brigalow_store::Why::Tests)
        .pairs(90)
        .await
        .unwrap()
}
async fn page_of(f: &Fixture, who: &Who, path: &str) -> String {
    String::from_utf8(fetch(f, who, path).await.2).unwrap()
}
/// AT-VER-01: the older of two waiting files says so once the newer one is signed, and not only while both wait.
pub(crate) async fn an_older_one_is_marked_after_the_newer_is_signed(
    f: &Fixture,
    author: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let mut sent = vec![];
    for text in ["RISKY first", "RISKY second"] {
        let id = id_from(
            &upload(f, author, &[("Two-Of-Them.ps1", text.as_bytes())])
                .await
                .1,
        );
        assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
        sent.push(id);
    }
    let list = || async {
        let page = fetch(f, reviewer, &format!("/orgs/{org}/requests")).await.2;
        String::from_utf8(page).unwrap()
    };
    let both = "They\u{2019}ve sent a newer one since";
    let before = list().await;
    assert!(before.contains(both) && !before.contains("and it\u{2019}s signed"));
    let decide = format!("/v1/orgs/{org}/requests/{}/decisions", sent[1]);
    let yes = json_as(f, &decide, reviewer, json!({"decision":"approve"})).await;
    assert!(yes.0.is_success(), "{}", yes.2);
    assert_eq!(settle(f, author, sent[1]).await["status"], "signed");
    assert!(list().await.contains("since, and it\u{2019}s signed"));
    let page = fetch(f, reviewer, &format!("/orgs/{org}/scripts/{}", sent[0]))
        .await
        .2;
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains("signing this would bring the old one back"));
    // A third one waits now, so that's the one to compare with, on the list as well.
    let third = upload(f, author, &[("Two-Of-Them.ps1", b"RISKY third")]).await;
    let third = id_from(&third.1);
    assert_eq!(
        settle(f, author, third).await["status"],
        "awaiting_approval"
    );
    let after = list().await;
    assert!(after.contains(both) && !after.contains("since, and it\u{2019}s signed"));
    for id in [sent[0], third] {
        let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
        let no = json!({"decision":"deny","reason":"The second one is enough."});
        assert!(json_as(f, &decide, reviewer, no).await.0.is_success());
    }
}
