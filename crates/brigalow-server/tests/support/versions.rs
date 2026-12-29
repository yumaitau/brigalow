//! AT-VER-01 and AT-AUD-04: which signed file is the current one, not bringing back a stopped or replaced one without a
//! person, and handing over one person's records without everyone else's.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use sha2::{Digest, Sha256};

type Who = (String, String);

async fn send(f: &Fixture, who: &Who, name: &str, content: &[u8]) -> Uuid {
    id_from(&upload(f, who, &[(name, content)]).await.1)
}
/// Each row of a spreadsheet, from its headings.
fn rows(sheet: &str) -> Vec<BTreeMap<String, String>> {
    let cells = |l: &str| -> Vec<String> {
        let l = l.trim_start_matches('\u{feff}').trim_matches('"');
        l.split("\",\"").map(String::from).collect()
    };
    let mut lines = sheet.lines();
    let names = cells(lines.next().unwrap());
    let row = |l| names.iter().cloned().zip(cells(l)).collect();
    lines.map(row).collect()
}
pub(crate) async fn old_and_stopped_versions_need_a_person(
    f: &Fixture,
    author: &Who,
    other: &Who,
    reviewer: &Who,
    admin: &Who,
) {
    let org = f.orgs[0];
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
        sheet
            .iter()
            .find(|r| r["Link"].ends_with(&id.to_string()))
            .unwrap()
    };
    let (prints, newer) = (
        "SHA-256 of the signed copy",
        "A newer file with this name was signed (UTC)",
    );
    assert_eq!(find(old)[prints], format!("{:x}", Sha256::digest(&copy)));
    assert!(!find(old)[newer].is_empty() && find(new)[newer].is_empty());
    assert_eq!(find(new)[prints], "", "nobody has a copy of it yet");

    // Sending the old one again needs a person, even though nothing in it is risky, and they're told what it would do.
    let back = send(f, other, "Get-Versions.ps1", first).await;
    assert_eq!(settle(f, other, back).await["status"], "awaiting_approval");
    let shown = page(reviewer, back).await;
    assert!(
        shown.contains("This is exactly the version signed"),
        "{shown}"
    );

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
    // The same code with a comment, under another name, isn't let through by itself either.
    let near = [b"# Nothing to see here\r\n", first, b"\r\n"].concat();
    let near = send(f, other, "Get-Innocent.ps1", &near).await;
    assert_eq!(settle(f, other, near).await["status"], "awaiting_approval");
    let shown = page(reviewer, near).await;
    assert!(
        shown.contains("Has all the code of Get-Versions.ps1") && shown.contains("Deletes backups"),
        "{shown}"
    );
    // A fixed version is still signed by itself, with a reminder.
    let fixed = send(f, author, "Get-Versions.ps1", b"Write-Output 'fixed'\r\n").await;
    let said = settle(f, author, fixed).await;
    assert_eq!(said["status"], "signed");
    assert!(
        said["verdict"]
            .to_string()
            .contains("stopped an earlier version"),
        "{said}"
    );

    // AT-AUD-04: everything about one person, including what others did with their files, and nobody else's.
    let tenant = f.store.tenant(org);
    tenant
        .remember_person("script-other", "Vera Leaver", None, &[])
        .await
        .unwrap();
    let deny = format!("csrf={}&decision=deny&reason=An+old+one", reviewer.1);
    let deny = Request::builder()
        .method("POST")
        .uri(format!("/orgs/{org}/requests/{back}/decisions"))
        .header("origin", "https://brigalow.test")
        .header("cookie", &reviewer.0)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(deny))
        .unwrap();
    assert_eq!(f.router.clone().oneshot(deny).await.unwrap().status(), 303);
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
    assert_eq!(evidence.lines().count(), whole.lines().count() + 1);
    let log = tenant.audit_page(0, 1_000_000).await.unwrap();
    let given = log
        .iter()
        .filter(|e| e.action == "audit.exported" && e.details["search"] == "vera leaver");
    assert_eq!(given.count(), 2);

    // Nobody can fill the database in a day.
    sqlx::query("UPDATE brigalow.script_intakes SET record=jsonb_set(record,'{size}','5368709120') WHERE id=$1")
        .bind(near)
        .execute(&f.admin)
        .await
        .unwrap();
    let (_, _, full) = upload(f, other, &[("Get-One.ps1", b"Write-Output 1\r\n")]).await;
    assert!(full.contains("5 GB in the last 24 hours"), "{full}");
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
