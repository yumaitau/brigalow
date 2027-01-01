//! AT-MAC-01..03: Office files through the portal, with real Postgres, sessions and signing.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use brigalow_crypto::office::{self, sample::Sample, Kind};
use brigalow_server::intake::{Binding, Service};
use sha2::{Digest, Sha256};

const CODE: &str =
    "Sub Total()\r\n    Range(\"A1\").Value = Range(\"A2\").Value + 1\r\nEnd Sub\r\n";

pub(crate) async fn office_files_need_a_person(
    f: &mut Fixture,
    service: &Service,
    author: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let page = |who: &(String, String), path: String| {
        let (f, who) = (&*f, who.clone());
        async move { String::from_utf8(fetch(f, &who, &path).await.2).unwrap() }
    };

    // AT-MAC-01: nothing stands out, and it still waits for someone other than the author.
    let mut sample = Sample::new("xlsm", CODE).with("Ask", Kind::Form, "Sub Go()\r\nEnd Sub\r\n");
    sample.signed_before = true;
    let file = sample.build();
    let (status, headers, _) = upload(f, author, &[("Budget 2027.xlsm", &file)]).await;
    assert_eq!(status, 303);
    let id = id_from(&headers);
    let settled = settle(f, author, id).await;
    assert_eq!(settled["status"], "awaiting_approval");
    assert_eq!(settled["verdict"]["severity"], "medium");
    let path = format!("/orgs/{org}/scripts/{id}");
    assert_eq!(fetch(f, author, &format!("{path}/download")).await.0, 409);
    let own = page(author, path.clone()).await;
    assert!(own.contains("Waiting for a reviewer") && !own.contains("value=\"approve\""));
    let review = page(reviewer, path.clone()).await;
    for text in [
        "These macros need your decision",
        "Somebody signed these macros before",
        "Enter your name",
        "Approve these macros",
    ] {
        assert!(review.contains(text), "{text}");
    }
    // AT-MAC-06: the page and the API say the same about what the code can do, and only once it's been checked.
    assert!(review.contains("What this code can do") && review.contains("recognise anything"));
    let words = &settled["macros"];
    assert_eq!(words["can"], json!([]));
    let absent = words["not_recognised"].as_array().unwrap();
    assert!(absent.contains(&json!("starting programs")), "{words}");
    for part in [
        "about",
        "may_be_incomplete",
        "cannot_tell",
        "not_recognised_means",
        "cannot_see",
    ] {
        assert!(!words[part].is_null(), "{part}");
    }
    // Reading it never means opening it: the download is text.
    let (_, headers, code) = fetch(f, reviewer, &format!("{path}/original")).await;
    let name = headers["content-disposition"].to_str().unwrap();
    assert!(name.ends_with("Budget%202027.xlsm.vba.txt"), "{name}");
    assert!(String::from_utf8(code).unwrap().contains("Sub Total()"));

    let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
    let done = json_as(f, &decide, reviewer, json!({"decision":"approve"})).await;
    assert!(done.0.is_success(), "{}", done.2);
    assert_eq!(settle(f, author, id).await["status"], "signed");
    let (status, _, signed) = fetch(f, author, &format!("{path}/download")).await;
    assert_eq!(status, 200);
    assert_eq!(
        fetch(f, author, &format!("{path}/download")).await.2,
        signed,
        "the same file every time"
    );
    // What was read is what was signed, and only the new signature is left.
    let read = |file: &[u8]| office::inspect("a.xlsm", file).unwrap();
    assert_eq!(read(&signed).text, read(&file).text);
    let has = |part: &str| signed.windows(part.len()).any(|w| w == part.as_bytes());
    assert!(has("xl/vbaProjectSignatureV3.bin") && !has("xl/vbaProjectSignature.bin"));

    // AT-MAC-02: a dangerous macro is blocked, and a file that can't be signed is refused with a reason.
    let bad = "Sub Workbook_Open()\r\n  Shell \"powershell -enc SQBFAFgA\"\r\nEnd Sub\r\n";
    let bad = Sample::new("xlsm", bad).build();
    let blocked = id_from(&upload(f, author, &[("Order.xlsm", &bad)]).await.1);
    let stopped = settle(f, author, blocked).await;
    assert_eq!(stopped["status"], "blocked");
    let can = stopped["macros"]["can"].to_string();
    assert!(
        can.contains("Start another program") && can.contains("Workbook_Open"),
        "{can}"
    );
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    assert!(tenant.sign_request(blocked).await.unwrap().is_none());
    let html = page(author, format!("/orgs/{org}/scripts/{blocked}")).await;
    assert!(html.contains("ThisWorkbook, line 2") && html.contains("don\u{2019}t open the file"));
    let (status, _, html) = upload(
        f,
        author,
        &[
            ("Good.xlsm", &file),
            ("Renamed.docm", &file),
            ("Old.xls", b"\xd0\xcf\x11\xe0"),
            ("Locked.xlsm", b"\xd0\xcf\x11\xe0"),
            ("Plain.xlsx", b"PK"),
        ],
    )
    .await;
    assert_eq!(status, 422);
    for text in [
        "1 file is being checked",
        "type its name says",
        "save it as .xlsm",
        "has a password or is in an older format",
        "nothing to sign",
    ] {
        assert!(html.contains(text), "{text}");
    }

    // AT-AGN-01: Brigalow reads signed Office files again too. This one has something in it that's always blocked, as if the
    // rules had only just learned about it. It counts even though a person approved it.
    let signed: Uuid = path.rsplit('/').next().unwrap().parse().unwrap();
    let swap = |content: Vec<u8>| {
        let admin = &f.admin;
        async move {
            let mut tx = admin.begin().await.unwrap();
            sqlx::query("SET LOCAL session_replication_role=replica")
                .execute(&mut *tx)
                .await
                .unwrap();
            for sql in [
                "UPDATE brigalow.sign_requests SET closed_at=closed_at-interval '1 day' WHERE state='signed' AND org_id=$1",
                "UPDATE brigalow.rechecks SET checked_at=checked_at-interval '2 days', kit=regexp_replace(kit,'Brigalow .*','Brigalow older') WHERE org_id=$1",
            ] {
                sqlx::query(sql).bind(org).execute(&mut *tx).await.unwrap();
            }
            sqlx::query("UPDATE brigalow.script_intakes SET content=$2, record=jsonb_set(record,'{sha256}',to_jsonb($3::text)) WHERE id=$1")
                .bind(signed)
                .bind(&content)
                .bind(format!("{:x}", Sha256::digest(&content)))
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    let look = || async {
        let server = super::intake::state(f, service.clone());
        for _ in 0..60 {
            let turn = brigalow_server::again::look(&server, org).await;
            if turn.unwrap() == brigalow_server::again::Turn::Nothing {
                return;
            }
        }
        panic!("it never ran out of files to look at");
    };
    super::intake::NEWS.lock().unwrap().1.clear();
    let download = || async { fetch(f, author, &format!("{path}/download")).await.0 };
    swap(file.clone()).await;
    look().await;
    assert_eq!(download().await, 200);
    swap(bad.clone()).await;
    look().await;
    assert_eq!(download().await, 409);
    let html = page(author, path.clone()).await;
    assert!(html.contains("is now blocked") && html.contains("What we found"));
    // One it can't read any more isn't called clean.
    swap(b"PK".to_vec()).await;
    look().await;
    assert_eq!(download().await, 409);
    // The rules were wrong after all.
    swap(file.clone()).await;
    look().await;
    assert_eq!(download().await, 200);

    // AT-MAC-03: an administrator can say who may upload them, and they're off unless turned on.
    let access = brigalow_store::access::Access {
        file_types: Some(vec!["office".into()]),
        ..Default::default()
    };
    tenant
        .remember_person("macro-author", "Kim Tran", None, &[])
        .await
        .unwrap();
    tenant
        .set_access("someone-else", "macro-author", &access)
        .await
        .unwrap();
    let only = role_session(f, "macro-author", vec![Role::Submitter]).await;
    let (_, _, html) = upload(f, &only, &[("a.ps1", b"Get-Date"), ("a.xlsm", &file)]).await;
    assert!(
        html.contains("allowed to upload .ps1 files") && html.contains("1 file is being checked")
    );
    let bindings = service.bindings.iter().cloned();
    let off = Service {
        bindings: std::sync::Arc::new(bindings.map(|b| Binding { macros: false, ..b }).collect()),
        ..service.clone()
    };
    let router = application(AppState {
        intake: Some(off),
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
    });
    let on = std::mem::replace(&mut f.router, router);
    let (status, _, html) = upload(f, author, &[("Budget.xlsm", &file)]).await;
    assert!(status == 422 && html.contains("turned on for this project"));
    assert!(!html.contains("Office files with macros"));
    // What was signed before stays available.
    assert_eq!(fetch(f, author, &format!("{path}/download")).await.0, 200);
    f.router = on;
}

/// AT-MAC-05: a slide show goes the same way as a presentation, from the upload to the signed copy.
pub(crate) async fn a_slide_show_is_signed(
    f: &Fixture,
    author: &(String, String),
    reviewer: &(String, String),
) {
    let org = f.orgs[0];
    let code = "Sub Next()\r\n    SlideShowWindows(1).View.Next\r\nEnd Sub\r\n";
    let file = Sample::new("ppsm", code).build();
    let id = id_from(&upload(f, author, &[("Induction.ppsm", &file)]).await.1);
    assert_eq!(settle(f, author, id).await["status"], "awaiting_approval");
    let review = fetch(f, reviewer, &format!("/orgs/{org}/scripts/{id}")).await;
    let review = String::from_utf8(review.2).unwrap();
    assert!(review.contains("SlideShowWindows") && review.contains("Approve these macros"));
    let decide = format!("/v1/orgs/{org}/requests/{id}/decisions");
    let done = json_as(f, &decide, reviewer, json!({"decision":"approve"})).await;
    assert!(done.0.is_success(), "{}", done.2);
    assert_eq!(settle(f, author, id).await["status"], "signed");
    let signed = fetch(f, author, &format!("/orgs/{org}/scripts/{id}/download")).await;
    assert_eq!(signed.0, 200);
    let secrets = std::path::PathBuf::from(std::env::var("BRIGALOW_TEST_SECRETS").unwrap());
    let anchors = [std::fs::read(secrets.join("ca.der")).unwrap()];
    let now = std::time::SystemTime::now();
    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let name = "Induction.ppsm";
    brigalow_crypto::verify::verify_office_macro(name, &signed.2, &anchors, now).unwrap();
}
