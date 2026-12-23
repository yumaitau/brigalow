//! AT-MAC-01..03: Office files through the portal, with real Postgres, sessions and signing.
use super::intake::{fetch, id_from, settle, upload};
use super::*;
use brigalow_crypto::office::{self, sample::Sample, Kind};
use brigalow_server::intake::{Binding, Service};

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
    assert_eq!(settle(f, author, blocked).await["status"], "blocked");
    let tenant = f.store.tenant(org);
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
        rate_limit: Default::default(),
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
