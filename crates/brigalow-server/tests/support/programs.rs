//! AT-PRG-02..04: programs and installers through the portal, with real Postgres, sessions and signing.
use super::intake::{fetch, id_from, settle, upload, upload_from};
use super::*;
use brigalow_crypto::program::{
    self,
    sample::{Installer, Program},
};
use brigalow_server::intake::{Binding, Service};

const FROM: &str = "Built by the Tools team: https://builds.example/482";

pub(crate) async fn programs_need_a_person(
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
    let decide = |id: Uuid| format!("/v1/orgs/{org}/requests/{id}/decisions");

    // AT-PRG-02: nothing stands out in either, and both still wait for someone other than the author.
    let exe = Program::default().build();
    let msi = Installer {
        maker: "Example Department",
        actions: vec![("Register", 34, "INSTALLFOLDER", "tool.exe --register")],
        files: vec![("tool.exe", 100)],
        ..Default::default()
    }
    .build();
    let (status, _, html) = upload(f, author, &[("Tool.exe", &exe)]).await;
    assert!(status == 422 && html.contains("Say where this came from"));
    for (name, file, noun) in [
        ("Tool.exe", &exe, "program"),
        ("Setup 2.1.msi", &msi, "installer"),
    ] {
        let (status, headers, _) = upload_from(f, author, FROM, &[(name, file)]).await;
        assert_eq!(status, 303);
        let id = id_from(&headers);
        let settled = settle(f, author, id).await;
        assert_eq!(settled["status"], "awaiting_approval");
        assert_eq!(settled["origin"], FROM);
        let path = format!("/orgs/{org}/scripts/{id}");
        assert_eq!(fetch(f, author, &format!("{path}/download")).await.0, 409);
        let own = page(author, path.clone()).await;
        assert!(own.contains("Waiting for a reviewer") && !own.contains("value=\"approve\""));
        let review = page(reviewer, path.clone()).await;
        for text in [
            &format!("This {noun} needs your decision"),
            "Built by the Tools team",
            "Example Department",
            &format!("Approve this {noun}"),
        ] {
            assert!(review.contains(text), "{name}: {text}");
        }
        // The copy to test can't be started by accident.
        let (_, headers, original) = fetch(f, reviewer, &format!("{path}/original")).await;
        let saved = headers["content-disposition"].to_str().unwrap();
        assert!(saved.ends_with(".unsigned"), "{saved}");
        assert_eq!(&original, file);

        let yes = json!({"decision":"approve"});
        assert!(!json_as(f, &decide(id), author, yes.clone())
            .await
            .0
            .is_success());
        let done = json_as(f, &decide(id), reviewer, yes).await;
        assert!(done.0.is_success(), "{}", done.2);
        assert_eq!(settle(f, author, id).await["status"], "signed");
        let (status, _, signed) = fetch(f, author, &format!("{path}/download")).await;
        assert_eq!(status, 200);
        // It's signed now, so it can't be signed again.
        let again = program::check(name, &signed).unwrap_err().to_string();
        assert!(again.contains("has already signed this file"), "{again}");
        let (status, _, html) = upload_from(f, author, FROM, &[(name, &signed)]).await;
        assert!(status == 422 && html.contains("trust that publisher instead"));
    }
    let page_text = page(reviewer, format!("/orgs/{org}/scripts?q=setup")).await;
    assert!(page_text.contains("Setup 2.1.msi"));

    // AT-PRG-03: a dangerous installer is blocked, and what can't be signed is refused with a reason.
    let bad = Installer {
        maker: "Example",
        actions: vec![("Go", 34, "SystemFolder", "powershell -enc SQBFAFgA")],
        ..Default::default()
    }
    .build();
    let sent = upload_from(f, author, FROM, &[("Helper.msi", &bad)]).await;
    let blocked = id_from(&sent.1);
    assert_eq!(settle(f, author, blocked).await["status"], "blocked");
    let tenant = f.store.tenant(org);
    assert!(tenant.sign_request(blocked).await.unwrap().is_none());
    let html = page(author, format!("/orgs/{org}/scripts/{blocked}")).await;
    assert!(html.contains("What it runs, line 1") && html.contains("Don\u{2019}t run it"));
    let files: [(&str, &[u8]); 4] = [
        ("Renamed.dll", &exe),
        ("Damaged.exe", &exe[..200]),
        ("usb.sys", &exe),
        ("Tools.zip", b"PK"),
    ];
    let (status, _, html) = upload_from(f, author, FROM, &files).await;
    assert_eq!(status, 422);
    for text in [
        "type its name says",
        "It may be damaged",
        "Microsoft\u{2019}s own signature",
        "Take out the programs and installers inside it",
    ] {
        assert!(html.contains(text), "{text}");
    }

    // AT-PRG-04: they're off unless turned on, and an administrator can say who may upload them.
    let access = brigalow_store::access::Access {
        file_types: Some(vec!["ps1".into()]),
        ..Default::default()
    };
    tenant
        .remember_person("no-programs", "Lee Park", None, &[])
        .await
        .unwrap();
    tenant
        .set_access("someone-else", "no-programs", &access)
        .await
        .unwrap();
    let only = role_session(f, "no-programs", vec![Role::Submitter]).await;
    let (_, _, html) = upload_from(f, &only, FROM, &[("Tool.exe", &exe)]).await;
    assert!(html.contains("allowed to upload program files"));

    // A file can wait a long time behind others. Only one that nothing is working on was lost.
    let every = service.slots.available_permits() as u32;
    let busy = service.slots.clone().acquire_many_owned(every).await;
    let (_, headers, _) = upload_from(f, author, FROM, &[("Waiting.exe", &exe)]).await;
    let waiting = id_from(&headers);
    sqlx::query("UPDATE brigalow.script_intakes SET created_at=created_at-interval '1 hour' WHERE org_id=$1 AND id=$2").bind(org).bind(waiting).execute(&f.admin).await.unwrap();
    while !service.working().contains(&waiting) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let working = service.working();
    tenant.expire_intakes(&working).await.unwrap();
    let path = format!("/v1/orgs/{org}/scripts/{waiting}");
    let read = |body: Vec<u8>| serde_json::from_slice::<Value>(&body).unwrap();
    assert_eq!(read(fetch(f, author, &path).await.2)["status"], "scanning");
    drop(busy);
    let settled = settle(f, author, waiting).await;
    assert_eq!(settled["status"], "awaiting_approval");
    let busy = service.slots.clone().acquire_many_owned(every).await;
    let (_, headers, _) = upload_from(f, author, FROM, &[("Lost.exe", &exe)]).await;
    let lost = id_from(&headers);
    sqlx::query("UPDATE brigalow.script_intakes SET created_at=created_at-interval '1 hour' WHERE org_id=$1 AND id=$2").bind(org).bind(lost).execute(&f.admin).await.unwrap();
    tenant.expire_intakes(&[]).await.unwrap();
    assert_eq!(settle(f, author, lost).await["status"], "failed");
    drop(busy);
    let bindings = service.bindings.iter().cloned();
    let off = Service {
        bindings: std::sync::Arc::new(
            bindings
                .map(|b| Binding {
                    programs: false,
                    ..b
                })
                .collect(),
        ),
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
    let (status, _, html) = upload_from(f, author, FROM, &[("Tool.exe", &exe)]).await;
    assert!(status == 422 && html.contains("turned on for this project"));
    assert!(!html.contains("Where did it come from?"));
    f.router = on;
}
