//! Email through Graph and threat lists over TAXII, against stand-ins for both.
use super::*;
use brigalow_core::intel::{Kind, OnMatch};
use brigalow_server::{intake::Service, mail, portal::Portal, secret, threats};
use std::{io::BufRead, os::unix::fs::PermissionsExt, path::PathBuf};

pub(crate) struct Outside {
    dir: tempfile::TempDir,
    _child: ChildGuard,
    https: String,
    identity: String,
}
impl Outside {
    pub(crate) fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for (name, content) in [
            ("status", "202"),
            ("feed", "200"),
            ("entra", "0"),
            ("objects.json", "[]"),
        ] {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        let secret = dir.path().join("secret");
        std::fs::write(&secret, "feed-password").unwrap();
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut child = ChildGuard(
            std::process::Command::new("python3")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../deploy/dev/test_graph_taxii.py"
                ))
                .arg(std::env::var("BRIGALOW_TEST_TLS_CERT_FILE").unwrap())
                .arg(std::env::var("BRIGALOW_TEST_TLS_KEY_FILE").unwrap())
                .arg(dir.path())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut ports = String::new();
        std::io::BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut ports)
            .unwrap();
        let (https, identity) = ports.trim().split_once(' ').unwrap();
        Self {
            https: format!("https://127.0.0.1:{https}"),
            identity: format!("http://127.0.0.1:{identity}/msi/token"),
            dir,
            _child: child,
        }
    }
    pub(crate) fn say(&self, file: &str, text: &str) {
        std::fs::write(self.dir.path().join(file), text).unwrap();
    }
    fn ca() -> Option<PathBuf> {
        Some(std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into())
    }
    pub(crate) fn feed(&self, org: Uuid) -> threats::Config {
        threats::Config {
            org,
            name: "Example CERT".into(),
            kind: threats::FeedKind::Indicators,
            url: format!("{}/api/collections/1/", self.https),
            username: Some("agency".into()),
            secret_url: None,
            client_id: None,
            secret_file: Some(self.dir.path().join("secret")),
            tls_ca_file: Self::ca(),
            every_minutes: 60,
            on_match: OnMatch::Block,
            min_confidence: 0,
            ignore: vec![],
        }
    }
    /// The same feed, with its password in Key Vault.
    fn vaulted(&self, org: Uuid) -> threats::Feed {
        let mut config = self.feed(org);
        config.secret_file = None;
        config.name = "Vaulted".into();
        threats::Feed::new(&config, Some(self.vault())).unwrap()
    }
    /// What `say("vault", ..)` last put in the stand-in for Key Vault: the answer's status, then the secret.
    pub(crate) fn vault(&self) -> secret::Secret {
        let identity = brigalow_crypto::azure::ManagedIdentity::new(
            &self.identity,
            "test-header".into(),
            Uuid::from_u128(7),
            &self.https,
        )
        .unwrap();
        let url = format!("{}/secrets/threat-feed", self.https);
        secret::Secret::Vault(
            secret::VaultSecret::new(url.parse().unwrap(), identity, Self::ca().as_ref()).unwrap(),
        )
    }
    pub(crate) fn mailer(&self, org: Uuid) -> Arc<mail::Mailer> {
        self.mailer_in(org, None)
    }
    /// Sends from Brigalow's own tenant, or from another one that approved its app.
    fn mailer_in(&self, org: Uuid, tenant: Option<(Uuid, Uuid)>) -> Arc<mail::Mailer> {
        let config = mail::Config {
            org,
            from: match tenant {
                Some(_) => "brigalow@elsewhere.test".into(),
                None => "brigalow@example.test".into(),
            },
            client_id: Uuid::from_u128(7),
            tenant_id: tenant.map(|t| t.0),
            app_id: tenant.map(|t| t.1),
            login_url: self.https.clone(),
            graph_url: self.https.clone(),
            tls_ca_file: Self::ca(),
            remind_after_hours: vec![24],
            remind_before_hours: vec![24],
            time_zone: "Australia/Brisbane".into(),
        };
        let identity = brigalow_crypto::azure::ManagedIdentity::new(
            &self.identity,
            "test-header".into(),
            config.client_id,
            match tenant {
                Some(_) => "api://AzureADTokenExchange",
                None => &self.https,
            },
        )
        .unwrap();
        Arc::new(mail::Mailer::new(&config, "https://brigalow.test/", identity).unwrap())
    }
    /// Who was written to, the subject and the page, oldest first.
    pub(crate) fn sent(&self) -> Vec<(String, String, String)> {
        std::fs::read_to_string(self.dir.path().join("mail.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let value: Value = serde_json::from_str(line).unwrap();
                assert_eq!(value["saveToSentItems"], false);
                let m = &value["message"];
                assert_eq!(m["toRecipients"].as_array().unwrap().len(), 1);
                let text = |v: &Value| v.as_str().unwrap().to_string();
                // The logo goes with the message, and nothing else does. Never the script.
                let files = m["attachments"].as_array().unwrap();
                assert_eq!(files.len(), 1);
                assert_eq!(files[0]["isInline"], true);
                assert_eq!(files[0]["contentType"], "image/png");
                let name = format!("cid:{}", text(&files[0]["contentId"]));
                assert!(text(&m["body"]["content"]).contains(&name));
                assert!(text(&files[0]["contentBytes"]).starts_with("iVBORw0KGgo"));
                (
                    text(&m["toRecipients"][0]["emailAddress"]["address"]),
                    text(&m["subject"]),
                    // Every dot in a file's name is on its own, so that nothing makes a link of it.
                    text(&m["body"]["content"]).replace("<span>.</span>", "."),
                )
            })
            .collect()
    }
}
fn indicator(n: u32, pattern: &str) -> Value {
    json!({"type":"indicator","spec_version":"2.1","id":format!("indicator--{n}"),"pattern_type":"stix",
           "pattern":pattern,"name":format!("Loader <b>{n}</b>"),"valid_from":"2026-01-01T00:00:00Z"})
}
fn listing(objects: &[(u32, Value)]) -> String {
    let all: Vec<_> = objects
        .iter()
        .map(|(second, o)| json!([format!("2026-12-01T00:00:{second:02}.000000Z"), o]))
        .collect();
    serde_json::to_string(&all).unwrap()
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_intel_01_a_feed_is_followed_and_never_trusted() {
    let f = fixture().await;
    let tenant = f.store.whole(f.orgs[0], brigalow_store::Why::Tests);
    let outside = Outside::start();
    let config = outside.feed(f.orgs[0]);
    let feeds = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap())
        .await
        .unwrap();
    let feed = &feeds[0];
    let objects = vec![
        (1, indicator(1, "[domain-name:value = 'evil.example']")),
        (2, indicator(2, "[ipv4-addr:value = '203.0.113.0/24']")),
        (
            3,
            indicator(
                3,
                "[file:name = 'x' AND domain-name:value = 'maybe.example']",
            ),
        ),
        (4, json!({"type":"malware","id":"malware--1"})),
        (
            5,
            indicator(4, "[url:value = 'https://ok.example/bad.ps1']"),
        ),
    ];
    outside.say("objects.json", &listing(&objects));

    // Every way a feed can go wrong leaves things as they were, and says why.
    for (answer, why) in [
        ("503", "too busy"),
        ("401", "username or password"),
        ("302", "redirected"),
        ("406", "TAXII 2.1"),
        ("500", "error"),
    ] {
        outside.say("feed", answer);
        assert!(!feed.refresh(&tenant).await.unwrap());
        let state = tenant.threat_feed(&feed.name).await.unwrap();
        assert!(state.problem.unwrap().contains(why), "{answer}");
        assert!(state.failing_since.is_some() && state.indicators == 0);
    }
    // Then all the pages arrive, and it carries on from there.
    outside.say("feed", "200");
    assert!(feed.refresh(&tenant).await.unwrap());
    let state = tenant.threat_feed(&feed.name).await.unwrap();
    assert_eq!((state.indicators, state.unused), (3, 1));
    assert!(state.failing_since.is_none());
    assert_eq!(
        state.added_after.as_deref(),
        Some("2026-12-01T00:00:05.000000Z")
    );
    assert!(!feed.refresh(&tenant).await.unwrap());

    let names = vec![feed.name.clone()];
    let look = |text: &str| {
        let (all, _) = brigalow_core::intel::observables(text);
        let (tenant, names) = (tenant.clone(), names.clone());
        async move { tenant.listed(&names, &all).await.unwrap() }
    };
    let found =
        look("iwr https://evil.example/a\nping 203.0.113.77\niwr https://c2.evil.example").await;
    let told: Vec<_> = found
        .iter()
        .map(|m| (m.kind, m.found.as_str(), m.line))
        .collect();
    assert!(told.contains(&(Kind::Domain, "evil.example", Some(1))));
    assert!(told.contains(&(Kind::Range, "203.0.113.77", Some(2))));
    assert_eq!(look("# maybe.example and ok.example").await, []);
    // Another organisation sees none of it, and neither does a feed that's been switched off.
    let (all, _) = brigalow_core::intel::observables("evil.example");
    let other = f.store.whole(f.orgs[1], brigalow_store::Why::Tests);
    assert_eq!(other.listed(&names, &all).await.unwrap(), []);
    assert_eq!(tenant.listed(&[], &all).await.unwrap(), []);

    // A withdrawn or changed indicator stops matching.
    let mut gone = indicator(1, "[domain-name:value = 'evil.example']");
    gone["revoked"] = json!(true);
    let changed = indicator(4, "[domain-name:value = 'new.example']");
    outside.say("objects.json", &listing(&[(6, gone), (7, changed)]));
    assert!(feed.refresh(&tenant).await.unwrap());
    assert_eq!(look("iwr https://evil.example/a").await, []);
    assert_eq!(look("iwr https://ok.example/bad.ps1").await, []);
    assert_eq!(look("iwr https://new.example/").await.len(), 1);
    // With its password in Key Vault, a new one there is enough. If the vault won't answer, the page
    // says that and not that the feed is broken.
    let vaulted = tokio::task::block_in_place(|| outside.vaulted(f.orgs[0]));
    for (vault, why) in [
        ("403", "doesn\u{2019}t let Brigalow read"),
        ("404", "isn\u{2019}t in Key Vault"),
        ("200 wrong-password", "username or password"),
    ] {
        outside.say("vault", vault);
        assert!(!vaulted.refresh(&tenant).await.unwrap());
        let state = tenant.threat_feed("Vaulted").await.unwrap();
        assert!(state.problem.unwrap().contains(why), "{vault}");
    }
    outside.say("vault", "200 feed-password");
    assert!(vaulted.refresh(&tenant).await.unwrap());
    let state = tenant.threat_feed("Vaulted").await.unwrap();
    assert!(state.failing_since.is_none() && state.indicators == 1);

    // ATT&CK explains findings. It isn't a list of bad things, so nothing is ever compared with it.
    let technique = |id: &str, name: &str, retired: bool| {
        json!({"type":"attack-pattern","id":format!("attack-pattern--{id}"),"name":name,"revoked":retired,
               "external_references":[{"source_name":"mitre-attack","external_id":id}],
               "kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"execution"}]})
    };
    outside.say(
        "objects.json",
        &listing(&[
            (1, technique("T1059.001", "PowerShell", false)),
            (2, technique("T1105", "Ingress Tool Transfer", false)),
            (3, technique("T1562.001", "Impair Defenses", true)),
        ]),
    );
    let mut config = outside.feed(f.orgs[0]);
    config.name = "ATT&CK".into();
    config.kind = threats::FeedKind::Techniques;
    let attack = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap())
        .await
        .unwrap();
    assert!(attack[0].refresh(&tenant).await.unwrap());
    let state = tenant.threat_feed("ATT&CK").await.unwrap();
    assert_eq!((state.indicators, state.unused), (2, 0));
    let names = vec!["ATT&CK".to_string()];
    let known = tenant
        .techniques(&names, &["T1059.001", "T1562.001"])
        .await
        .unwrap();
    assert_eq!(known.len(), 1);
    assert_eq!(
        (known[0].name.as_str(), known[0].tactics.as_slice()),
        ("PowerShell", &["execution".to_string()][..])
    );
    assert_eq!(other.techniques(&names, &["T1059.001"]).await.unwrap(), []);
    f.store.close().await;
    // Someone reading the log needs to know that it was the database, and nothing more than that.
    let gone = f
        .store
        .whole(f.orgs[0], brigalow_store::Why::Tests)
        .users()
        .await
        .unwrap_err();
    assert!(matches!(gone, brigalow_store::Error::Unreachable));
    assert_eq!(gone.to_string(), "the database didn\u{2019}t answer");
    f.admin.close().await;
}
/// An email can wait for days if the mailbox isn't working. By then things may be fixed, and people may have other roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_mail_03_a_late_email_only_says_what_still_matters_to_who_may_know() {
    let f = fixture().await;
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let outside = Outside::start();
    let mailer = {
        let outside = &outside;
        tokio::task::block_in_place(|| outside.mailer(org))
    };
    let mut state = sending(&f, &mailer);
    let feed = |name: &str| brigalow_server::feeds::Config {
        org,
        name: name.into(),
        to: brigalow_server::feeds::To::Syslog {
            host: "127.0.0.1".into(),
            port: 9,
            tls_ca_file: std::env::var("BRIGALOW_TEST_DB_CA_FILE").unwrap().into(),
        },
    };
    let feeds = [feed("Main SIEM"), feed("Spare SIEM")];
    state.portal.feeds = Portal::new(None, None, &feeds).unwrap().feeds;
    for (who, roles) in [
        ("priya", vec![Role::OrgAdmin]),
        ("drew", vec![Role::OrgAdmin]),
        ("kim", vec![]),
        ("robin", vec![]),
    ] {
        let login = format!("{who}@example.test");
        let name = who.to_uppercase();
        tenant
            .remember_person(who, &name, Some(&login), &roles)
            .await
            .unwrap();
    }
    for name in ["Main SIEM", "Spare SIEM"] {
        tenant.feed_failed(name, "It didn't answer").await.unwrap();
    }
    sqlx::query("UPDATE brigalow.event_feeds SET failing_since=failing_since-interval '2 hours' WHERE org_id=$1")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    tenant.set_retention("priya", Some(90), None).await.unwrap();
    mailer.plan(&state, &tenant).await.unwrap();
    // Two SIEMs, two people and the retention period, for both administrators.
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 10);

    sqlx::query("UPDATE brigalow.event_feeds SET failing_since=NULL, problem=NULL WHERE org_id=$1 AND name='Spare SIEM'")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    for (who, role) in [("kim", Role::Submitter), ("drew", Role::Approver)] {
        let login = format!("{who}@example.test");
        let name = who.to_uppercase();
        tenant
            .remember_person(who, &name, Some(&login), &[role])
            .await
            .unwrap();
    }
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let sent = outside.sent();
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].0, "priya@example.test");
    for still in ["Main SIEM", "ROBIN", "Old files will be deleted"] {
        assert!(sent[0].2.contains(still), "{still}");
    }
    for over in ["Spare SIEM", "KIM"] {
        assert!(!sent[0].2.contains(over), "{over}");
    }
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 0);

    // Losing the role for a while doesn't mean never hearing about it. Neither does it for someone who needs access again.
    let drew = "drew@example.test";
    for (who, roles) in [("drew", vec![Role::OrgAdmin]), ("kim", vec![])] {
        let login = format!("{who}@example.test");
        tenant
            .remember_person(who, &who.to_uppercase(), Some(&login), &roles)
            .await
            .unwrap();
    }
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let mut sent = outside.sent()[1..].to_vec();
    sent.sort();
    assert_eq!(sent.len(), 2, "{sent:?}");
    assert_eq!(sent[0].0, drew);
    for still in ["Main SIEM", "ROBIN", "KIM", "Old files will be deleted"] {
        assert!(sent[0].2.contains(still), "{still}");
    }
    assert!(sent[1].0 == "priya@example.test" && sent[1].2.contains("KIM"));
    assert!(!sent[1].2.contains("ROBIN"), "already told");

    // Priya's address went to somebody new, who has nothing to do with this. Neither of them gets Priya's mail until Priya
    // signs in with it again.
    let already = outside.sent().len();
    for (turn, last) in ["Priya New", "PRIYA"].into_iter().enumerate() {
        let (who, roles) = match turn {
            0 => ("newcomer", vec![Role::Submitter]),
            _ => ("priya", vec![Role::OrgAdmin, Role::Approver]),
        };
        tenant
            .remember_person(
                "priya",
                "PRIYA",
                Some("priya@example.test"),
                &[Role::OrgAdmin, Role::Approver],
            )
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        tenant
            .remember_person(who, last, Some("Priya@Example.test"), &roles)
            .await
            .unwrap();
        let moved: Vec<_> = tenant.users().await.unwrap();
        let moved: Vec<_> = moved
            .iter()
            .filter(|u| u.address_moved)
            .map(|u| u.actor.as_str())
            .collect();
        assert_eq!(moved, [["priya"], ["newcomer"]][turn]);
        let asked = tenant.approvers(&[]).await.unwrap();
        assert_eq!(asked.everybody().any(|a| a == "priya"), turn == 1);
        if turn == 0 {
            tenant
                .queue_mail(
                    &format!("test:moved:{turn}"),
                    "priya",
                    brigalow_store::mail::Kind::Test,
                    "priya",
                    &json!({}),
                )
                .await
                .unwrap();
        }
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        assert_eq!(outside.sent().len(), already);
        // What waited goes out once the address is theirs again.
        if turn == 1 {
            sqlx::query("UPDATE brigalow.outbox SET next_try=clock_timestamp() WHERE org_id=$1")
                .bind(org)
                .execute(&f.admin)
                .await
                .unwrap();
            mailer.deliver(&state, &tenant, 0).await.unwrap();
            assert_eq!(outside.sent().len(), already + 1);
        }
    }
    tenant
        .remember_person(
            "priya",
            "PRIYA",
            Some("priya@example.test"),
            &[Role::OrgAdmin],
        )
        .await
        .unwrap();

    // After a week of failing, the oldest are given up on. Something newer in the same message isn't.
    let already = outside.sent().len();
    // These are told apart by the second they happened in.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    tenant
        .feed_failed("Spare SIEM", "It didn't answer")
        .await
        .unwrap();
    sqlx::query("UPDATE brigalow.event_feeds SET failing_since=failing_since-interval '2 hours' WHERE org_id=$1 AND name='Spare SIEM'")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    mailer.plan(&state, &tenant).await.unwrap();
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 2);
    sqlx::query("UPDATE brigalow.outbox SET tries=1000 WHERE org_id=$1 AND done_at IS NULL")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    tenant.set_retention("priya", Some(60), None).await.unwrap();
    mailer.plan(&state, &tenant).await.unwrap();
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 4);
    outside.say("status", "503");
    for _ in 0..2 {
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    assert_eq!(outside.sent().len(), already);
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 2);
    outside.say("status", "202");
    sqlx::query("UPDATE brigalow.outbox SET next_try=clock_timestamp() WHERE org_id=$1")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let sent = outside.sent()[already..].to_vec();
    assert_eq!(sent.len(), 2, "{sent:?}");
    for (_, subject, body) in &sent {
        assert_eq!(subject, "Old files will be deleted");
        assert!(body.contains("Kept for 60 days") && !body.contains("Spare SIEM"));
    }

    // Someone ended a hold, and set a period, while email was down. The day to stop either has gone by the time it's back.
    let already = outside.sent().len();
    let (file, week_ago) = (Uuid::new_v4(), auth::now() - 7 * 86_400);
    let record = json!({"id":file,"project":f.objects[0][0],"name":"Evidence.ps1","sha256":"00","size":1,"state":"submitted",
        "principal":{"org_id":org,"actor":"kim","credential_owner":null,"roles":["submitter"],"scope":null,"human":true,"claims":{}},
        "report":null,"verdict":null,"failure":null});
    sqlx::query("INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record) VALUES ($1,$2,$3,'kim','x','submitted',$4)")
        .bind(org).bind(file).bind(f.objects[0][0]).bind(record).execute(&f.admin).await.unwrap();
    sqlx::query("INSERT INTO brigalow.file_holds (org_id,intake_id,held,reason,changed_by,changed_at) VALUES ($1,$2,false,'Case closed','drew',to_timestamp($3::double precision))")
        .bind(org).bind(file).bind(week_ago as f64).execute(&f.admin).await.unwrap();
    assert!(tenant.holds(Some(file)).await.unwrap().is_empty());
    let changed: i64 = tenant.retention().await.unwrap().unwrap().changed_at;
    for (kind, subject, details) in [
        (
            "hold",
            file.to_string(),
            json!({"name":"Evidence.ps1","by":"drew","reason":"Case closed","ends":week_ago + 86_400,"changed_at":week_ago}),
        ),
        (
            "retention",
            "priya".to_string(),
            json!({"starts":week_ago + 86_400,"changed_at":changed,"signed":60,"other":null}),
        ),
    ] {
        tenant
            .queue_mail(
                &format!("late:{kind}"),
                "priya",
                brigalow_store::mail::Kind::parse(kind).unwrap(),
                &subject,
                &details,
            )
            .await
            .unwrap();
    }
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let sent = outside.sent()[already..].to_vec();
    assert_eq!(sent.len(), 1, "{sent:?}");
    for said in [
        "Evidence.ps1",
        "Case closed",
        "still there, put it on hold again",
        "Old files can now be deleted",
        "Started",
    ] {
        assert!(sent[0].2.contains(said), "{said}");
    }
    // Once it's back on hold, there's nothing to tell.
    let details = json!({"name":"Evidence.ps1","by":"drew","reason":"Case closed","ends":week_ago + 86_400,"changed_at":week_ago});
    tenant
        .queue_mail(
            "late:again",
            "priya",
            brigalow_store::mail::Kind::Hold,
            &file.to_string(),
            &details,
        )
        .await
        .unwrap();
    sqlx::query("INSERT INTO brigalow.file_holds (org_id,intake_id,held,reason,changed_by) VALUES ($1,$2,true,'Reopened','priya')")
        .bind(org).bind(file).execute(&f.admin).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert_eq!(outside.sent().len(), already + 1);
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 0);

    // Someone who's blocked while an email waits doesn't get it. Once they're let back in, they do, if it still matters.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    tenant.set_retention("priya", Some(50), None).await.unwrap();
    mailer.plan(&state, &tenant).await.unwrap();
    let already = outside.sent().len();
    let mut access = brigalow_store::access::Access {
        blocked: true,
        ..Default::default()
    };
    tenant.set_access("priya", "drew", &access).await.unwrap();
    for _ in 0..2 {
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        mailer.plan(&state, &tenant).await.unwrap();
    }
    assert_eq!(tenant.mail_status().await.unwrap().waiting, 0);
    access.blocked = false;
    tenant.set_access("priya", "drew", &access).await.unwrap();
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let sent = outside.sent()[already..].to_vec();
    let who: Vec<_> = sent.iter().map(|m| m.0.as_str()).collect();
    assert_eq!(who, ["priya@example.test", "drew@example.test"]);
    assert!(sent[1].2.contains("Kept for 50 days"));

    // A threat list names something in a signed file. Whoever sent it or downloaded it hears too, and that a list can be
    // wrong. Nobody else does, and nobody twice.
    let config = outside.feed(org);
    let feeds = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap());
    state.portal.threats = feeds.await.unwrap();
    for who in ["kim", "robin", "drew"] {
        let login = format!("{who}@example.test");
        let role = [Role::Submitter];
        let roles = if who == "drew" {
            &[Role::OrgAdmin][..]
        } else {
            &role
        };
        tenant
            .remember_person(who, &who.to_uppercase(), Some(&login), roles)
            .await
            .unwrap();
    }
    tenant
        .record("robin", "script.downloaded", &file.to_string(), json!({}))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record,closed_at)
                 VALUES ($1,$2,$3,$4,'signed',$5,clock_timestamp())",
    )
    .bind(org)
    .bind(file)
    .bind(f.objects[0][0])
    .bind(f.objects[0][2])
    .bind(json!({"policy":{"key":f.objects[0][1]}}))
    .execute(&f.admin)
    .await
    .unwrap();
    sqlx::query("INSERT INTO brigalow.late_matches (org_id,intake_id,match) VALUES ($1,$2,$3)")
        .bind(org)
        .bind(file)
        .bind(json!({"feed":"Example CERT","indicator":"i","name":"","kind":"domain","listed":"bad.example","found":"bad.example","line":1}))
        .execute(&f.admin)
        .await
        .unwrap();
    let key = json!({"key":{"id":f.objects[0][1],"algorithm":"rsa3072","purpose":"intake"},"project":f.objects[0][0],"backend":"software",
        "state":"active","offline":false,"trust":"lab","anchor":null,"public_key":[],"chain":[],"profile_ekus":[],"revision":0});
    sqlx::query("UPDATE brigalow.signing_keys SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(f.objects[0][1])
        .bind(key)
        .execute(&f.admin)
        .await
        .unwrap();
    // The list still has it.
    let entry = "INSERT INTO brigalow.indicators (org_id,feed,id,kind,value,name) VALUES ($1,'Example CERT','i','domain','bad.example','')";
    let run = |sql: &'static str| sqlx::query(sql).bind(org).execute(&f.admin);
    run(entry).await.unwrap();
    let already = outside.sent().len();
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let sent = outside.sent()[already..].to_vec();
    let about = |who: &str| {
        sent.iter()
            .filter(|m| m.0.starts_with(who) && m.2.contains("Example CERT"))
            .count()
    };
    assert_eq!(
        ["priya", "drew", "kim", "robin"].map(about),
        [1, 1, 1, 1],
        "{sent:?}"
    );
    let all = sent.iter().filter(|m| m.2.contains("Example CERT"));
    assert_eq!(all.count(), 4);
    // A new administrator hears about it. That doesn't make it news for a colleague who's had the file for months.
    tenant
        .remember_person("nia", "NIA", Some("nia@example.test"), &[Role::OrgAdmin])
        .await
        .unwrap();
    sqlx::query("DELETE FROM brigalow.outbox WHERE org_id=$1 AND kind='threat' AND actor='robin'")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    let before = outside.sent().len();
    mailer.plan(&state, &tenant).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let later = outside.sent()[before..].to_vec();
    let heard: Vec<_> = later
        .iter()
        .filter(|m| m.2.contains("Example CERT"))
        .map(|m| m.0.as_str())
        .collect();
    assert_eq!(heard, ["nia@example.test"]);
    let robin = sent.iter().find(|m| m.0.starts_with("robin")).unwrap();
    assert!(robin.2.contains("run it for now") && robin.2.contains("A list can be wrong"));
    assert!(!robin.2.contains("bad.example"));

    // The list takes the entry out. The administrators hear, once, and the file stays blocked until one of them decides.
    // Then whoever was asked to wait hears that it's over, once.
    let clear = || tenant.clear_withdrawn("drew", "Example CERT", "bad.example", "They told me so");
    assert!(matches!(
        clear().await,
        Err(brigalow_store::Error::Conflict)
    ));
    let gone = "DELETE FROM brigalow.indicators WHERE org_id=$1 AND feed='Example CERT'";
    let round = || async {
        let before = outside.sent().len();
        for _ in 0..2 {
            mailer.plan(&state, &tenant).await.unwrap();
            mailer.deliver(&state, &tenant, 0).await.unwrap();
        }
        let mut new = outside.sent()[before..].to_vec();
        new.sort();
        new
    };
    run(gone).await.unwrap();
    let heard = round().await;
    let who: Vec<_> = heard.iter().map(|m| m.0.as_str()).collect();
    assert_eq!(
        who,
        [
            "drew@example.test",
            "nia@example.test",
            "priya@example.test"
        ],
        "{heard:?}"
    );
    assert!(heard
        .iter()
        .all(|m| m.2.contains("has taken an entry out") && m.2.contains("bad.")));
    assert_eq!(clear().await.unwrap(), [file]);
    assert!(clear().await.is_err());
    let heard = round().await;
    let who: Vec<_> = heard.iter().map(|m| m.0.as_str()).collect();
    // Robin's email was forgotten above, so as far as Brigalow knows, nobody asked them to wait.
    assert_eq!(who, ["kim@example.test"], "{heard:?}");
    assert!(heard[0].2.contains("You can use it again"));
    // Named again, it's news again, for everyone. Nobody hears that a file is fine while somebody has stopped it.
    run(entry).await.unwrap();
    sqlx::query("INSERT INTO brigalow.late_matches (org_id,intake_id,match) VALUES ($1,$2,$3)")
        .bind(org)
        .bind(file)
        .bind(json!({"feed":"Example CERT","indicator":"i","name":"","kind":"domain","listed":"bad.example","found":"bad.example","line":1}))
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(round().await.len(), 5);
    run(gone).await.unwrap();
    clear().await.unwrap();
    tenant
        .stop_signed("drew", file, "It has a fault of its own")
        .await
        .unwrap();
    let heard = round().await;
    assert!(
        !heard.iter().any(|m| m.2.contains("You can use it again")),
        "{heard:?}"
    );

    // The key service is away. The site isn't healthy, but it still answers people.
    state.mode = Mode::Production;
    let site = brigalow_server::application(state);
    for (path, status) in [("/healthz", 503), ("/livez", 200)] {
        let ask = Request::get(path).body(Body::empty()).unwrap();
        let answer = site.clone().oneshot(ask).await.unwrap();
        assert_eq!(answer.status(), status, "{path}");
    }
    f.store.close().await;
    f.admin.close().await;
}
/// Part of the portal test, which has a key, policies and a scripted sandbox ready.
pub(crate) async fn a_feed_changes_what_can_be_signed(
    f: &mut Fixture,
    service: Service,
    author: &(String, String),
    reviewer: &(String, String),
    admin: &(String, String),
) {
    use super::intake::{fetch, id_from, settle, upload};
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let outside = Outside::start();
    let config = outside.feed(org);
    let feeds = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap())
        .await
        .unwrap();
    let old = f.router.clone();
    let site = |feeds: &[Arc<threats::Feed>]| {
        application(AppState {
            intake: Some(service.clone()),
            portal: Portal {
                threats: feeds.to_vec(),
                ..Default::default()
            },
            workers: Default::default(),
            rate_limit: ROOMY,
            gates: Default::default(),
            notifications: Default::default(),
            tsa: None,
            keys: Some(f.keys.clone()),
            store: f.store.clone(),
            mode: Mode::Lab,
            identity: Some(f.identity.clone()),
        })
    };
    f.router = site(&feeds);
    let send = |name: &'static str, text: &'static str| {
        let f = &*f;
        async move {
            let id = id_from(&upload(f, author, &[(name, text.as_bytes())]).await.1);
            let status = settle(f, author, id).await["status"]
                .as_str()
                .unwrap()
                .to_string();
            let page = fetch(f, author, &format!("/orgs/{org}/scripts/{id}"))
                .await
                .2;
            (id, status, String::from_utf8(page).unwrap())
        }
    };
    // Before a list has loaded, a script is signed and its page says the list wasn't used.
    let (signed, status, page) = send("Early.ps1", "iwr https://later.example/a").await;
    assert_eq!(status, "signed");
    assert!(page.contains("threat list hasn\u{2019}t loaded yet"));
    assert!(page.contains("No malware found, but addresses weren\u{2019}t compared"));
    let two = "iwr https://later.example/a; iwr https://second.example/b";
    let (two, status, _) = send("Two.ps1", two).await;
    assert_eq!(status, "signed");
    let both = "iwr https://sixth.example/a; iwr https://seventh.example/b";
    let (both, status, _) = send("Both.ps1", both).await;
    assert_eq!(status, "signed");

    outside.say(
        "objects.json",
        &listing(&[
            (1, indicator(1, "[domain-name:value = 'evil.example']")),
            (2, indicator(2, "[file:hashes.'SHA-256' = 'c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a']")),
        ]),
    );
    threats::tick(&tenant, &feeds).await.unwrap();
    let (_, status, page) = send("Listed.ps1", "$u = 'ev' + 'il.example'").await;
    assert_eq!(status, "blocked");
    assert!(page.contains("Mentions evil.example, which is on the Example CERT threat list"));
    assert!(!page.contains("<b>1</b>") && page.contains("Line 1"));
    assert!(page.contains("On a threat list: evil.example"));
    let (_, status, page) = send("Fine.ps1", "iwr https://fine.example").await;
    assert_eq!(status, "signed");
    assert!(page.contains("No known indicators of compromise found"));
    assert!(page.contains("2 compared. None are on a threat list"));
    // One under a listed domain might be someone else's, so a person decides.
    let under =
        "iwr https://www.evil.example; iwr https://cdn.evil.example; iwr https://third.example/c";
    let (under, status, _) = send("Under.ps1", under).await;
    assert_eq!(status, "awaiting_approval");
    // Once someone has approved it, the entry they saw doesn't stop it, whichever name
    // it's for. Another one that's listed later does.
    let decide = format!("/v1/orgs/{org}/requests/{under}/decisions");
    let done = json_as(f, &decide, reviewer, json!({"decision":"approve"})).await;
    assert!(done.0.is_success(), "{}", done.2);
    assert_eq!(settle(f, author, under).await["status"], "signed");
    let under = format!("/orgs/{org}/scripts/{under}/download");
    threats::tick(&tenant, &feeds).await.unwrap();
    assert_eq!(fetch(f, author, &under).await.0, 200);
    let third = indicator(5, "[domain-name:value = 'third.example']");
    outside.say("objects.json", &listing(&[(3, third)]));
    assert!(feeds[0].refresh(&tenant).await.unwrap());
    threats::tick(&tenant, &feeds).await.unwrap();
    assert_eq!(fetch(f, author, &under).await.0, 409);
    // The file itself, whatever it says. That's the SHA-256 of "Hello world!".
    let (_, status, page) = send("Known.ps1", "Hello world!").await;
    assert_eq!(status, "blocked");
    assert!(page.contains("This file is on the Example CERT threat list"));

    // A signed script that's listed later can't be downloaded any more, and administrators see it.
    let download = format!("/orgs/{org}/scripts/{signed}/download");
    assert_eq!(fetch(f, author, &download).await.0, 200);
    outside.say(
        "objects.json",
        &listing(&[(4, indicator(3, "[domain-name:value = 'later.example']"))]),
    );
    assert!(feeds[0].refresh(&tenant).await.unwrap());
    threats::tick(&tenant, &feeds).await.unwrap();
    assert_eq!(fetch(f, author, &download).await.0, 409);
    let api = format!("/v1/orgs/{org}/scripts/{signed}/signed");
    assert_eq!(fetch(f, author, &api).await.0, 409);
    let page = fetch(f, author, &format!("/orgs/{org}/scripts/{signed}"))
        .await
        .2;
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains("This signed script is now on a threat list"));
    assert!(!page.contains("Download signed script"));
    let lists = fetch(f, admin, &format!("/orgs/{org}/threats")).await;
    let lists_page = String::from_utf8(lists.2).unwrap();
    assert!(
        lists.0 == 200 && lists_page.contains("Early.ps1") && lists_page.contains("later.example")
    );
    assert_eq!(
        fetch(f, reviewer, &format!("/orgs/{org}/threats")).await.0,
        403
    );

    // Its folder says the same as its own page, now and once that name is ignored.
    let project = f.objects[0][0];
    let folder = tenant.create_folder("someone", project, "Listed", None, 1);
    let folder = folder.await.unwrap();
    sqlx::query("INSERT INTO brigalow.folder_files (org_id,folder_id,path,intake_id) VALUES ($1,$2,'Early.ps1',$3)")
        .bind(org)
        .bind(folder)
        .bind(signed)
        .execute(&f.admin)
        .await
        .unwrap();
    tenant.finish_folder("someone", folder).await.unwrap();
    let folder = format!("orgs/{org}/folders/{folder}");
    let api: Value =
        serde_json::from_slice(&fetch(f, admin, &format!("/v1/{folder}")).await.2).unwrap();
    assert_eq!(api["counts"]["blocked_since_signed"], 1, "{api}");
    let page = String::from_utf8(fetch(f, admin, &format!("/{folder}")).await.2).unwrap();
    assert!(page.contains("1 now blocked"));
    // Told to ignore that name, Brigalow lets it out again.
    let mut config = outside.feed(org);
    config.ignore = vec!["later.example".into()];
    let calmer = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap())
        .await
        .unwrap();
    f.router = site(&calmer);
    assert_eq!(fetch(f, author, &download).await.0, 200);
    let api: Value =
        serde_json::from_slice(&fetch(f, admin, &format!("/v1/{folder}")).await.2).unwrap();
    assert_eq!(api["counts"]["blocked_since_signed"], 0, "{api}");
    assert_eq!(api["counts"]["signed"], 1, "{api}");
    let page = String::from_utf8(fetch(f, admin, &format!("/{folder}")).await.2).unwrap();
    assert!(page.contains("1 signed") && !page.contains("now blocked"));
    let log = fetch(f, admin, &format!("/orgs/{org}/audit")).await.2;
    assert!(String::from_utf8(log)
        .unwrap()
        .contains("later.example, on the Example CERT list"));

    // An email about it that was still waiting isn't sent either. If the name counts again, it is.
    let mailer = {
        let outside = &outside;
        tokio::task::block_in_place(|| outside.mailer(org))
    };
    tenant
        .remember_person("drew", "Drew", Some("drew@example.test"), &[Role::OrgAdmin])
        .await
        .unwrap();
    let told = || {
        let about = |m: &(String, String, String)| {
            let names = ["later.example", "second.example"];
            m.0 == "drew@example.test" && names.iter().any(|n| m.2.contains(n))
        };
        outside.sent().iter().filter(|m| about(m)).count()
    };
    let mut state = sending(f, &mailer);
    state.portal.threats = feeds.clone();
    mailer.plan(&state, &tenant).await.unwrap();
    state.portal.threats = calmer;
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert_eq!(told(), 0);
    state.portal.threats = feeds;
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    assert_eq!(told(), 1);

    // A script can match more than one thing. When the one that was found first is ignored, the other still counts, and
    // administrators hear about it. Only when both are ignored can it be downloaded.
    outside.say(
        "objects.json",
        &listing(&[
            (4, indicator(3, "[domain-name:value = 'later.example']")),
            (5, indicator(4, "[domain-name:value = 'second.example']")),
        ]),
    );
    assert!(state.portal.threats[0].refresh(&tenant).await.unwrap());
    threats::compare_signed(&tenant, &state.portal.threats)
        .await
        .unwrap();
    let two = format!("/orgs/{org}/scripts/{two}");
    for (ignored, open) in [
        (&["later.example"][..], false),
        (&["later.example", "second.example"][..], true),
    ] {
        let mut config = outside.feed(org);
        config.ignore = ignored.iter().map(|i| i.to_string()).collect();
        let fewer = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap())
            .await
            .unwrap();
        // The server does this before it answers anyone, but it doesn't keep them waiting for long.
        let most = std::time::Duration::from_secs;
        assert!(!threats::first_look(&f.store, &fewer, most(0)).await);
        assert!(threats::first_look(&f.store, &fewer, most(60)).await);
        f.router = site(&fewer);
        let answer = fetch(f, author, &format!("{two}/download")).await.0;
        assert_eq!(answer, if open { 200 } else { 409 });
        let page = String::from_utf8(fetch(f, author, &two).await.2).unwrap();
        let said = "This signed script is now on a threat list";
        assert_eq!(page.contains(said), !open);
        assert_eq!(fetch(f, author, &download).await.0, 200);
        state.portal.threats = fewer;
        for _ in 0..2 {
            mailer.plan(&state, &tenant).await.unwrap();
            mailer.deliver(&state, &tenant, 0).await.unwrap();
        }
        assert_eq!(told(), 2);
    }
    let sent = outside.sent();
    let last = sent.iter().rfind(|m| m.0 == "drew@example.test").unwrap();
    assert!(last.2.contains("Two.ps1") && last.2.contains("second.example"));
    assert!(!last.2.contains("Early.ps1") && !last.2.contains("later.example"));

    // The list takes one entry out. Its file stays blocked and says so, until an administrator says why it was wrong. A file
    // that's on a list for something else stays blocked. If the list has the entry again, so does Brigalow.
    let config = outside.feed(org);
    let usual = tokio::task::spawn_blocking(move || threats::build(&[config]).unwrap())
        .await
        .unwrap();
    f.router = site(&usual);
    let mut entry = indicator(3, "[domain-name:value = 'later.example']");
    entry["revoked"] = json!(true);
    outside.say("objects.json", &listing(&[(6, entry.clone())]));
    assert!(usual[0].refresh(&tenant).await.unwrap());
    threats::tick(&tenant, &usual).await.unwrap();
    assert_eq!(fetch(f, author, &download).await.0, 409);
    let early = format!("/orgs/{org}/scripts/{signed}");
    let page = String::from_utf8(fetch(f, author, &early).await.2).unwrap();
    assert!(
        page.contains("The list has taken that entry out") && page.contains("which was on the")
    );
    let lists = format!("/orgs/{org}/threats");
    let page = String::from_utf8(fetch(f, admin, &lists).await.2).unwrap();
    assert!(page.contains("Example CERT has taken an entry out"));
    let allow = |who: &(String, String), listed: &str, reason: &str| {
        let body = format!(
            "csrf={}&feed=Example+CERT&listed={listed}&reason={reason}",
            who.1
        );
        let ask = Request::builder()
            .method("POST")
            .uri(&lists)
            .header("origin", "https://brigalow.test")
            .header("cookie", &who.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap();
        let router = f.router.clone();
        async move { router.oneshot(ask).await.unwrap().status().as_u16() }
    };
    let why = "The+owner+confirmed+it";
    for (who, listed, why, status) in [
        (author, "later.example", why, 403),
        (reviewer, "later.example", why, 403),
        (admin, "later.example", "yes", 422),
        // Still on the list.
        (admin, "second.example", why, 422),
        (admin, "later.example", why, 303),
        (admin, "later.example", why, 422),
    ] {
        assert_eq!(allow(who, listed, why).await, status, "{listed}");
    }
    assert_eq!(fetch(f, author, &download).await.0, 200);
    let other = format!("{two}/download");
    assert_eq!(fetch(f, author, &other).await.0, 409);
    let log = fetch(f, admin, &format!("/orgs/{org}/audit")).await.2;
    assert!(String::from_utf8(log)
        .unwrap()
        .contains("The owner confirmed it"));
    // Two entries name the same file at once, and only one of them is on record. Without that one, the other still counts, and
    // there's no moment in between when anybody could have it.
    let both = format!("/orgs/{org}/scripts/{both}/download");
    let mut sixth = indicator(6, "[domain-name:value = 'sixth.example']");
    let seventh = indicator(7, "[domain-name:value = 'seventh.example']");
    outside.say(
        "objects.json",
        &listing(&[(7, sixth.clone()), (7, seventh.clone())]),
    );
    assert!(usual[0].refresh(&tenant).await.unwrap());
    threats::tick(&tenant, &usual).await.unwrap();
    assert_eq!(fetch(f, author, &both).await.0, 409);
    sixth["revoked"] = json!(true);
    outside.say("objects.json", &listing(&[(8, sixth)]));
    assert!(usual[0].refresh(&tenant).await.unwrap());
    assert_eq!(allow(admin, "sixth.example", why).await, 303);
    assert_eq!(fetch(f, author, &both).await.0, 409);
    entry["revoked"] = json!(false);
    outside.say("objects.json", &listing(&[(9, entry)]));
    assert!(usual[0].refresh(&tenant).await.unwrap());
    threats::tick(&tenant, &usual).await.unwrap();
    assert_eq!(fetch(f, author, &download).await.0, 409);
    f.router = old;
}
pub(crate) fn sending(f: &Fixture, mailer: &Arc<mail::Mailer>) -> AppState {
    AppState {
        intake: None,
        portal: Portal {
            mail: vec![mailer.clone()],
            ..Default::default()
        },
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
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_mail_02_email_can_come_from_another_tenant() {
    let f = fixture().await;
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let outside = Outside::start();
    let there = Some((Uuid::from_u128(8), Uuid::from_u128(9)));
    let mailer = {
        let outside = &outside;
        tokio::task::block_in_place(|| outside.mailer_in(org, there))
    };
    let state = sending(&f, &mailer);
    let ask = |who: &'static str, reason: &'static str| {
        let tenant = &tenant;
        async move {
            let login = format!("{who}@example.test");
            tenant
                .remember_person(who, who, Some(&login), &[Role::OrgAdmin])
                .await
                .unwrap();
            tenant
                .queue_mail(
                    reason,
                    who,
                    brigalow_store::mail::Kind::Test,
                    who,
                    &json!({}),
                )
                .await
                .unwrap();
        }
    };
    let again = || async {
        sqlx::query(
            "UPDATE brigalow.outbox SET next_try=clock_timestamp()-interval '1 second' WHERE org_id=$1",
        )
        .bind(org)
            .execute(&f.admin)
            .await
            .unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        tenant.mail_status().await.unwrap()
    };
    ask("priya", "one").await;

    // Until that organisation approves the app, nothing is lost and the page says why.
    for (code, says) in [
        ("7000229", "hasn\u{2019}t approved"),
        ("700016", "hasn\u{2019}t approved"),
        ("700213", "didn\u{2019}t let Brigalow sign in"),
    ] {
        outside.say("entra", code);
        let status = again().await;
        assert!(status.problem.unwrap().contains(says), "{code}");
        assert_eq!(status.waiting, 1);
    }
    assert!(outside.sent().is_empty());

    // Then it's sent with a token from that tenant. The next message reuses the token.
    outside.say("entra", "0");
    std::fs::remove_file(outside.dir.path().join("sign-ins")).unwrap();
    assert!(again().await.problem.is_none());
    ask("sam", "two").await;
    assert!(again().await.problem.is_none());
    let sent: Vec<_> = outside.sent().into_iter().map(|m| m.0).collect();
    assert_eq!(sent, ["priya@example.test", "sam@example.test"]);
    let sign_ins = std::fs::read_to_string(outside.dir.path().join("sign-ins")).unwrap();
    assert_eq!(sign_ins, "x");

    // AT-MAIL-04: every administrator hears when someone is given a role that could get files signed, and who by. The
    // one who did it hears too, in case it wasn't really them.
    let router = application(state.clone());
    let casey = Some("casey@example.test");
    tenant
        .remember_person("casey", "Casey Other", casey, &[])
        .await
        .unwrap();
    let priya = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: "priya".into(),
        roles: vec![Role::OrgAdmin],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    let ends = auth::now() + 600;
    tenant
        .issue_credential(&auth::hash("p"), &priya, Some("c"), ends, "priya")
        .await
        .unwrap();
    let cookie = format!("__Host-brigalow={org}.p");
    let list = format!("/orgs/{org}/users");
    let look = Request::builder()
        .uri(&list)
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let page = router.clone().oneshot(look).await.unwrap();
    let page = page.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8(page.to_vec()).unwrap();
    let before = page.split("Casey Other").next().unwrap();
    let link = before.rsplit("href=\"").next().unwrap();
    let link = link.split('"').next().unwrap().to_string();
    let save = |roles: &'static str| {
        let (router, link, cookie) = (router.clone(), link.clone(), cookie.clone());
        async move {
            let form = Request::builder()
                .method("POST")
                .uri(link)
                .header("cookie", cookie)
                .header("origin", "https://brigalow.test")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!("csrf=c&do=save&type=ps1{roles}")))
                .unwrap();
            assert_eq!(router.oneshot(form).await.unwrap().status(), 303);
        }
    };
    // Uploading alone gets nothing past a reviewer.
    save("&role=submitter").await;
    assert!(again().await.problem.is_none());
    assert_eq!(outside.sent().len(), 2);
    save("&role=submitter&role=approver").await;
    assert!(again().await.problem.is_none());
    let sent = outside.sent();
    let mut told: Vec<_> = sent[2..].iter().map(|m| m.0.as_str()).collect();
    told.sort_unstable();
    assert_eq!(told, ["priya@example.test", "sam@example.test"]);
    for message in &sent[2..] {
        for word in ["Casey Other", "casey@example.test", "Approver", "priya"] {
            assert!(message.2.contains(word), "{word}: {}", message.2);
        }
    }
    // Saving the page again isn't news.
    save("&role=submitter&role=approver").await;
    assert!(again().await.problem.is_none());
    assert_eq!(outside.sent().len(), 4);
    f.store.close().await;
    f.admin.close().await;
}
/// A certificate with these dates. Nothing trusts it.
pub fn cert_der(not_before: i64, not_after: i64) -> Vec<u8> {
    use der::{
        asn1::{BitString, ObjectIdentifier},
        Encode,
    };
    use std::{str::FromStr, time::Duration};
    use x509_cert::{
        name::Name,
        serial_number::SerialNumber,
        spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
        time::{Time, Validity},
        Certificate, TbsCertificate, Version,
    };
    let to_time = |secs: i64| {
        let dt = der::DateTime::from_unix_duration(Duration::from_secs(secs as u64)).unwrap();
        if dt.year() <= der::asn1::UtcTime::MAX_YEAR {
            Time::UtcTime(der::asn1::UtcTime::from_date_time(dt).unwrap())
        } else {
            Time::GeneralTime(der::asn1::GeneralizedTime::from_date_time(dt))
        }
    };
    let alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: None,
    };
    Certificate {
        tbs_certificate: TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&[1]).unwrap(),
            signature: alg.clone(),
            issuer: Name::from_str("CN=Test").unwrap(),
            validity: Validity {
                not_before: to_time(not_before),
                not_after: to_time(not_after),
            },
            subject: Name::from_str("CN=Test").unwrap(),
            subject_public_key_info: SubjectPublicKeyInfoOwned {
                algorithm: alg.clone(),
                subject_public_key: BitString::from_bytes(&[0]).unwrap(),
            },
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: None,
        },
        signature_algorithm: alg,
        signature: BitString::from_bytes(&[0]).unwrap(),
    }
    .to_der()
    .unwrap()
}
/// Makes the next few changes like this to one organisation's rows fail, as if the database had gone away. Other tests
/// share the database, so nothing else is touched.
pub async fn no_answer(
    admin: &sqlx::PgPool,
    org: Uuid,
    table: &str,
    change: &str,
    when: &str,
    times: u32,
) {
    let name = format!("no_answer_{}", Uuid::new_v4().simple());
    // A sequence keeps counting when the change itself is undone.
    let sql = format!(
        "CREATE SEQUENCE public.{name};
         CREATE FUNCTION public.{name}() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$
         BEGIN
           IF nextval('public.{name}') <= {times} THEN
             RAISE EXCEPTION 'going away' USING ERRCODE = '57P01';
           END IF;
           RETURN NEW;
         END $$;
         CREATE TRIGGER {name} BEFORE {change} ON brigalow.{table} FOR EACH ROW
           WHEN (NEW.org_id = '{org}' AND {when}) EXECUTE FUNCTION public.{name}();"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(admin)
        .await
        .unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_mail_01_people_hear_once_about_what_needs_them() {
    let f = fixture().await;
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let outside = Outside::start();
    let mailer = {
        let outside = &outside;
        tokio::task::block_in_place(|| outside.mailer(org))
    };
    let mut state = sending(&f, &mailer);
    let project = f.objects[0][0];
    state.intake = tokio::task::block_in_place(|| {
        let target = brigalow_server::scanner::Target::Http {
            url: "http://127.0.0.1:9/".parse().unwrap(),
            windows: None,
            token: String::new().into(),
        };
        let scanner = brigalow_server::scanner::Scanner::new(target).unwrap();
        let binding =
            json!({"org":org,"project":project,"auto_policy":"auto","review_policy":"review"});
        let bindings = vec![serde_json::from_value(binding).unwrap()];
        Some(Service::new(bindings, scanner, 3, 5).unwrap())
    });
    for (who, name, login, roles) in [
        ("priya", "Priya", "priya@example.test", vec![Role::OrgAdmin]),
        (
            "alex",
            "Alex <script>",
            "alex@example.test",
            vec![Role::Approver],
        ),
        ("jo", "Jo", "jo", vec![Role::Approver]),
        (
            "sam",
            "Sam",
            "sam@example.test",
            vec![Role::Submitter, Role::Approver],
        ),
        ("lee", "Lee", "lee@example.test", vec![Role::Approver]),
        ("kim", "Kim", "kim@example.test", vec![]),
    ] {
        tenant
            .remember_person(who, name, Some(login), &roles)
            .await
            .unwrap();
    }
    let blocked = brigalow_store::access::Access {
        blocked: true,
        ..Default::default()
    };
    tenant.set_access("priya", "lee", &blocked).await.unwrap();
    let make_key = |id: Uuid, state: &str, chain: Vec<Vec<u8>>, profile_ekus: Vec<&str>| {
        let key = json!({
            "key": {"id": id, "algorithm": "rsa3072", "purpose": "intake"},
            "project": project,
            "backend": "software",
            "state": state,
            "offline": false,
            "trust": "lab",
            "anchor": null,
            "public_key": [],
            "chain": chain,
            "profile_ekus": profile_ekus,
            "revision": 0,
        });
        serde_json::from_value::<brigalow_core::keys::KeyRecord>(key.clone()).unwrap();
        key
    };
    let active_key = make_key(f.objects[0][1], "active", vec![], vec![]);
    sqlx::query("UPDATE brigalow.signing_keys SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(f.objects[0][1])
        .bind(&active_key)
        .execute(&f.admin)
        .await
        .unwrap();
    let review_policy = json!({"id":f.objects[0][2],"name":"review","project":project,"key":f.objects[0][1],"purpose":"intake","claims":{},
        "algorithms":["rsa3072"],"timestamp":"disabled","approval":{"approvers":["role:approver"],"required":1,"ttl_seconds":604_800}});
    serde_json::from_value::<brigalow_core::policy::Policy>(review_policy.clone()).unwrap();
    sqlx::query("UPDATE brigalow.policies SET name='review', record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(f.objects[0][2])
        .bind(&review_policy)
        .execute(&f.admin)
        .await
        .unwrap();
    let request = |id: Uuid, name: &str, left: i64| {
        json!({"submission":{"request_id":id,"policy":f.objects[0][2],"digest_alg":"sha256","digest":vec![1;32],
                   "artifact_name":name,"format":"raw","metadata":{}},
               "project":f.objects[0][0],"requester":"sam","verified_claims":{},"state":"awaiting_approval","policy":review_policy,"key":active_key,
               "output":null,"timestamp":null,"failure":null,
               "approval":{"rule":{"approvers":["role:approver"],"required":1,"ttl_seconds":604_800},
                           "requester":"sam","expires_at":auth::now() + left,"decisions":{}}})
    };
    let put = |id: Uuid, name: &'static str, left: i64| {
        let (record, admin) = (request(id, name, left), f.admin.clone());
        let (project, policy) = (f.objects[0][0], f.objects[0][2]);
        async move {
            serde_json::from_value::<brigalow_core::policy::SignRequest>(record.clone()).unwrap();
            sqlx::query("INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record) VALUES ($1,$2,$3,$4,'awaiting_approval',$5)")
                .bind(org).bind(id).bind(project).bind(policy).bind(record).execute(&admin).await.unwrap();
        }
    };
    let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
    let week = 604_800;
    put(first, "One.ps1", week - 60).await;
    put(second, "Two.ps1", week - 60).await;

    // While Graph refuses, nothing is lost, the page says why, and only one person is tried.
    outside.say("status", "403");
    mailer.plan(&state, &tenant).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert!(outside.sent().is_empty());
    let status = tenant.mail_status().await.unwrap();
    assert!(status
        .problem
        .unwrap()
        .contains("isn\u{2019}t allowed to send"));
    assert!(status.waiting > 0);

    // Then each person gets one message with everything in it, however often we look.
    outside.say("status", "202");
    // Only this organisation's. Other tests share the database, and sending skips anything that's locked.
    sqlx::query("UPDATE brigalow.outbox SET next_try=clock_timestamp() WHERE org_id=$1")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    // The database goes away for a moment, just after the first one has gone.
    no_answer(&f.admin, org, "outbox", "UPDATE", "NEW.outcome = 'sent'", 1).await;
    for _ in 0..3 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        // As if the five minutes were up, so anything not saved as sent would go again.
        sqlx::query("UPDATE brigalow.outbox SET next_try=clock_timestamp() WHERE org_id=$1 AND done_at IS NULL")
            .bind(org)
            .execute(&f.admin)
            .await
            .unwrap();
    }
    let sent = outside.sent();
    let to = |who: &str| sent.iter().filter(|(t, ..)| t == who).collect::<Vec<_>>();
    // Not the author, though they're an approver. Not the blocked one, nor the one with no address.
    assert_eq!(sent.len(), 2, "{sent:?}");
    let alex = to("alex@example.test")[0];
    assert_eq!(alex.1, "2 files need your review");
    assert!(alex.2.contains("One.ps1") && alex.2.contains("Two.ps1") && alex.2.contains("Sam"));
    assert!(alex.2.contains(&format!(
        "https://brigalow.test/orgs/{org}/requests/{first}"
    )));
    assert!(!alex.2.contains("<script>") && !alex.2.to_lowercase().contains("approve this"));
    // Brisbane has no daylight saving, so this holds all year.
    assert!(alex.2.contains(" AEST") && !alex.2.contains("UTC"));
    let priya = to("priya@example.test")[0];
    assert_eq!(priya.1, "Kim is waiting for access to Brigalow");
    assert!(tenant.mail_status().await.unwrap().problem.is_none());

    // Administrators hear about a choice to delete old files while there's still time to stop it.
    tenant.set_retention("priya", Some(90), None).await.unwrap();
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let told = outside.sent()[2..].to_vec();
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].0 == "priya@example.test" && told[0].1 == "Old files will be deleted");
    assert!(told[0].2.contains("Kept for 90 days") && told[0].2.contains("Kept for good"));

    // A day later there's one reminder. Something already decided isn't mentioned.
    for (id, left) in [(first, week - 90_000), (second, week - 90_000)] {
        sqlx::query("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{approval,expires_at}',to_jsonb($2::bigint)) WHERE id=$1")
            .bind(id).bind(auth::now() + left).execute(&f.admin).await.unwrap();
    }
    mailer.plan(&state, &tenant).await.unwrap();
    sqlx::query("UPDATE brigalow.sign_requests SET state='expired', closed_at=clock_timestamp(), record=jsonb_set(record,'{state}','\"expired\"') WHERE id=$1")
        .bind(second).execute(&f.admin).await.unwrap();
    mailer.plan(&state, &tenant).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let later = outside.sent()[3..].to_vec();
    assert_eq!(later.len(), 2, "{later:?}");
    let reminder = later.iter().find(|m| m.0 == "alex@example.test").unwrap();
    assert_eq!(reminder.1, "Needs your review: One.ps1");
    assert!(!reminder.2.contains("Two.ps1"));
    let outcome = later.iter().find(|m| m.0 == "sam@example.test").unwrap();
    assert_eq!(outcome.1, "Not reviewed in time: Two.ps1");

    // Lee had approved it, and was blocked while it waited for a service. It goes back to the reviewers, and the others hear
    // that and why, though they've had an email about it before. Lee may be the only other one who knew.
    let already = outside.sent().len();
    sqlx::query("INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision) VALUES ($1,$2,'lee','approve')")
        .bind(org).bind(first).execute(&f.admin).await.unwrap();
    // One that Alex has never seen comes first, though it was sent last.
    let third = Uuid::new_v4();
    mailer.plan(&state, &tenant).await.unwrap();
    put(third, "Three.ps1", week - 60).await;
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let again = outside.sent()[already..].to_vec();
    assert_eq!(again.len(), 1, "{again:?}");
    assert_eq!(
        (again[0].0.as_str(), again[0].1.as_str()),
        ("alex@example.test", "2 files need your review")
    );
    assert!(again[0].2.contains("Three") && again[0].2.find("Three") < again[0].2.find("One"));
    sqlx::query("DELETE FROM brigalow.sign_requests WHERE id=$1")
        .bind(third)
        .execute(&f.admin)
        .await
        .unwrap();
    assert!(again[0].2.contains("Lee approved it before") && again[0].2.contains("changed"));
    sqlx::query("DELETE FROM brigalow.approval_decisions WHERE request_id=$1")
        .bind(first)
        .execute(&f.admin)
        .await
        .unwrap();

    // AT-FLD-06: a folder is one message for each person, however many files it has, and not before it settles.
    let already = outside.sent().len();
    let folder = tenant
        .create_folder("sam", f.objects[0][0], "Finance <scripts>", None, 30)
        .await
        .unwrap();
    let ids: Vec<_> = (0..30).map(|_| Uuid::new_v4()).collect();
    for (n, id) in ids.iter().enumerate() {
        let record = json!({"id":id,"project":f.objects[0][0],"name":"Many.ps1","sha256":"00","size":1,"state":"submitted",
            "principal":{"org_id":org,"actor":"sam","credential_owner":null,"roles":["submitter"],"scope":null,"human":true,"claims":{}},
            "report":null,"verdict":null,"failure":null});
        serde_json::from_value::<brigalow_core::intake::Intake>(record.clone()).unwrap();
        sqlx::query("INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record,folder_id) VALUES ($1,$2,$3,'sam','x','submitted',$4,$5)")
            .bind(org).bind(id).bind(f.objects[0][0]).bind(record).bind(folder).execute(&f.admin).await.unwrap();
        sqlx::query("INSERT INTO brigalow.folder_files (org_id,folder_id,path,intake_id) VALUES ($1,$2,$3,$4)")
            .bind(org).bind(folder).bind(format!("{n}/Many.ps1")).bind(id).execute(&f.admin).await.unwrap();
        put(*id, "Many.ps1", week - 60).await;
    }
    tenant.finish_folder("sam", folder).await.unwrap();
    let look = || async {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        outside.sent()[already..].to_vec()
    };
    assert_eq!(look().await.len(), 0, "more files may still be on the way");
    let later = |hours: i32| {
        let admin = f.admin.clone();
        async move {
            for (table, column) in [("folders", "created_at"), ("folder_files", "added_at")] {
                let sql = format!(
                    "UPDATE brigalow.{table} SET {column}={column}-make_interval(hours=>{hours}) WHERE org_id=$1"
                );
                sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(org)
                    .execute(&admin)
                    .await
                    .unwrap();
            }
        }
    };
    sqlx::query("UPDATE brigalow.sign_requests SET record=jsonb_set(record,'{approval,expires_at}',to_jsonb($2::bigint)) WHERE id=ANY($1)")
        .bind(&ids).bind(auth::now() + week - 3600).execute(&f.admin).await.unwrap();
    later(1).await;
    look().await;
    let sent = look().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        (&*sent[0].0, &*sent[0].1),
        (
            "alex@example.test",
            "Files that need your review: Finance <scripts>"
        )
    );
    assert!(
        sent[0].2.contains("30 files")
            && sent[0].2.contains(&format!("folders/{folder}?show=review"))
    );
    assert!(!sent[0].2.contains("<scripts>") && !sent[0].2.contains("Many.ps1"));
    // A day later there's one more, and once everything's decided its owner hears that instead.
    later(24).await;
    look().await;
    assert_eq!(look().await.len(), 2);
    sqlx::query("UPDATE brigalow.sign_requests SET state='expired', closed_at=clock_timestamp(), record=jsonb_set(record,'{state}','\"expired\"') WHERE id=ANY($1)")
        .bind(&ids).execute(&f.admin).await.unwrap();
    look().await;
    let sent = look().await;
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert_eq!(
        (&*sent[2].0, &*sent[2].1),
        ("sam@example.test", "Finished: Finance <scripts>")
    );
    assert!(sent[2].2.contains("0 of 30"));

    // AT-AGN-02: a file that's blocked after it was signed is news for administrators and whoever uploaded it, and the
    // subject says so whatever else is in the message. One that needs a reviewer goes to reviewers, once a day.
    let found = |id: Uuid, concern: &'static str, hours: i32| {
        let admin = f.admin.clone();
        async move {
            let later = json!({"concern":concern,"reasons":[{"rule":"r","severity":"high","detail":"Matched <Example>","line":null}]});
            sqlx::query("INSERT INTO brigalow.rechecks (org_id,intake_id,kit,found,found_at) VALUES ($1,$2,'k',$3,clock_timestamp()-make_interval(hours=>$4))
                         ON CONFLICT (org_id,intake_id) DO UPDATE SET found_at=excluded.found_at")
                .bind(org).bind(id).bind(later).bind(hours).execute(&admin).await.unwrap();
        }
    };
    // Only the reviewers its policy names are asked. Jo has no address, and Sam uploaded it.
    let policy = json!({"id":f.objects[0][2],"name":"review","project":project,"key":f.objects[0][1],"purpose":"intake","claims":{},
        "algorithms":["rsa3072"],"timestamp":"disabled","approval":{"approvers":["alex","jo"],"required":1,"ttl_seconds":600}});
    serde_json::from_value::<brigalow_core::policy::Policy>(policy.clone()).unwrap();
    sqlx::query("UPDATE brigalow.policies SET name='review', record=$2 WHERE id=$1")
        .bind(f.objects[0][2])
        .bind(policy)
        .execute(&f.admin)
        .await
        .unwrap();
    found(ids[0], "harmful", 0).await;
    found(ids[1], "unread", 0).await;
    sqlx::query("UPDATE brigalow.sign_requests SET state='signed', record=jsonb_set(record,'{state}','\"signed\"') WHERE id=ANY($1)")
        .bind(&ids[..2])
        .execute(&f.admin)
        .await
        .unwrap();
    // A folder doesn't count a blocked file as signed either.
    // One that a threat list named only counts as blocked until an administrator ignores that, or removes the list.
    sqlx::query("INSERT INTO brigalow.late_matches (org_id,intake_id,match) VALUES ($1,$2,$3)")
        .bind(org)
        .bind(ids[1])
        .bind(json!({"feed":"Feed","indicator":"i","name":"","kind":"domain","listed":"bad.example","found":"bad.example","line":1}))
        .execute(&f.admin)
        .await
        .unwrap();
    for (listed, expected) in [(&[][..], (1, 1, 28)), (&ids[..2], (0, 2, 28))] {
        let folder = tenant.folder(folder, listed).await.unwrap().unwrap();
        let c = folder.counts;
        assert_eq!((c.signed, c.blocked_since, c.stopped), expected);
    }
    // Alex has a copy, so Alex hears too, and why.
    tenant
        .record("alex", "script.downloaded", &ids[0].to_string(), json!({}))
        .await
        .unwrap();
    // Someone else sent the same file under another name and downloaded that. This name is none of their business.
    let theirs = Uuid::new_v4();
    sqlx::query("INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record)
                 SELECT org_id,$2,project_id,'cara',content,state,jsonb_set(jsonb_set(record,'{id}',to_jsonb($2::text)),'{name}','\"Secret-name.ps1\"')
                 FROM brigalow.script_intakes WHERE id=$1")
        .bind(ids[0]).bind(theirs).execute(&f.admin).await.unwrap();
    for id in [ids[0], theirs] {
        sqlx::query("INSERT INTO brigalow.fingerprints (org_id,intake_id,value) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(org).bind(id).bind(vec![7u8; 32]).execute(&f.admin).await.unwrap();
    }
    tenant
        .record("jo", "script.downloaded", &theirs.to_string(), json!({}))
        .await
        .unwrap();
    look().await;
    let sent = look().await[3..].to_vec();
    let subjects = |sent: &[(String, String, String)]| {
        let mut all: Vec<_> = sent.iter().map(|s| (s.0.clone(), s.1.clone())).collect();
        all.sort();
        all
    };
    let blocked = "Now blocked, so don\u{2019}t run it: Many.ps1".to_string();
    let to = |who: &str, subject: &str| (format!("{who}@example.test"), subject.to_string());
    let expected = [
        to("alex", &blocked),
        to("priya", &blocked),
        to("sam", &blocked),
    ];
    assert_eq!(subjects(&sent), expected);
    let had = |who: &str| {
        let theirs = sent.iter().find(|s| s.0.starts_with(who)).unwrap();
        theirs.2.contains("You downloaded it")
    };
    assert!(had("alex") && !had("priya") && !had("sam"));
    let to_jo: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM brigalow.outbox WHERE org_id=$1 AND actor='jo' AND kind='blocked'",
    )
    .bind(org)
    .fetch_one(&f.admin)
    .await
    .unwrap();
    assert_eq!(to_jo, 0);
    let priya = sent.iter().find(|s| s.0.starts_with("priya")).unwrap();
    assert!(priya.2.contains(&format!("scripts/{}", ids[0])) && !priya.2.contains("<Example>"));
    assert!(priya
        .2
        .contains("Ask a reviewer who didn\u{2019}t upload them"));
    let alex = sent.iter().find(|s| s.0.starts_with("alex")).unwrap();
    assert!(alex.2.contains("signed?read=review") && alex.2.contains("say if it\u{2019}s fine"));
    // If it's cleared and then blocked again, that's news again. The rest isn't.
    found(ids[0], "harmful", 1).await;
    look().await;
    let sent = look().await[6..].to_vec();
    assert_eq!(
        subjects(&sent),
        [
            to("alex", &blocked),
            to("priya", &blocked),
            to("sam", &blocked)
        ]
    );

    // Certificate expiry alerts go to both administrators and key custodians (deduped, skipping
    // blocked/no-address users, self-renewing keys, and inactive keys), link directly to the key,
    // and distinguish expired from expiring soon.
    for (who, name, login, roles) in [
        (
            "cara",
            "Cara",
            "cara@example.test",
            vec![Role::KeyCustodian],
        ),
        (
            "dana",
            "Dana",
            "dana@example.test",
            vec![Role::OrgAdmin, Role::KeyCustodian],
        ),
        ("eli", "Eli", "eli", vec![Role::KeyCustodian]),
        ("fay", "Fay", "fay@example.test", vec![Role::KeyCustodian]),
    ] {
        tenant
            .remember_person(who, name, Some(login), &roles)
            .await
            .unwrap();
    }
    let blocked_access = brigalow_store::access::Access {
        blocked: true,
        ..Default::default()
    };
    tenant
        .set_access("priya", "fay", &blocked_access)
        .await
        .unwrap();
    // Drain any pre-existing admin alerts for the newly added OrgAdmin (`dana`).
    // Custodians without admin rights (`cara`, `eli`, `fay`) must not receive those admin alerts.
    let before_drain = outside.sent().len();
    mailer.plan(&state, &tenant).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let drained = outside.sent()[before_drain..].to_vec();
    assert!(
        drained
            .iter()
            .all(|(recipient, _, _)| recipient == "dana@example.test"),
        "{drained:?}"
    );

    let insert_key = |id: Uuid, record: Value| {
        let admin = f.admin.clone();
        async move {
            sqlx::query("INSERT INTO brigalow.signing_keys (org_id,id,project_id,record,revision) VALUES ($1,$2,$3,$4,0)")
                .bind(org)
                .bind(id)
                .bind(project)
                .bind(record)
                .execute(&admin)
                .await
                .unwrap();
        }
    };
    let now = auth::now();
    let expiring_key = Uuid::new_v4();
    let managed_key = Uuid::new_v4();
    let disabled_cert_key = Uuid::new_v4();
    insert_key(
        expiring_key,
        make_key(
            expiring_key,
            "active",
            vec![cert_der(now - 86_400, now + 5 * 86_400)],
            vec![],
        ),
    )
    .await;
    insert_key(
        managed_key,
        make_key(
            managed_key,
            "active",
            vec![cert_der(now - 86_400, now + 2 * 86_400)],
            vec!["1.3.6.1.4.1.311.97.1"],
        ),
    )
    .await;
    insert_key(
        disabled_cert_key,
        make_key(
            disabled_cert_key,
            "disabled",
            vec![cert_der(now - 86_400, now + 2 * 86_400)],
            vec![],
        ),
    )
    .await;
    let mark = outside.sent().len();
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let expiring_sent = outside.sent()[mark..].to_vec();
    let expiring_subject = "A signing certificate is about to expire";
    assert_eq!(
        subjects(&expiring_sent),
        [
            to("cara", expiring_subject),
            to("dana", expiring_subject),
            to("priya", expiring_subject),
        ]
    );
    let expiring_link = format!("https://brigalow.test/orgs/{org}/keys/{expiring_key}");
    let expiring_short = &expiring_key.to_string()[..8];
    for (_, _, body) in &expiring_sent {
        assert!(body.contains(&expiring_link) && body.contains(">Open the key<"));
        assert!(body.contains(expiring_short) && body.contains("project"));
        assert!(body.contains("Expires:") && body.contains("Start replacing it now"));
        assert!(
            !body.contains(&managed_key.to_string())
                && !body.contains(&disabled_cert_key.to_string())
        );
    }

    let expired_key = Uuid::new_v4();
    insert_key(
        expired_key,
        make_key(
            expired_key,
            "active",
            vec![cert_der(now - 10 * 86_400, now - 3600)],
            vec![],
        ),
    )
    .await;
    let mark = outside.sent().len();
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let expired_sent = outside.sent()[mark..].to_vec();
    let expired_subject = "A signing certificate has expired";
    assert_eq!(
        subjects(&expired_sent),
        [
            to("cara", expired_subject),
            to("dana", expired_subject),
            to("priya", expired_subject),
        ]
    );
    let expired_link = format!("https://brigalow.test/orgs/{org}/keys/{expired_key}");
    let expired_short = &expired_key.to_string()[..8];
    for (_, _, body) in &expired_sent {
        assert!(body.contains(&expired_link) && body.contains(">Open the key<"));
        assert!(body.contains(expired_short) && body.contains("Expired:"));
        assert!(body.contains("can\u{2019}t sign with this key"));
    }

    // Once uploads use another key, the old one stays active for downloads, and nobody has to replace it again.
    let old_key = Uuid::new_v4();
    insert_key(
        old_key,
        make_key(
            old_key,
            "active",
            vec![cert_der(now - 86_400, now + 4 * 86_400)],
            vec![],
        ),
    )
    .await;
    let uploads = [
        (project, "auto".to_string()),
        (project, "review".to_string()),
    ];
    // With no policy, it could be a new key that's waiting for its turn.
    assert!(tenant.replaced_keys(&uploads).await.unwrap().is_empty());
    let old_policy = Uuid::new_v4();
    let record = json!({"id":old_policy,"name":"old-review","project":project,"key":old_key,"purpose":"intake","claims":{},
        "algorithms":["rsa3072"],"timestamp":"disabled","approval":{"approvers":["role:approver"],"required":1,"ttl_seconds":604_800}});
    serde_json::from_value::<brigalow_core::policy::Policy>(record.clone()).unwrap();
    sqlx::query("INSERT INTO brigalow.policies (org_id,id,project_id,key_id,name,record) VALUES ($1,$2,$3,$4,'old-review',$5)")
        .bind(org)
        .bind(old_policy)
        .bind(project)
        .bind(old_key)
        .bind(&record)
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(tenant.replaced_keys(&uploads).await.unwrap(), [old_key]);
    // It counts as replaced only while another key does its job.
    assert!(tenant.replaced_keys(&[]).await.unwrap().is_empty());
    let going_back = [(project, "old-review".to_string())];
    assert!(!tenant
        .replaced_keys(&going_back)
        .await
        .unwrap()
        .contains(&old_key));
    let mark = outside.sent().len();
    mailer.plan(&state, &tenant).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());
    // An email that was already waiting when uploads moved on isn't sent either.
    let before = AppState {
        intake: None,
        ..state.clone()
    };
    mailer.plan(&before, &tenant).await.unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());

    // Disabling a key before delivery drops its stale queued certificate expiry email too.
    let cancel_cert_key = Uuid::new_v4();
    insert_key(
        cancel_cert_key,
        make_key(
            cancel_cert_key,
            "active",
            vec![cert_der(now - 86_400, now + 3 * 86_400)],
            vec![],
        ),
    )
    .await;
    let mark = outside.sent().len();
    mailer.plan(&state, &tenant).await.unwrap();
    sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{state}','\"disabled\"') WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(cancel_cert_key)
        .execute(&f.admin)
        .await
        .unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());

    // Disabling or retiring a key stops reviewer emails: stale queued review/folder items are
    // dropped on delivery, and plan() skips new review/remind/closing/folder emails.
    let off_key_id = Uuid::new_v4();
    let off_policy_id = Uuid::new_v4();
    let off_key_record = make_key(off_key_id, "active", vec![], vec![]);
    insert_key(off_key_id, off_key_record.clone()).await;
    let off_policy = json!({"id":off_policy_id,"name":"off-review","project":project,"key":off_key_id,"purpose":"intake","claims":{},
        "algorithms":["rsa3072"],"timestamp":"disabled","approval":{"approvers":["role:approver"],"required":1,"ttl_seconds":604_800}});
    serde_json::from_value::<brigalow_core::policy::Policy>(off_policy.clone()).unwrap();
    sqlx::query("INSERT INTO brigalow.policies (org_id,id,project_id,key_id,name,record) VALUES ($1,$2,$3,$4,'off-review',$5)")
        .bind(org)
        .bind(off_policy_id)
        .bind(project)
        .bind(off_key_id)
        .bind(&off_policy)
        .execute(&f.admin)
        .await
        .unwrap();
    let put_off = |id: Uuid, name: &'static str, left: i64| {
        let (admin, policy, key) = (f.admin.clone(), off_policy.clone(), off_key_record.clone());
        async move {
            let record = json!({"submission":{"request_id":id,"policy":off_policy_id,"digest_alg":"sha256","digest":vec![2;32],
                       "artifact_name":name,"format":"raw","metadata":{}},
                   "project":project,"requester":"sam","verified_claims":{},"state":"awaiting_approval","policy":policy,"key":key,
                   "output":null,"timestamp":null,"failure":null,
                   "approval":{"rule":{"approvers":["role:approver"],"required":1,"ttl_seconds":604_800},
                               "requester":"sam","expires_at":auth::now() + left,"decisions":{}}});
            serde_json::from_value::<brigalow_core::policy::SignRequest>(record.clone()).unwrap();
            sqlx::query("INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,state,record) VALUES ($1,$2,$3,$4,'awaiting_approval',$5)")
                .bind(org)
                .bind(id)
                .bind(project)
                .bind(off_policy_id)
                .bind(record)
                .execute(&admin)
                .await
                .unwrap();
        }
    };
    let attach_to_folder = |folder_id: Uuid, intake_id: Uuid, path: &'static str| {
        let admin = f.admin.clone();
        async move {
            let record = json!({"id":intake_id,"project":project,"name":"Off.ps1","sha256":"00","size":1,"state":"submitted",
                "principal":{"org_id":org,"actor":"sam","credential_owner":null,"roles":["submitter"],"scope":null,"human":true,"claims":{}},
                "report":null,"verdict":null,"failure":null});
            serde_json::from_value::<brigalow_core::intake::Intake>(record.clone()).unwrap();
            sqlx::query("INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record,folder_id) VALUES ($1,$2,$3,'sam','x','submitted',$4,$5)")
                .bind(org)
                .bind(intake_id)
                .bind(project)
                .bind(record)
                .bind(folder_id)
                .execute(&admin)
                .await
                .unwrap();
            sqlx::query("INSERT INTO brigalow.folder_files (org_id,folder_id,path,intake_id) VALUES ($1,$2,$3,$4)")
                .bind(org)
                .bind(folder_id)
                .bind(path)
                .bind(intake_id)
                .execute(&admin)
                .await
                .unwrap();
            sqlx::query("UPDATE brigalow.folders SET created_at=created_at-interval '1 hour' WHERE org_id=$1 AND id=$2")
                .bind(org)
                .bind(folder_id)
                .execute(&admin)
                .await
                .unwrap();
            sqlx::query("UPDATE brigalow.folder_files SET added_at=added_at-interval '1 hour' WHERE org_id=$1 AND folder_id=$2")
                .bind(org)
                .bind(folder_id)
                .execute(&admin)
                .await
                .unwrap();
        }
    };
    // Queue review + folder emails while the key is still active, then disable before delivery.
    let stale_req = Uuid::new_v4();
    let stale_folder_req = Uuid::new_v4();
    let stale_folder = tenant
        .create_folder("sam", project, "Stale folder", None, 1)
        .await
        .unwrap();
    put_off(stale_req, "StaleOff.ps1", week - 60).await;
    put_off(stale_folder_req, "StaleFolderOff.ps1", week - 3600).await;
    attach_to_folder(stale_folder, stale_folder_req, "StaleFolderOff.ps1").await;
    tenant.finish_folder("sam", stale_folder).await.unwrap();
    let mark = outside.sent().len();
    mailer.plan(&state, &tenant).await.unwrap();
    assert!(tenant.mail_status().await.unwrap().waiting > 0);
    sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{state}','\"disabled\"') WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(off_key_id)
        .execute(&f.admin)
        .await
        .unwrap();
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert!(outside.sent()[mark..].is_empty());

    // New requests (including remind/closing/folder windows) on disabled or retired keys are never queued.
    let quiet_req = Uuid::new_v4();
    let quiet_folder_req = Uuid::new_v4();
    let quiet_folder = tenant
        .create_folder("sam", project, "Quiet folder", None, 1)
        .await
        .unwrap();
    put_off(quiet_req, "NeverRemind.ps1", 12 * 3600).await;
    put_off(quiet_folder_req, "NeverFolder.ps1", 12 * 3600).await;
    attach_to_folder(quiet_folder, quiet_folder_req, "NeverFolder.ps1").await;
    tenant.finish_folder("sam", quiet_folder).await.unwrap();
    for state_name in ["disabled", "retired"] {
        sqlx::query("UPDATE brigalow.signing_keys SET record=jsonb_set(record,'{state}',to_jsonb($3::text)) WHERE org_id=$1 AND id=$2")
            .bind(org)
            .bind(off_key_id)
            .bind(state_name)
            .execute(&f.admin)
            .await
            .unwrap();
        mailer.plan(&state, &tenant).await.unwrap();
        assert_eq!(
            tenant.mail_status().await.unwrap().waiting,
            0,
            "{state_name}"
        );
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        assert!(outside.sent()[mark..].is_empty(), "{state_name}");
    }

    // A nightly job stops when its token does, so administrators hear first. Nobody needs to about one that was only
    // for a few days, or one that's been turned off.
    let now = brigalow_server::auth::now();
    let token = |days: i64| {
        let principal = brigalow_core::rbac::Principal {
            org_id: org,
            credential_owner: None,
            actor: format!("api:{}", Uuid::new_v4()),
            roles: vec![Role::Submitter],
            scope: Some(brigalow_core::rbac::Scope {
                project,
                policy: f.objects[0][2],
            }),
            human: false,
            claims: Default::default(),
            in_projects: Default::default(),
            groups: Default::default(),
        };
        let hash = brigalow_server::auth::hash(&principal.actor);
        let tenant = &tenant;
        async move {
            tenant
                .issue_credential(&hash, &principal, None, now + days * 86_400, "priya")
                .await
                .unwrap()
        }
    };
    let made = |id: Uuid, days: i64| {
        let admin = f.admin.clone();
        async move {
            let sql = "UPDATE brigalow.credentials SET made_at=clock_timestamp()-make_interval(days => $3::int) WHERE org_id=$1 AND id=$2";
            let done = sqlx::query(sql)
                .bind(org)
                .bind(id)
                .bind(days)
                .execute(&admin)
                .await;
            assert_eq!(done.unwrap().rows_affected(), 1);
        }
    };
    let (nightly, weekly, short, off) = (
        token(4).await,
        token(4).await,
        token(2).await,
        token(4).await,
    );
    let working = tenant.tokens().await.unwrap();
    let recorded = working.iter().find(|t| t.id == nightly);
    let recorded = recorded.unwrap().made.unwrap();
    assert!((now - 5..=now + 60).contains(&recorded), "{recorded} {now}");
    for id in [nightly, weekly, off] {
        made(id, 25).await;
    }
    // Administrators hear about a new one even if it has ended or been turned off by then, and about every new policy.
    // Two with the same name are in different projects, so the message says which.
    let before = outside.sent().len();
    for (project, approvals) in [("Payroll", json!(null)), ("Servers", json!(2))] {
        let details =
            json!({"by":"priya","name":"release","project":project,"approvals":approvals});
        let id = Uuid::new_v4().to_string();
        mail::tell_administrators(
            &state,
            org,
            brigalow_store::mail::Kind::PolicyNew,
            &id,
            &details,
        )
        .await;
    }
    // One that still waits for a second administrator, and one that was confirmed before the message went.
    let (waits, confirmed) = (Uuid::new_v4(), Uuid::new_v4());
    let record = json!({"id":waits,"name":"waits","project":f.objects[0][0],"key":f.objects[0][1],"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled"});
    sqlx::query("INSERT INTO brigalow.policy_proposals (org_id,id,project_id,name,record,proposed_by) VALUES ($1,$2,$3,'waits',$4,'priya')")
        .bind(org)
        .bind(waits)
        .bind(f.objects[0][0])
        .bind(&record)
        .execute(&f.admin)
        .await
        .unwrap();
    for (id, name) in [(waits, "waits"), (confirmed, "second-look")] {
        let details = json!({"by":"priya","name":name,"project":"Payroll","approvals":1});
        mail::tell_administrators(
            &state,
            org,
            brigalow_store::mail::Kind::PolicyWaiting,
            &id.to_string(),
            &details,
        )
        .await;
    }
    let details = json!({"by":"priya","confirmed_by":"jo","name":"second-look","project":"Payroll","approvals":1});
    let id = confirmed.to_string();
    mail::tell_administrators(
        &state,
        org,
        brigalow_store::mail::Kind::PolicyNew,
        &id,
        &details,
    )
    .await;
    let details = json!({"by":"priya","project":"Payroll","policy":"release","ends":now - 5});
    let id = Uuid::new_v4().to_string();
    mail::tell_administrators(
        &state,
        org,
        brigalow_store::mail::Kind::TokenNew,
        &id,
        &details,
    )
    .await;
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let sent = outside.sent()[before..].to_vec();
    let priya = sent.iter().find(|m| m.0 == "priya@example.test").unwrap();
    for said in [
        "in Payroll",
        "in Servers",
        "Nobody. What uses it is signed without a person",
        "2 people",
        "A signing policy that needs a second administrator",
        "confirm it or remove it",
        ", and confirmed by ",
        "Stopped working",
    ] {
        assert!(priya.2.contains(said), "{said}: {}", priya.2);
    }
    assert_eq!(priya.2.matches("confirm it or remove it").count(), 1);
    let mark = outside.sent().len();
    mailer.plan(&state, &tenant).await.unwrap();
    tenant.revoke_credential(off, "priya").await.unwrap();
    let users = tenant.users().await.unwrap();
    let mut admins: Vec<String> = users
        .iter()
        .filter(|u| !u.access.blocked && u.roles().contains(&Role::OrgAdmin))
        .filter_map(|u| u.login.clone().filter(|l| l.contains('@')))
        .collect();
    admins.sort();
    assert!(admins.contains(&"priya@example.test".to_string()));
    let hear = |from: usize| {
        let (mailer, state, tenant, outside) = (&mailer, &state, &tenant, &outside);
        async move {
            for _ in 0..2 {
                mailer.deliver(state, tenant, 0).await.unwrap();
                mailer.plan(state, tenant).await.unwrap();
            }
            let mut sent = outside.sent()[from..].to_vec();
            sent.sort();
            sent
        }
    };
    let sent = hear(mark).await;
    let who: Vec<_> = sent.iter().map(|m| m.0.clone()).collect();
    assert_eq!(who, admins, "every administrator, once, and nobody else");
    for (_, _, text) in &sent {
        // Both of the ones that end together.
        assert!(text.contains(&nightly.to_string()) && text.contains(&weekly.to_string()));
        assert!(!text.contains(&short.to_string()) && !text.contains(&off.to_string()));
    }
    // Once more, a day before.
    let mark = outside.sent().len();
    assert!(hear(mark).await.is_empty());
    sqlx::query("UPDATE brigalow.credentials SET expires_at=clock_timestamp()+interval '20 hours' WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(nightly)
        .execute(&f.admin)
        .await
        .unwrap();
    mailer.plan(&state, &tenant).await.unwrap();
    let sent = hear(mark).await;
    assert_eq!(sent.len(), admins.len());
    for (_, title, text) in &sent {
        let short = &nightly.to_string()[..8];
        assert_eq!(
            *title,
            format!("API token {short} is about to stop working")
        );
        assert!(!text.contains(&weekly.to_string()));
    }

    // Nobody could approve a file, but someone can by the time email is back. If they leave again, it's news after all.
    sqlx::query("UPDATE brigalow.signing_keys SET record=$3 WHERE org_id=$1 AND id=$2")
        .bind(org)
        .bind(f.objects[0][1])
        .bind(&active_key)
        .execute(&f.admin)
        .await
        .unwrap();
    let reviewers = |roles: &'static [Role]| {
        let tenant = &tenant;
        async move {
            for who in ["alex", "jo"] {
                let login = format!("{who}@example.test");
                tenant
                    .remember_person(who, who, Some(&login), roles)
                    .await
                    .unwrap();
            }
        }
    };
    let stuck = || {
        let about = |m: &&(String, String, String)| {
            // And it says what an administrator can do about it.
            m.0 == "priya@example.test"
                && m.2.contains("Nobody can approve this")
                && m.2.contains("What to do")
        };
        outside.sent().iter().filter(about).count()
    };
    reviewers(&[]).await;
    put(Uuid::new_v4(), "Stuck.ps1", week - 60).await;
    mailer.plan(&state, &tenant).await.unwrap();
    reviewers(&[Role::Approver]).await;
    for _ in 0..2 {
        mailer.deliver(&state, &tenant, 0).await.unwrap();
        mailer.plan(&state, &tenant).await.unwrap();
    }
    assert_eq!(stuck(), 0);
    reviewers(&[]).await;
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    assert_eq!(stuck(), 1);
    f.store.close().await;
    f.admin.close().await;
}
/// AT-MAIL-05: whoever locks out the other administrators can't do it quietly. They all hear, and so does whoever was
/// locked out, who hears nothing else after that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_mail_05_administrators_hear_when_one_of_them_is_locked_out() {
    let mut f = fixture().await;
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let outside = Outside::start();
    let mailer = {
        let outside = &outside;
        tokio::task::block_in_place(|| outside.mailer(org))
    };
    let state = sending(&f, &mailer);
    f.router = application(state.clone());
    for (who, roles) in [
        ("priya", vec![Role::OrgAdmin]),
        ("drew", vec![Role::OrgAdmin]),
        ("robin", vec![Role::Submitter]),
    ] {
        let login = format!("{who}@example.test");
        tenant
            .remember_person(who, &who.to_uppercase(), Some(&login), &roles)
            .await
            .unwrap();
    }
    let priya = role_session(&f, "priya", vec![Role::OrgAdmin]).await;
    let see = |path: String| {
        let request = Request::builder()
            .uri(path)
            .header("cookie", &priya.0)
            .body(Body::empty())
            .unwrap();
        let answer = f.router.clone().oneshot(request);
        async move {
            let bytes = answer.await.unwrap().into_body().collect().await.unwrap();
            String::from_utf8_lossy(&bytes.to_bytes()).into_owned()
        }
    };
    let list = see(format!("/orgs/{org}/users")).await;
    let start = format!("/orgs/{org}/users/");
    let links = list.split(&start).skip(1);
    let mut pages = BTreeMap::new();
    for key in links.map(|l| l.split(['"', '?']).next().unwrap()) {
        let page = format!("/orgs/{org}/users/{key}");
        let shown = see(page.clone()).await;
        for who in ["DREW", "ROBIN"] {
            if shown.contains(&format!("<h1>{who}")) {
                pages.insert(who, page.clone());
            }
        }
    }
    let block = |who: &str| {
        let request = Request::builder()
            .method("POST")
            .uri(&pages[who])
            .header("origin", "https://brigalow.test")
            .header("cookie", &priya.0)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf={}&do=block", priya.1)))
            .unwrap();
        let answer = f.router.clone().oneshot(request);
        async move { answer.await.unwrap().status() }
    };
    // Blocking somebody who isn't an administrator is everyday work.
    assert_eq!(block("ROBIN").await, 303);
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    assert!(outside.sent().is_empty());

    assert_eq!(block("DREW").await, 303);
    // What somebody who has taken over an account would do next.
    tenant
        .set_retention("priya", Some(7), Some(7))
        .await
        .unwrap();
    for _ in 0..2 {
        mailer.plan(&state, &tenant).await.unwrap();
        mailer.deliver(&state, &tenant, 0).await.unwrap();
    }
    let sent = outside.sent();
    let to = |who: &str| -> Vec<String> {
        let theirs = sent.iter().filter(|m| m.0 == format!("{who}@example.test"));
        theirs.map(|m| m.2.clone()).collect()
    };
    let lost = "DREW is no longer an administrator";
    assert!(to("priya").iter().any(|m| m.contains(lost)), "{sent:?}");
    let drew = to("drew");
    assert_eq!(drew.len(), 1, "{sent:?}");
    assert!(drew[0].contains(lost) && drew[0].contains("PRIYA"));
    assert!(!drew[0].contains("Old files will be deleted"));
    assert!(to("robin").is_empty());

    // Taking the role away is the same. Robin was made an administrator in Brigalow, and then wasn't one.
    let admin = brigalow_store::access::Access {
        roles: vec![Role::OrgAdmin],
        ..Default::default()
    };
    tenant.set_access("priya", "robin", &admin).await.unwrap();
    let save = [("do", "save"), ("role", "auditor"), ("type", "ps1")];
    assert_eq!(
        super::operate::change(&f, &priya, &pages["ROBIN"], &save).await,
        303
    );
    mailer.deliver(&state, &tenant, 0).await.unwrap();
    let sent = outside.sent();
    let lost = "ROBIN is no longer an administrator";
    let robin: Vec<_> = sent
        .iter()
        .filter(|m| m.0 == "robin@example.test")
        .collect();
    assert!(
        robin
            .iter()
            .any(|m| m.2.contains(lost) && m.2.contains("role was taken away")),
        "{sent:?}"
    );
    f.store.close().await;
    f.admin.close().await;
}
