//! AT-POL-07: programs and Office macros can have a review policy of their own, in the same project as everything else.
use super::builds::{scanner, upload_key};
use super::folders;
use super::intake::{fetch, id_from, settle, state, upload_from};
use super::*;
use brigalow_core::intake::WithoutReview;
use brigalow_crypto::{office::sample::Sample, program::sample::Program};
use brigalow_server::{
    intake::{Binding, Service},
    settings,
};

type Who = (String, String);
const MACRO: &str = "Sub Total()\r\n    Range(\"A1\").Value = 1\r\nEnd Sub\r\n";
const FROM: &str = "Built by the Tools team: https://builds.example/482";

struct Site {
    f: Fixture,
    service: Service,
    author: Who,
    /// Two people with the Approver role.
    jo: Who,
    kim: Who,
    admin: Who,
    custodian: Who,
    key: Uuid,
}
impl Site {
    /// One approval is enough for everything here, until somebody chooses otherwise.
    async fn new() -> Self {
        let f = fixture().await;
        let author = role_session(&f, "kind-author", vec![Role::Submitter]).await;
        let jo = role_session(&f, "kind-jo", vec![Role::Approver]).await;
        let kim = role_session(&f, "kind-kim", vec![Role::Approver]).await;
        let admin = role_session(&f, "kind-admin", vec![Role::OrgAdmin]).await;
        let custodian = role_session(&f, "kind-custodian", vec![Role::KeyCustodian]).await;
        let key = upload_key(&f, &custodian).await;
        let binding = Binding {
            org: f.orgs[0],
            project: f.objects[0][0],
            auto_policy: "kind-auto".into(),
            review_policy: "kind-review".into(),
            macro_policy: None,
            program_policy: None,
            macros: true,
            programs: true,
            without_review: WithoutReview::Plain,
        };
        let service = Service::new(vec![binding], scanner().await, 3, 5).unwrap();
        let mut site = Self {
            f,
            service,
            author,
            jo,
            kim,
            admin,
            custodian,
            key,
        };
        site.policy("kind-auto", key, Value::Null).await;
        site.policy("kind-review", key, approvals(1)).await;
        site.starts_with(None, None);
        site
    }
    async fn policy(&self, name: &str, key: Uuid, approval: Value) -> Uuid {
        let (org, project) = (self.f.orgs[0], self.f.objects[0][0]);
        let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
        let new = json!({"name":name,"key":key,"purpose":"intake","claims":{},"algorithms":["rsa3072"],"timestamp":"disabled","approval":approval});
        let made = json_as(&self.f, &policies, &self.admin, new).await;
        assert_eq!(made.0, 201, "{}", made.2);
        let made: Value = serde_json::from_str(&made.2).unwrap();
        made["id"].as_str().unwrap().parse().unwrap()
    }
    /// The server starts again with these in its settings.
    fn starts_with(&mut self, macros: Option<&str>, programs: Option<&str>) {
        let binding = Binding {
            macro_policy: macros.map(Into::into),
            program_policy: programs.map(Into::into),
            ..self.service.bindings[0].clone()
        };
        self.service.bindings = std::sync::Arc::new(vec![binding]);
        self.f.router = application(state(&self.f, self.service.clone()));
    }
    fn rules(&self) -> Value {
        let state = state(&self.f, self.service.clone());
        let project = self.f.objects[0][0].to_string();
        settings::rules(&state, self.f.orgs[0])["uploads"][project].clone()
    }
    async fn sends(&self, name: &str, file: &[u8]) -> Uuid {
        let sent = upload_from(&self.f, &self.author, FROM, &[(name, file)]).await;
        assert_eq!(sent.0, 303, "{}", sent.2);
        id_from(&sent.1)
    }
    /// A credential for a build, under this policy.
    async fn token(&self, policy: &str) -> String {
        let (org, project) = (self.f.orgs[0], self.f.objects[0][0]);
        let tenant = self.f.store.whole(org, brigalow_store::Why::Tests);
        let policy = tenant.policy_named(project, policy).await.unwrap();
        let new =
            json!({"project":project,"policy":policy.unwrap().id,"expires_at":auth::now() + 600});
        let made = json_as(&self.f, &format!("/v1/orgs/{org}/tokens"), &self.admin, new).await;
        let made: Value = serde_json::from_str(&made.2).unwrap();
        made["token"].as_str().unwrap().into()
    }
    async fn build_sends(&self, token: &str, name: &str, body: Vec<u8>) -> (u16, Value) {
        let (org, project) = (self.f.orgs[0], self.f.objects[0][0]);
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "/v1/orgs/{org}/projects/{project}/scripts?name={name}&origin=Build"
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .unwrap();
        let answer = self.f.router.clone().oneshot(request).await.unwrap();
        let status = answer.status().as_u16();
        let body = answer.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }
    async fn status(&self, id: Uuid) -> Value {
        settle(&self.f, &self.jo, id).await["status"].clone()
    }
    /// Somebody approves it. Says what has become of it.
    async fn approves(&self, who: &Who, id: Uuid) -> Value {
        let decide = format!("/v1/orgs/{}/requests/{id}/decisions", self.f.orgs[0]);
        let done = json_as(&self.f, &decide, who, json!({"decision":"approve"})).await;
        assert!(done.0.is_success(), "{}", done.2);
        self.status(id).await
    }
    async fn html(&self, who: &Who, path: &str) -> String {
        let path = format!("/orgs/{}/{path}", self.f.orgs[0]);
        let (status, _, body) = fetch(&self.f, who, &path).await;
        assert_eq!(status, 200, "{path}");
        String::from_utf8(body).unwrap()
    }
    async fn close(self) {
        self.f.store.close().await;
        self.f.admin.close().await;
    }
}
fn approvals(required: u16) -> Value {
    json!({"approvers":["role:approver"],"required":required,"ttl_seconds":600})
}
/// Every one is different, so that none is taken for a copy of an earlier one.
fn program(n: u8) -> Vec<u8> {
    let mut code = Program::default().build();
    code.extend([n; 8]);
    code
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_pol_07_a_program_waits_for_two_people_and_a_script_for_one() {
    let mut s = Site::new().await;
    // Nothing is said about it until somebody chooses it, so an upgrade isn't a change of the rules.
    let before = s.rules();
    assert!(before.get("program_policy").is_none() && before.get("macro_policy").is_none());
    let old = s.sends("Before.exe", &program(1)).await;
    assert_eq!(s.status(old).await, "awaiting_approval");

    s.policy("kind-programs", s.key, approvals(2)).await;
    s.starts_with(None, Some("kind-programs"));
    assert_eq!(s.rules()["program_policy"], "kind-programs");
    let workbook = Sample::new("xlsm", MACRO).build();
    let harmless = s.sends("Read.ps1", b"Get-Date").await;
    let script = s.sends("Change.ps1", b"RISKY").await;
    let macros = s.sends("Budget.xlsm", &workbook).await;
    let exe = s.sends("Tool.exe", &program(2)).await;
    assert_eq!(s.status(harmless).await, "signed");
    for id in [script, macros, exe] {
        assert_eq!(s.status(id).await, "awaiting_approval");
    }
    // Before anybody has decided, whoever sent it and whoever decides see that it needs two.
    for who in [&s.author, &s.jo] {
        let waits = s.html(who, &format!("scripts/{exe}")).await;
        assert!(waits.contains("None of the 2 it needs"), "{waits}");
        let one = s.html(who, &format!("scripts/{script}")).await;
        assert!(!one.contains("Approvals so far"));
    }
    assert_eq!(s.approves(&s.jo, script).await, "signed");
    assert_eq!(s.approves(&s.jo, macros).await, "signed");
    assert_eq!(s.approves(&s.jo, exe).await, "awaiting_approval");
    let waits = s.html(&s.author, &format!("scripts/{exe}")).await;
    assert!(waits.contains("1 of 2: "), "{waits}");
    assert_eq!(s.approves(&s.kim, exe).await, "signed");

    // What was sent before keeps the rule it was sent under, whichever way the setting goes.
    assert_eq!(s.approves(&s.jo, old).await, "signed");
    let strict = s.sends("Strict.exe", &program(3)).await;
    assert_eq!(s.status(strict).await, "awaiting_approval");
    s.starts_with(None, None);
    let loose = s.sends("Loose.exe", &program(4)).await;
    assert_eq!(s.status(loose).await, "awaiting_approval");
    assert_eq!(s.approves(&s.jo, loose).await, "signed");
    assert_eq!(s.approves(&s.jo, strict).await, "awaiting_approval");
    assert_eq!(s.approves(&s.kim, strict).await, "signed");
    s.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_pol_07_another_name_never_gets_a_file_an_easier_rule() {
    let mut s = Site::new().await;
    s.policy("kind-strict", s.key, approvals(2)).await;
    s.starts_with(None, Some("kind-strict"));
    let (exe, workbook) = (program(1), Sample::new("xlsm", MACRO).build());
    let files: [(&str, &[u8]); 6] = [
        ("Tool.ps1", &exe),
        ("Tool.ps1xml", &exe),
        ("Tool.xlsm", &exe),
        ("Budget.ps1", &workbook),
        ("Budget.exe", &workbook),
        ("Script.exe", b"Get-Date"),
    ];
    for (name, file) in files {
        let sent = upload_from(&s.f, &s.author, FROM, &[(name, file)]).await;
        assert_eq!(sent.0, 422, "{name}");
    }
    // Windows doesn't care about capital letters, and neither does this.
    let loud = s.sends("TOOL.EXE", &exe).await;
    assert_eq!(s.status(loud).await, "awaiting_approval");
    assert_eq!(s.approves(&s.jo, loud).await, "awaiting_approval");

    s.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_pol_07_each_file_in_a_folder_keeps_its_own_rule() {
    let mut s = Site::new().await;
    s.policy("kind-macros", s.key, approvals(2)).await;
    s.starts_with(Some("kind-macros"), None);
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let (_, made) = folders::create(&s.f, &s.author, &s.author.1, project, "Tools").await;
    let folder: Uuid = made["id"].as_str().unwrap().parse().unwrap();
    let workbook = Sample::new("xlsm", MACRO).build();
    let exe = program(1);
    for (path, file, result) in [
        ("Tools/Change.ps1", &b"RISKY"[..], "sent"),
        ("Tools/Budget.xlsm", &workbook, "sent"),
        // Nobody can say where it came from here, so it has to go to the Scripts page.
        ("Tools/Tool.exe", &exe, "left_out"),
    ] {
        let (status, answer) = folders::add(&s.f, &s.author, folder, path, Ok(file)).await;
        assert_eq!((status, &answer["result"]), (200, &json!(result)), "{path}");
    }
    folders::progress(&s.f, &s.author, folder, None).await;
    let files =
        s.f.store
            .whole(org, brigalow_store::Why::Tests)
            .folder_files(folder)
            .await
            .unwrap();
    let id = |end: &str| {
        let file = files.iter().find(|f| f.path.ends_with(end)).unwrap();
        file.file.as_ref().unwrap().intake.id
    };
    let (script, macros) = (id("Change.ps1"), id("Budget.xlsm"));
    for file in [script, macros] {
        assert_eq!(s.status(file).await, "awaiting_approval");
    }
    assert_eq!(s.approves(&s.jo, script).await, "signed");
    assert_eq!(s.approves(&s.jo, macros).await, "awaiting_approval");
    // The next person is taken to the one that still needs them, and the page never gives one number for all of them.
    let page = s.html(&s.kim, &format!("folders/{folder}")).await;
    assert!(page.contains("1 waiting for a reviewer") && page.contains("Review the next file"));
    assert!(page.contains(&format!("scripts/{macros}\">Review the next file")));
    assert!(!page.contains("approvals") && !page.contains("needs 1"));
    assert_eq!(s.approves(&s.kim, macros).await, "signed");
    s.close().await;
}

/// Every way to get the setting wrong. Only programs stop, somebody is told which ones, and a script is still signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_pol_07_a_wrong_policy_for_programs_stops_only_programs() {
    let mut s = Site::new().await;
    let other = upload_key(&s.f, &s.custodian).await;
    s.policy("kind-nobody", s.key, Value::Null).await;
    s.policy("kind-off", other, approvals(2)).await;
    // One for tests, which isn't for uploads.
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let new = json!({"algorithm":"p256","purpose":"test","offline":false});
    let keys = format!("/v1/orgs/{org}/projects/{project}/keys");
    let made = json_as(&s.f, &keys, &s.custodian, new).await;
    let made: brigalow_core::keys::KeyRecord = serde_json::from_str(&made.2).unwrap();
    let key = made.key.id;
    let active = format!("/v1/orgs/{org}/keys/{key}/activate");
    let done = json_as(&s.f, &active, &s.custodian, json!({})).await;
    assert_eq!(done.0, 200, "{}", done.2);
    let new = json!({"name":"kind-test","key":key,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled","approval":approvals(2)});
    let policies = format!("/v1/orgs/{org}/projects/{project}/policies");
    let made = json_as(&s.f, &policies, &s.admin, new).await;
    assert_eq!(made.0, 201, "{}", made.2);
    let token = s.token("kind-review").await;
    for (n, name) in ["kind-typo", "kind-nobody", "kind-test"]
        .into_iter()
        .enumerate()
    {
        s.starts_with(None, Some(name));
        let page = s.html(&s.admin, "policies").await;
        assert!(page.contains("Programs can\u{2019}t be signed until this is fixed"));
        assert!(page.contains(&format!("<code>{name}</code>")), "{name}");
        assert_eq!(
            page.contains("There\u{2019}s already one called"),
            n > 0,
            "{name}"
        );
        // It would only fail after it's been checked, so it isn't taken, from a person or from a build.
        let exe = program(n as u8);
        let sent = upload_from(&s.f, &s.author, FROM, &[("Tool.exe", &exe)]).await;
        assert_eq!(sent.0, 422, "{name}");
        let why = "Programs for this project can\u{2019}t be signed yet. An administrator still has to make one of the project\u{2019}s policies.";
        assert!(sent.2.contains(why), "{}", sent.2);
        let (status, answer) = s.build_sends(&token, "Tool.exe", exe).await;
        assert_eq!(status, 422);
        assert_eq!(
            (
                &answer["code"],
                answer["error"].as_str().unwrap().starts_with(why)
            ),
            (&json!("not_set_up"), true)
        );
        let script = s.sends("Change.ps1", format!("RISKY {n}").as_bytes()).await;
        assert_eq!(s.status(script).await, "awaiting_approval");
        assert_eq!(s.approves(&s.jo, script).await, "signed");
    }

    s.starts_with(None, Some("kind-off"));
    let fine = s.html(&s.admin, "policies").await;
    assert!(fine.contains("In use for programs") && !fine.contains("until this is fixed"));
    let waiting = s.sends("Waiting.exe", &program(9)).await;
    assert_eq!(s.status(waiting).await, "awaiting_approval");
    let off = format!("/v1/orgs/{org}/keys/{other}/disable");
    let done = json_as(&s.f, &off, &s.custodian, json!({})).await;
    assert!(done.0.is_success(), "{}", done.2);
    for (who, path) in [
        (&s.admin, "policies"),
        (&s.admin, "overview"),
        (&s.author, "scripts"),
    ] {
        let page = match path {
            "overview" => {
                let home = fetch(&s.f, who, &format!("/orgs/{org}")).await;
                String::from_utf8(home.2).unwrap()
            }
            _ => s.html(who, path).await,
        };
        assert!(
            page.contains("Programs can\u{2019}t be signed right now"),
            "{path}"
        );
    }
    let never = s.html(&s.jo, &format!("scripts/{waiting}")).await;
    assert!(never.contains("turned off the key it needs"));
    let exe = s.sends("Tool.exe", &program(10)).await;
    assert_ne!(s.status(exe).await, "signed");
    let script = s.sends("Read.ps1", b"Get-Date").await;
    assert_eq!(s.status(script).await, "signed");
    s.close().await;
}

/// Once it's signed, whoever its own policy names can stop it, and the reviewers of other files can't.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_pol_07_a_signed_file_is_stopped_by_its_own_reviewers() {
    let mut s = Site::new().await;
    let only = |who: &str| json!({"approvers":[who],"required":1,"ttl_seconds":600});
    s.policy("kind-jo", s.key, only("kind-jo")).await;
    s.policy("kind-kim", s.key, only("kind-kim")).await;
    let binding = Binding {
        review_policy: "kind-jo".into(),
        ..s.service.bindings[0].clone()
    };
    s.service.bindings = std::sync::Arc::new(vec![binding]);
    s.starts_with(None, Some("kind-kim"));
    let exe = s.sends("Tool.exe", &program(1)).await;
    let script = s.sends("Change.ps1", b"RISKY").await;
    for id in [exe, script] {
        assert_eq!(s.status(id).await, "awaiting_approval");
    }
    assert_eq!(s.approves(&s.kim, exe).await, "signed");
    assert_eq!(s.approves(&s.jo, script).await, "signed");
    for (id, can, cannot) in [(exe, &s.kim, &s.jo), (script, &s.jo, &s.kim)] {
        let page = format!("scripts/{id}");
        assert!(!s.html(cannot, &page).await.contains("Stop this file"));
        assert!(s.html(can, &page).await.contains("Stop this file"));
        let org = s.f.orgs[0];
        let path = format!("/orgs/{org}/scripts/{id}/stop");
        for (who, status) in [(cannot, 403), (can, 303)] {
            let body = format!("csrf={}&reason=It+is+harmful", who.1);
            let kind = "application/x-www-form-urlencoded";
            let origin = "https://brigalow.test";
            let done = folders::post(&s.f, who, &path, origin, kind, body.into()).await;
            assert_eq!(done.0, status);
        }
        let now = settle(&s.f, &s.author, id).await;
        assert_eq!(now["blocked_since_signed"], true);
    }
    s.close().await;
}

/// A build's credential is for one policy, and the checks still choose which one its file needs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_pol_07_a_build_cant_choose_an_easier_rule() {
    let mut s = Site::new().await;
    let programs = s.policy("kind-programs", s.key, approvals(2)).await;
    s.starts_with(None, Some("kind-programs"));
    let (org, project) = (s.f.orgs[0], s.f.objects[0][0]);
    let tenant = s.f.store.whole(org, brigalow_store::Why::Tests);
    let auto = tenant.policy_named(project, "kind-auto").await.unwrap();
    for (n, policy) in [auto.unwrap().id, programs].into_iter().enumerate() {
        let new = json!({"project":project,"policy":policy,"expires_at":auth::now() + 600});
        let made = json_as(&s.f, &format!("/v1/orgs/{org}/tokens"), &s.admin, new).await;
        assert!(made.0.is_success(), "{}", made.2);
        let made: Value = serde_json::from_str(&made.2).unwrap();
        let token = made["token"].as_str().unwrap();
        for (name, body, status) in [
            ("Read.ps1", b"Get-Date".to_vec(), "signed"),
            ("Tool.exe", program(n as u8), "awaiting_approval"),
        ] {
            let (answer, sent) = s.build_sends(token, name, body).await;
            assert_eq!(answer, 202);
            let id = sent["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(s.status(id).await, status, "{name}");
            if status != "signed" {
                assert_eq!(s.approves(&s.jo, id).await, "awaiting_approval");
                assert_eq!(s.approves(&s.kim, id).await, "signed");
            }
        }
    }
    s.close().await;
}
