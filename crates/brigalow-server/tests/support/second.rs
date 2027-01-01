//! AT-KEY-11 and AT-POL-04: with the setting on, one person can't make a policy or switch a key on by themselves.
use super::*;
use brigalow_core::keys::KeyState;

/// Sends one of the site's forms. Returns the status, where it sends the browser, and the page.
async fn form(
    router: &Router,
    who: &(String, String),
    path: &str,
    fields: &[(&str, &str)],
) -> (u16, String, String) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("csrf", &who.1)
        .extend_pairs(fields)
        .finish();
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("cookie", &who.0)
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    answer(router, request).await
}
async fn open(router: &Router, who: &(String, String), path: &str) -> String {
    let request = Request::builder()
        .uri(path)
        .header("cookie", &who.0)
        .body(Body::empty())
        .unwrap();
    let (status, _, page) = answer(router, request).await;
    assert_eq!(status, 200, "{path}");
    page
}
async fn answer(router: &Router, request: Request<Body>) -> (u16, String, String) {
    let response = router.clone().oneshot(request).await.unwrap();
    let to = response.headers().get("location");
    let to = to.map(|v| v.to_str().unwrap().to_string());
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let page = String::from_utf8_lossy(&bytes).into_owned();
    (status, to.unwrap_or_default(), page)
}

#[tokio::test]
async fn at_key_11_at_pol_04_policies_and_keys_need_a_second_person() {
    let mut f = fixture().await;
    let (org, project) = (f.orgs[0], f.objects[0][0]);
    let mut state = operate::people_state(&f, org);
    state.portal.second_person = true;
    f.router = application(state);
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let cam = role_session(&f, "cam-first", vec![Role::KeyCustodian]).await;
    let kay = role_session(&f, "kay-second", vec![Role::KeyCustodian]).await;
    let ana = role_session(&f, "ana-first", vec![Role::OrgAdmin]).await;
    let ben = role_session(&f, "ben-second", vec![Role::OrgAdmin]).await;
    let sam = role_session(&f, "sam-author", vec![Role::Submitter]).await;
    let r = &f.router;

    // A key without a certificate: whoever made it can't switch it on, on the page or through the API.
    let new = [
        ("project", &*project.to_string()),
        ("algorithm", "p256"),
        ("purpose", "test"),
    ];
    let made = form(r, &cam, &format!("/orgs/{org}/keys"), &new).await.1;
    let key_page = made.replace("?done=key", "");
    let key: Uuid = key_page.rsplit('/').next().unwrap().parse().unwrap();
    let api = format!("/v1/orgs/{org}/keys/{key}/activate");
    let page = open(r, &cam, &key_page).await;
    assert!(!page.contains(">Activate key</button>") && page.contains("second key custodian"));
    assert!(open(r, &kay, &key_page)
        .await
        .contains(">Activate key</button>"));
    // The second person sees that it waits, in the menu and on the Overview. Whoever made it doesn't, and neither does
    // anybody who couldn't do it.
    let home = format!("/orgs/{org}");
    let waits = "1 key is waiting for you to activate";
    let page = open(r, &kay, &home).await;
    assert!(page.contains(waits) && page.contains(", 1 waiting for you to activate</span>"));
    assert!(page.contains(&format!("{key_page}\">Open the key</a>")));
    for who in [&cam, &ana, &sam] {
        assert!(!open(r, who, &home)
            .await
            .contains("waiting for you to activate"));
    }
    let (status, _, page) = form(r, &cam, &key_page, &[("do", "activate")]).await;
    assert!(status == 409 && page.contains("a second key custodian has to check it"));
    let (status, _, said) = json_as(&f, &api, &cam, json!({})).await;
    assert!(status == 409 && said.contains("a second key custodian has to check it"));
    assert_eq!(
        tenant.key(key).await.unwrap().unwrap().state,
        KeyState::Generated
    );

    // Once it has a certificate, what counts is who loaded that, and not who made the key.
    let asked = [("do", "csr"), ("subject", "CN=Two People, O=Brigalow")];
    let page = form(r, &cam, &key_page, &asked).await.2;
    let start = page.find("-----BEGIN CERTIFICATE REQUEST-----").unwrap();
    let end = page.find("-----END CERTIFICATE REQUEST-----").unwrap() + 33;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.csr"), &page[start..end]).unwrap();
    std::fs::write(dir.path().join("a.ext"), "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n").unwrap();
    for args in [
        "req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 30 -subj /CN=Anyone",
        "x509 -req -in a.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 20 -extfile a.ext -out a.pem",
    ] {
        let mut openssl = std::process::Command::new("openssl");
        let done = openssl.args(args.split(' ')).current_dir(dir.path()).output();
        assert!(done.unwrap().status.success(), "{args}");
    }
    let pem = std::fs::read_to_string(dir.path().join("a.pem")).unwrap();
    let (status, _, page) =
        form(r, &kay, &key_page, &[("do", "import"), ("chain_pem", &pem)]).await;
    assert!(
        status == 200 && !page.contains(">Activate key</button>"),
        "{page}"
    );
    // Now it's the other way around, because somebody else loaded the certificate. That one's issuer isn't known here, but a
    // test key doesn't need one that is.
    assert!(open(r, &cam, &home).await.contains(waits));
    assert!(!open(r, &kay, &home).await.contains(waits));
    let page = open(r, &cam, &key_page).await;
    let seen = page.split_once("name=\"seen\" value=\"").unwrap().1;
    let seen = seen.split('"').next().unwrap();
    let activate = [("do", "activate"), ("seen", seen)];
    let (status, _, page) = form(r, &kay, &key_page, &activate).await;
    assert!(status == 409 && page.contains("a second key custodian has to check it"));
    let (status, _, _) = json_as(&f, &api, &kay, json!({ "seen": seen })).await;
    assert_eq!(status, 409);
    assert_eq!(form(r, &cam, &key_page, &activate).await.0, 200);
    assert_eq!(
        tenant.key(key).await.unwrap().unwrap().state,
        KeyState::Active
    );
    assert!(!open(r, &cam, &home).await.contains(waits));

    // A policy waits for another administrator, whichever way it was made. Until then it can't be found or used.
    let policies = format!("/orgs/{org}/policies");
    let id = key.to_string();
    let wanted = |name: &'static str| {
        [
            ("name", name),
            ("key", id.as_str()),
            ("timestamp", "disabled"),
            ("review", "none"),
        ]
        .to_vec()
    };
    let (status, to, _) = form(r, &ana, &policies, &wanted("tools")).await;
    assert!(
        status == 303 && to.ends_with("?done=proposed"),
        "{status} {to}"
    );
    assert!(tenant
        .policy_named(project, "tools")
        .await
        .unwrap()
        .is_none());
    let waits = tenant.proposals().await.unwrap();
    let first = waits[0].policy.id;
    assert!(tenant.policy(first).await.unwrap().is_none());
    let (status, _, page) = form(r, &ben, &policies, &wanted("tools")).await;
    assert!(status == 422 && page.contains("already has a policy with that name"));
    let api = format!("/v1/orgs/{org}/projects/{project}/policies");
    let body = json!({"name":"pipes","key":key,"purpose":"test","claims":{},"algorithms":["p256"],"timestamp":"disabled"});
    assert_eq!(json_as(&f, &api, &ana, body).await.0, 202);

    // Not by whoever proposed it, somebody without the role, or a form from somewhere else.
    let (confirm, remove) = (
        |id: Uuid| format!("{policies}/{id}/confirm"),
        |id: Uuid| format!("{policies}/{id}/remove"),
    );
    let (status, _, page) = form(r, &ana, &confirm(first), &[]).await;
    assert!(status == 422 && page.contains("another administrator has to confirm it"));
    assert_eq!(form(r, &sam, &confirm(first), &[]).await.0, 403);
    assert_eq!(form(r, &cam, &remove(first), &[]).await.0, 403);
    let forged = (ben.0.clone(), ana.1.clone());
    assert_eq!(form(r, &forged, &confirm(first), &[]).await.0, 403);
    assert_eq!(tenant.proposals().await.unwrap().len(), 2);
    let waits = "2 policies are waiting for you to confirm";
    let page = open(r, &ben, &home).await;
    assert!(page.contains(waits) && page.contains(", 2 waiting for you to confirm</span>"));
    for who in [&ana, &cam, &sam] {
        assert!(!open(r, who, &home)
            .await
            .contains("waiting for you to confirm"));
    }
    let (hers, his) = (
        open(r, &ana, &policies).await,
        open(r, &ben, &policies).await,
    );
    assert!(!hers.contains(">Confirm policy</button>") && hers.contains("You proposed this"));
    assert!(his.contains(">Confirm policy</button>") && his.contains("ana-first"));
    // They see everything they agree to, and the widest setting isn't the one that's left out.
    let panel = |page: &str| {
        let start = page.find("id=\"waiting-heading\"").unwrap();
        page[start..page.find("id=\"policies-heading\"").unwrap()].to_string()
    };
    let (hers, his) = (panel(&hers), panel(&his));
    assert!(hers.contains("<dd>You, "), "{hers}");
    assert!(
        his.contains("Any pipeline") && his.contains("ECDSA P-256"),
        "{his}"
    );

    let (status, to, _) = form(r, &ben, &confirm(first), &[]).await;
    assert!(status == 303 && to.ends_with("&done=confirmed"));
    // What it says is true for that policy.
    let page = open(r, &ben, &to).await;
    assert!(page.contains("Policy confirmed") && page.contains("Pipelines can use it now."));
    assert!(!page.contains("put its name in the settings"));
    assert_eq!(
        tenant
            .policy_named(project, "tools")
            .await
            .unwrap()
            .unwrap()
            .id,
        first
    );
    let (status, _, page) = form(r, &ben, &confirm(first), &[]).await;
    assert!(status == 422 && page.contains("confirmed or removed that policy already"));

    // One that isn't wanted goes, and its key is checked again at the end.
    let second = tenant.proposals().await.unwrap()[0].policy.id;
    assert!(form(r, &ana, &remove(second), &[])
        .await
        .1
        .ends_with("?done=removed"));
    assert_eq!(form(r, &ana, &policies, &wanted("late")).await.0, 303);
    assert_eq!(form(r, &cam, &key_page, &[("do", "disable")]).await.0, 200);
    let late = tenant.proposals().await.unwrap()[0].policy.id;
    let (status, _, page) = form(r, &ben, &confirm(late), &[]).await;
    assert!(
        status == 422 && page.contains("used in a policy any more"),
        "{page}"
    );
    assert!(tenant.policy(late).await.unwrap().is_none());
    assert_eq!(tenant.proposals().await.unwrap().len(), 1);

    // Two administrators at once: one confirms it, and the other hears that it's done. A project administrator can too.
    let pat = role_session(&f, "pat-project", vec![Role::ProjectAdmin]).await;
    let fresh = form(r, &cam, &format!("/orgs/{org}/keys"), &new).await.1;
    let fresh_page = fresh.replace("?done=key", "");
    assert_eq!(
        form(r, &kay, &fresh_page, &[("do", "activate")]).await.0,
        200
    );
    let fresh = fresh_page.rsplit('/').next().unwrap();
    let wanted = [
        ("name", "both"),
        ("key", fresh),
        ("timestamp", "disabled"),
        ("review", "none"),
    ];
    assert_eq!(form(r, &ana, &policies, &wanted).await.0, 303);
    let waits = tenant.proposals().await.unwrap();
    let both = waits
        .iter()
        .find(|p| p.policy.name == "both")
        .unwrap()
        .policy
        .id;
    let path = confirm(both);
    let (one, two) = tokio::join!(form(r, &ben, &path, &[]), form(r, &pat, &path, &[]));
    let mut ends = [one.0, two.0];
    ends.sort_unstable();
    assert_eq!(ends, [303, 422]);
    // Somebody with an older page open can't take it away again, and isn't told that they have.
    let (status, _, page) = form(r, &ana, &remove(both), &[]).await;
    assert!(
        status == 422 && page.contains("Another administrator has confirmed that policy"),
        "{status} {page}"
    );
    assert!(tenant.policy(both).await.unwrap().is_some());

    let log = tenant.audit_page(0, 1000).await.unwrap();
    let of = |id: Uuid| -> Vec<(&str, &str)> {
        let about = log.iter().filter(|e| e.subject == id.to_string());
        about.map(|e| (&*e.action, &*e.actor)).collect()
    };
    assert_eq!(
        of(first),
        [
            ("policy.proposed", "ana-first"),
            ("policy.created", "ben-second")
        ]
    );
    assert_eq!(
        of(second),
        [
            ("policy.proposed", "ana-first"),
            ("policy.proposal_removed", "ana-first")
        ]
    );
    let made = log
        .iter()
        .find(|e| e.action == "policy.created" && e.subject == first.to_string());
    let made = &made.unwrap().details;
    assert_eq!(made["proposed_by"], "ana-first");
    // Whoever watches the log sees which policy it is, and that nobody has to approve.
    assert_eq!(
        (&made["name"], &made["approvals"]),
        (&json!("tools"), &json!(0))
    );
    f.store.close().await;
    f.admin.close().await;
}
