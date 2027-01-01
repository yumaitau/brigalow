//! AT-TEAM-13: goes through the pages as each kind of person, the way a browser would, and follows every link on them.
use super::sites::{both, Site, A, B};
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// More pages than anybody has here. Without an end, two pages that link to each other with something new each time would go on.
const MOST: usize = 1500;

/// Signs in somebody with these roles for everything, and these in Finance (B) and Payroll (A).
async fn somebody(site: &Site, name: &str, wide: &[Role], inside: &[(Role, Uuid)]) -> String {
    let all = site.tenant(B.org());
    all.remember_person(name, name, None, wide).await.unwrap();
    all.set_project_roles("somebody-else", name, inside)
        .await
        .unwrap();
    let secret = auth::random_secret();
    let principal = brigalow_core::rbac::Principal {
        org_id: B.org(),
        credential_owner: None,
        actor: name.into(),
        roles: wide.to_vec(),
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    all.issue_credential(
        &auth::hash(&secret),
        &principal,
        Some("csrf"),
        auth::now() + 3600,
        name,
    )
    .await
    .unwrap();
    format!("__Host-brigalow={}.{secret}", B.org())
}
async fn open(site: &Site, cookie: &str, path: &str) -> (u16, String) {
    let request = Request::builder()
        .uri(path)
        .header("accept", "text/html")
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    let answer = site.router.clone().oneshot(request).await.unwrap();
    let status = answer.status().as_u16();
    let html = answer.headers().get("content-type");
    let html = html.is_some_and(|v| v.as_bytes().starts_with(b"text/html"));
    let body = answer.into_body().collect().await.unwrap().to_bytes();
    let text = match html {
        true => String::from_utf8_lossy(&body).into_owned(),
        false => String::new(),
    };
    (status, text)
}
/// Our own pages that this one links to.
fn links(text: &str) -> BTreeSet<String> {
    let parts = text.split("href=\"/orgs/").skip(1);
    let links = parts.filter_map(|p| p.split(['"', '#']).next());
    links
        .map(|l| format!("/orgs/{}", l.replace("&amp;", "&").replace("&#38;", "&")))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_team_13_no_link_leads_somebody_in_a_team_to_a_refusal() {
    let (with, without) = Box::pin(both()).await;
    without.close().await;
    let (fin, pay) = (B.thing("project"), A.thing("project"));
    type Kind = (&'static str, &'static [Role], Vec<(Role, Uuid)>);
    let kinds: Vec<Kind> = vec![
        ("submitter", &[], vec![(Role::Submitter, fin)]),
        ("approver", &[], vec![(Role::Approver, fin)]),
        ("auditor", &[], vec![(Role::Auditor, fin)]),
        ("projectadmin", &[], vec![(Role::ProjectAdmin, fin)]),
        (
            "two",
            &[],
            vec![(Role::Approver, pay), (Role::Submitter, fin)],
        ),
        (
            "widesubmitter",
            &[Role::Submitter],
            vec![(Role::Auditor, fin)],
        ),
        (
            "wideapprover",
            &[Role::Approver],
            vec![(Role::Auditor, pay)],
        ),
        (
            "custodian",
            &[Role::KeyCustodian],
            vec![(Role::Approver, fin)],
        ),
    ];
    let mut wrong = vec![];
    for (name, wide, inside) in kinds {
        let cookie = somebody(&with, name, wide, &inside).await;
        let home = format!("/orgs/{}", B.org());
        let audits_somewhere = wide
            .iter()
            .chain(inside.iter().map(|(r, _)| r))
            .any(|r| matches!(r, Role::OrgAdmin | Role::Auditor));
        let start = [
            "",
            "/scripts",
            "/signed",
            "/requests",
            "/folders",
            "/help",
            "/about",
        ];
        let mut left: Vec<(String, String)> = start
            .iter()
            .map(|p| (format!("{home}{p}"), "the start".into()))
            .collect();
        // A list with a hundred files has the same links a hundred times. Each kind of address is tried with a few of them.
        let mut tried: BTreeMap<String, usize> = BTreeMap::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        while let Some((path, from)) = left.pop() {
            let kind: Vec<&str> = path
                .split(['/', '?', '&', '='])
                .map(|p| if p.len() >= 32 { "ID" } else { p })
                .collect();
            let times = tried.entry(kind.join("/")).or_default();
            if *times >= 6 || seen.len() >= MOST || !seen.insert(path.clone()) {
                continue;
            }
            *times += 1;
            let (status, text) = open(&with, &cookie, &path).await;
            if status >= 400 {
                wrong.push(format!(
                    "{name}: {path} says {status}, and {from} links to it"
                ));
            }
            if text.contains("can see everyone\u{2019}s") {
                wrong.push(format!(
                    "{name}: {path} says who can see everyone\u{2019}s files"
                ));
            }
            let found = links(&text);
            if path == format!("{home}/signed") {
                for page in ["numbers", "reviewers"] {
                    let link = format!("{home}/signed/{page}");
                    if found.contains(&link) != audits_somewhere {
                        let says = if audits_somewhere {
                            "doesn\u{2019}t"
                        } else {
                            "shouldn\u{2019}t"
                        };
                        wrong.push(format!("{name}: {path} {says} link to {link}"));
                    }
                }
            }
            left.extend(found.into_iter().map(|l| (l, path.clone())));
        }
        assert!(seen.len() > 15, "{name} only found {seen:?}");
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    with.close().await;
}
