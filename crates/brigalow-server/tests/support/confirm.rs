//! AT-ID-08: the sign-in service is asked again before a role is used, and nothing is saved without its answer.
use super::*;

struct Answer {
    status: StatusCode,
    cookies: Vec<String>,
    body: String,
}
type Fields = Vec<(String, String)>;

async fn send(f: &Fixture, path: &str, cookie: &str, fields: &Fields) -> Answer {
    let form = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let request = Request::builder()
        .method("POST")
        .uri(path)
        .header("cookie", cookie)
        .header("origin", "https://brigalow.test")
        .header("accept", "text/html")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(form))
        .unwrap();
    let response = f.router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookies = response.headers().get_all("set-cookie").iter();
    let cookies = cookies
        .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string())
        .collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Answer {
        status,
        cookies,
        body: String::from_utf8(bytes.to_vec()).unwrap(),
    }
}
fn plain(html: &str) -> String {
    html.replace("&#38;", "&")
        .replace("&amp;", "&")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
}
/// What the browser does next: signs in where the page sends it, and comes back.
async fn come_back(f: &Fixture, org: Uuid, asked: &Answer, spoil: bool) -> Answer {
    let page = plain(&asked.body);
    let url = page.split("content=\"0;url=").nth(1).unwrap();
    let url = url.split('"').next().unwrap();
    assert!(url.contains("login_hint="), "{url}");
    let sent = f.http.get(url).send().await.unwrap();
    let back = url::Url::parse(sent.headers()["location"].to_str().unwrap()).unwrap();
    let mut fields: Fields = back.query_pairs().into_owned().collect();
    if spoil {
        // As if the sign-in service had stopped answering by the time Brigalow asked it.
        for (name, value) in &mut fields {
            if name == "code" {
                *value = "gone".into();
            }
        }
    }
    let path = format!("/auth/{org}/valid/complete");
    let cookies = asked.cookies.join("; ");
    let answer = send(f, &path, &cookies, &fields).await;
    // Once it's been used, or forgotten in a restart, nobody is left thinking that something was saved.
    let late = send(f, &path, &cookies, &fields).await;
    assert_eq!(late.status, 503);
    assert!(late.body.contains("Check whether that was saved"));
    answer
}
/// The form that the page sends by itself.
fn form(answer: &Answer) -> (String, Fields) {
    let page = plain(&answer.body);
    let path = page.split("action=\"").nth(1).unwrap();
    let path = path.split('"').next().unwrap().to_string();
    let fields = page.split("name=\"").skip(1).filter_map(|part| {
        let (name, rest) = part.split_once("\" value=\"")?;
        Some((name.to_string(), rest.split('"').next()?.to_string()))
    });
    (path, fields.collect())
}
/// An administrator blocks somebody who has just sent something and is being asked again. Their groups still give them every role, so
/// they haven't lost one by name.
async fn blocked_meanwhile(f: &Fixture, org: Uuid, person: &str, path: &str) {
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let (session, csrf) = login(f, org).await;
    sqlx::query("UPDATE brigalow.credentials SET made_at=clock_timestamp()-interval '6 minutes' WHERE org_id=$1 AND kind='session'")
        .bind(org)
        .execute(&f.admin)
        .await
        .unwrap();
    let unblock: Fields = [("csrf", csrf.as_str()), ("do", "unblock")]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .to_vec();
    let asked = send(f, path, &session, &unblock).await;
    assert_eq!(asked.status, 200);
    let mut access = tenant.access(person).await.unwrap();
    access.blocked = true;
    tenant.set_access("another", person, &access).await.unwrap();
    let back = come_back(f, org, &asked, false).await;
    assert_eq!(back.status, 403);
    assert!(
        back.body.contains("Nothing was saved.")
            && back.body.contains("You don\u{2019}t have access any more"),
        "{}",
        back.body
    );
    access.blocked = false;
    tenant.set_access("another", person, &access).await.unwrap();
}
pub(crate) async fn a_role_is_checked_before_it_is_used(f: &Fixture) {
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let person = serde_json::to_string(&(&f.issuer, "test-human")).unwrap();
    let person = &person;
    let other = "[\"https://idp.example\",\"other\"]";
    tenant
        .remember_person(other, "Casey Other", None, &[])
        .await
        .unwrap();
    let _ = login(f, org).await;
    // An administrator from a group, and a reviewer because someone ticked a box.
    let reviewer = |yes: bool| async move {
        sqlx::query(
            "INSERT INTO brigalow.access (org_id,actor,roles,changed_by) VALUES ($1,$2,$3,'test')
             ON CONFLICT (org_id,actor) DO UPDATE SET roles=excluded.roles",
        )
        .bind(org)
        .bind(person)
        .bind(if yes { vec!["approver"] } else { vec![] })
        .execute(&f.admin)
        .await
        .unwrap();
    };
    let old = |minutes: i32| async move {
        sqlx::query("UPDATE brigalow.credentials SET made_at=clock_timestamp()-make_interval(mins => $2) WHERE org_id=$1 AND kind='session'")
            .bind(org)
            .bind(minutes)
            .execute(&f.admin)
            .await
            .unwrap();
    };
    let roles = || async { tenant.access(other).await.unwrap().roles };
    reviewer(true).await;
    let (cookie, csrf) = login(f, org).await;
    let page = request(
        f,
        "GET",
        &format!("/orgs/{org}/users"),
        Some(&cookie),
        None,
        None,
        Value::Null,
    )
    .await
    .2;
    let link = page
        .split("Casey Other")
        .next()
        .unwrap()
        .rsplit("href=\"")
        .next()
        .unwrap();
    let path = link.split('"').next().unwrap().to_string();
    assert!(path.starts_with(&format!("/orgs/{org}/users/")), "{path}");
    let give = |csrf: &str, role: &str| -> Fields {
        [
            ("csrf", csrf),
            ("do", "save"),
            ("role", role),
            ("type", "ps1"),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .to_vec()
    };

    // Four minutes is recent enough, and nobody notices anything.
    old(4).await;
    let saved = send(f, &path, &cookie, &give(&csrf, "submitter")).await;
    assert_eq!(saved.status, 303, "{}", saved.body);
    assert_eq!(roles().await, [Role::Submitter]);

    // After that, nothing is saved until the sign-in service has answered. Then it's exactly what they'd sent.
    old(6).await;
    let asked = send(f, &path, &cookie, &give(&csrf, "auditor")).await;
    assert_eq!(asked.status, 200);
    assert!(asked.body.contains("Checking that you still have access"));
    assert_eq!(roles().await, [Role::Submitter]);
    let back = come_back(f, org, &asked, false).await;
    assert_eq!(back.status, 200, "{}", back.body);
    assert_eq!(roles().await, [Role::Submitter]);
    let (again, fields) = form(&back);
    assert_eq!(again, path);
    let session = back
        .cookies
        .iter()
        .find(|c| c.starts_with("__Host-brigalow="))
        .unwrap()
        .clone();
    let saved = send(f, &again, &session, &fields).await;
    assert_eq!(saved.status, 303, "{}", saved.body);
    assert_eq!(roles().await, [Role::Auditor]);
    // Pages that were open in other tabs still work.
    let kept = fields.iter().find(|(n, _)| n == "csrf").unwrap();
    assert_eq!(kept.1, csrf);

    // No answer means no.
    old(6).await;
    let asked = send(f, &path, &session, &give(&csrf, "submitter")).await;
    let back = come_back(f, org, &asked, true).await;
    assert_eq!(back.status, 503);
    assert!(back.body.contains("Nothing was saved"), "{}", back.body);
    assert_eq!(roles().await, [Role::Auditor]);

    // There's no way round it. However the request is written, it's kept or refused, and never saved.
    let mut sly = give(&csrf, "submitter");
    sly.push(("do".into(), "block".into()));
    assert_eq!(send(f, &path, &session, &sly).await.status, 428);
    let odd = path.replacen(
        &org.to_string(),
        &org.to_string().replacen('-', "%2D", 1),
        1,
    );
    let answer = send(f, &odd, &session, &give(&csrf, "submitter")).await;
    assert_eq!(answer.status, 428, "{}", answer.body);
    let other_way = Request::builder()
        .method("POST")
        .uri(&path)
        .header("cookie", &session)
        .header("authorization", "Bearer x")
        .header("origin", "https://brigalow.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrf={csrf}&do=save&role=submitter&type=ps1"
        )))
        .unwrap();
    let answer = f.router.clone().oneshot(other_way).await.unwrap();
    assert_eq!(answer.status(), 428);
    assert_eq!(roles().await, [Role::Auditor]);

    // Another site can't get its request kept and sent again with a good token.
    let forged = send(f, &path, &session, &give("made-up", "submitter")).await;
    assert_eq!(forged.status, 403);

    // The API says why, and what to do.
    let decide = format!("/v1/orgs/{org}/requests/{}/decisions", Uuid::new_v4());
    let told = request(
        f,
        "POST",
        &decide,
        Some(&session),
        None,
        Some(&csrf),
        json!({"decision":"approve"}),
    )
    .await;
    assert_eq!(told.0, 428);
    assert!(told.2.contains("Nothing was saved"), "{}", told.2);

    // Taking access away never waits, because the sign-in service may be what's broken.
    let block: Fields = [("csrf", csrf.as_str()), ("do", "block")]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .to_vec();
    assert_eq!(send(f, &path, &session, &block).await.status, 303);
    assert!(tenant.access(other).await.unwrap().blocked);

    // Someone who's lost a role since is told, and what they sent isn't used. Their other sessions end.
    let elsewhere = login(f, org).await.0;
    old(6).await;
    reviewer(false).await;
    let unblock: Fields = [("csrf", csrf.as_str()), ("do", "unblock")]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .to_vec();
    let asked = send(f, &path, &session, &unblock).await;
    let back = come_back(f, org, &asked, false).await;
    assert_eq!(back.status, 403);
    assert!(
        back.body.contains("Your access has changed") && back.body.contains("Approver"),
        "{}",
        back.body
    );
    assert!(tenant.access(other).await.unwrap().blocked);
    let home = format!("/orgs/{org}");
    let look = |cookie: String| {
        let home = home.clone();
        async move {
            request(f, "GET", &home, Some(&cookie), None, None, Value::Null)
                .await
                .0
        }
    };
    assert_eq!(look(elsewhere).await, 401);
    let new = back
        .cookies
        .iter()
        .find(|c| c.starts_with("__Host-brigalow="));
    assert_eq!(look(new.unwrap().clone()).await, 200);

    // Blocked while they were being asked again. They read that nothing was saved, and not that they have no access yet.
    blocked_meanwhile(f, org, person, &path).await;

    // Someone else's account in the same browser can't finish what the first one started.
    let theirs = brigalow_core::rbac::Principal {
        org_id: org,
        credential_owner: None,
        actor: serde_json::to_string(&(&f.issuer, "somebody-else")).unwrap(),
        roles: vec![Role::OrgAdmin],
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    };
    tenant
        .remember_person(&theirs.actor, "Robin Else", Some("robin@example.test"), &[])
        .await
        .unwrap();
    let ends = auth::now() + 600;
    tenant
        .issue_credential_from(
            &auth::hash("robins"),
            &theirs,
            Some("robins-csrf"),
            ends,
            &theirs.actor,
            Some(auth::now() - 400),
        )
        .await
        .unwrap();
    let mut fields = unblock.clone();
    fields[0].1 = "robins-csrf".into();
    let asked = send(f, &path, &format!("__Host-brigalow={org}.robins"), &fields).await;
    assert_eq!(asked.status, 200, "{}", asked.body);
    let back = come_back(f, org, &asked, false).await;
    assert_eq!(back.status, 403);
    assert!(back.body.contains("someone else"), "{}", back.body);
    assert!(tenant.access(other).await.unwrap().blocked);
}
