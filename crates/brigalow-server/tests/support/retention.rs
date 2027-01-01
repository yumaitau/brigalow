//! AT-RET-01..03: files are deleted when an administrator's period ends, and never before, with real Postgres.
use super::intake::{fetch, id_from, settle, upload, upload_from};
use super::operate::change;
use super::*;
use brigalow_crypto::program::sample::{Installer, Program};

pub(crate) async fn old_files_are_deleted_and_nothing_else(
    f: &Fixture,
    author: &(String, String),
    admin: &(String, String),
) {
    let org = f.orgs[0];
    let tenant = f.store.whole(org, brigalow_store::Why::Tests);
    let path = format!("/orgs/{org}/retention");
    let see = |who: &(String, String), path: String| {
        let who = who.clone();
        async move {
            let (status, _, body) = fetch(f, &who, &path).await;
            (status.as_u16(), String::from_utf8_lossy(&body).into_owned())
        }
    };
    // AT-RET-01: only an administrator chooses, auditors can look, and nothing happens until someone chooses.
    let auditor = role_session(f, "looks-only", vec![Role::Auditor]).await;
    assert_eq!(see(author, path.clone()).await.0, 403);
    let (status, html) = see(&auditor, path.clone()).await;
    assert!(status == 200 && html.contains("Kept for good"));
    assert!(!html.contains("Days to keep signed files"));
    let month = [("signed", "30"), ("other", "7")];
    assert_eq!(change(f, &auditor, &path, &month).await, 403);
    assert_eq!(change(f, author, &path, &month).await, 403);
    let forged = (admin.0.clone(), "wrong".to_string());
    assert_eq!(change(f, &forged, &path, &month).await, 403);
    for wrong in ["6", "soon", "-1", "+30", "36501"] {
        let fields = [("signed", wrong), ("other", "")];
        assert_eq!(change(f, admin, &path, &fields).await, 422, "{wrong}");
    }
    assert!(tenant.retention().await.unwrap().is_none());

    let bad = Installer {
        maker: "Example",
        actions: vec![("Go", 34, "SystemFolder", "powershell -enc SQBFAFgA")],
        ..Default::default()
    }
    .build();
    let from = "The Tools team";
    let sent = upload(f, author, &[("Old-Report.ps1", b"Get-Date")]).await;
    let signed = id_from(&sent.1);
    let sent = upload_from(f, author, from, &[("Old-Helper.msi", &bad)]).await;
    let blocked = id_from(&sent.1);
    let sent = upload_from(
        f,
        author,
        from,
        &[("Old-Tool.exe", &Program::default().build())],
    )
    .await;
    let waiting = id_from(&sent.1);
    let sent = upload(f, author, &[("New-Report.ps1", b"Get-Date")]).await;
    let new = id_from(&sent.1);
    for (id, state) in [
        (signed, "signed"),
        (blocked, "blocked"),
        (waiting, "awaiting_approval"),
        (new, "signed"),
    ] {
        assert_eq!(settle(f, author, id).await["status"], state);
    }
    sqlx::query("UPDATE brigalow.script_intakes SET created_at=created_at-interval '31 days', checked_at=checked_at-interval '31 days' WHERE id=ANY($1)")
        .bind(vec![signed, blocked, waiting]).execute(&f.admin).await.unwrap();
    // For a signed file, this is the time that counts.
    let age =
        "UPDATE brigalow.sign_requests SET closed_at=closed_at-interval '31 days' WHERE id=$1";
    assert_eq!(tenant.stored().await.unwrap().due, 0);

    // The website's own login, doing what a flaw in the website might.
    let as_website = |sql: &'static str, id: Uuid| async move {
        let mut tx = f.admin.begin().await.unwrap();
        sqlx::query("SET LOCAL ROLE brigalow_app")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("SELECT set_config('brigalow.org_id',$1,true)")
            .bind(org.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(sql)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    const ERASE: &str = "UPDATE brigalow.script_intakes SET content=NULL WHERE id=$1";
    const REPLACE: &str = "UPDATE brigalow.script_intakes SET content='changed' WHERE id=$1";
    const FORGET: &str = "DELETE FROM brigalow.script_readings WHERE intake_id=$1";

    // AT-RET-02: a day's wait, whoever asks. Saving the same thing again doesn't put it off.
    assert_eq!(change(f, admin, &path, &month).await, 303);
    let chosen = tenant.retention().await.unwrap().unwrap();
    let wait = chosen.starts_at - auth::now();
    assert!((86_000..=86_400).contains(&wait), "{wait}");
    assert_eq!(change(f, admin, &path, &month).await, 303);
    assert_eq!(tenant.retention().await.unwrap().unwrap(), chosen);
    let (_, html) = see(admin, path.clone()).await;
    assert!(html.contains("Deleting starts") && html.contains("At least 1 file ("));
    assert_eq!(tenant.delete_expired_files().await.unwrap(), 0);
    for (sql, id) in [
        (ERASE, signed),
        (REPLACE, signed),
        (FORGET, blocked),
        (
            "UPDATE brigalow.script_intakes SET deleted_at=clock_timestamp() WHERE id=$1",
            signed,
        ),
        (
            "UPDATE brigalow.retention_changes SET starts_at=clock_timestamp() WHERE org_id<>$1",
            signed,
        ),
        (
            "INSERT INTO brigalow.retention_changes (org_id,signed_days,changed_by,starts_at) VALUES ($1,7,'x',clock_timestamp())",
            org,
        ),
    ] {
        assert!(as_website(sql, id).await.is_err(), "{sql}");
    }

    // AT-RET-03: then the old ones go, apart from the one that still needs a decision.
    sqlx::query("UPDATE brigalow.retention_changes SET starts_at=clock_timestamp()-interval '1 minute' WHERE org_id=$1")
        .bind(org).execute(&f.admin).await.unwrap();
    for (sql, id) in [(ERASE, waiting), (ERASE, new), (REPLACE, signed)] {
        assert!(as_website(sql, id).await.is_err(), "{sql}");
    }
    // One was uploaded long ago but signed today, so it gets its whole period.
    assert!(as_website(ERASE, signed).await.is_err());
    assert_eq!(tenant.stored().await.unwrap().due, 1);
    sqlx::query(age)
        .bind(signed)
        .execute(&f.admin)
        .await
        .unwrap();
    assert_eq!(tenant.stored().await.unwrap().due, 2);

    // AT-RET-05: a build collecting the signed copy starts its period again, and only the database says when that was.
    let signed_at = tenant.kept_since(&[signed]).await.unwrap().unwrap();
    tenant.collected(signed).await.unwrap();
    as_website(
        "UPDATE brigalow.script_intakes SET collected_at='2020-01-01' WHERE id=$1",
        signed,
    )
    .await
    .unwrap();
    let kept_since = tenant.kept_since(&[signed]).await.unwrap().unwrap();
    assert!((auth::now() - kept_since).abs() < 60 && signed_at < kept_since - 86_400);
    assert_eq!(tenant.stored().await.unwrap().due, 1);
    assert!(as_website(ERASE, signed).await.is_err());
    // Another organisation can't keep it for longer.
    let elsewhere = f.store.whole(f.orgs[1], brigalow_store::Why::Tests);
    assert!(elsewhere.kept_since(&[signed]).await.unwrap().is_none());
    // Back to how it was, which only the database's owner can do, by leaving out the trigger.
    let mut tx = f.admin.begin().await.unwrap();
    for sql in [
        "SET LOCAL session_replication_role = replica",
        "UPDATE brigalow.script_intakes SET collected_at=NULL WHERE id=$1",
    ] {
        let query = sqlx::query(sql);
        let query = if sql.contains("$1") {
            query.bind(signed)
        } else {
            query
        };
        query.execute(&mut *tx).await.unwrap();
    }
    tx.commit().await.unwrap();
    assert_eq!(tenant.stored().await.unwrap().due, 2);

    // AT-RET-04: a file on hold stays, whatever its age, and only an administrator can change that.
    let file = |id: Uuid| format!("/orgs/{org}/scripts/{id}");
    let hold = format!("{}/hold", file(signed));
    let place = [("do", "hold"), ("reason", "Case SEC-2041")];
    for who in [author, &auditor, &forged] {
        assert_eq!(change(f, who, &hold, &place).await, 403);
    }
    let why = [("do", "hold"), ("reason", " \u{202e} ")];
    assert_eq!(change(f, admin, &hold, &why).await, 422);
    assert_eq!(
        change(f, admin, &hold, &[("do", "x"), ("reason", "y")]).await,
        400
    );
    let nowhere = format!("/orgs/{org}/scripts/{}/hold", Uuid::new_v4());
    assert_eq!(change(f, admin, &nowhere, &place).await, 404);
    assert!(tenant.holds(None).await.unwrap().is_empty());
    assert_eq!(change(f, admin, &hold, &place).await, 303);
    assert_eq!(change(f, admin, &hold, &place).await, 422);
    assert_eq!(tenant.stored().await.unwrap().due, 1);
    assert!(as_website(ERASE, signed).await.is_err());
    // Another organisation can't see it, or hold a file it can't see.
    let elsewhere = f.store.whole(f.orgs[1], brigalow_store::Why::Tests);
    assert!(elsewhere.holds(None).await.unwrap().is_empty());
    assert!(elsewhere.set_hold("x", signed, true, "y").await.is_err());
    // The website can't end it early, or pretend it was never there.
    for sql in [
        "INSERT INTO brigalow.file_holds (org_id,intake_id,held,reason,changed_by,changed_at) SELECT org_id,id,false,'x','x',clock_timestamp()-interval '2 days' FROM brigalow.script_intakes WHERE id=$1",
        "UPDATE brigalow.file_holds SET held=false WHERE intake_id=$1",
        "DELETE FROM brigalow.file_holds WHERE intake_id=$1",
    ] {
        assert!(as_website(sql, signed).await.is_err(), "{sql}");
    }
    // Administrators and auditors see it. The person who uploaded it doesn't.
    for (who, shown) in [(admin, true), (&auditor, true), (author, false)] {
        let (status, html) = see(who, file(signed)).await;
        assert_eq!(status, 200);
        assert_eq!(html.contains("SEC-2041"), shown);
        assert_eq!(html.to_lowercase().contains("on hold"), shown);
    }
    let (_, html) = see(&auditor, file(signed)).await;
    assert!(!html.contains("End the hold"));
    let (_, html) = see(&auditor, path.clone()).await;
    assert!(html.contains("Old-Report.ps1") && html.contains("SEC-2041"));

    // Ending it takes a day, and putting it back works straight away.
    let end = [("do", "end"), ("reason", "Case closed")];
    assert_eq!(change(f, &auditor, &hold, &end).await, 403);
    assert_eq!(change(f, admin, &hold, &end).await, 303);
    let ending = tenant.holds(Some(signed)).await.unwrap().pop().unwrap();
    let wait = ending.ends_at.unwrap() - auth::now();
    assert!((86_000..=86_400).contains(&wait), "{wait}");
    assert!(as_website(ERASE, signed).await.is_err());
    assert_eq!(tenant.stored().await.unwrap().due, 1);
    assert_eq!(change(f, admin, &hold, &end).await, 422);
    assert_eq!(change(f, admin, &hold, &place).await, 303);
    assert!(tenant.holds(Some(signed)).await.unwrap()[0]
        .ends_at
        .is_none());
    assert_eq!(change(f, admin, &hold, &end).await, 303);
    sqlx::query(
        "UPDATE brigalow.file_holds SET changed_at=changed_at-interval '25 hours' WHERE org_id=$1",
    )
    .bind(org)
    .execute(&f.admin)
    .await
    .unwrap();
    assert!(tenant.holds(None).await.unwrap().is_empty());
    assert_eq!(tenant.stored().await.unwrap().due, 2);
    // Concurrent delete_expired_files calls across replicas must never error or duplicate audit entries.
    let mut deleters = Vec::new();
    for _ in 0..4 {
        let t = tenant.clone();
        deleters.push(tokio::spawn(async move { t.delete_expired_files().await }));
    }
    let mut total_deleted = 0usize;
    for task in deleters {
        total_deleted += task.await.unwrap().unwrap();
    }
    assert_eq!(total_deleted, 2);
    assert_eq!(tenant.delete_expired_files().await.unwrap(), 0);
    assert_eq!(tenant.stored().await.unwrap().deleted, 2);
    let gone: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM brigalow.script_intakes WHERE org_id=$1 AND content IS NULL ORDER BY id",
    )
    // Other tests share the database.
    .bind(org)
    .fetch_all(&f.admin)
    .await
    .unwrap();
    let mut expected = vec![signed, blocked];
    expected.sort();
    assert_eq!(gone, expected);
    let read: i64 =
        sqlx::query_scalar("SELECT count(*) FROM brigalow.script_readings WHERE intake_id=$1")
            .bind(blocked)
            .fetch_one(&f.admin)
            .await
            .unwrap();
    assert_eq!(read, 0);

    // Too late to hold one that's gone.
    assert_eq!(change(f, admin, &hold, &place).await, 422);

    // The record stays, the pages say what happened, and the log has an entry for each file.
    let (status, html) = see(author, file(signed)).await;
    assert!(status == 200 && html.contains("Brigalow has since deleted its copy"));
    assert!(
        html.contains("Record of the deleted file") && !html.contains("Download signed script")
    );
    let browser = Request::builder()
        .uri(format!("{}/download", file(signed)))
        .header("cookie", &author.0)
        .header("accept", "text/html")
        .body(Body::empty())
        .unwrap();
    let response = f.router.clone().oneshot(browser).await.unwrap();
    assert_eq!(response.status(), 410);
    let html = response.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&html).contains("This file has been deleted"));
    assert_eq!(
        see(author, format!("{}/original", file(signed))).await.0,
        410
    );
    let (status, html) = see(author, file(blocked)).await;
    assert!(status == 200 && html.contains("Blocked by the automatic checks"));
    let (_, answer) = see(author, format!("/v1/orgs/{org}/scripts/{signed}")).await;
    let answer: Value = serde_json::from_str(&answer).unwrap();
    assert!(answer["deleted_at"].is_i64() && answer["status"] == "signed");
    let (_, html) = see(author, file(new)).await;
    assert!(html.contains("Download it before") && html.contains("Download signed script"));
    let search = brigalow_store::activity::Search {
        actions: vec!["script.deleted".into(), "retention.changed".into()],
        ..Default::default()
    };
    let entries = tenant.activity(&search, 10).await.unwrap();
    let count = |action: &str| entries.iter().filter(|e| e.action == action).count();
    assert_eq!(
        (count("script.deleted"), count("retention.changed")),
        (2, 1)
    );
    let entry = entries
        .iter()
        .find(|e| e.subject == signed.to_string())
        .unwrap();
    assert_eq!(entry.details["name"], "Old-Report.ps1");
    assert_eq!(entry.details["days"], 30);

    // Emptying both boxes stops it.
    sqlx::query(age).bind(new).execute(&f.admin).await.unwrap();
    assert_eq!(tenant.stored().await.unwrap().due, 1);
    let never = [("signed", ""), ("other", "")];
    assert_eq!(change(f, admin, &path, &never).await, 303);
    assert_eq!(tenant.delete_expired_files().await.unwrap(), 0);
    let (_, html) = see(admin, path).await;
    assert!(html.contains("Kept for good"));
}
