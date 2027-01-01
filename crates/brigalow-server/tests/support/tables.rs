//! AT-TEN-06: every table in the database has a place in one of these lists, so nobody can add one without saying who may read it.
use super::sites::{with_both, A, B};
use super::walk::{nothing_wrong, Answer};
use super::TOGETHER;
use std::collections::BTreeSet;

/// Limited by project: a row shows if its project is one that the person has a role in, or if they sent it. Most follow the
/// file, request or folder that they're about.
const LIMITED: [&str; 15] = [
    "script_intakes",
    "sign_requests",
    "folders",
    "rechecks",
    "fingerprints",
    "file_owners",
    "still_needed",
    "files_due",
    "file_holds",
    "script_readings",
    "script_observables",
    "late_matches",
    "approval_decisions",
    "changed_minds",
    "folder_files",
];
/// Only for whoever sees the whole organisation. Nothing in a row says which project it's about, or only some of them would
/// look like all of them.
const CLOSED: [&str; 4] = [
    "audit_entries",
    "audit_checkpoints",
    "outbox",
    "webhook_outbox",
];
const IN_CODE: &str =
    "the code checks the project, because a key that isn't found means that it's turned off";
const ROLES: &str = "only administrators see who has which role, and a server needs them before it knows how far somebody reaches";
const NO_FILE: &str = "it's for the whole organisation, and names no file";
const NOT_OURS: &str = "the website's login can't read it";
/// No rule about projects, and why.
const WITHOUT: [(&str, &str); 22] = [
    ("projects", IN_CODE),
    ("signing_keys", IN_CODE),
    ("policies", IN_CODE),
    ("policy_proposals", IN_CODE),
    ("release_windows", IN_CODE),
    ("organisations", NO_FILE),
    ("people", NO_FILE),
    ("access", NO_FILE),
    ("project_roles", ROLES),
    ("credentials", NO_FILE),
    ("request_ids", NO_FILE),
    ("rate_limits", NO_FILE),
    ("event_feeds", NO_FILE),
    ("mail_status", NO_FILE),
    ("threat_feeds", NO_FILE),
    ("indicators", NO_FILE),
    ("techniques", NO_FILE),
    ("retention_changes", NO_FILE),
    ("review_periods", NO_FILE),
    ("ca_profiles", NOT_OURS),
    ("ca_leaves", NOT_OURS),
    ("ca_crls", NOT_OURS),
];
/// The rule for projects that each `LIMITED` and `CLOSED` table has, on top of the one for organisations.
const RULE: &str = "reach";
/// What the store sets for somebody in team B who only has roles in its project.
fn reach() -> Vec<(&'static str, String)> {
    vec![
        ("brigalow.org_id", B.org().to_string()),
        ("brigalow.reach", "limited".into()),
        ("brigalow.projects", format!("{{{}}}", B.thing("project"))),
        ("brigalow.person", B.actor("sender")),
        ("brigalow.requests", "theirs".into()),
    ]
}

/// The one place where the database has something of another team's in a team's own row: who stopped the other copy of a file, and why.
/// Only the program leaves that out, wherever it shows a row or searches them (`again::as_read_by`, and `found!` in the store).
fn by_the_program(table: &str, row: &str) -> bool {
    TOGETHER && table == "rechecks" && row.contains(&B.copied().to_string())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_ten_06_every_table_has_a_place_and_the_database_keeps_teams_apart() {
    let with = Box::pin(with_both()).await;
    let mut wrong = vec![];

    let found: Vec<(String, bool, bool)> = sqlx::query_as(
        "SELECT c.relname::text, c.relrowsecurity, c.relforcerowsecurity FROM pg_class c
         WHERE c.relnamespace='brigalow'::regnamespace AND c.relkind IN ('r','p','m','f')",
    )
    .fetch_all(&with.admin)
    .await
    .unwrap();
    let without_rule = WITHOUT.iter().map(|(table, _)| *table);
    let listed: Vec<&str> = LIMITED
        .into_iter()
        .chain(CLOSED)
        .chain(without_rule)
        .collect();
    let once: BTreeSet<&str> = listed.iter().copied().collect();
    assert_eq!(listed.len(), once.len(), "a table is in two lists");
    let there: BTreeSet<&str> = found.iter().map(|(table, ..)| &**table).collect();
    for table in there.difference(&once) {
        wrong.push(format!("say above who may read {table}"));
    }
    for table in once.difference(&there) {
        wrong.push(format!("there's no table {table} any more"));
    }
    // The rule for organisations is on every one, also for whoever owns the table.
    for (table, on, forced) in &found {
        if !(*on && *forced) {
            wrong.push(format!("{table} doesn't keep organisations apart"));
        }
    }
    // A view that uses its owner's rights would go round all of them.
    let open: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class WHERE relnamespace='brigalow'::regnamespace AND relkind='v'
         AND NOT coalesce(reloptions @> '{security_invoker=true}', false)",
    )
    .fetch_all(&with.admin)
    .await
    .unwrap();
    wrong.extend(
        open.iter()
            .map(|view| format!("{view} doesn't use its reader's rights")),
    );
    // `RESTRICTIVE` comes on top of the others. Any other kind would let in whoever one of them lets in.
    let have: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_policies WHERE schemaname='brigalow' AND policyname=$1 AND permissive='RESTRICTIVE'",
        )
        .bind(RULE)
        .fetch_all(&with.admin)
        .await
        .unwrap();
    let missing = LIMITED
        .iter()
        .chain(&CLOSED)
        .filter(|t| !have.iter().any(|h| h == **t));
    wrong.extend(missing.map(|table| format!("{table} hasn't the rule {RULE}")));

    // And nothing else has it, or it's in the wrong list.
    for table in &have {
        if !LIMITED.iter().chain(&CLOSED).any(|t| t == table) {
            wrong.push(format!("{table} has the rule {RULE} as well"));
        }
    }

    // As the website's own login, and as somebody in team B, every table with no conditions at all. Whatever a page forgets, this is
    // what it would get.
    let website = with.website().await;
    for (table, ..) in &found {
        let all = format!("SELECT t::text FROM brigalow.{table} t");
        let everything: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(all.clone()))
            .fetch_all(&with.admin)
            .await
            .unwrap();
        // Nothing in a closed one is about a team, so in one organisation they may read no row at all.
        let none = TOGETHER && CLOSED.contains(&table.as_str());
        let theirs = |rows: Vec<String>| {
            if none {
                return rows.len();
            }
            let rows = rows.into_iter().filter(|row| !by_the_program(table, row));
            let rows = rows.map(|text| Answer { status: 0, text });
            rows.filter(|row| !row.marks(&A).is_empty()).count()
        };
        let here = LIMITED.contains(&table.as_str()) || CLOSED.contains(&table.as_str());
        if here && theirs(everything) == 0 {
            wrong.push(format!(
                "there's nothing in {table} to find, so this says nothing about it"
            ));
        }
        let mut tx = website.begin().await.unwrap();
        for (name, value) in reach() {
            sqlx::query("SELECT set_config($1,$2,true)")
                .bind(name)
                .bind(value)
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let read: Result<Vec<String>, _> = sqlx::query_scalar(sqlx::AssertSqlSafe(all))
            .fetch_all(&mut *tx)
            .await;
        let why = WITHOUT
            .iter()
            .find(|(t, _)| t == table)
            .map(|(_, why)| *why);
        match read {
            Err(_) if why == Some(NOT_OURS) => {}
            Err(other) => wrong.push(format!("{table}: {other}")),
            Ok(_) if why == Some(NOT_OURS) => {
                wrong.push(format!("the website's login can read {table}"))
            }
            // While both teams are in one organisation, the code looks after what has no rule.
            Ok(_) if why.is_some() && A.org() == B.org() => {}
            Ok(rows) => {
                let many = theirs(rows);
                if many > 0 {
                    wrong.push(format!(
                        "team B can read {many} rows in {table} that it may not"
                    ));
                }
            }
        }
    }
    website.close().await;
    nothing_wrong(wrong);
    with.close().await;
}
