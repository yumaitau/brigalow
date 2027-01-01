//! The rules that whoever runs the server sets, and that decide what gets signed. Brigalow can't stop them being changed,
//! but it writes down what they are each time it starts with different ones, so a change can't go unnoticed.
use crate::AppState;
use brigalow_store::access::RoleChange;
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, time::Duration};
use uuid::Uuid;

/// Everything that decides who has a role, what may be uploaded, and what's signed with nobody reading it. There are no
/// passwords in it.
pub fn rules(state: &AppState, org: Uuid) -> Value {
    let mut uploads = Map::new();
    for b in state.intake.iter().flat_map(|s| s.bindings()) {
        if b.org == org {
            let mut one = json!({"auto_policy":b.auto_policy,"review_policy":b.review_policy,"macros":b.macros,
                       "programs":b.programs,"without_review":b.without_review});
            // Left out when they aren't used, for the same reason as below.
            for (key, name) in [
                ("macro_policy", &b.macro_policy),
                ("program_policy", &b.program_policy),
            ] {
                if let Some(name) = name {
                    one[key] = json!(name);
                }
            }
            uploads.insert(b.project.to_string(), one);
        }
    }
    let (mut groups, mut sign_in, mut pipelines) = (Map::new(), Map::new(), vec![]);
    let mut team_groups = Map::new();
    let authorities = state.identity.iter().flat_map(|i| &i.config.authorities);
    for a in authorities.filter(|a| a.org_id == org) {
        let mut how = json!({"issuer":a.issuer,"keys":a.jwks_url});
        if let Some(human) = &a.human {
            groups.insert(a.name.clone(), json!(human.group_roles));
            if !human.group_projects.is_empty() {
                let mut all: Vec<Value> = human.group_projects.iter().map(|g| json!(g)).collect();
                all.sort_by_cached_key(Value::to_string);
                team_groups.insert(a.name.clone(), json!(all));
            }
            how["app"] = json!(human.client_id);
            how["scope"] = json!(human.scope);
            how["person"] = json!(human.subject_claim);
            how["pages"] = json!([human.authorization_url, human.token_url]);
            if let Some(url) = &human.logout_url {
                how["sign_out"] = json!(url);
            }
            let cli = human.cli.as_ref();
            how["command_line"] = json!(cli.map(|c| json!({"scope":c.scope,"clients":c.clients})));
        }
        sign_in.insert(a.name.clone(), how);
        for w in &a.workloads {
            pipelines.push(
                json!({"issuer":a.issuer,"project":w.project,"policy":w.policy,"claims":w.claims}),
            );
        }
    }
    // The order they're written in means nothing.
    pipelines.sort_by_cached_key(Value::to_string);
    let checks: Map<String, Value> = state
        .gates
        .of(org)
        .map(|(name, url)| (name.to_string(), json!(url)))
        .collect();
    let mut all = json!({"uploads":uploads,"groups":groups,"sign_in":sign_in,"pipelines":pipelines,"checks":checks,
           "timestamps":state.tsa.as_ref().map(|t| t.names()),"test_only":state.mode == crate::config::Mode::Lab});
    // Left out when they aren't used, so an upgrade by itself doesn't look like a change.
    if !team_groups.is_empty() {
        all["group_projects"] = json!(team_groups);
    }
    if let Some(seconds) = state.portal.lock {
        all["lock_after_minutes"] = json!(seconds / 60);
    }
    if let Some(marking) = state.portal.marking {
        all["marking"] = json!(marking.words());
    }
    if state.portal.second_person {
        all["second_person"] = json!(true);
    }
    if let Some(lists) = &state.portal.revocation {
        all["revocation_lists"] = json!(lists.names());
    }
    if let Some(a) = &state.portal.address {
        all["client_address"] = json!([a.header, a.proxies]);
    }
    all
}
/// Keeps trying until it's written down.
pub async fn note(state: AppState) {
    crate::teams::check(&state).await;
    let mut orgs: BTreeSet<Uuid> = BTreeSet::new();
    orgs.extend(
        state
            .intake
            .iter()
            .flat_map(|s| s.bindings())
            .map(|b| b.org),
    );
    orgs.extend(
        state
            .identity
            .iter()
            .flat_map(|i| &i.config.authorities)
            .map(|a| a.org_id),
    );
    while !orgs.is_empty() {
        // One that can't be written down, such as an organisation that isn't set up yet, never holds up the others.
        for org in std::mem::take(&mut orgs) {
            if let Err(error) = state
                .store
                .whole(org, brigalow_store::Why::Settings)
                .note_rules(&rules(&state, org))
                .await
            {
                tracing::warn!(%org, %error, "couldn't record the rules this started with; will try again");
                orgs.insert(org);
            }
        }
        if !orgs.is_empty() {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }
}
type Remembered = std::collections::HashMap<Uuid, (i64, std::sync::Arc<Vec<(i64, Value)>>)>;
static REMEMBERED: std::sync::LazyLock<tokio::sync::Mutex<Remembered>> =
    std::sync::LazyLock::new(Default::default);
/// Every rule until then. Finding them means reading the whole audit log, and what's in it never changes, so it's only read
/// again for a file that was checked after the last time.
pub(crate) async fn rules_until(
    tenant: &brigalow_store::Whole,
    org: Uuid,
    at: i64,
) -> Result<std::sync::Arc<Vec<(i64, Value)>>, brigalow_store::Error> {
    let mut all = REMEMBERED.lock().await;
    // Two minutes, because new rules are written down just after the server starts with them.
    if let Some((_, rules)) = all.get(&org).filter(|(read, _)| at + 120 < *read) {
        return Ok(rules.clone());
    }
    let now = crate::auth::now();
    let rules = std::sync::Arc::new(tenant.rules().await?);
    all.insert(org, (now, rules.clone()));
    Ok(rules)
}
/// What could be signed in this project without a person reading it, at some time in the past. `None` if that was before
/// Brigalow wrote it down, which it has since 1.85.
pub(crate) fn without_a_person(
    rules: &[(i64, Value)],
    project: Uuid,
    at: i64,
) -> Option<&'static str> {
    // The first ones are written down just after the server starts, so a file checked in that moment had the same.
    let then = rules.iter().rev().find(|(from, _)| *from <= at);
    let (_, then) = then.or_else(|| rules.first().filter(|(from, _)| from - at < 120))?;
    match then["uploads"][project.to_string()]["without_review"].as_str()? {
        "nothing" => Some("Nothing. A person had to read every file"),
        "plain" => Some("Scripts with nothing risky in them"),
        "reports" => {
            Some("Scripts with nothing risky in them, and ones that only read about a computer")
        }
        _ => None,
    }
}
/// When one person could approve in a project and when not, from every change to their access. A role for the whole organisation counts
/// there too. So somebody who moves from that to a role in this project hasn't lost anything here, and being blocked counts in each.
fn could_approve(project: Uuid, who: &str, changes: &[RoleChange]) -> Vec<RoleChange> {
    let theirs = changes.iter().filter(|c| c.actor == who);
    let theirs: Vec<_> = theirs
        .filter(|c| c.project.is_none_or(|p| p == project))
        .collect();
    let first = |inside: bool| theirs.iter().find(|c| c.project.is_some() == inside);
    let mut everywhere = first(false).is_some_and(|c| c.had);
    let mut here = first(true).is_some_and(|c| c.had);
    let mut blocked = first(false).is_some_and(|c| c.blocked != c.block);
    let mut out: Vec<RoleChange> = vec![];
    for change in theirs {
        let had = everywhere || (here && !blocked);
        match change.project {
            Some(_) => here = change.has,
            None => (everywhere, blocked) = (change.has, change.blocked),
        }
        let has = everywhere || (here && !blocked);
        // One save takes the wider role away and gives the other, and the log has an entry for each.
        let moved = |last: &mut RoleChange| {
            last.had && !last.has && has && last.by == change.by && change.at - last.at <= 5
        };
        if out.pop_if(moved).is_none() && had != has {
            out.push(RoleChange {
                had,
                has,
                ..change.clone()
            });
        }
    }
    out
}
/// Who approved something with a role they'd only just been given, or that was soon taken away again. An administrator can make a
/// friend an approver for ten minutes, and otherwise nothing about the file would say so. A role in another project has nothing to do
/// with it. It's a fact and not a verdict: new approvers have a first week too.
pub(crate) fn short_lived(
    project: Uuid,
    changes: &[RoleChange],
    approvals: &[(&str, i64)],
    people: &crate::people::People,
) -> Vec<String> {
    const WEEK: i64 = 7 * 86_400;
    let one = |(who, approved): &(&str, i64)| {
        let theirs = could_approve(project, who, changes);
        // Times are whole seconds, so one in the same second as the approval counts for whichever side makes sense.
        let from = theirs.iter().rposition(|c| c.has && c.at <= *approved);
        let after = from.map_or(0, |n| n + 1);
        let taken = theirs[after..].iter().find(|c| c.had);
        let had_it = taken.is_none_or(|c| c.at >= *approved);
        let given = from.map(|n| &theirs[n]).filter(|_| had_it);
        let given = given.filter(|c| approved - c.at < WEEK);
        let taken = taken.filter(|c| had_it && c.at - approved < WEEK);
        let name = people.full(who);
        // Only what happened here. A group may give them the role as well.
        let before = given.map(|c| {
            let what = match c.block {
                true => "was unblocked",
                false => "was given the Approver role in Brigalow",
            };
            let (long, by) = (how_long(approved - c.at), people.full(&c.by));
            format!("{name} {what} {long} before approving this, by {by}")
        });
        let after = taken.map(|c| {
            let (long, by) = (how_long(c.at - approved), people.full(&c.by));
            match (&before, c.block) {
                (Some(_), true) => format!("They were blocked {long} after, by {by}"),
                (Some(_), false) => format!("It was taken away {long} after, by {by}"),
                (None, true) => format!("{name} was blocked {long} after approving this, by {by}"),
                (None, false) => format!("{name} lost the Approver role in Brigalow {long} after approving this, by {by}"),
            }
        });
        let both: Vec<_> = before.into_iter().chain(after).collect();
        (!both.is_empty()).then(|| both.join(". "))
    };
    approvals.iter().filter_map(one).collect()
}
fn how_long(seconds: i64) -> String {
    let (n, unit) = match seconds {
        ..60 => return "less than a minute".into(),
        60..3_600 => (seconds / 60, "minute"),
        3_600..86_400 => (seconds / 3_600, "hour"),
        _ => (seconds / 86_400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}
type Changes = std::collections::HashMap<Uuid, (i64, std::sync::Arc<Vec<RoleChange>>)>;
static CHANGES: std::sync::LazyLock<tokio::sync::Mutex<Changes>> =
    std::sync::LazyLock::new(Default::default);
/// Every change to somebody's access. What's in the log never changes, so only what's new since the last time is read.
pub(crate) async fn role_changes(
    tenant: &brigalow_store::Whole,
    org: Uuid,
) -> Result<std::sync::Arc<Vec<RoleChange>>, brigalow_store::Error> {
    let mut all = CHANGES.lock().await;
    let (read, mut known) = all.get(&org).cloned().unwrap_or_default();
    let (end, new) = tenant.role_changes(read).await?;
    if !new.is_empty() {
        known = std::sync::Arc::new(known.iter().cloned().chain(new).collect());
    }
    all.insert(org, (end.max(read), known.clone()));
    Ok(known)
}
/// How many people had to approve it, in plain words.
pub(crate) fn approvals_needed(
    approval: Option<&brigalow_core::approvals::Approval>,
    people: &crate::people::People,
) -> String {
    let Some(a) = approval else {
        return "None. The automatic checks were enough".into();
    };
    let rule = &a.rule;
    let count = rule.required;
    if rule.any_reviewer() {
        format!("{count}, from {}", people.anyone())
    } else {
        let names: Vec<_> = rule
            .approvers
            .iter()
            .map(|a| match brigalow_core::approvals::group_name(a) {
                Some(g) => format!("group {g}"),
                None => people.full(a),
            })
            .collect();
        format!("{count}, from {}", names.join(" or "))
    }
}
/// What's different, in plain words, for the audit log.
pub(crate) fn differences(was: &Value, now: &Value) -> Vec<String> {
    let mut said = vec![];
    let none = Map::new();
    let uploads = |v: &'_ Value| v["uploads"].as_object().cloned().unwrap_or_default();
    let (before, after) = (uploads(was), uploads(now));
    let projects: BTreeSet<_> = before.keys().chain(after.keys()).collect();
    let several = projects.len() > 1;
    for project in projects {
        // With only one, saying which would mean nothing.
        let place = match several {
            true => format!(
                " in project {}",
                project.chars().take(8).collect::<String>()
            ),
            false => String::new(),
        };
        let part = |all: &Map<String, Value>| {
            let one = all.get(project).and_then(Value::as_object);
            one.unwrap_or(&none).clone()
        };
        let (b, a) = (part(&before), part(&after));
        let word = |v: Option<&Value>| match v {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Bool(true)) => "on".into(),
            Some(Value::Bool(false)) => "off".into(),
            _ => "not set".into(),
        };
        for (key, name) in [
            ("without_review", "What\u{2019}s signed without a person"),
            ("auto_policy", "The automatic policy"),
            ("review_policy", "The review policy"),
            ("macro_policy", "The policy for Office macros"),
            ("program_policy", "The policy for programs"),
            ("macros", "Office files with macros"),
            ("programs", "Programs and installers"),
        ] {
            if b.get(key) != a.get(key) {
                said.push(format!(
                    "{name}{place}: was {}, now {}",
                    word(b.get(key)),
                    word(a.get(key))
                ));
            }
        }
    }
    for (key, name) in [
        ("groups", "Which groups give people roles"),
        (
            "group_projects",
            "Which groups give people roles in one project",
        ),
        ("sign_in", "How people and pipelines sign in"),
        ("pipelines", "Which build pipelines are trusted"),
        ("checks", "The checks before signing"),
        ("timestamps", "The timestamp service"),
        ("test_only", "Whether this is only for testing"),
        ("lock_after_minutes", "When a session locks"),
        (
            "revocation_lists",
            "Where Brigalow looks for revoked certificates",
        ),
        ("client_address", "Where network addresses come from"),
        (
            "marking",
            "The protective marking on pages and spreadsheets",
        ),
        (
            "second_person",
            "Whether policies and keys need a second person",
        ),
    ] {
        if was[key] == now[key] {
            continue;
        }
        said.push(match key {
            // Somebody reading the log has to see whether it went up or down.
            "marking" => {
                let word = |v: &Value| v.as_str().unwrap_or("none").to_string();
                format!("{name}: was {}, now {}", word(&was[key]), word(&now[key]))
            }
            _ => name.into(),
        });
    }
    said
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_aud_05_a_file_goes_by_the_rules_of_its_day() {
        let project = Uuid::from_u128(7);
        let rules =
            |without: &str| json!({"uploads":{project.to_string():{"without_review":without}}});
        let all = [
            (1_000, rules("nothing")),
            (2_000, rules("plain")),
            (3_000, rules("reports")),
        ];
        let then = |at| without_a_person(&all, project, at);
        assert_eq!(
            then(1_999),
            Some("Nothing. A person had to read every file")
        );
        assert_eq!(then(2_000), Some("Scripts with nothing risky in them"));
        assert!(then(9_000).unwrap().contains("only read about a computer"));
        // Just before the first entry is the same start of the server. Long before, nobody wrote it down.
        assert!(then(950).is_some() && then(500).is_none());
        assert_eq!(without_a_person(&all, Uuid::from_u128(8), 2_500), None);
    }
    #[test]
    fn at_aud_07_an_approver_for_ten_minutes_is_named() {
        let people = crate::people::People::sample("priya", &[]);
        let change = |actor: &str, at: i64, had: bool, has: bool| RoleChange {
            actor: actor.into(),
            at,
            by: "kim".into(),
            had,
            has,
            block: false,
            blocked: false,
            project: None,
        };
        let day = 86_400;
        let t = 100 * day;
        let all = [
            change("alex", day, false, true),
            change("fred", t - 60, false, true),
            change("fred", t - 30, true, true),
            change("fred", t + 600, true, false),
            change("nora", t - 2 * day, false, true),
            change("lee", 3 * day, false, true),
            change("lee", t + 3 * 3_600, true, false),
            change("back", t - 5 * day, false, true),
            change("back", t - 4 * day, true, false),
            change("late", t + 8 * day, true, false),
        ];
        let said = |who: &str| short_lived(Uuid::nil(), &all, &[(who, t)], &people).pop();
        let fred = said("fred").unwrap();
        assert!(
            fred.contains("1 minute before") && fred.contains("taken away 10 minutes after"),
            "{fred}"
        );
        assert!(said("nora")
            .unwrap()
            .contains("given the Approver role in Brigalow 2 days before"));
        assert!(said("lee")
            .unwrap()
            .contains("lost the Approver role in Brigalow 3 hours after"));
        // All in one second, as a program would do it.
        let quick = [change("bot", t, false, true), change("bot", t, true, false)];
        let bot = short_lived(Uuid::nil(), &quick, &[("bot", t)], &people)
            .pop()
            .unwrap();
        assert!(
            bot.contains("given the Approver role in Brigalow less than a minute before")
                && bot.contains("taken away"),
            "{bot}"
        );
        // Being blocked isn't losing a role.
        let block = |at: i64, had: bool, has: bool| RoleChange {
            block: true,
            blocked: had,
            ..change("vic", at, had, has)
        };
        let blocked = [block(t - 60, false, true), block(t + 60, true, false)];
        let vic = short_lived(Uuid::nil(), &blocked, &[("vic", t)], &people)
            .pop()
            .unwrap();
        assert!(
            vic.contains("was unblocked 1 minute before")
                && vic.contains("They were blocked 1 minute after"),
            "{vic}"
        );
        // Somebody who's had it for long, has it from a group, or lost it much later.
        for who in ["alex", "group", "back", "late"] {
            assert_eq!(said(who), None, "{who}");
        }
        assert_eq!(
            short_lived(Uuid::nil(), &all, &[("fred", t), ("nora", t)], &people).len(),
            2
        );
        // A role in another project has nothing to do with this file.
        let (payroll, finance) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let there = RoleChange {
            project: Some(payroll),
            ..change("zoe", t - 60, false, true)
        };
        let there = std::slice::from_ref(&there);
        assert_eq!(short_lived(payroll, there, &[("zoe", t)], &people).len(), 1);
        assert!(short_lived(finance, there, &[("zoe", t)], &people).is_empty());
        // Moving from the whole organisation to one project takes nothing away there, in one save or in two. Anywhere else, it does.
        let inside = |project, at, had, has| RoleChange {
            project: Some(project),
            ..change("mia", at, had, has)
        };
        let wide = change("mia", t + 600, true, false);
        for moved in [
            [wide.clone(), inside(payroll, t + 600, false, true)],
            [inside(payroll, t + 60, false, true), wide],
        ] {
            assert!(short_lived(payroll, &moved, &[("mia", t)], &people).is_empty());
            let gone = short_lived(finance, &moved, &[("mia", t)], &people);
            assert!(gone[0].contains("lost the Approver role in Brigalow 10 minutes after"));
        }
        // Being blocked counts for somebody who only ever had the role in a project, too.
        let blocked = [
            inside(payroll, 3 * day, false, true),
            RoleChange {
                block: true,
                blocked: true,
                ..change("mia", t + 60, false, false)
            },
        ];
        let said = short_lived(payroll, &blocked, &[("mia", t)], &people);
        assert!(
            said[0].contains("was blocked 1 minute after approving"),
            "{said:?}"
        );
    }
    #[test]
    fn each_rule_that_changed_is_named() {
        let rules = |without: &str, group: &str| {
            json!({"uploads":{"p":{"auto_policy":"a","review_policy":"r","macros":false,"programs":true,
                   "without_review":without}},"groups":{"i":{group:"approver"}},"sign_in":{"i":{"keys":"https://a"}},"pipelines":[],"timestamps":"tsa.example"})
        };
        let was = rules("nothing", "g1");
        assert!(differences(&was, &was).is_empty());
        assert_eq!(
            differences(&was, &rules("reports", "g2")),
            [
                "What\u{2019}s signed without a person: was nothing, now reports",
                "Which groups give people roles"
            ]
        );
        let mut more = rules("nothing", "g1");
        more["uploads"]["p"]["programs"] = json!(false);
        more["timestamps"] = json!(null);
        more["sign_in"]["i"]["keys"] = json!("https://b");
        assert_eq!(
            differences(&was, &more),
            [
                "Programs and installers: was on, now off",
                "How people and pipelines sign in",
                "The timestamp service"
            ]
        );
        // With two projects, it says which.
        let mut two = rules("nothing", "g1");
        two["uploads"]["q"] = two["uploads"]["p"].clone();
        let mut loose = two.clone();
        loose["uploads"]["q"]["macros"] = json!(true);
        assert_eq!(
            differences(&two, &loose),
            ["Office files with macros in project q: was off, now on"]
        );
        // One policy for programs. Nobody wrote anything down about it before, so an upgrade changes nothing.
        let mut own = rules("nothing", "g1");
        own["uploads"]["p"]["program_policy"] = json!("programs-review");
        assert_eq!(
            differences(&was, &own),
            ["The policy for programs: was not set, now programs-review"]
        );
    }
}
