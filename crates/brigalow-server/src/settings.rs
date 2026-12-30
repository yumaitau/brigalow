//! The rules that whoever runs the server sets, and that decide what gets signed. Brigalow can't stop them being changed,
//! but it writes down what they are each time it starts with different ones, so a change can't go unnoticed.
use crate::AppState;
use serde_json::{json, Map, Value};
use std::{collections::BTreeSet, time::Duration};
use uuid::Uuid;

/// Everything that decides who has a role, what may be uploaded, and what's signed with nobody reading it. There are no
/// passwords in it.
pub fn rules(state: &AppState, org: Uuid) -> Value {
    let mut uploads = Map::new();
    for b in state.intake.iter().flat_map(|s| s.bindings()) {
        if b.org == org {
            uploads.insert(
                b.project.to_string(),
                json!({"auto_policy":b.auto_policy,"review_policy":b.review_policy,"macros":b.macros,
                       "programs":b.programs,"without_review":b.without_review}),
            );
        }
    }
    let (mut groups, mut sign_in, mut pipelines) = (Map::new(), Map::new(), vec![]);
    let authorities = state.identity.iter().flat_map(|i| &i.config.authorities);
    for a in authorities.filter(|a| a.org_id == org) {
        let mut how = json!({"issuer":a.issuer,"keys":a.jwks_url});
        if let Some(human) = &a.human {
            groups.insert(a.name.clone(), json!(human.group_roles));
            how["app"] = json!(human.client_id);
            how["scope"] = json!(human.scope);
            how["person"] = json!(human.subject_claim);
            how["pages"] = json!([human.authorization_url, human.token_url]);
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
    json!({"uploads":uploads,"groups":groups,"sign_in":sign_in,"pipelines":pipelines,"checks":checks,
           "timestamps":state.tsa.as_ref().map(|t| t.host()),"test_only":state.mode == crate::config::Mode::Lab})
}
/// Keeps trying until it's written down.
pub async fn note(state: AppState) {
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
                .tenant(org)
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
    tenant: &brigalow_store::Tenant,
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
    let anyone = rule
        .approvers
        .iter()
        .any(|a| a == brigalow_core::approvals::ANY_REVIEWER);
    match anyone {
        true => format!("{count}, from anyone with the Approver role"),
        false => {
            let names: Vec<_> = rule.approvers.iter().map(|a| people.full(a)).collect();
            format!("{count}, from {}", names.join(" or "))
        }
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
        ("sign_in", "How people and pipelines sign in"),
        ("pipelines", "Which build pipelines are trusted"),
        ("checks", "The checks before signing"),
        ("timestamps", "The timestamp service"),
        ("test_only", "Whether this is only for testing"),
    ] {
        if was[key] != now[key] {
            said.push(name.into());
        }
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
    }
}
