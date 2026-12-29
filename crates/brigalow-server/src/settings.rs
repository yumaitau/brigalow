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
    let (mut groups, mut pipelines) = (Map::new(), vec![]);
    let authorities = state.identity.iter().flat_map(|i| &i.config.authorities);
    for a in authorities.filter(|a| a.org_id == org) {
        if let Some(human) = &a.human {
            groups.insert(a.issuer.clone(), json!(human.group_roles));
        }
        for w in &a.workloads {
            pipelines.push(
                json!({"issuer":a.issuer,"project":w.project,"policy":w.policy,"claims":w.claims}),
            );
        }
    }
    json!({"uploads":uploads,"groups":groups,"pipelines":pipelines,"timestamps":state.tsa.is_some()})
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
    while let Some(org) = orgs.pop_first() {
        let now = rules(&state, org);
        while let Err(error) = state.store.tenant(org).note_rules(&now).await {
            tracing::warn!(%org, %error, "couldn't record the rules this started with; will try again");
            tokio::time::sleep(Duration::from_secs(30)).await;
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
    for project in projects {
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
                    "{name}: was {}, now {}",
                    word(b.get(key)),
                    word(a.get(key))
                ));
            }
        }
    }
    for (key, name) in [
        ("groups", "Which groups give people roles"),
        ("pipelines", "Which build pipelines are trusted"),
        ("timestamps", "Whether signatures get a timestamp"),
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
    fn each_rule_that_changed_is_named() {
        let rules = |without: &str, group: &str| {
            json!({"uploads":{"p":{"auto_policy":"a","review_policy":"r","macros":false,"programs":true,
                   "without_review":without}},"groups":{"i":{group:"approver"}},"pipelines":[],"timestamps":true})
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
        more["timestamps"] = json!(false);
        assert_eq!(
            differences(&was, &more),
            [
                "Programs and installers: was on, now off",
                "Whether signatures get a timestamp"
            ]
        );
    }
}
