//! Where this server asks about the whole organisation, and why. Everything else goes through `acting_for`, and then the database
//! leaves out what somebody can't reach. Whoever adds a use here has read what becomes of the answer: that nobody hears more of it
//! than they may.
use brigalow_store::Why;
use std::collections::BTreeMap;

/// The file, the reason, and how many times.
const USES: &[(&str, &str, usize)] = &[
    ("again.rs", "BlockList", 1),
    ("again.rs", "Blocked", 1),
    ("again.rs", "LookingAgain", 1),
    ("again.rs", "SameBytes", 3),
    ("again.rs", "ThreatLists", 1),
    ("approvals.rs", "Email", 1),
    ("bin/brigalow-audit.rs", "Evidence", 3),
    ("changes.rs", "History", 1),
    ("confirm.rs", "SigningIn", 1),
    ("feeds.rs", "Siem", 1),
    ("folders.rs", "WhoIsAsking", 1),
    ("intake.rs", "Checking", 4),
    ("intake.rs", "Collected", 1),
    ("intake.rs", "History", 2),
    ("intake.rs", "Keys", 1),
    ("intake.rs", "SameBytes", 3),
    ("intake.rs", "WhoIsAsking", 2),
    ("keys.rs", "Keys", 1),
    ("log.rs", "AuditLog", 5),
    ("mail.rs", "Email", 8),
    ("main.rs", "Sweeping", 1),
    ("manage.rs", "Keys", 7),
    ("manage.rs", "SetUp", 1),
    ("notifications.rs", "Webhooks", 2),
    ("owners.rs", "HandOver", 1),
    ("owners.rs", "StillNeeded", 1),
    ("rate_limit.rs", "RateLimits", 1),
    ("refusals.rs", "WhoIsAsking", 1),
    ("register.rs", "BlockList", 1),
    ("register.rs", "Downloads", 1),
    ("register.rs", "History", 1),
    ("register.rs", "LookingAgain", 1),
    ("register.rs", "StillNeeded", 1),
    ("retention.rs", "Retention", 2),
    ("revocation.rs", "Certificates", 1),
    ("sessions.rs", "SigningIn", 1),
    ("sessions.rs", "WhoIsAsking", 1),
    ("settings.rs", "Settings", 1),
    ("siem.rs", "Siem", 1),
    ("signing.rs", "Signing", 4),
    ("signing.rs", "WhoIsAsking", 2),
    ("teams.rs", "Settings", 1),
    ("threats.rs", "ThreatLists", 4),
    ("web.rs", "Email", 1),
    ("web.rs", "Overview", 1),
    ("web.rs", "SigningIn", 3),
    ("web.rs", "Webhooks", 1),
    ("web.rs", "WhoIsAsking", 6),
];
fn sources(dir: &std::path::Path, all: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        match path.is_dir() {
            true => sources(&path, all),
            false if path.extension().is_some_and(|e| e == "rs") => all.push(path),
            false => {}
        }
    }
}
#[test]
fn every_question_about_the_whole_organisation_is_on_the_list() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![];
    sources(&root, &mut files);
    let mut found: BTreeMap<(String, String), usize> = BTreeMap::new();
    for path in files {
        let name = path.strip_prefix(&root).unwrap().to_string_lossy();
        let text = std::fs::read_to_string(&path).unwrap();
        // Tests come last in each file, and may ask for anything.
        let text = text
            .rsplit_once("\n#[cfg(test)]\n")
            .map_or(text.as_str(), |(before, _)| before);
        if name == "whole.rs" || name == "ui_tests.rs" {
            continue;
        }
        assert!(!text.contains("Why::Tests"), "{name}");
        for one in text.split("Why::").skip(1) {
            let end = one
                .find(|c: char| !c.is_alphanumeric())
                .unwrap_or(one.len());
            let key = (name.to_string(), one[..end].to_string());
            *found.entry(key).or_default() += 1;
        }
    }
    let listed = USES
        .iter()
        .map(|(file, why, n)| ((file.to_string(), why.to_string()), *n));
    let listed: BTreeMap<_, _> = listed.collect();
    for (key, n) in &found {
        assert_eq!(
            listed.get(key),
            Some(n),
            "{key:?}: look at what becomes of the answer, then put it on the list"
        );
    }
    assert_eq!(
        listed.len(),
        found.len(),
        "something on the list isn't used any more"
    );
    // And every reason is used somewhere.
    for why in Why::EVERY {
        let name = format!("{why:?}");
        assert!(
            name == "Tests" || found.keys().any(|(_, used)| *used == name),
            "{name}"
        );
    }
}
