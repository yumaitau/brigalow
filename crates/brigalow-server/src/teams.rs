//! Roles in single projects, as an administrator reads about them: who has which, where it comes from, what it lets them see, and
//! what's still missing. Nothing here decides what anybody may do. That's in `rbac.rs`, and the database keeps to it.
use crate::{
    outcome::all_of,
    users::{role_name, Group, Provider, EVERY},
    web::Result,
    AppState,
};
use brigalow_core::{
    policy::Policy,
    rbac::{Action, Principal, Role},
};
use brigalow_store::{access::User, Tenant};
use std::collections::BTreeSet;
use uuid::Uuid;

/// Every project, with its name.
pub(crate) type Names = [(Uuid, String)];

/// The roles that fit in a project, in the order people meet them.
fn roles() -> impl Iterator<Item = Role> {
    EVERY.into_iter().filter(|r| r.fits_a_project())
}
/// What they're called, for the headings above the tick boxes.
pub(crate) fn headings() -> impl Iterator<Item = &'static str> {
    roles().map(role_name)
}
/// Whether anybody here has a role in one project, or a group gives one. Until then, no page says anything about teams, except where
/// an administrator can start.
pub(crate) async fn on(state: &AppState, tenant: &Tenant) -> Result<bool> {
    Ok(settings(state, tenant.org()).next().is_some() || tenant.uses_teams().await?)
}
/// What the server's settings say: which sign-in service, and the group with its role and project.
fn settings(
    state: &AppState,
    org: Uuid,
) -> impl Iterator<Item = (&str, &crate::auth::GroupProject)> {
    let all = state.identity.iter().flat_map(|i| &i.config.authorities);
    let here = all.filter(move |a| a.org_id == org);
    here.flat_map(|a| {
        let groups = a.human.iter().flat_map(|h| &h.group_projects);
        groups.map(|g| (a.issuer.as_str(), g))
    })
}
fn name(names: &Names, project: Uuid) -> String {
    let found = names.iter().find(|(id, _)| *id == project);
    found.map_or_else(|| project.to_string(), |(_, name)| name.clone())
}
/// "Payroll", "Payroll and Finance" or "Finance, HR and Payroll".
pub(crate) fn named(names: &Names, projects: impl IntoIterator<Item = Uuid>) -> String {
    let projects: BTreeSet<Uuid> = projects.into_iter().collect();
    let mut all: Vec<String> = projects.into_iter().map(|p| name(names, p)).collect();
    all.sort_by_key(|n| n.to_lowercase());
    all_of(all)
}
fn words(roles: &[Role]) -> String {
    let all = EVERY.into_iter().filter(|r| roles.contains(r));
    all_of(all.map(|r| role_name(r).to_string()).collect())
}
/// Somebody's roles in one project, for a list.
#[derive(Clone)]
pub(crate) struct Inside {
    /// "Approver and Submitter in Payroll".
    pub says: String,
    pub source: String,
}
pub(crate) fn inside(user: &User, names: &Names, provider: &str) -> Vec<Inside> {
    let mut all: Vec<_> = user.in_projects().into_iter().collect();
    all.sort_by_key(|(project, _)| name(names, *project).to_lowercase());
    let of = |project: Uuid, from_group: bool| -> Vec<Role> {
        let there = user.projects.iter().filter(|r| r.project == project);
        there
            .filter(|r| r.from_group == from_group)
            .map(|r| r.role)
            .collect()
    };
    all.into_iter()
        .map(|(project, roles)| Inside {
            says: format!("{} in {}", words(&roles), name(names, project)),
            source: crate::users::source(&of(project, true), &of(project, false), provider),
        })
        .collect()
}
/// The same for a spreadsheet, only the ones from groups or only the others.
pub(crate) fn listed(user: &User, names: &Names, from_group: bool) -> String {
    let mut all: Vec<String> = user
        .projects
        .iter()
        .filter(|r| r.from_group == from_group)
        .map(|r| format!("{} in {}", role_name(r.role), name(names, r.project)))
        .collect();
    all.sort_by_key(|one| one.to_lowercase());
    all.join("; ")
}
/// Roles for the whole organisation that show somebody every project's files.
fn wide(user: &User) -> Vec<Role> {
    user.roles().into_iter().filter(sees_every_file).collect()
}
fn sees_every_file(role: &Role) -> bool {
    matches!(
        role,
        Role::OrgAdmin | Role::ProjectAdmin | Role::Approver | Role::Auditor
    )
}
/// Which files somebody sees, in a few words for a spreadsheet.
pub(crate) fn sees(user: &User, names: &Names) -> String {
    if user.access.blocked || !user.has_a_role() {
        return "None".into();
    }
    if !wide(user).is_empty() {
        return "Every project".into();
    }
    match seen_in(user) {
        none if none.is_empty() => "Only their own".into(),
        some => format!("{}, and their own", named(names, some)),
    }
}
/// The projects where a role shows them what others sent.
fn seen_in(user: &User) -> BTreeSet<Uuid> {
    let others = user.projects.iter().filter(|r| r.role != Role::Submitter);
    others.map(|r| r.project).collect()
}
/// What somebody's roles come to, in plain sentences. The wider of two roles counts, and that's easy to miss.
pub(crate) fn means(user: &User, names: &Names) -> Vec<String> {
    let (all, wide) = (user.roles(), wide(user));
    let inside = !user.projects.is_empty();
    let mut said = vec![];
    if !wide.is_empty() {
        let (these, it) = match wide.len() {
            1 => ("that role", "its group"),
            _ => ("those roles", "their groups"),
        };
        said.push(format!(
            "They see the files of every project, because they have {} for the whole organisation.",
            words(&wide)
        ));
        if inside {
            said.push(format!("Their roles in single projects don\u{2019}t narrow that. To keep them to those projects, take {these} away here, or take them out of {it}."));
        }
    } else if inside {
        let there = seen_in(user);
        said.push(match there.is_empty() {
            true => "They only see files that they sent themselves.".into(),
            false => format!(
                "They see every file in {}, and files that they sent themselves. Nothing else.",
                named(names, there)
            ),
        });
    }
    let sends = |r: &&brigalow_store::access::ProjectRole| r.role == Role::Submitter;
    let sends: BTreeSet<Uuid> = user
        .projects
        .iter()
        .filter(sends)
        .map(|r| r.project)
        .collect();
    let custodian = all.contains(&Role::KeyCustodian);
    if custodian {
        let nothing = [Role::Submitter, Role::Approver];
        if user.projects.iter().any(|r| nothing.contains(&r.role)) {
            said.push(
                "A key custodian can\u{2019}t upload or approve anything, in a project either."
                    .into(),
            );
        }
    } else if all.contains(&Role::Submitter) && inside {
        said.push("They can send files for every project, because they have Submitter for the whole organisation.".into());
    } else if !sends.is_empty() {
        said.push(format!("They can send files for {}.", named(names, sends)));
    }
    said
}
/// The same for somebody who reads about themselves.
pub(crate) fn to_you(said: &str) -> String {
    let words = [
        ("They ", "You "),
        (" they ", " you "),
        ("themselves", "yourself"),
        ("Their ", "Your "),
        (" them ", " you "),
        ("for them.", "for you."),
    ];
    words.iter().fold(said.to_string(), |said, (them, you)| {
        said.replace(them, you)
    })
}
/// Somebody whom nothing keeps to one project.
pub(crate) struct Wide {
    pub key: String,
    pub name: String,
    pub login: String,
    pub roles: String,
    /// Whether that shows them every project's files.
    pub every_file: bool,
    pub sees: String,
}
/// Everybody with a role for the whole organisation, whoever sees the most first. Taking those roles away is the step that keeps
/// teams apart, so the page has to say who's left.
pub(crate) fn everywhere(users: &[User], names: &Names) -> Vec<Wide> {
    let here = users
        .iter()
        .filter(|u| !u.access.blocked && !u.roles().is_empty());
    let mut all: Vec<Wide> = here
        .map(|user| {
            let roles = user.roles();
            let every_file = !wide(user).is_empty();
            // A role in a project can show them more than this one does.
            let files = match seen_in(user) {
                none if none.is_empty() => "Only their own files".into(),
                some => format!("Files in {}, and their own", named(names, some)),
            };
            Wide {
                key: crate::auth::hash(&user.actor),
                name: user.name.clone(),
                login: user.login.clone().unwrap_or_default(),
                roles: words(&roles),
                every_file,
                sees: if every_file {
                    "Every file, in every project".into()
                } else if roles.contains(&Role::KeyCustodian) {
                    format!("Every key. {files}")
                } else {
                    format!("{files}. They can send for every project")
                },
            }
        })
        .collect();
    all.sort_by_key(|w| !w.every_file);
    all
}
/// A group that gives a role for the whole organisation. Brigalow only knows who in it has signed in.
pub(crate) struct WideGroup {
    pub group: Group,
    pub role: &'static str,
    pub every_file: bool,
    pub sees: &'static str,
}
impl WideGroup {
    pub(crate) fn new(issuer: &str, id: &str, role: Role) -> Self {
        let every_file = sees_every_file(&role);
        Self {
            group: Provider::group(issuer, id),
            role: role_name(role),
            every_file,
            sees: match role {
                _ if every_file => "Every file, in every project",
                Role::KeyCustodian => "Every key",
                _ => "Only their own files. They can send for every project",
            },
        }
    }
}
/// The groups in the settings that give one, whoever's see the most first.
pub(crate) fn wide_groups(state: &AppState, org: Uuid) -> Vec<WideGroup> {
    let all = state.identity.iter().flat_map(|i| &i.config.authorities);
    let here = all.filter(|a| a.org_id == org);
    let mut all: Vec<WideGroup> = here
        .flat_map(|a| {
            let groups = a.human.iter().flat_map(|h| &h.group_roles);
            groups.map(|(id, role)| WideGroup::new(&a.issuer, id, *role))
        })
        .collect();
    all.sort_by_key(|g| !g.every_file);
    all
}
/// What's missing in each project, for somebody who looks after teams. `uploads` are the projects that files can be uploaded to, if
/// that's set up at all.
pub(crate) fn gaps(
    org: Uuid,
    users: &[User],
    names: &Names,
    uploads: Option<&[Uuid]>,
    only: Option<Uuid>,
) -> Vec<String> {
    let people: Vec<Principal> = users
        .iter()
        .filter(|u| !u.access.blocked && !u.address_moved)
        .map(|u| crate::mail::principal(org, u))
        .collect();
    let given = people.iter().flat_map(|p| &p.in_projects);
    let works =
        |roles: &[Role]| roles.contains(&Role::Submitter) || roles.contains(&Role::Approver);
    let given = given.filter(|(_, roles)| works(roles)).map(|(p, _)| *p);
    let mut projects: BTreeSet<Uuid> = given.collect();
    projects.extend(uploads.into_iter().flatten());
    projects.retain(|p| only.is_none_or(|one| one == *p));
    let count = |project: Uuid, action| {
        let can = people.iter().filter(|p| p.allows_in(action, project));
        can.count()
    };
    let with = |action: Action, n: usize| -> Vec<Uuid> {
        let these = projects.iter().copied();
        these.filter(|p| count(*p, action) == n).collect()
    };
    let takes = |p: &Uuid| uploads.is_none_or(|all| all.contains(p));
    let mut said = vec![];
    let mut say = |projects: Vec<Uuid>, before: &str, after: &str| {
        if !projects.is_empty() {
            said.push(format!("{before} {}{after}", named(names, projects)));
        }
    };
    say(
        with(Action::Approve, 0),
        "Nobody can approve in",
        ", so nothing there that needs a person can be signed.",
    );
    say(
        with(Action::Approve, 1),
        "Only one person can approve in",
        ", and they can\u{2019}t approve their own files.",
    );
    let mut nobody = with(Action::Submit, 0);
    nobody.retain(takes);
    say(
        nobody,
        "Nobody can upload to",
        ". Only a build or an API token can send files there.",
    );
    let mut off = projects.clone();
    off.retain(|p| !takes(p) && count(*p, Action::Submit) > 0);
    say(
        off.into_iter().collect(),
        "Nobody can upload to",
        " yet, because the server\u{2019}s settings don\u{2019}t name it. Whoever runs the server adds it under intake.bindings.",
    );
    said
}
/// Policies that go by a directory group, and that too few people can approve for. `policies` are the ones that files use now, each
/// with what to call it.
pub(crate) fn group_gaps(
    org: Uuid,
    users: &[User],
    policies: &[(String, Policy)],
    services: &crate::people::Services,
) -> Vec<String> {
    const HOW: &str =
        "They need the Approver role, and to have signed in since the policy was made.";
    let here = users
        .iter()
        .filter(|u| !u.access.blocked && !u.address_moved);
    let people: Vec<Principal> = here.map(|u| crate::mail::principal(org, u)).collect();
    let mut said = vec![];
    for (name, policy) in policies {
        let by_group = |r: &&brigalow_core::approvals::Rule| r.has_groups() && !r.any_reviewer();
        let Some(rule) = policy.approval.as_ref().filter(by_group) else {
            continue;
        };
        let able = people
            .iter()
            .filter(|p| p.allows_in(Action::Approve, policy.project) && rule.permits(p));
        let able: Vec<&Principal> = able.collect();
        let required = usize::from(rule.required);
        let groups = crate::manage::list_groups(&services.groups(rule));
        match able.len() {
            0 => {
                said.push(format!("Nobody can approve under the policy {name}, so nothing that needs it can be signed. It asks for people in {groups}. {HOW}"));
                continue;
            }
            1 if required == 1 => said.push(format!("Only one person can approve under the policy {name}, and they can\u{2019}t approve their own files.")),
            n if n == required => said.push(format!("Only {n} people can approve under the policy {name}, and it needs {n}. None of them can approve their own files.")),
            n if n < required => {
                let who = if n == 1 { "one person".into() } else { format!("{n} people") };
                said.push(format!("Only {who} can approve under the policy {name}, and it needs {required}. It asks for people in {groups}. {HOW}"));
            }
            _ => {}
        }
        // Otherwise nobody would notice until the people in the other groups are away.
        let empty = rule
            .groups()
            .filter(|key| !able.iter().any(|p| p.groups.iter().any(|g| g == key)));
        said.extend(empty.map(|key| {
            let group = services.group(key);
            format!("Nobody in group {group} can approve under the policy {name}. {HOW}")
        }));
    }
    said
}
/// Projects where fewer than two people could make a policy, when that takes two.
pub(crate) fn too_few(org: Uuid, users: &[User], names: &Names) -> Option<String> {
    let here = users
        .iter()
        .filter(|u| !u.access.blocked && !u.address_moved);
    let people: Vec<Principal> = here.map(|u| crate::mail::principal(org, u)).collect();
    let few = names.iter().map(|(project, _)| *project).filter(|project| {
        let able = people
            .iter()
            .filter(|p| p.allows_in(Action::ManageProject, *project));
        able.count() < 2
    });
    let few: Vec<Uuid> = few.collect();
    (!few.is_empty()).then(|| {
        format!("A new policy needs a second administrator to confirm it, and there aren\u{2019}t two for {}.", named(names, few))
    })
}
/// A group that the server's settings give a role in one project.
pub(crate) struct GroupRow {
    pub group: Group,
    pub role: &'static str,
    /// `None` if there's no such project.
    pub project: Option<String>,
}
pub(crate) fn groups(state: &AppState, org: Uuid, names: &Names) -> Vec<GroupRow> {
    let all = settings(state, org);
    let mut all: Vec<GroupRow> = all
        .map(|(issuer, one)| GroupRow {
            group: Provider::group(issuer, &one.group),
            role: role_name(one.role),
            project: names
                .iter()
                .find(|(id, _)| *id == one.project)
                .map(|(_, name)| name.clone()),
        })
        .collect();
    all.sort_by_key(|g| g.project.as_ref().map(|p| p.to_lowercase()));
    all
}
/// Projects in the settings that aren't here. Their groups give nobody anything, and nothing else would say so.
pub(crate) fn unknown(state: &AppState, org: Uuid, names: &Names) -> Vec<String> {
    let missing: BTreeSet<Uuid> = settings(state, org)
        .map(|(_, g)| g.project)
        .filter(|p| !names.iter().any(|(id, _)| id == p))
        .collect();
    let say = |id: &Uuid| {
        format!("The server\u{2019}s settings give a group a role in project {id}, and there\u{2019}s no such project. Nobody gets that role. Whoever runs the server can correct it under group_projects.")
    };
    missing.iter().map(say).collect()
}
/// Says the same in the server's own log when it starts, for whoever just changed the settings.
pub(crate) async fn check(state: &AppState) {
    let all = state.identity.iter().flat_map(|i| &i.config.authorities);
    let orgs: BTreeSet<Uuid> = all.map(|a| a.org_id).collect();
    for org in orgs {
        if settings(state, org).next().is_none() {
            continue;
        }
        let tenant = state.store.whole(org, brigalow_store::Why::Settings);
        let Ok(names) = tenant.projects().await else {
            continue;
        };
        for (_, one) in settings(state, org) {
            if !names.iter().any(|(id, _)| *id == one.project) {
                tracing::warn!(%org, project = %one.project, "group_projects names a project that isn't here, so its group gives nobody a role");
            }
        }
    }
}
/// One role in one project, as a tick box.
pub(crate) struct Cell {
    pub label: &'static str,
    /// What the form sends.
    pub value: String,
    pub on: bool,
    /// The groups that give it. Only they can take it away.
    pub groups: Option<Vec<Group>>,
}
impl Cell {
    /// The page of a group that gives it, where we know how to link to that.
    pub(crate) fn url(&self) -> Option<&String> {
        self.groups.iter().flatten().find_map(|g| g.url.as_ref())
    }
    /// What that group is called, where we don't.
    pub(crate) fn group(&self) -> Option<&String> {
        self.groups.iter().flatten().map(|g| &g.id).next()
    }
}
pub(crate) struct Project {
    pub name: String,
    pub cells: Vec<Cell>,
}
pub(crate) fn choices(user: &User, names: &Names, provider: &Provider) -> Vec<Project> {
    let has = |role, project, from_group| {
        let mut all = user.projects.iter();
        all.any(|r| r.role == role && r.project == project && r.from_group == from_group)
    };
    let mut all: Vec<Project> = names
        .iter()
        .map(|(id, name)| Project {
            name: name.clone(),
            cells: roles()
                .map(|role| Cell {
                    label: role_name(role),
                    value: format!("{id}:{}", role.as_str()),
                    on: has(role, *id, false),
                    groups: has(role, *id, true).then(|| provider.groups_in(role, *id)),
                })
                .collect(),
        })
        .collect();
    all.sort_by_key(|p| p.name.to_lowercase());
    all
}
/// Reads a tick box back.
pub(crate) fn parse(value: &str) -> Option<(Role, Uuid)> {
    let (project, role) = value.split_once(':')?;
    let role = Role::parse(role).filter(|r| r.fits_a_project())?;
    Some((role, project.parse().ok()?))
}
/// The projects where somebody can approve after a change and couldn't before, in words.
pub(crate) fn new_approver(org: Uuid, before: &User, after: &User, names: &Names) -> Vec<String> {
    let (was, now) = (
        crate::mail::principal(org, before),
        crate::mail::principal(org, after),
    );
    let new = after
        .approves_in()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|p| now.allows_in(Action::Approve, *p) && !was.allows_in(Action::Approve, *p));
    new.map(|p| format!("{} in {}", role_name(Role::Approver), name(names, p)))
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    use brigalow_store::access::{Access, ProjectRole};

    const PAYROLL: Uuid = Uuid::from_u128(1);
    const FINANCE: Uuid = Uuid::from_u128(2);
    fn names() -> Vec<(Uuid, String)> {
        vec![(PAYROLL, "Payroll".into()), (FINANCE, "Finance".into())]
    }
    /// With roles for everything, and others from a group or not.
    fn person(name: &str, wide: &[Role], inside: &[(Role, Uuid, bool)]) -> User {
        User {
            actor: name.into(),
            name: name.into(),
            login: None,
            seen_at: 0,
            group_roles: vec![],
            groups: vec![],
            groups_left_out: false,
            address_moved: false,
            access: Access {
                roles: wide.to_vec(),
                ..Access::default()
            },
            projects: inside
                .iter()
                .map(|(role, project, from_group)| ProjectRole {
                    role: *role,
                    project: *project,
                    from_group: *from_group,
                    by: "priya".into(),
                    at: 0,
                })
                .collect(),
            changed_by: None,
            changed_at: None,
        }
    }
    #[test]
    fn a_role_in_one_project_never_reads_as_if_it_counted_everywhere() {
        let says = |user: &User| means(user, &names()).join(" ");
        let kim = person(
            "kim",
            &[],
            &[
                (Role::Approver, PAYROLL, false),
                (Role::Submitter, FINANCE, true),
            ],
        );
        let said = says(&kim);
        assert!(said
            .contains("every file in Payroll, and files that they sent themselves. Nothing else"));
        assert!(said.contains("send files for Finance.") && !said.contains("whole organisation"));
        assert_eq!(sees(&kim, &names()), "Payroll, and their own");
        let rows = inside(&kim, &names(), "Entra");
        let rows: Vec<_> = rows.iter().map(|i| (&*i.says, &*i.source)).collect();
        assert_eq!(
            rows,
            [
                ("Submitter in Finance", "Managed in Entra"),
                ("Approver in Payroll", "Given in Brigalow")
            ]
        );
        assert_eq!(listed(&kim, &names(), true), "Submitter in Finance");
        assert_eq!(listed(&kim, &names(), false), "Approver in Payroll");
        // Only somebody who sends files there.
        let pat = person("pat", &[], &[(Role::Submitter, PAYROLL, false)]);
        assert!(says(&pat).contains("only see files that they sent themselves"));
        assert_eq!(sees(&pat, &names()), "Only their own");
    }
    #[test]
    fn a_wider_role_is_never_made_to_look_smaller() {
        let says = |user: &User| means(user, &names()).join(" ");
        // Approves everything, and audits one project.
        let omar = person(
            "omar",
            &[Role::Approver],
            &[(Role::Auditor, PAYROLL, false)],
        );
        let said = says(&omar);
        assert!(said.contains(
            "the files of every project, because they have Approver for the whole organisation"
        ));
        assert!(
            said.contains("don\u{2019}t narrow that") && said.contains("take that role away here")
        );
        assert_eq!(sees(&omar, &names()), "Every project");
        let you: Vec<String> = means(&omar, &names()).iter().map(|m| to_you(m)).collect();
        let you = you.join(" ");
        assert!(you.starts_with("You see the files of every project, because you have"));
        assert!(
            !you.contains("heir roles") && !you.contains("hem "),
            "{you}"
        );
        // Sends for everything, and approves in one.
        let sam = person(
            "sam",
            &[Role::Submitter],
            &[(Role::Approver, PAYROLL, false)],
        );
        let said = says(&sam);
        assert!(
            said.contains("every file in Payroll") && said.contains("send files for every project")
        );
        // The restriction on a custodian wins in a project too.
        let cara = person(
            "cara",
            &[Role::KeyCustodian],
            &[(Role::Approver, PAYROLL, false)],
        );
        assert!(says(&cara).contains("upload or approve anything, in a project either"));
        // It does show her that project's files.
        assert!(says(&cara).contains("every file in Payroll") && !says(&cara).contains("can send"));
        let all = everywhere(
            &[
                sam,
                cara,
                omar,
                person("kim", &[], &[(Role::Approver, PAYROLL, false)]),
            ],
            &names(),
        );
        let all: Vec<_> = all.iter().map(|w| (&*w.name, &*w.sees)).collect();
        assert_eq!(
            all,
            [
                ("omar", "Every file, in every project"),
                (
                    "sam",
                    "Files in Payroll, and their own. They can send for every project"
                ),
                ("cara", "Every key. Files in Payroll, and their own"),
            ]
        );
    }
    #[test]
    fn each_project_is_checked_for_who_can_work_in_it() {
        let org = Uuid::from_u128(9);
        let team = [
            person("kim", &[], &[(Role::Approver, PAYROLL, false)]),
            person("pat", &[], &[(Role::Submitter, PAYROLL, false)]),
            // Has the role there, and can't use it.
            person(
                "cara",
                &[Role::KeyCustodian],
                &[(Role::Approver, PAYROLL, false)],
            ),
        ];
        let both = [PAYROLL, FINANCE];
        let say = |users: &[User], only| gaps(org, users, &names(), Some(&both), only);
        let all = say(&team, None);
        assert_eq!(all.len(), 3, "{all:?}");
        assert!(all[0].starts_with("Nobody can approve in Finance,"));
        assert!(all[1].starts_with("Only one person can approve in Payroll,"));
        assert!(all[2].starts_with("Nobody can upload to Finance."));
        assert_eq!(say(&team, Some(PAYROLL)).len(), 1);
        // Somebody for the whole organisation counts in each.
        let mut more = team.to_vec();
        more.push(person("omar", &[Role::Approver], &[]));
        let all = say(&more, None);
        assert!(all[0].starts_with("Only one person can approve in Finance,") && all.len() == 2);
        // A blocked person doesn't, and neither does a leaver whose address is somebody else's now.
        more[3].access.blocked = true;
        more[0].address_moved = true;
        assert!(say(&more, None)[0].starts_with("Nobody can approve in Finance and Payroll,"));
        // People who may upload to a project that the server doesn't take files for.
        let all = gaps(org, &team, &names(), Some(&[FINANCE]), Some(PAYROLL));
        assert!(
            all[1]
                .contains("Payroll yet, because the server\u{2019}s settings don\u{2019}t name it"),
            "{all:?}"
        );
        // Two people for a policy, also if one of them only looks after that project.
        let mut admins = vec![person("priya", &[Role::OrgAdmin], &[])];
        admins.push(person("pia", &[], &[(Role::ProjectAdmin, PAYROLL, false)]));
        let few = too_few(org, &admins, &names()).unwrap();
        assert!(
            few.ends_with("there aren\u{2019}t two for Finance."),
            "{few}"
        );
    }
    /// AT-APR-09
    #[test]
    fn a_policy_that_goes_by_a_group_is_checked_for_who_is_in_it() {
        use brigalow_core::approvals::{group_entry, group_key, Rule};
        const IDP: &str = "https://idp.test";
        let org = Uuid::from_u128(9);
        let services = crate::people::Services(vec![(IDP.into(), "entra".into())]);
        let policy = |approvers: Vec<String>, required| {
            let mut policy = crate::ui_tests::any_policy("payroll-reviewed", PAYROLL);
            policy.approval = Some(Rule {
                approvers,
                required,
                ttl_seconds: 60,
            });
            [("payroll-reviewed".to_string(), policy)]
        };
        let member = |name: &str, project: Uuid, group: &str| User {
            groups: vec![group_key(IDP, group)],
            ..person(name, &[], &[(Role::Approver, project, false)])
        };
        let say = |users: &[User], groups: &[&str], required| {
            let groups = groups.iter().map(|g| group_entry(IDP, g)).collect();
            group_gaps(org, users, &policy(groups, required), &services)
        };
        let mut team = vec![
            // An approver in another project, one who isn't in the group, and one without the role.
            member("fay", FINANCE, "pay"),
            member("sam", PAYROLL, "other"),
            User {
                groups: vec![group_key(IDP, "pay")],
                ..person("pat", &[], &[(Role::Submitter, PAYROLL, false)])
            },
        ];
        let none = say(&team, &["pay"], 1);
        assert_eq!(none.len(), 1, "{none:?}");
        assert!(none[0].starts_with("Nobody can approve under the policy payroll-reviewed,"));
        assert!(none[0].contains("people in group pay.") && !none[0].contains(IDP));
        team.push(member("kim", PAYROLL, "pay"));
        let one = say(&team, &["pay"], 1);
        assert!(
            one[0].starts_with("Only one person can approve under"),
            "{one:?}"
        );
        let short = say(&team, &["pay"], 2);
        assert!(
            short[0].contains("and it needs 2. It asks for"),
            "{short:?}"
        );
        team.push(member("lee", PAYROLL, "pay"));
        assert!(say(&team, &["pay"], 1).is_empty());
        let exact = say(&team, &["pay"], 2);
        assert!(
            exact[0].starts_with("Only 2 people can approve"),
            "{exact:?}"
        );
        // Enough altogether, and nobody in one of them.
        let empty = say(&team, &["pay", "night"], 1);
        assert_eq!(empty.len(), 1, "{empty:?}");
        assert!(empty[0].starts_with("Nobody in group night can approve under"));
        // A blocked person doesn't count, and a policy that goes by the role is somebody else's check.
        team[3].access.blocked = true;
        assert_eq!(say(&team, &["pay"], 1).len(), 1);
        let anyone = policy(vec!["role:approver".into()], 9);
        assert!(group_gaps(org, &team, &anyone, &services).is_empty());
    }
    #[test]
    fn moving_to_a_team_is_no_new_power_and_a_new_team_is() {
        let org = Uuid::from_u128(9);
        let there = |project| [(Role::Approver, project, false)];
        let wide = person("kim", &[Role::Approver], &[]);
        let payroll = person("kim", &[], &there(PAYROLL));
        let finance = person("kim", &[], &there(FINANCE));
        let new = |before, after| new_approver(org, before, after, &names());
        assert!(new(&wide, &payroll).is_empty());
        assert_eq!(new(&payroll, &finance), ["Approver in Finance"]);
        assert!(new(&payroll, &payroll).is_empty());
    }
    #[test]
    fn a_tick_box_only_reads_back_roles_that_fit() {
        let value = |role: &str| format!("{PAYROLL}:{role}");
        assert_eq!(parse(&value("auditor")), Some((Role::Auditor, PAYROLL)));
        for wrong in [
            value("org_admin"),
            value("key_custodian"),
            value(""),
            "auditor".into(),
            "x:auditor".into(),
        ] {
            assert_eq!(parse(&wrong), None, "{wrong}");
        }
    }
}
