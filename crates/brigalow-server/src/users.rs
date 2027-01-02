//! Who can use Brigalow, for administrators. Roles from the identity provider's groups are shown but
//! can only be changed there. Nobody can change their own access.
use crate::intake::Takes;
use crate::{
    auth,
    log::cell,
    outcome::When,
    people::People,
    teams,
    web::{self, Result, Shell, WebError},
    AppState,
};
use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    Form,
};
use brigalow_core::{
    intake::{FILE_TYPES, MACROS, PROGRAMS},
    rbac::{Action, Principal, Role},
};
use brigalow_store::{
    access::{Access, User, MOST_PEOPLE},
    identity::{Credential, Token},
};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

pub(crate) struct Row {
    pub key: String,
    pub name: String,
    pub login: String,
    pub roles: String,
    /// Roles in single projects, each with where it comes from.
    pub inside: Vec<teams::Inside>,
    /// Where the roles are managed.
    pub source: String,
    pub status: &'static str,
    pub tone: &'static str,
    pub seen: When,
    /// Their groups weren't listed, because they're in too many.
    pub left_out: bool,
}
#[derive(Template)]
#[template(path = "users.html")]
pub(crate) struct ListTemplate {
    pub shell: Shell,
    pub search: String,
    pub waiting: Vec<Row>,
    pub people: Vec<Row>,
    /// What an access review should put right. Left out of a search.
    pub gaps: Vec<String>,
    /// There are more people than Brigalow lists.
    pub cut_short: bool,
    /// API tokens that haven't ended or been turned off. Left out of a search, which is for people.
    pub tokens: Vec<TokenRow>,
    /// Builds that need no token, because their build system says who they are. Also left out of a search.
    pub builds: Vec<BuildRow>,
    /// The projects to choose from, once anybody has a role in one.
    pub projects: Vec<(Uuid, String)>,
    /// The one that's chosen, and its name.
    pub project: Option<(Uuid, String)>,
    /// Everybody with a role for the whole organisation, once there are teams.
    pub wide: Vec<teams::Wide>,
    /// The groups that give one. Somebody in them who has never signed in isn't among `wide`, and will be the day they do.
    pub wide_groups: Vec<teams::WideGroup>,
    /// Groups that give a role in one project.
    pub groups: Vec<teams::GroupRow>,
}
impl ListTemplate {
    /// How many see every project's files.
    fn see_everything(&self) -> usize {
        self.wide.iter().filter(|w| w.every_file).count()
    }
    /// How many groups let everybody in them do that.
    fn groups_see_everything(&self) -> usize {
        self.wide_groups.iter().filter(|g| g.every_file).count()
    }
    fn chosen(&self, id: &Uuid) -> bool {
        self.project.as_ref().is_some_and(|(p, _)| p == id)
    }
    /// Whether the list is only some of the people.
    fn narrowed(&self) -> bool {
        !self.search.is_empty() || self.project.is_some()
    }
}
/// A build that the settings file trusts.
pub(crate) struct BuildRow {
    /// What the settings call the build system.
    pub system: String,
    /// The branch or tag it has to run from. None if the rule doesn't say, so any would do.
    pub branch: Option<String>,
    /// Everything else its identity has to say, in words.
    pub rest: Vec<(String, String)>,
    pub project: String,
    pub policy: String,
    /// Uploads are signed under another one now, so nothing it sends can be.
    pub old_policy: bool,
}
impl BuildRow {
    pub(crate) fn new(
        system: &str,
        rule: &crate::auth::WorkloadRule,
        projects: &[(Uuid, String)],
        policies: &[(Uuid, String)],
        in_use: &[String],
    ) -> Self {
        let named = |all: &[(Uuid, String)], id: Uuid| {
            let found = all.iter().find(|(i, _)| *i == id);
            found.map_or_else(|| id.to_string(), |(_, name)| name.clone())
        };
        let is_branch = |claim: &str| matches!(claim, "ref" | "rpo_ref");
        let policy = named(policies, rule.policy);
        Self {
            system: system.into(),
            branch: rule
                .claims
                .iter()
                .find(|(claim, _)| is_branch(claim))
                .map(|(_, value)| match value.strip_prefix("refs/tags/") {
                    Some(tag) => format!("tag {tag}"),
                    None => value.strip_prefix("refs/heads/").unwrap_or(value).into(),
                }),
            rest: rule
                .claims
                .iter()
                .filter(|(claim, _)| !is_branch(claim))
                .map(|(claim, value)| (crate::log::claim_name(claim).into(), value.clone()))
                .collect(),
            project: named(projects, rule.project),
            old_policy: !in_use.is_empty() && !in_use.contains(&policy),
            policy,
        }
    }
}
pub(crate) struct TokenRow {
    pub id: Uuid,
    pub owner: String,
    pub project: String,
    pub policy: String,
    /// Uploads are signed under another one now, so nothing it sends can be.
    pub old_policy: bool,
    pub ends: When,
    pub used: Option<When>,
    pub use_recorded: bool,
    /// Finds what it did in the audit log.
    pub actor: String,
    /// Whoever made it isn't an administrator now.
    pub paused: bool,
}
impl TokenRow {
    /// `in_use` has the policies that uploads are signed under now.
    pub(crate) fn new(token: &Token, people: &People, in_use: &[String]) -> Self {
        let owner = token.owner.as_deref().map(|o| people.short(o));
        Self {
            id: token.id,
            owner: owner.unwrap_or_else(|| "Not recorded".into()),
            project: token.project.clone(),
            policy: token.policy.clone(),
            old_policy: !in_use.is_empty() && !in_use.contains(&token.policy),
            ends: When(token.ends),
            used: token.used.map(When),
            use_recorded: token.use_recorded,
            actor: token.actor.clone(),
            paused: token.paused,
        }
    }
}
/// A role as a tick box.
pub(crate) struct Choice {
    pub value: &'static str,
    pub label: &'static str,
    pub detail: &'static str,
    pub on: bool,
}
/// A role that a group in the identity provider gives, which only that group can take away.
pub(crate) struct GroupRole {
    pub label: &'static str,
    pub detail: &'static str,
    pub groups: Vec<Group>,
}
pub(crate) struct Group {
    pub id: String,
    /// The group's own page, where we know how to link to it.
    pub url: Option<String>,
}
/// The identity provider someone signs in with, in words, and which groups give which role.
#[derive(Clone)]
pub(crate) struct Provider {
    pub name: &'static str,
    entra: bool,
    group_roles: std::collections::BTreeMap<String, Role>,
    group_projects: Vec<auth::GroupProject>,
}
impl Provider {
    pub(crate) fn new(
        issuer: &str,
        group_roles: &std::collections::BTreeMap<String, Role>,
    ) -> Self {
        let entra = issuer.starts_with("https://login.microsoftonline.com/");
        Self {
            name: if entra {
                "Microsoft Entra ID"
            } else {
                "your sign-in service"
            },
            entra,
            group_roles: group_roles.clone(),
            group_projects: vec![],
        }
    }
    pub(crate) fn with_projects(mut self, group_projects: &[auth::GroupProject]) -> Self {
        self.group_projects = group_projects.to_vec();
        self
    }
    /// The one this person uses, or the organisation's first.
    pub(crate) fn of(state: &AppState, org: Uuid, actor: &str) -> Self {
        let issuer = serde_json::from_str::<(String, String)>(actor).map(|(issuer, _)| issuer);
        let mut people = state
            .identity
            .iter()
            .flat_map(|i| &i.config.authorities)
            .filter(|a| a.org_id == org && a.human.is_some());
        let first = people.clone().next();
        let theirs = people.find(|a| issuer.as_ref().is_ok_and(|i| *i == a.issuer));
        match theirs.or(first).and_then(|a| Some((a, a.human.as_ref()?))) {
            Some((a, human)) => {
                Self::new(&a.issuer, &human.group_roles).with_projects(&human.group_projects)
            }
            None => Self::new("", &Default::default()),
        }
    }
    fn groups(&self, role: Role) -> Vec<Group> {
        self.group_roles
            .iter()
            .filter(|(_, r)| **r == role)
            .map(|(id, _)| Self::link(self.entra, id))
            .collect()
    }
    /// The groups that give a role in one project.
    pub(crate) fn groups_in(&self, role: Role, project: Uuid) -> Vec<Group> {
        let these = self.group_projects.iter();
        these
            .filter(|g| g.role == role && g.project == project)
            .map(|g| Self::link(self.entra, &g.group))
            .collect()
    }
    /// A group of the service with this issuer.
    pub(crate) fn group(issuer: &str, id: &str) -> Group {
        Self::link(Self::new(issuer, &Default::default()).entra, id)
    }
    fn link(entra: bool, id: &str) -> Group {
        Group {
            id: id.into(),
            url: (entra && id.parse::<Uuid>().is_ok()).then(|| {
                format!("https://portal.azure.com/#view/Microsoft_AAD_IAM/GroupDetailsMenuBlade/~/Overview/groupId/{id}/menuId/")
            }),
        }
    }
}
#[derive(Template)]
#[template(path = "user.html")]
pub(crate) struct UserTemplate {
    pub shell: Shell,
    pub row: Row,
    pub is_self: bool,
    /// What the identity provider is called.
    pub provider: &'static str,
    /// Roles they have from groups there.
    pub from_groups: Vec<GroupRole>,
    /// The role that can only come from there, when they don't have it.
    pub custodian: Option<GroupRole>,
    /// Roles that can be given and taken away here.
    pub roles: Vec<Choice>,
    pub file_types: Vec<Choice>,
    pub blocked: bool,
    pub changed: Option<(String, When)>,
    /// What just happened, as a heading and a sentence.
    pub done: Option<(String, &'static str)>,
    /// The policy for risky scripts names its reviewers, so the Approver role isn't enough.
    pub named_reviewers: bool,
    /// How many API tokens they made that still work. They work only while this person is an administrator.
    pub tokens: usize,
    /// And how many would, if they were one again.
    pub paused: usize,
    /// How many signed files they look after, and who could have those instead.
    pub owns: usize,
    pub heirs: Vec<crate::owners::Heir>,
    /// How many were just handed over.
    pub handed: Option<usize>,
    /// Every project, with a tick box for each role in it.
    pub projects: Vec<teams::Project>,
    /// Whether anybody here has a role in one project. Until then, that part of the page is closed.
    pub teams: bool,
    /// What their roles come to, once there are teams.
    pub means: Vec<String>,
    /// What they had when this page was made.
    pub as_opened: String,
}
/// In the order people meet them.
pub(crate) const EVERY: [Role; 6] = [
    Role::Submitter,
    Role::Approver,
    Role::Auditor,
    Role::ProjectAdmin,
    Role::OrgAdmin,
    Role::KeyCustodian,
];
pub(crate) fn role_name(role: Role) -> &'static str {
    match role {
        Role::OrgAdmin => "Administrator",
        Role::KeyCustodian => "Key custodian",
        Role::ProjectAdmin => "Project administrator",
        Role::Approver => "Approver",
        Role::Submitter => "Submitter",
        Role::Auditor => "Auditor",
    }
}
pub(crate) fn type_name(kind: &str) -> &'static str {
    match kind {
        "ps1" => "Scripts (.ps1)",
        "psm1" => "Modules (.psm1)",
        "ps1xml" => "Formatting files (.ps1xml)",
        MACROS => "Office files with macros (.docm, .xlsm, .pptm and others)",
        PROGRAMS => "Programs and installers (.exe, .dll, .ocx and .msi)",
        _ => "Module manifests (.psd1)",
    }
}
/// ".psm1" or ".psm1, .psd1 and Office macro", to go before "files" in a sentence.
pub(crate) fn endings(types: &[String]) -> String {
    let mut types: Vec<_> = types
        .iter()
        .map(|t| match t.as_str() {
            MACROS => "Office macro".to_string(),
            PROGRAMS => "program".to_string(),
            t => format!(".{t}"),
        })
        .collect();
    let last = types.pop().unwrap_or_default();
    match types.is_empty() {
        true => last,
        false => format!("{} and {last}", types.join(", ")),
    }
}
/// The types an administrator can choose from. There's no choice to make about ones that are turned off.
fn file_types(takes: Takes) -> impl Iterator<Item = &'static str> {
    let shown = move |t: &&str| match *t {
        MACROS => takes.macros,
        PROGRAMS => takes.programs,
        _ => true,
    };
    FILE_TYPES.into_iter().filter(shown)
}
pub(crate) fn role_detail(role: Role) -> &'static str {
    match role {
        Role::Submitter => "Uploads files and downloads the signed copies.",
        Role::Approver => "Reads anything the checks can\u{2019}t clear, and approves or rejects it. Never their own.",
        Role::Auditor => "Reads everything, including the audit log. Changes nothing.",
        Role::ProjectAdmin => "Creates projects and signing policies.",
        Role::OrgAdmin => "Manages users and projects, and reads the audit log.",
        Role::KeyCustodian => "Manages signing keys. Can\u{2019}t upload or approve anything.",
    }
}
/// Where somebody's roles are managed, if their groups give them some and an administrator gave them others.
pub(crate) fn source(groups: &[Role], given: &[Role], provider: &str) -> String {
    let here: Vec<_> = given.iter().filter(|r| !groups.contains(r)).collect();
    match (groups.is_empty(), here.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("Managed in {provider}"),
        (true, false) => "Given in Brigalow".into(),
        (false, false) => {
            let here: Vec<_> = here.into_iter().map(|r| role_name(*r)).collect();
            format!(
                "{} given in Brigalow, the rest managed in {provider}",
                here.join(" and ")
            )
        }
    }
}
pub(crate) fn row(user: &User, names: &teams::Names, provider: &str) -> Row {
    let roles = user.roles();
    let (status, tone) = if user.access.blocked {
        ("Blocked", "bad")
    } else if !user.has_a_role() {
        ("Waiting for access", "warn")
    } else {
        ("Has access", "ok")
    };
    Row {
        key: auth::hash(&user.actor),
        name: user.name.clone(),
        login: user.login.clone().unwrap_or_default(),
        roles: if roles.is_empty() && user.has_a_role() {
            String::new()
        } else if roles.is_empty() {
            "None".into()
        } else {
            roles
                .iter()
                .map(|r| match &user.access.file_types {
                    Some(types) if *r == Role::Submitter && types.is_empty() => {
                        "Submitter (no file types)".into()
                    }
                    Some(types) if *r == Role::Submitter => {
                        format!("Submitter ({} only)", endings(types))
                    }
                    _ => role_name(*r).into(),
                })
                .collect::<Vec<_>>()
                .join(", ")
        },
        inside: teams::inside(user, names, provider),
        source: source(&user.group_roles, &user.access.roles, provider),
        status,
        tone,
        seen: When(user.seen_at),
        left_out: user.groups_left_out,
    }
}
async fn admin(state: &AppState, headers: &HeaderMap, org: Uuid) -> Result<Credential> {
    let session = web::session(state, headers, org).await?;
    if !session.principal.allows(Action::ManageIdentity) {
        return Err(WebError(StatusCode::FORBIDDEN));
    }
    Ok(session)
}
fn html(page: std::result::Result<String, askama::Error>) -> Result<Html<String>> {
    page.map(Html)
        .map_err(|_| WebError(StatusCode::INTERNAL_SERVER_ERROR))
}
#[derive(Default, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    q: String,
    /// Empty for every project.
    #[serde(default)]
    project: String,
}
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    Query(query): Query<ListQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = admin(&state, &headers, org).await?;
    let wanted = query.q.trim().to_lowercase();
    let tenant = state.store.acting_for(&session.principal);
    let rows = tenant.users().await?;
    let cut_short = cut_short(&rows);
    let mut names = tenant.projects().await?;
    names.sort_by_key(|(_, name)| name.to_lowercase());
    let on = teams::on(&state, &tenant).await?;
    let project = match query.project.as_str() {
        "" => None,
        id => {
            let id = id.parse::<Uuid>().ok();
            let found = names.iter().find(|(p, _)| Some(*p) == id).cloned();
            Some(found.ok_or(WebError(StatusCode::NOT_FOUND))?)
        }
    };
    let only = project.as_ref().map(|(id, _)| *id);
    let few = match state.portal.second_person {
        true => crate::second::too_few(org, &rows, on.then_some(&names[..])),
        false => vec![],
    };
    let uploads = state.intake.as_ref().map(|s| s.projects(org));
    let uploads = uploads.as_deref().filter(|all| !all.is_empty());
    let mut gaps = match (wanted.is_empty(), only) {
        (true, None) => {
            let mut all = gaps(&rows, on);
            if on {
                all.extend(teams::gaps(org, &rows, &names, uploads, None));
                all.extend(teams::unknown(&state, org, &names));
            }
            all
        }
        (true, Some(_)) => teams::gaps(org, &rows, &names, uploads, only),
        _ => vec![],
    };
    if wanted.is_empty() {
        let p = &session.principal;
        let policies = crate::intake::reviewing_policies(&state, p, &names, only).await?;
        let services = crate::people::Services::of(&state, org);
        gaps.extend(teams::group_gaps(org, &rows, &policies, &services));
    }
    let wide = match on && wanted.is_empty() {
        true => teams::everywhere(&rows, &names),
        false => vec![],
    };
    let wide_groups = match on && wanted.is_empty() {
        true => teams::wide_groups(&state, org),
        false => vec![],
    };
    let rows = rows
        .iter()
        .filter(|u| only.is_none_or(|p| u.projects.iter().any(|r| r.project == p)))
        .map(|u| row(u, &names, Provider::of(&state, org, &u.actor).name))
        .filter(|r| {
            let inside = r.inside.iter().map(|i| &i.says);
            wanted.is_empty()
                || [&r.name, &r.login, &r.roles]
                    .into_iter()
                    .chain(inside)
                    .any(|v| v.to_lowercase().contains(&wanted))
        });
    let (waiting, people) = rows.partition(|r| r.tone == "warn");
    let everything = wanted.is_empty() && only.is_none();
    let tokens = match everything {
        true => state.store.acting_for(&session.principal).tokens().await?,
        false => vec![],
    };
    let owners = tokens.iter().filter_map(|t| t.owner.as_deref());
    let viewer = &session.principal.actor;
    let named = People::load(&state.store.acting_for(&session.principal), viewer, owners).await?;
    let in_use: Vec<String> = crate::intake::policies_in_use(&state, org)
        .into_iter()
        .map(|(_, name, _)| name)
        .collect();
    let trusted: Vec<_> = state
        .identity
        .iter()
        .flat_map(|identity| &identity.config.authorities)
        .filter(|a| a.org_id == org && everything)
        .flat_map(|a| a.workloads.iter().map(|rule| (a.name.as_str(), rule)))
        .collect();
    let policies = match trusted.is_empty() {
        true => vec![],
        false => {
            let tenant = state.store.acting_for(&session.principal);
            let policies = tenant.policies().await?.into_iter();
            policies.map(|p| (p.id, p.name)).collect()
        }
    };
    if everything {
        gaps.extend(crate::sessions::too_long(state.portal.lock));
        gaps.extend(few);
    }
    html(
        ListTemplate {
            shell: Shell::load(&state, org, &session, "users").await?,
            search: query.q.trim().into(),
            waiting,
            people,
            gaps,
            cut_short,
            tokens: tokens
                .iter()
                .map(|t| TokenRow::new(t, &named, &in_use))
                .collect(),
            builds: trusted
                .iter()
                .map(|(system, rule)| BuildRow::new(system, rule, &names, &policies, &in_use))
                .collect(),
            groups: match everything {
                true => teams::groups(&state, org, &names),
                false => vec![],
            },
            projects: if on { names } else { vec![] },
            project,
            wide,
            wide_groups,
        }
        .render(),
    )
}
/// What's wrong with who has which role, for everyone who can sign in. With `teams`, each project needs approvers of its own, and
/// `teams::gaps` looks for those.
pub(crate) fn gaps(users: &[User], teams: bool) -> Vec<String> {
    let with = |role: Role| {
        users
            .iter()
            .filter(move |u| !u.access.blocked && !u.address_moved && u.roles().contains(&role))
    };
    let mut gaps = vec![];
    if with(Role::OrgAdmin).count() == 1 {
        gaps.push("Only one person is an administrator. Nobody can change their own access, so a second one is the way back in.".into());
    }
    match with(Role::Approver).count() {
        _ if teams => {}
        0 => {
            gaps.push("Nobody is an approver, so nothing that needs a person can be signed.".into())
        }
        1 => gaps.push(
            "Only one person is an approver, and they can\u{2019}t approve their own files.".into(),
        ),
        _ => {}
    }
    for user in with(Role::OrgAdmin).filter(|u| u.roles().contains(&Role::KeyCustodian)) {
        gaps.push(format!("{} is both an administrator and a key custodian. Give one of those jobs to someone else.", user.name));
    }
    for user in users
        .iter()
        .filter(|u| u.address_moved && !u.access.blocked && u.has_a_role())
    {
        gaps.push(format!("{} still has a role, but someone else signs in as {} now. If {0} has left, block them on their page. Brigalow doesn\u{2019}t email them meanwhile.", user.name, user.login.as_deref().unwrap_or_default()));
    }
    gaps
}
/// Whether there are people that `users` left out.
fn cut_short(users: &[User]) -> bool {
    i64::try_from(users.len()).is_ok_and(|n| n >= MOST_PEOPLE)
}
/// What to say when there are.
pub(crate) const CUT_SHORT: &str = "Only 5,000 people are listed: everyone who has been given access or blocked, then whoever signed in last.";
/// Whether somebody can upload at all, wherever that is.
fn submits(user: &User) -> bool {
    let inside = user.projects.iter().map(|r| r.role);
    let mut all = user.roles().into_iter().chain(inside);
    all.any(|r| r == Role::Submitter)
}
/// Only there once somebody has a role in one project, and last, so that nothing else moves.
const TEAM_HEADINGS: [&str; 3] = [
    "Roles in one project from groups",
    "Roles in one project given in Brigalow",
    "Whose files they can see",
];
/// The list, for a review of who has access.
const HEADINGS: [&str; 11] = [
    "Name",
    "Sign-in name",
    "Access",
    "Roles from groups",
    "Roles given in Brigalow",
    "Types of file they can upload",
    "Working API tokens they made",
    "Last signed in (UTC)",
    "Days since then",
    "Access last changed (UTC)",
    "Changed by",
];
pub(crate) fn sheet(
    users: &[User],
    tokens: &[Token],
    people: &People,
    provider: &dyn Fn(&User) -> &'static str,
    takes: Takes,
    now: i64,
    teams: Option<&teams::Names>,
) -> String {
    let names = |roles: &[Role]| -> String {
        let of = EVERY.into_iter().filter(|r| roles.contains(r));
        of.map(role_name).collect::<Vec<_>>().join(", ")
    };
    let line = |cells: &[String]| {
        let cells: Vec<_> = cells.iter().map(|c| cell(c)).collect();
        cells.join(",") + "\r\n"
    };
    // Excel needs the mark at the start to read names that aren't in English.
    let mut headings = HEADINGS.map(String::from).to_vec();
    if teams.is_some() {
        headings.extend(TEAM_HEADINGS.map(String::from));
    }
    let mut out = String::from("\u{feff}") + &line(&headings);
    for user in users {
        let row = row(user, &[], provider(user));
        let submits = submits(user);
        let types: Vec<_> = file_types(takes)
            .filter(|t| {
                let chosen = user.access.file_types.as_ref();
                submits && chosen.is_none_or(|c| c.iter().any(|c| c == t))
            })
            .map(type_name)
            .collect();
        let groups = names(&user.group_roles);
        let mut cells = vec![
            row.name,
            row.login,
            row.status.into(),
            match groups.is_empty() {
                true => groups,
                false => format!("{groups} ({})", provider(user)),
            },
            names(&user.access.roles),
            match submits && types.is_empty() {
                true => "None".into(),
                false => types.join("; "),
            },
            tokens
                .iter()
                .filter(|t| !t.paused && t.owner.as_ref() == Some(&user.actor))
                .count()
                .to_string(),
            row.seen.plain(),
            ((now - user.seen_at).max(0) / 86_400).to_string(),
            user.changed_at
                .map(|at| When(at).plain())
                .unwrap_or_default(),
            user.changed_by
                .as_deref()
                .map(|by| people.full(by))
                .unwrap_or_default(),
        ];
        if let Some(names) = teams {
            let groups = match teams::listed(user, names, true) {
                none if none.is_empty() => none,
                some => format!("{some} ({})", provider(user)),
            };
            cells.extend([
                groups,
                teams::listed(user, names, false),
                teams::sees(user, names),
            ]);
        }
        out += &line(&cells);
    }
    if cut_short(users) {
        out += &line(&[CUT_SHORT.into()]);
    }
    out
}
/// Everyone, whatever the page is searching for. A review that left someone out wouldn't be one.
pub async fn export(
    State(state): State<AppState>,
    Path(org): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Response> {
    let session = admin(&state, &headers, org).await?;
    let tenant = state.store.acting_for(&session.principal);
    let users = tenant.users().await?;
    // Nobody is "You" in a file that gets passed on.
    let by = users.iter().filter_map(|u| u.changed_by.as_deref());
    let people = People::load(&tenant, "", by).await?;
    let provider = |u: &User| Provider::of(&state, org, &u.actor).name;
    let takes = crate::intake::takes(&state, org);
    let tokens = tenant.tokens().await?;
    let names = match teams::on(&state, &tenant).await? {
        true => Some(tenant.projects().await?),
        false => None,
    };
    let names = names.as_deref();
    let text = sheet(
        &users,
        &tokens,
        &people,
        &provider,
        takes,
        auth::now(),
        names,
    );
    let text = crate::marking::rows(text, state.portal.marking, true);
    let actor = &session.principal.actor;
    tenant
        .record(actor, "access.exported", &org.to_string(), Value::Null)
        .await?;
    crate::log::made(&state, org, actor, "brigalow-users.csv", text.as_bytes()).await?;
    let name = "attachment; filename=\"brigalow-users.csv\"";
    let headers = [
        (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
        (header::CONTENT_DISPOSITION, name),
    ];
    Ok((headers, text).into_response())
}
async fn find(state: &AppState, by: &Principal, key: &str) -> Result<User> {
    let users = state.store.acting_for(by).users().await?;
    users
        .into_iter()
        .find(|u| auth::hash(&u.actor) == key)
        .ok_or(WebError(StatusCode::NOT_FOUND))
}
#[derive(Default, Deserialize)]
pub struct UserQuery {
    #[serde(default)]
    done: String,
    handed: Option<usize>,
}
/// Says what the last action did. Anything unexpected in the address says nothing.
pub(crate) fn done(action: &str, name: &str) -> Option<(String, &'static str)> {
    Some(match action {
        "save" => (
            "Saved".into(),
            "They\u{2019}ve been signed out, so it applies the next time they open Brigalow.",
        ),
        "block" => (
            format!("{name} is blocked"),
            "They\u{2019}ve been signed out and can\u{2019}t get back in. API tokens they made no longer work.",
        ),
        "unblock" => (
            format!("{name} is unblocked"),
            "They can sign in again. API tokens they made before stay off, so they\u{2019}ll need new ones.",
        ),
        "sign_out" => (
            format!("{name} is signed out everywhere"),
            "They can sign in again.",
        ),
        _ => return None,
    })
}
pub async fn page(
    State(state): State<AppState>,
    Path((org, key)): Path<(Uuid, String)>,
    Query(query): Query<UserQuery>,
    headers: HeaderMap,
) -> Result<Html<String>> {
    let session = admin(&state, &headers, org).await?;
    let user = find(&state, &session.principal, &key).await?;
    let changed_by = match &user.changed_by {
        Some(by) => {
            let tenant = state.store.acting_for(&session.principal);
            let actors = std::iter::once(by.as_str());
            let people =
                crate::people::People::load(&tenant, &session.principal.actor, actors).await?;
            Some(people.mention(by))
        }
        None => None,
    };
    let shell = Shell::load(&state, org, &session, "users").await?;
    let is_self = user.actor == session.principal.actor;
    let provider = Provider::of(&state, org, &user.actor);
    let takes = crate::intake::takes(&state, org);
    let names = state
        .store
        .acting_for(&session.principal)
        .projects()
        .await?;
    let on = shell.teams;
    let mut page = view(shell, &user, is_self, changed_by, &provider, takes);
    page.in_projects(&user, &names, &provider, on);
    page.done = done(&query.done, &user.name);
    page.named_reviewers = crate::intake::names_reviewers(&state, &session.principal).await?;
    let tokens = state.store.acting_for(&session.principal).tokens().await?;
    let theirs = |t: &&Token| t.owner.as_ref() == Some(&user.actor);
    let (paused, working): (Vec<_>, Vec<_>) = tokens.iter().filter(theirs).partition(|t| t.paused);
    (page.tokens, page.paused) = (working.len(), paused.len());
    if page.shell.scripts {
        let tenant = state.store.acting_for(&session.principal);
        page.owns = tenant.owned(std::slice::from_ref(&user.actor)).await?.len();
        if page.owns > 0 {
            page.heirs = crate::owners::heirs(org, &tenant.users().await?, &[]);
            page.heirs.retain(|h| h.key != page.row.key);
        }
        page.handed = query.handed;
    }
    html(page.render())
}
impl UserTemplate {
    /// Their roles in single projects, and what all of them come to.
    pub(crate) fn in_projects(
        &mut self,
        user: &User,
        names: &teams::Names,
        provider: &Provider,
        on: bool,
    ) {
        self.projects = teams::choices(user, names, provider);
        self.teams = on;
        if on && user.has_a_role() && !user.access.blocked {
            self.means = teams::means(user, names);
            if self.is_self {
                self.means.iter_mut().for_each(|m| *m = teams::to_you(m));
            }
        }
    }
}
pub(crate) fn view(
    shell: Shell,
    user: &User,
    is_self: bool,
    changed_by: Option<String>,
    provider: &Provider,
    takes: Takes,
) -> UserTemplate {
    let allowed = |kind: &str| {
        user.access
            .file_types
            .as_ref()
            .is_none_or(|types| types.iter().any(|t| t == kind))
    };
    let group_role = |role| GroupRole {
        label: role_name(role),
        detail: role_detail(role),
        groups: provider.groups(role),
    };
    UserTemplate {
        shell,
        row: row(user, &[], provider.name),
        is_self,
        provider: provider.name,
        from_groups: EVERY
            .into_iter()
            .filter(|r| user.group_roles.contains(r))
            .map(group_role)
            .collect(),
        custodian: (!user.group_roles.contains(&Role::KeyCustodian))
            .then(|| group_role(Role::KeyCustodian)),
        roles: EVERY
            .into_iter()
            .filter(|r| r.can_be_given() && !user.group_roles.contains(r))
            .map(|role| Choice {
                value: role.as_str(),
                label: role_name(role),
                detail: role_detail(role),
                on: user.access.roles.contains(&role),
            })
            .collect(),
        file_types: file_types(takes)
            .map(|kind| Choice {
                value: kind,
                label: type_name(kind),
                detail: "",
                on: allowed(kind),
            })
            .collect(),
        blocked: user.access.blocked,
        changed: changed_by.zip(user.changed_at.map(When)),
        done: None,
        named_reviewers: false,
        tokens: 0,
        paused: 0,
        owns: 0,
        heirs: vec![],
        handed: None,
        projects: vec![],
        teams: false,
        means: vec![],
        as_opened: as_it_is(user),
    }
}
/// What an administrator gave somebody, in a few letters. A page carries it, so that saving an old one is noticed.
fn as_it_is(user: &User) -> String {
    let mut roles: Vec<&str> = user.access.roles.iter().map(|r| r.as_str()).collect();
    roles.sort_unstable();
    let inside = brigalow_store::access::given_here(&user.projects);
    let all = (roles, &user.access.file_types, user.access.blocked, inside);
    auth::hash(&serde_json::json!(all).to_string())
}
/// Somebody else changed this person's access after the page was opened.
fn changed_meanwhile(state: &AppState, org: Uuid, key: &str, name: &str) -> Result<Response> {
    let page = web::ErrorTemplate {
        marking: state.portal.marking,
        heading: "Somebody else has changed their access",
        advice: format!("Nothing was saved. What {name} can do has changed since you opened their page, so saving it could have undone that. Open the page again to see what they have now, then make your change.").into(),
        support: None,
        actions: vec![(format!("/orgs/{org}/users/{key}"), "Open it again")],
    };
    let page = html(page.render())?;
    Ok((StatusCode::CONFLICT, page).into_response())
}
/// The form repeats a field for each ticked box, so it's read as pairs.
pub async fn change(
    State(state): State<AppState>,
    Path((org, key)): Path<(Uuid, String)>,
    headers: HeaderMap,
    Form(fields): Form<Vec<(String, String)>>,
) -> Result<Response> {
    web::check_origin(&state, &headers)?;
    let session = admin(&state, &headers, org).await?;
    if fields.len() > crate::confirm::MOST_FIELDS {
        return Err(WebError(StatusCode::BAD_REQUEST));
    }
    let all = |name: &str| {
        fields
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .collect::<Vec<_>>()
    };
    web::csrf(&session, all("csrf").first().map(String::as_str))?;
    let user = find(&state, &session.principal, &key).await?;
    let (tenant, by) = (
        state.store.acting_for(&session.principal),
        &session.principal.actor,
    );
    let access = user.access.clone();
    let action = all("do").first().cloned().unwrap_or_default();
    if !["block", "sign_out"].contains(&action.as_str()) {
        crate::confirm::needed(&session)?;
    }
    match action.as_str() {
        "save" => {
            // A page from before this was asked doesn't say.
            let opened = all("as_opened");
            if opened.first().is_some_and(|o| *o != as_it_is(&user)) {
                return changed_meanwhile(&state, org, &key, &user.name);
            }
            let roles = all("role")
                .iter()
                .map(|r| Role::parse(r).ok_or(WebError(StatusCode::BAD_REQUEST)))
                .collect::<Result<Vec<_>>>()?;
            if roles.iter().any(|role| !role.can_be_given()) {
                return Err(WebError(StatusCode::UNPROCESSABLE_ENTITY));
            }
            let types = all("type");
            if types.iter().any(|t| !FILE_TYPES.contains(&t.as_str())) {
                return Err(WebError(StatusCode::BAD_REQUEST));
            }
            let types: Vec<String> = FILE_TYPES
                .into_iter()
                .filter(|t| types.iter().any(|chosen| chosen == t))
                .map(String::from)
                .collect();
            // A page from before teams, or from before the first project, doesn't have this part. Then those roles stay as they are.
            let inside = match all("projects").is_empty() {
                true => None,
                false => {
                    let ticked = all("project_role");
                    let ticked = ticked.iter().map(|v| teams::parse(v));
                    let ticked: Option<Vec<_>> = ticked.collect();
                    Some(ticked.ok_or(WebError(StatusCode::BAD_REQUEST))?)
                }
            };
            let stays = |r: &&brigalow_store::access::ProjectRole| r.from_group || inside.is_none();
            let stays = user.projects.iter().filter(stays).map(|r| r.role);
            let ticked = inside.iter().flatten().map(|(role, _)| *role);
            let submits = roles
                .iter()
                .chain(&user.group_roles)
                .copied()
                .chain(stays.chain(ticked))
                .any(|r| r == Role::Submitter);
            if submits && types.is_empty() {
                let page = web::ErrorTemplate {
                    marking: state.portal.marking,
                    heading: "Choose what they can upload",
                    advice: "Nothing was saved. A submitter needs at least one type of file. To stop them uploading, untick Submitter instead.".into(),
                    support: None,
                    actions: vec![(format!("/orgs/{org}/users/{key}"), "Go back")],
                };
                let page = html(page.render())?;
                return Ok((StatusCode::UNPROCESSABLE_ENTITY, page).into_response());
            }
            let access = Access {
                // Their groups already give these, and only their groups can take them away.
                roles: roles
                    .into_iter()
                    .filter(|r| !user.group_roles.contains(r))
                    .collect(),
                // Everything on offer means no limit, so a type added later is allowed too. Nothing ticked means
                // nothing, in case this person becomes a submitter through a group.
                file_types: file_types(crate::intake::takes(&state, org))
                    .any(|t| types.iter().all(|chosen| chosen != t))
                    .then_some(types),
                ..access
            };
            let before = crate::mail::administrators(&state, org).await?;
            let saved = tenant
                .set_everything(by, &user.actor, &access, inside.as_deref(), Some(&user))
                .await;
            // Two people saved in the same moment.
            if matches!(saved, Err(brigalow_store::Error::Conflict)) {
                return changed_meanwhile(&state, org, &key, &user.name);
            }
            saved?;
            crate::mail::tell_of_loss(&state, org, by, &user, &before).await?;
            let given = crate::mail::powers(&user.access.roles, &access.roles);
            let mut given: Vec<String> = given.iter().map(|r| role_name(*r).into()).collect();
            if inside.is_some() {
                let after = User {
                    access,
                    projects: tenant.project_roles(&user.actor).await?,
                    ..user.clone()
                };
                let names = tenant.projects().await?;
                given.extend(teams::new_approver(org, &user, &after, &names));
            }
            crate::mail::tell_of_powers(&state, org, by, &user, &given).await?;
        }
        change @ ("block" | "unblock") => {
            let access = Access {
                blocked: change == "block",
                ..access
            };
            let before = crate::mail::administrators(&state, org).await?;
            tenant.set_access(by, &user.actor, &access).await?;
            crate::mail::tell_of_loss(&state, org, by, &user, &before).await?;
        }
        "sign_out" => tenant.sign_out_everywhere(by, &user.actor).await?,
        _ => return Err(WebError(StatusCode::BAD_REQUEST)),
    }
    Ok(Redirect::to(&format!("/orgs/{org}/users/{key}?done={action}")).into_response())
}
