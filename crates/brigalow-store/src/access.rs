//! Who can use Brigalow. Roles come from the identity provider's groups, plus what an administrator
//! gives here. Every change is audited and signs the person out, so it applies at once.
use crate::{Error, Tenant, Whole};
use brigalow_core::rbac::Role;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use uuid::Uuid;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Access {
    pub roles: Vec<Role>,
    /// `None` allows every type of script.
    pub file_types: Option<Vec<String>>,
    pub blocked: bool,
}
/// Which provider someone signs in through. Only one provider's addresses are sure to belong to one person at a time.
macro_rules! issuer {
    ($p:literal) => {
        concat!(
            "CASE WHEN starts_with(",
            $p,
            ".actor,'[\"') THEN ",
            $p,
            ".actor::jsonb->>0 END"
        )
    };
}
/// Whether somebody else has signed in with the address of `p` since. The same as `User::address_moved`.
macro_rules! address_moved {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM brigalow.people o WHERE o.org_id=p.org_id AND o.actor<>p.actor
                 AND lower(o.login)=lower(p.login) AND o.seen_at>p.seen_at AND ",
            $crate::access::issuer!("o"),
            " IS NOT DISTINCT FROM ",
            $crate::access::issuer!("p"),
            ")"
        )
    };
}
pub(crate) use {address_moved, issuer};
/// The most people `users` reads. Everyone with a role comes first, so only someone without access can be left out.
pub const MOST_PEOPLE: i64 = 5000;
/// Someone who has signed in at least once, whether or not they were let in.
#[derive(Debug, Clone)]
pub struct User {
    pub actor: String,
    pub name: String,
    pub login: Option<String>,
    pub seen_at: i64,
    /// Roles their groups gave them at the last sign-in.
    pub group_roles: Vec<Role>,
    /// The keys of their directory groups that a policy names, by their last sign-in.
    pub groups: Vec<String>,
    /// Their identity provider wouldn't list their groups then, because there were too many.
    pub groups_left_out: bool,
    /// Someone else has signed in with the same address since, through the same provider. Organisations give a leaver's
    /// address to somebody new.
    pub address_moved: bool,
    pub access: Access,
    /// Roles in single projects, besides the ones for the whole organisation.
    pub projects: Vec<ProjectRole>,
    pub changed_by: Option<String>,
    pub changed_at: Option<i64>,
}
impl User {
    /// Roles for the whole organisation.
    pub fn roles(&self) -> Vec<Role> {
        combined(&self.group_roles, &self.access.roles)
    }
    /// Whether they have any role at all, for everything or in one project.
    pub fn has_a_role(&self) -> bool {
        !self.roles().is_empty() || !self.projects.is_empty()
    }
    pub fn in_projects(&self) -> BTreeMap<Uuid, Vec<Role>> {
        by_project(&self.projects)
    }
    /// The projects where they have the Approver role, besides one for the whole organisation.
    pub fn approves_in(&self) -> impl Iterator<Item = Uuid> + '_ {
        let approver = self.projects.iter().filter(|r| r.role == Role::Approver);
        approver.map(|r| r.project)
    }
}
/// One role in one project. Somebody can have the same one from a group and from an administrator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectRole {
    pub role: Role,
    pub project: Uuid,
    /// It comes from a group, and is only as new as their last sign-in.
    pub from_group: bool,
    /// Who gave it, or `system` for a group's.
    pub by: String,
    pub at: i64,
}
/// Each role once for each project.
fn by_project(roles: &[ProjectRole]) -> BTreeMap<Uuid, Vec<Role>> {
    let mut out: BTreeMap<Uuid, Vec<Role>> = BTreeMap::new();
    for one in roles {
        let there = out.entry(one.project).or_default();
        if !there.contains(&one.role) {
            there.push(one.role);
        }
    }
    out
}
/// The ones that an administrator gave, and not a group. Always in the same order, so that two lists can be compared.
pub fn given_here(all: &[ProjectRole]) -> Vec<(&'static str, Uuid)> {
    let given = all.iter().filter(|r| !r.from_group);
    let mut given: Vec<_> = given.map(|r| (r.role.as_str(), r.project)).collect();
    given.sort_unstable();
    given
}
fn roles_of(names: &[String]) -> BTreeSet<&str> {
    names.iter().map(String::as_str).collect()
}
type RoleRow = (String, Uuid, bool, String, i64);
fn project_role((role, project, from_group, by, at): RoleRow) -> Option<ProjectRole> {
    let role = Role::parse(&role).filter(|r| r.fits_a_project())?;
    Some(ProjectRole {
        role,
        project,
        from_group,
        by,
        at,
    })
}
/// People who could approve something now, as far as Brigalow knows, whoever signed in last first.
#[derive(Debug, Clone, Default)]
pub struct Approvers {
    /// Each person, the projects where they can (`None` is everywhere), and the keys of their directory groups.
    all: Vec<(String, Option<Vec<Uuid>>, Vec<String>)>,
}
impl Approvers {
    pub fn everywhere(actors: Vec<String>) -> Self {
        let all = actors.into_iter().map(|a| (a, None, vec![])).collect();
        Self { all }
    }
    pub fn with_groups(all: Vec<(String, Option<Vec<Uuid>>, Vec<String>)>) -> Self {
        Self { all }
    }
    /// The ones who can in this project.
    pub fn of(&self, project: Uuid) -> impl Iterator<Item = &String> {
        let there = self.all.iter().filter(move |(_, projects, _)| {
            projects
                .as_ref()
                .is_none_or(|projects| projects.contains(&project))
        });
        there.map(|(actor, ..)| actor)
    }
    /// The ones who can in this project AND are permitted by `rule` (including `group:...` membership).
    pub fn of_for<'a>(
        &'a self,
        project: Uuid,
        rule: &'a brigalow_core::approvals::Rule,
    ) -> impl Iterator<Item = &'a String> {
        self.all
            .iter()
            .filter_map(move |(actor, projects, groups)| {
                let in_project = projects
                    .as_ref()
                    .is_none_or(|projects| projects.contains(&project));
                if !in_project {
                    return None;
                }
                let permitted = rule.any_reviewer()
                    || rule.named_people().any(|a| a == actor)
                    || rule.groups().any(|g| groups.iter().any(|pg| pg == g));
                permitted.then_some(actor)
            })
    }
    /// Whether somebody can only in some projects. Then "anyone with the Approver role" isn't the whole truth.
    pub fn in_teams(&self) -> bool {
        self.all.iter().any(|(_, projects, _)| projects.is_some())
    }
    pub fn everybody(&self) -> impl Iterator<Item = &String> {
        self.all.iter().map(|(actor, ..)| actor)
    }
}
/// Roles from both places, each once.
pub fn combined(groups: &[Role], given: &[Role]) -> Vec<Role> {
    Role::EVERY
        .into_iter()
        .filter(|r| groups.contains(r) || given.contains(r))
        .collect()
}
fn roles(names: Vec<String>) -> Vec<Role> {
    names.iter().filter_map(|n| Role::parse(n)).collect()
}
fn names(roles: &[Role]) -> Vec<String> {
    roles.iter().map(|r| r.as_str().to_string()).collect()
}
type Row = (
    String,
    String,
    Option<String>,
    i64,
    Vec<String>,
    Vec<String>,
    bool,
    bool,
    Option<Vec<String>>,
    Option<Vec<String>>,
    Option<bool>,
    Option<String>,
    Option<i64>,
);
/// Whether somebody could approve with what they were given in Brigalow, before and after a change. They may have the role from
/// a group as well.
#[derive(Debug, Clone)]
pub struct RoleChange {
    pub actor: String,
    pub at: i64,
    pub by: String,
    pub had: bool,
    pub has: bool,
    /// It's because they were blocked, or no longer are.
    pub block: bool,
    /// Whether they're blocked now. That's for every project, and only a change for the whole organisation says so.
    pub blocked: bool,
    /// The project it's about. Nothing for the whole organisation.
    pub project: Option<Uuid>,
}
impl Tenant {
    pub async fn access(&self, actor: &str) -> Result<Access, Error> {
        let mut tx = self.begin().await?;
        let row: Option<(Vec<String>, Option<Vec<String>>, bool)> = sqlx::query_as(
            "SELECT roles, file_types, blocked FROM brigalow.access WHERE org_id=$1 AND actor=$2",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row
            .map(|(given, file_types, blocked)| Access {
                roles: roles(given),
                file_types,
                blocked,
            })
            .unwrap_or_default())
    }
    /// The roles somebody has in single projects, whoever gave them.
    pub async fn project_roles(&self, actor: &str) -> Result<Vec<ProjectRole>, Error> {
        let mut tx = self.begin().await?;
        let roles = self.roles_by_project(&mut tx, actor).await?;
        tx.commit().await?;
        Ok(roles)
    }
    async fn roles_by_project(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor: &str,
    ) -> Result<Vec<ProjectRole>, Error> {
        let rows: Vec<RoleRow> = sqlx::query_as(
            "SELECT role, project_id, source='group', given_by, floor(extract(epoch FROM given_at))::bigint
             FROM brigalow.project_roles WHERE org_id=$1 AND actor=$2 ORDER BY project_id, role, source",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_all(&mut **tx)
        .await?;
        Ok(rows.into_iter().filter_map(project_role).collect())
    }
    /// The same, as a check for what somebody may do.
    pub async fn in_projects(&self, actor: &str) -> Result<BTreeMap<Uuid, Vec<Role>>, Error> {
        Ok(by_project(&self.project_roles(actor).await?))
    }
    /// The same again, for a session. It's read for every request, so that losing a role counts at once.
    pub(crate) async fn in_projects_now(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor: &str,
    ) -> Result<BTreeMap<Uuid, Vec<Role>>, Error> {
        Ok(by_project(&self.roles_by_project(tx, actor).await?))
    }
    /// What their groups give them in single projects now. It replaces what the groups gave them before, and leaves alone what an
    /// administrator gave. A project that isn't here is left out: the settings can name one that was never made.
    pub(crate) async fn replace_group_roles(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor: &str,
        now: &[(Role, Uuid)],
    ) -> Result<(), Error> {
        let now = now.iter().filter(|(role, _)| role.fits_a_project());
        let (roles, projects): (Vec<String>, Vec<Uuid>) =
            now.map(|(role, p)| (role.as_str().to_string(), *p)).unzip();
        sqlx::query(
            "DELETE FROM brigalow.project_roles r WHERE r.org_id=$1 AND r.actor=$2 AND r.source='group'
               AND NOT EXISTS (SELECT 1 FROM unnest($3::text[], $4::uuid[]) AS n(role, project) WHERE n.role=r.role AND n.project=r.project_id)",
        )
        .bind(self.org_id)
        .bind(actor)
        .bind(&roles)
        .bind(&projects)
        .execute(&mut **tx)
        .await?;
        sqlx::query(
            "INSERT INTO brigalow.project_roles (org_id,actor,role,project_id,source,given_by)
             SELECT p.org_id, $2, n.role, p.id, 'group', 'system' FROM unnest($3::text[], $4::uuid[]) AS n(role, project)
             JOIN brigalow.projects p ON p.org_id=$1 AND p.id=n.project ON CONFLICT DO NOTHING",
        )
        .bind(self.org_id)
        .bind(actor)
        .bind(&roles)
        .bind(&projects)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
    /// Replaces the roles in single projects that an administrator gave `actor`, and signs them out so it applies at once. The
    /// roles their groups give them stay.
    pub async fn set_project_roles(
        &self,
        by: &str,
        actor: &str,
        wanted: &[(Role, Uuid)],
    ) -> Result<(), Error> {
        let mut tx = self.may_change(by, actor).await?;
        if let Some(change) = self.give_in_projects(&mut tx, by, actor, wanted).await? {
            let ended = self.end_sessions(&mut tx, actor, false).await?;
            self.say_projects(&mut tx, by, actor, change, Some(ended))
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// Starts a change to somebody's access. Nobody changes their own, so one account can't give itself a second role.
    async fn may_change(
        &self,
        by: &str,
        actor: &str,
    ) -> Result<sqlx::Transaction<'static, sqlx::Postgres>, Error> {
        if by == actor {
            return Err(Error::Forbidden);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.people WHERE org_id=$1 AND actor=$2)",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;
        match known {
            true => Ok(tx),
            false => Err(Error::NotFound),
        }
    }
    /// What changed, for the log. Nothing, if they had exactly these.
    async fn give_in_projects(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        by: &str,
        actor: &str,
        wanted: &[(Role, Uuid)],
    ) -> Result<Option<serde_json::Value>, Error> {
        if wanted.iter().any(|(role, _)| !role.fits_a_project()) {
            return Err(Error::Invalid);
        }
        let names: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT id, name FROM brigalow.projects WHERE org_id=$1")
                .bind(self.org_id)
                .fetch_all(&mut **tx)
                .await?;
        let names: HashMap<Uuid, String> = names.into_iter().collect();
        if wanted
            .iter()
            .any(|(_, project)| !names.contains_key(project))
        {
            return Err(Error::NotFound);
        }
        let given = |all: Vec<ProjectRole>| -> Vec<(Role, Uuid)> {
            let given = all.into_iter().filter(|r| !r.from_group);
            given.map(|r| (r.role, r.project)).collect()
        };
        let was = given(self.roles_by_project(tx, actor).await?);
        if was.iter().all(|r| wanted.contains(r)) && wanted.iter().all(|r| was.contains(r)) {
            return Ok(None);
        }
        for (role, project) in was.iter().filter(|r| !wanted.contains(r)) {
            sqlx::query(
                "DELETE FROM brigalow.project_roles WHERE org_id=$1 AND actor=$2 AND role=$3 AND project_id=$4 AND source='given'",
            )
            .bind(self.org_id)
            .bind(actor)
            .bind(role.as_str())
            .bind(project)
            .execute(&mut **tx)
            .await?;
        }
        for (role, project) in wanted.iter().filter(|r| !was.contains(r)) {
            sqlx::query(
                "INSERT INTO brigalow.project_roles (org_id,actor,role,project_id,source,given_by) VALUES ($1,$2,$3,$4,'given',$5)
                 ON CONFLICT DO NOTHING",
            )
            .bind(self.org_id)
            .bind(actor)
            .bind(role.as_str())
            .bind(project)
            .bind(by)
            .execute(&mut **tx)
            .await?;
        }
        let now = given(self.roles_by_project(tx, actor).await?);
        let said = |roles: &[(Role, Uuid)]| -> Vec<serde_json::Value> {
            // With the project's name, so that the log can be read by itself.
            let one = |(role, project): &(Role, Uuid)| serde_json::json!({"role":role,"project":project,"name":names.get(project)});
            roles.iter().map(one).collect()
        };
        Ok(Some(
            serde_json::json!({"roles":said(&now),"was":{"roles":said(&was)}}),
        ))
    }
    async fn say_projects(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        by: &str,
        actor: &str,
        mut change: serde_json::Value,
        ended: Option<i64>,
    ) -> Result<(), Error> {
        if let Some(ended) = ended {
            change["sessions_ended"] = ended.into();
        }
        self.append(tx, by, "access.projects_changed", actor, change)
            .await?;
        Ok(())
    }
    /// Whether anybody has a role in a single project. Until then, nothing on a page says that there is such a thing.
    pub async fn uses_teams(&self) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let any = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.project_roles WHERE org_id=$1)",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(any)
    }
    /// Everyone who has signed in, by name.
    pub async fn users(&self) -> Result<Vec<User>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT actor, name, login, seen, group_roles, groups, groups_left_out, address_moved, roles, file_types, blocked, changed_by, changed FROM (
                 SELECT p.actor, p.name, p.login, floor(extract(epoch FROM p.seen_at))::bigint AS seen, p.group_roles, p.groups, p.groups_left_out,
                        p.login IS NOT NULL AND row_number() OVER (PARTITION BY lower(p.login), ",
            issuer!("p"),
            " ORDER BY p.seen_at DESC, p.actor)>1 AS address_moved,
                        a.roles, a.file_types, a.blocked, a.changed_by, floor(extract(epoch FROM a.changed_at))::bigint AS changed
                 FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
                 WHERE p.org_id=$1
                 ORDER BY (a.actor IS NOT NULL OR cardinality(p.group_roles)>0
                     OR EXISTS (SELECT 1 FROM brigalow.project_roles j WHERE j.org_id=p.org_id AND j.actor=p.actor)) DESC, p.seen_at DESC, p.actor LIMIT $2) u
             ORDER BY lower(name), actor"
        ))
        .bind(self.org_id)
        .bind(MOST_PEOPLE)
        .fetch_all(&mut *tx)
        .await?;
        type One = (String, String, Uuid, bool, String, i64);
        let inside: Vec<One> = sqlx::query_as(
            "SELECT actor, role, project_id, source='group', given_by, floor(extract(epoch FROM given_at))::bigint
             FROM brigalow.project_roles WHERE org_id=$1 ORDER BY actor, project_id, role, source",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut projects: HashMap<String, Vec<ProjectRole>> = HashMap::new();
        for (actor, role, project, from_group, by, at) in inside {
            let role = project_role((role, project, from_group, by, at));
            projects.entry(actor).or_default().extend(role);
        }
        Ok(rows
            .into_iter()
            .map(
                |(
                    actor,
                    name,
                    login,
                    seen_at,
                    group_roles,
                    groups,
                    groups_left_out,
                    address_moved,
                    given,
                    file_types,
                    blocked,
                    changed_by,
                    changed_at,
                )| User {
                    projects: projects.remove(&actor).unwrap_or_default(),
                    actor,
                    name,
                    login,
                    seen_at,
                    group_roles: roles(group_roles),
                    groups: if groups_left_out { vec![] } else { groups },
                    groups_left_out,
                    address_moved,
                    access: Access {
                        roles: roles(given.unwrap_or_default()),
                        file_types,
                        blocked: blocked.unwrap_or_default(),
                    },
                    changed_by,
                    changed_at,
                },
            )
            .collect())
    }
    /// Replaces what an administrator gave `actor`, and signs them out so it applies at once.
    pub async fn set_access(&self, by: &str, actor: &str, access: &Access) -> Result<(), Error> {
        self.set_everything(by, actor, access, None, None).await
    }
    /// The same, with their roles in single projects, if somebody chose those too. It's all or nothing: somebody who's moving to a
    /// team never has neither kind of role, or both, because the second half failed. `seen` is what whoever chose had in front of them.
    /// If it isn't like that any more, this changes nothing and says `Conflict`, or a role that was just taken away would come back.
    pub async fn set_everything(
        &self,
        by: &str,
        actor: &str,
        access: &Access,
        in_projects: Option<&[(Role, Uuid)]>,
        seen: Option<&User>,
    ) -> Result<(), Error> {
        if access.roles.iter().any(|r| !r.can_be_given()) {
            return Err(Error::Invalid);
        }
        let roles: Vec<Role> = Role::EVERY
            .into_iter()
            .filter(|r| access.roles.contains(r))
            .collect();
        let file_types = match &access.file_types {
            Some(types) => {
                if types
                    .iter()
                    .any(|t| !brigalow_core::intake::FILE_TYPES.contains(&t.as_str()))
                {
                    return Err(Error::Invalid);
                }
                Some(
                    brigalow_core::intake::FILE_TYPES
                        .into_iter()
                        .filter(|t| types.iter().any(|chosen| chosen == t))
                        .map(String::from)
                        .collect::<Vec<_>>(),
                )
            }
            None => None,
        };
        let mut tx = self.may_change(by, actor).await?;
        let was: Option<(Vec<String>, Option<Vec<String>>, bool)> = sqlx::query_as(
            "SELECT roles, file_types, blocked FROM brigalow.access WHERE org_id=$1 AND actor=$2",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await?;
        let (old_roles, old_types, was_blocked) = was.unwrap_or_default();
        if let Some(seen) = seen {
            let now = self.roles_by_project(&mut tx, actor).await?;
            let same = roles_of(&old_roles) == roles_of(&names(&seen.access.roles))
                && (&old_types, was_blocked) == (&seen.access.file_types, seen.access.blocked)
                && given_here(&now) == given_here(&seen.projects);
            if !same {
                return Err(Error::Conflict);
            }
        }
        let role_names = names(&roles);
        let inside = match in_projects {
            Some(wanted) => self.give_in_projects(&mut tx, by, actor, wanted).await?,
            None => None,
        };
        let same = roles_of(&old_roles) == roles_of(&role_names)
            && (&old_types, was_blocked) == (&file_types, access.blocked);
        // This also says who changed their access last, and roles in projects are part of that.
        if !same || inside.is_some() {
            sqlx::query(
            "INSERT INTO brigalow.access (org_id,actor,roles,file_types,blocked,changed_by) VALUES ($1,$2,$3,$4,$5,$6)
             ON CONFLICT (org_id,actor) DO UPDATE SET roles=excluded.roles, file_types=excluded.file_types,
                 blocked=excluded.blocked, changed_by=excluded.changed_by, changed_at=clock_timestamp()",
        )
        .bind(self.org_id)
        .bind(actor)
        .bind(&role_names)
        .bind(&file_types)
        .bind(access.blocked)
        .bind(by)
        .execute(&mut *tx)
        .await?;
        }
        if access.blocked {
            sqlx::query("UPDATE brigalow.people SET groups='{}' WHERE org_id=$1 AND actor=$2 AND groups<>'{}'")
                .bind(self.org_id)
                .bind(actor)
                .execute(&mut *tx)
                .await?;
        }
        let ended = self.end_sessions(&mut tx, actor, access.blocked).await?;
        // One entry for each kind of change, and none for a kind that didn't, or an alert would go off for nothing.
        if !same {
            self.append(
                &mut tx,
                by,
                "access.changed",
                actor,
                serde_json::json!({
                    "roles":role_names,"file_types":file_types,"blocked":access.blocked,
                    "was":{"roles":old_roles,"file_types":old_types,"blocked":was_blocked},
                    "sessions_ended":ended
                }),
            )
            .await?;
        }
        match inside {
            // If there's an entry above, it says how many sessions ended.
            Some(change) => {
                let ended = same.then_some(ended);
                self.say_projects(&mut tx, by, actor, change, ended).await?;
            }
            None if same && ended > 0 => {
                self.append(
                    &mut tx,
                    by,
                    "access.signed_out",
                    actor,
                    serde_json::json!({"sessions_ended":ended}),
                )
                .await?;
            }
            None => {}
        }
        tx.commit().await?;
        Ok(())
    }
    pub async fn sign_out_everywhere(&self, by: &str, actor: &str) -> Result<(), Error> {
        if by == actor {
            return Err(Error::Forbidden);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.people WHERE org_id=$1 AND actor=$2)",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;
        if !known {
            return Err(Error::NotFound);
        }
        let ended = self.end_sessions(&mut tx, actor, false).await?;
        // Brigalow does this by itself when somebody has lost a role, and usually there's nothing to end.
        if ended > 0 || by != "system" {
            self.append(
                &mut tx,
                by,
                "access.signed_out",
                actor,
                serde_json::json!({"sessions_ended":ended}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// API tokens outlast a session, so blocking someone ends the ones they issued too.
    async fn end_sessions(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor: &str,
        tokens: bool,
    ) -> Result<i64, Error> {
        let ended = sqlx::query(
            "UPDATE brigalow.credentials SET revoked=true WHERE org_id=$1 AND NOT revoked AND expires_at>clock_timestamp()
             AND ((kind='session' AND principal->>'actor'=$2) OR ($3 AND principal->>'credential_owner'=$2))",
        )
        .bind(self.org_id)
        .bind(actor)
        .bind(tokens)
        .execute(&mut **tx)
        .await?;
        Ok(ended.rows_affected() as i64)
    }
    /// Whether anyone who has signed in could manage this organisation. Until somebody can, nobody can give out roles.
    pub async fn has_administrator(&self) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let any = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
             WHERE p.org_id=$1 AND 'org_admin'=ANY(p.group_roles||coalesce(a.roles,'{}')) AND NOT coalesce(a.blocked,false))",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(any)
    }
}
impl Whole {
    /// When Brigalow was last moved to another copy of its database, such as one restored from a backup. It doesn't know
    /// about anything that was signed after that copy was made and before then.
    pub async fn moved_to_a_copy(&self) -> Result<Option<i64>, Error> {
        let mut tx = self.begin().await?;
        let at: Option<i64> = sqlx::query_scalar(
            "SELECT (entry->>'at')::bigint/1000 FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='database.moved' ORDER BY seq DESC LIMIT 1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(at)
    }
    /// The rules the server has run with, oldest first, each with when it started with them.
    pub async fn rules(&self) -> Result<Vec<(i64, serde_json::Value)>, Error> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query_as(
            "SELECT (entry->>'at')::bigint/1000, (entry->'details'->'now')::jsonb FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='settings.changed' ORDER BY seq",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
    /// Each time somebody's access was changed in Brigalow, oldest first, and the last entry of the audit log it has read.
    /// From the start, that's the whole log.
    pub async fn role_changes(&self, after: i64) -> Result<(i64, Vec<RoleChange>), Error> {
        let mut tx = self.begin().await?;
        let end: i64 = sqlx::query_scalar(
            "SELECT coalesce(max(seq),0) FROM brigalow.audit_entries WHERE org_id=$1",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        let rows: Vec<(String, i64, String, serde_json::Value, bool)> = sqlx::query_as(
            "SELECT entry->>'subject', (entry->>'at')::bigint/1000, entry->>'actor', entry->'details', entry->>'action'='access.changed'
             FROM brigalow.audit_entries
             WHERE org_id=$1 AND seq>$2 AND seq<=$3 AND entry->>'action' IN ('access.changed','access.projects_changed') ORDER BY seq",
        )
        .bind(self.org_id)
        .bind(after)
        .bind(end)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let approver = |d: &serde_json::Value| {
            let roles = d["roles"].as_array();
            d["blocked"] != true && roles.is_some_and(|r| r.iter().any(|r| r == "approver"))
        };
        // A change to roles in projects is one for each project where they got or lost that role.
        let inside = |d: &serde_json::Value| -> Vec<Uuid> {
            let roles = d["roles"].as_array().into_iter().flatten();
            let approver = roles.filter(|r| r["role"] == "approver");
            approver
                .filter_map(|r| r["project"].as_str()?.parse().ok())
                .collect()
        };
        let mut out = vec![];
        for (actor, at, by, d, everywhere) in rows {
            if everywhere {
                out.push(RoleChange {
                    actor,
                    at,
                    by,
                    had: approver(&d["was"]),
                    has: approver(&d),
                    block: (d["was"]["blocked"] == true) != (d["blocked"] == true),
                    blocked: d["blocked"] == true,
                    project: None,
                });
                continue;
            }
            let (was, now) = (inside(&d["was"]), inside(&d));
            let mut all = was.clone();
            all.extend(now.iter().filter(|p| !was.contains(p)));
            out.extend(all.into_iter().map(|project| RoleChange {
                actor: actor.clone(),
                at,
                by: by.clone(),
                had: was.contains(&project),
                has: now.contains(&project),
                block: false,
                blocked: false,
                project: Some(project),
            }));
        }
        Ok((end, out))
    }
    /// Records the rules the server is running with, if they aren't the ones it last recorded. They're set outside
    /// Brigalow, so without this somebody could loosen one for a minute and nothing here would say so. True if it did.
    pub async fn note_rules(&self, now: &serde_json::Value) -> Result<bool, Error> {
        // The first time, this reads the whole log. Everything that writes to it waits for the lock, so read it before that,
        // and then only what's been added since.
        const LAST: &str = "SELECT seq, (entry->'details'->'now')::jsonb FROM brigalow.audit_entries
             WHERE org_id=$1 AND seq>$2 AND entry->>'action'='settings.changed' ORDER BY seq DESC LIMIT 1";
        let mut tx = self.begin().await?;
        let end: i64 = sqlx::query_scalar(
            "SELECT coalesce(max(seq),0) FROM brigalow.audit_entries WHERE org_id=$1",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        let before: Option<(i64, serde_json::Value)> = sqlx::query_as(LAST)
            .bind(self.org_id)
            .bind(-1i64)
            .fetch_optional(&mut *tx)
            .await?;
        self.lock_audit(&mut tx).await?;
        let since: Option<(i64, serde_json::Value)> = sqlx::query_as(LAST)
            .bind(self.org_id)
            .bind(end)
            .fetch_optional(&mut *tx)
            .await?;
        let was = since.or(before).map(|(_, rules)| rules);
        if was.as_ref() == Some(now) {
            return Ok(false);
        }
        self.append(
            &mut tx,
            "system",
            "settings.changed",
            &self.org_id.to_string(),
            serde_json::json!({"now":now,"was":was}),
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }
}
impl Tenant {
    /// People who could approve something now, and where. Not somebody whose address belongs to someone else now, because whoever
    /// writes to them would reach the wrong person. `groups` are the keys of the directory groups that somebody asks about.
    pub async fn approvers(&self, groups: &[String]) -> Result<Approvers, Error> {
        let mut tx = self.begin().await?;
        // A hundred for the whole organisation, and a hundred more for each project, so that no team crowds out another. Somebody
        // in several teams has a place in each. Each group has a hundred places of its own there, or its members could all come after
        // the hundred others who signed in last.
        let all = sqlx::query_as(concat!(
            "WITH able AS (
                 SELECT p.actor, p.seen_at,
                        CASE WHEN p.groups_left_out THEN '{}'::text[] ELSE p.groups END AS groups,
                        'approver'=ANY(p.group_roles||coalesce(a.roles,'{}')) AS everywhere
                 FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
                 WHERE p.org_id=$1 AND NOT coalesce(a.blocked,false) AND NOT ",
            address_moved!(),
            "), spots AS (
                 SELECT actor, seen_at, groups, NULL::uuid AS project FROM able WHERE everywhere
                 UNION ALL
                 SELECT p.actor, p.seen_at, p.groups, r.project_id
                 FROM able p JOIN (SELECT DISTINCT actor, project_id FROM brigalow.project_roles WHERE org_id=$1 AND role='approver') r
                     ON r.actor=p.actor
                 WHERE NOT p.everywhere),
             placed AS (
                 SELECT s.*, row_number() OVER (PARTITION BY s.project ORDER BY s.seen_at DESC, s.actor) AS place FROM spots s
                 UNION ALL
                 SELECT s.*, row_number() OVER (PARTITION BY g.id, s.project ORDER BY s.seen_at DESC, s.actor)
                 FROM spots s JOIN unnest($2::text[]) AS g(id) ON g.id=ANY(s.groups))
             SELECT actor, array_agg(DISTINCT project ORDER BY project) FILTER (WHERE project IS NOT NULL), groups FROM placed WHERE place <= 100
             GROUP BY actor, seen_at, groups ORDER BY seen_at DESC, actor"
        ))
        .bind(self.org_id)
        .bind(groups)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Approvers { all })
    }
    pub async fn waiting_for_access(&self) -> Result<i64, Error> {
        let mut tx = self.begin().await?;
        let count = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
             WHERE p.org_id=$1 AND cardinality(p.group_roles)=0 AND coalesce(cardinality(a.roles),0)=0 AND NOT coalesce(a.blocked,false)
               AND NOT EXISTS (SELECT 1 FROM brigalow.project_roles j WHERE j.org_id=p.org_id AND j.actor=p.actor)",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(count)
    }
    /// Someone proved who they are but isn't allowed in. Kept so administrators can see it.
    pub async fn refused(&self, actor: &str, blocked: bool) -> Result<(), Error> {
        self.record(
            actor,
            "access.refused",
            actor,
            serde_json::json!({"reason":if blocked {"blocked"} else {"no_role"}}),
        )
        .await?;
        Ok(())
    }
}
