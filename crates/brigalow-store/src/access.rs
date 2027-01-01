//! Who can use Brigalow. Roles come from the identity provider's groups, plus what an administrator
//! gives here. Every change is audited and signs the person out, so it applies at once.
use crate::{Error, Tenant, Whole};
use brigalow_core::rbac::Role;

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
    /// Their identity provider wouldn't list their groups then, because there were too many.
    pub groups_left_out: bool,
    /// Someone else has signed in with the same address since, through the same provider. Organisations give a leaver's
    /// address to somebody new.
    pub address_moved: bool,
    pub access: Access,
    pub changed_by: Option<String>,
    pub changed_at: Option<i64>,
}
impl User {
    pub fn roles(&self) -> Vec<Role> {
        combined(&self.group_roles, &self.access.roles)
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
    /// Everyone who has signed in, by name.
    pub async fn users(&self) -> Result<Vec<User>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT actor, name, login, seen, group_roles, groups_left_out, address_moved, roles, file_types, blocked, changed_by, changed FROM (
                 SELECT p.actor, p.name, p.login, floor(extract(epoch FROM p.seen_at))::bigint AS seen, p.group_roles, p.groups_left_out,
                        p.login IS NOT NULL AND row_number() OVER (PARTITION BY lower(p.login), ",
            issuer!("p"),
            " ORDER BY p.seen_at DESC, p.actor)>1 AS address_moved,
                        a.roles, a.file_types, a.blocked, a.changed_by, floor(extract(epoch FROM a.changed_at))::bigint AS changed
                 FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
                 WHERE p.org_id=$1
                 ORDER BY (a.actor IS NOT NULL OR cardinality(p.group_roles)>0) DESC, p.seen_at DESC, p.actor LIMIT $2) u
             ORDER BY lower(name), actor"
        ))
        .bind(self.org_id)
        .bind(MOST_PEOPLE)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(
                |(
                    actor,
                    name,
                    login,
                    seen_at,
                    groups,
                    groups_left_out,
                    address_moved,
                    given,
                    file_types,
                    blocked,
                    changed_by,
                    changed_at,
                )| User {
                    actor,
                    name,
                    login,
                    seen_at,
                    group_roles: roles(groups),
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
        // Nobody changes their own access, so one account can't give itself a second role.
        if by == actor {
            return Err(Error::Forbidden);
        }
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
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let was: Option<(Vec<String>, Option<Vec<String>>, bool)> = sqlx::query_as(
            "SELECT roles, file_types, blocked FROM brigalow.access WHERE org_id=$1 AND actor=$2",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await?;
        let (old_roles, old_types, was_blocked) = was.unwrap_or_default();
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
        let role_names = names(&roles);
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
        let ended = self.end_sessions(&mut tx, actor, access.blocked).await?;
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
        let rows: Vec<(String, i64, String, serde_json::Value)> = sqlx::query_as(
            "SELECT entry->>'subject', (entry->>'at')::bigint/1000, entry->>'actor', entry->'details' FROM brigalow.audit_entries
             WHERE org_id=$1 AND seq>$2 AND seq<=$3 AND entry->>'action'='access.changed' ORDER BY seq",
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
        let change = |(actor, at, by, d): (String, i64, String, serde_json::Value)| RoleChange {
            actor,
            at,
            by,
            had: approver(&d["was"]),
            has: approver(&d),
            block: (d["was"]["blocked"] == true) != (d["blocked"] == true),
        };
        Ok((end, rows.into_iter().map(change).collect()))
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
    /// People who could approve something now, as far as Brigalow knows, whoever signed in last first. Not somebody whose
    /// address belongs to someone else now, because whoever writes to them would reach the wrong person.
    pub async fn approvers(&self) -> Result<Vec<String>, Error> {
        let mut tx = self.begin().await?;
        let actors = sqlx::query_scalar(concat!(
            "SELECT p.actor FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
             WHERE p.org_id=$1 AND 'approver'=ANY(p.group_roles||coalesce(a.roles,'{}')) AND NOT coalesce(a.blocked,false)
               AND NOT ",
            address_moved!(),
            " ORDER BY p.seen_at DESC, p.actor LIMIT 100"
        ))
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(actors)
    }
    pub async fn waiting_for_access(&self) -> Result<i64, Error> {
        let mut tx = self.begin().await?;
        let count = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.people p LEFT JOIN brigalow.access a ON a.org_id=p.org_id AND a.actor=p.actor
             WHERE p.org_id=$1 AND cardinality(p.group_roles)=0 AND coalesce(cardinality(a.roles),0)=0 AND NOT coalesce(a.blocked,false)",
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
