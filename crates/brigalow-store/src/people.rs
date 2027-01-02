//! Names people signed in with. Authorisation always uses the actor, never anything here.
use crate::{Error, Tenant};
use brigalow_core::rbac::Role;
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub name: String,
    pub login: Option<String>,
    /// Someone else in this organisation has the same name.
    pub shared: bool,
    /// Someone else has signed in with this address since, so writing to it would reach them.
    pub address_moved: bool,
}
/// Whether whoever uploaded `i` has `$3` in their name or login. A pipeline isn't a person, so for one it's the
/// repository or pipeline in its identity, which is `[issuer, subject]`. Never the branch, or "main" would find them all.
macro_rules! uploaded_by {
    () => {
        "(i.submitter IN (SELECT p.actor FROM brigalow.people p
              WHERE p.org_id=$1 AND strpos(lower(concat_ws(' ', p.name, p.login)), lower($3)) > 0)
          OR strpos(lower((SELECT CASE
                  WHEN s.subject LIKE 'repo:%' OR s.subject LIKE 'project_path:%' THEN split_part(s.subject, ':', 2)
                  WHEN s.subject LIKE 'p://%' THEN substr(s.subject, 5) END
              FROM (SELECT CASE WHEN starts_with(i.submitter, '[\"') THEN i.submitter::jsonb->>1 END AS subject) s)), lower($3)) > 0)"
    };
}
pub(crate) use uploaded_by;
/// Which of somebody's groups to keep: only the ones that a policy names, so that nobody's other groups are here. `None` if that's
/// more than `MAX_GROUPS`.
fn groups_to_keep(theirs: &[String], named: &BTreeSet<String>) -> Option<Vec<String>> {
    let theirs: BTreeSet<&String> = theirs.iter().filter(|g| named.contains(*g)).collect();
    (theirs.len() <= brigalow_core::approvals::MAX_GROUPS)
        .then(|| theirs.into_iter().cloned().collect())
}
/// What `remember_sign_in` found out.
#[derive(Debug, PartialEq, Eq)]
pub struct Remembered {
    /// The roles their groups give them for everything, by the newest answer there is.
    pub roles: Vec<Role>,
    /// Policies name more of their groups than Brigalow keeps, so it kept none.
    pub too_many_groups: bool,
}
impl Tenant {
    /// Files with a signed copy that has this SHA-256 and that someone has downloaded. Signing changes a file, so whoever finds one
    /// on a computer has this, and not the original's. Only for a whole SHA-256, because it looks through the audit log. Somebody
    /// who's limited can't see the log. So this looks for them, and whoever calls it has to look up the files in the usual way,
    /// which leaves out the ones they can't see. Otherwise the search would find nothing, and that reads as if somebody had
    /// changed the file.
    pub(crate) async fn downloaded_as(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        text: Option<&str>,
    ) -> Result<Vec<uuid::Uuid>, Error> {
        let whole = |t: &&str| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit());
        let Some(text) = text.filter(whole) else {
            return Ok(vec![]);
        };
        self.widen(tx).await?;
        let files = sqlx::query_scalar(
            "SELECT DISTINCT (a.entry->>'subject')::uuid FROM brigalow.audit_entries a
             WHERE a.org_id=$1 AND a.entry->>'action'='script.downloaded' AND a.entry->'details'->>'signed_sha256'=lower($2)",
        )
        .bind(self.org_id)
        .bind(text)
        .fetch_all(&mut **tx)
        .await?;
        self.narrow(tx).await?;
        Ok(files)
    }
    pub async fn remember_person(
        &self,
        actor: &str,
        name: &str,
        login: Option<&str>,
        group_roles: &[Role],
    ) -> Result<(), Error> {
        // The database never takes a time that's ahead of its own, so this means now.
        let now = i64::from(i32::MAX);
        self.remember_sign_in(
            actor,
            name,
            true,
            login,
            (group_roles, &[]),
            &[],
            false,
            now,
        )
        .await?;
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    /// The same, for someone whose identity provider may have left out their groups because there were too many.
    /// `confirmed` is when it said all this. A command-line token can be over an hour old, and if Brigalow has heard
    /// something newer since, that stays. Without `named`, the provider sent no name, and `name` only stands in until
    /// one is known. An address that's left out doesn't replace one either. `in_projects` are the roles that their groups give
    /// them in single projects. `groups` are the keys of all their directory groups. Only the ones that a policy names are kept.
    pub async fn remember_sign_in(
        &self,
        actor: &str,
        name: &str,
        named: bool,
        login: Option<&str>,
        (group_roles, in_projects): (&[Role], &[(Role, uuid::Uuid)]),
        groups: &[String],
        groups_left_out: bool,
        confirmed: i64,
    ) -> Result<Remembered, Error> {
        let mut tx = self.begin().await?;
        const WAS: &str = "SELECT name, login FROM brigalow.people
             WHERE org_id=$1 AND actor=$2 AND seen_at <= least(clock_timestamp(),to_timestamp($3::double precision))";
        let same = |a: Option<&str>, b: Option<&str>| {
            a.unwrap_or_default().to_lowercase() == b.unwrap_or_default().to_lowercase()
        };
        // What will be kept, the same way as below.
        let after = |was: &str, before: Option<&str>| match named || Some(was) == before {
            true => name.to_string(),
            false => was.to_string(),
        };
        let changed = |(was, before): &(String, Option<String>)| {
            after(was, before.as_deref()) != *was
                || (login.is_some() && !same(before.as_deref(), login))
        };
        let was: Option<(String, Option<String>)> = sqlx::query_as(WAS)
            .bind(self.org_id)
            .bind(actor)
            .bind(confirmed)
            .fetch_optional(&mut *tx)
            .await?;
        if was.is_some_and(|was| changed(&was)) {
            // Only now, so that signing in doesn't wait for the log. Someone can sign in twice at once, so it looks again.
            self.lock_audit(&mut tx).await?;
            let was: Option<(String, Option<String>)> = sqlx::query_as(WAS)
                .bind(self.org_id)
                .bind(actor)
                .bind(confirmed)
                .fetch_optional(&mut *tx)
                .await?;
            if let Some((was, before)) = was.filter(changed) {
                let details = serde_json::json!({"name":after(&was, before.as_deref()),"login":login.or(before.as_deref()),"was":{"name":was,"login":before}});
                self.append(&mut tx, actor, "person.renamed", actor, details)
                    .await?;
            }
        }
        let kept = match groups_left_out || groups.is_empty() {
            true => Some(vec![]),
            false => groups_to_keep(groups, &self.named_groups(&mut tx).await?),
        };
        let too_many_groups = kept.is_none();
        let kept = kept.unwrap_or_default();
        let saved = sqlx::query(
            "INSERT INTO brigalow.people (org_id,actor,name,login,group_roles,groups,groups_left_out,seen_at)
             VALUES ($1,$2,$3,$4,$5,$6,$7,least(clock_timestamp(),to_timestamp($8::double precision)))
             ON CONFLICT (org_id,actor) DO UPDATE SET
                 name=CASE WHEN $9 OR people.name=people.login THEN excluded.name ELSE people.name END,
                 login=coalesce(excluded.login,people.login),
                 group_roles=excluded.group_roles, groups=excluded.groups, groups_left_out=excluded.groups_left_out, seen_at=excluded.seen_at
             WHERE people.seen_at <= excluded.seen_at",
        )
        .bind(self.org_id)
        .bind(actor)
        .bind(name)
        .bind(login)
        .bind(
            group_roles
                .iter()
                .map(|r| r.as_str().to_string())
                .collect::<Vec<_>>(),
        )
        .bind(&kept)
        .bind(groups_left_out)
        .bind(confirmed)
        .bind(named)
        .execute(&mut *tx)
        .await?;
        // Only with the newest answer, like the other roles.
        if saved.rows_affected() == 1 {
            self.replace_group_roles(&mut tx, actor, in_projects)
                .await?;
        }
        if !kept.is_empty() {
            // Nothing is kept for somebody who's blocked. Looking only now, with their row held, catches a block that comes at
            // the same time.
            sqlx::query(
                "UPDATE brigalow.people p SET groups='{}' WHERE p.org_id=$1 AND p.actor=$2
                   AND EXISTS (SELECT 1 FROM brigalow.access a WHERE a.org_id=$1 AND a.actor=$2 AND a.blocked)",
            )
            .bind(self.org_id)
            .bind(actor)
            .execute(&mut *tx)
            .await?;
        }
        let newest: Vec<String> = sqlx::query_scalar(
            "SELECT group_roles FROM brigalow.people WHERE org_id=$1 AND actor=$2",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Remembered {
            roles: newest.iter().filter_map(|r| Role::parse(r)).collect(),
            too_many_groups,
        })
    }
    /// The keys of the groups that a policy names, also one that waits for a second administrator.
    async fn named_groups(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<BTreeSet<String>, Error> {
        let named: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT substr(a.entry, length($2)+1) FROM (
                 SELECT record FROM brigalow.policies WHERE org_id=$1
                 UNION ALL SELECT record FROM brigalow.policy_proposals WHERE org_id=$1) p
             CROSS JOIN LATERAL jsonb_array_elements_text(
                 CASE WHEN jsonb_typeof(p.record#>'{approval,approvers}')='array' THEN p.record#>'{approval,approvers}' ELSE '[]' END) a(entry)
             WHERE starts_with(a.entry, $2)",
        )
        .bind(self.org_id)
        .bind(brigalow_core::approvals::GROUP_PREFIX)
        .fetch_all(&mut **tx)
        .await?;
        Ok(named.into_iter().collect())
    }
    /// Forgets groups that no policy names any more, after a proposal is removed.
    pub(crate) async fn forget_other_groups(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    ) -> Result<(), Error> {
        // Somebody who looks after one project can't see what the others' policies name.
        self.widen(tx).await?;
        let named: Vec<String> = self.named_groups(tx).await?.into_iter().collect();
        sqlx::query(
            "UPDATE brigalow.people SET groups=ARRAY(SELECT g FROM unnest(groups) g WHERE g=ANY($2) ORDER BY g)
             WHERE org_id=$1 AND NOT groups <@ $2",
        )
        .bind(self.org_id)
        .bind(&named)
        .execute(&mut **tx)
        .await?;
        self.narrow(tx).await
    }
    /// Current directory groups stored for `actor` (empty if unknown or `groups_left_out` is set).
    pub(crate) async fn groups_now(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        actor: &str,
    ) -> Result<Vec<String>, Error> {
        let row: Option<(Vec<String>, bool)> = sqlx::query_as(
            "SELECT groups, groups_left_out FROM brigalow.people WHERE org_id=$1 AND actor=$2",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(match row {
            Some((groups, false)) => groups,
            _ => vec![],
        })
    }
    /// The same, in its own transaction (used right after sign-in).
    pub async fn person_groups(&self, actor: &str) -> Result<Vec<String>, Error> {
        let mut tx = self.begin().await?;
        let groups = self.groups_now(&mut tx, actor).await?;
        tx.commit().await?;
        Ok(groups)
    }
    pub async fn people(&self, actors: &[String]) -> Result<HashMap<String, Person>, Error> {
        if actors.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String, Option<String>, bool, bool)> = sqlx::query_as(concat!(
            "SELECT p.actor, p.name, p.login, EXISTS (
                 SELECT 1 FROM brigalow.people o
                 WHERE o.org_id=p.org_id AND o.actor<>p.actor AND lower(o.name)=lower(p.name)), ",
            crate::access::address_moved!(),
            " FROM brigalow.people p WHERE p.org_id=$1 AND p.actor=ANY($2)"
        ))
        .bind(self.org_id)
        .bind(actors)
        .fetch_all(&mut *tx)
        .await?;
        // A token isn't a person, so it goes by whoever made it.
        let tokens: Vec<(String, String, Option<String>, bool, bool)> = match actors
            .iter()
            .any(|a| a.starts_with("api:"))
        {
            false => vec![],
            true => {
                sqlx::query_as(
                    "SELECT c.principal->>'actor', 'API token made by ' || p.name, NULL::text, true, false
                     FROM brigalow.credentials c
                     JOIN brigalow.people p ON p.org_id=c.org_id AND p.actor=c.principal->>'credential_owner'
                     WHERE c.org_id=$1 AND c.kind='api' AND c.principal->>'actor'=ANY($2)",
                )
                .bind(self.org_id)
                .bind(actors)
                .fetch_all(&mut *tx)
                .await?
            }
        };
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .chain(tokens)
            .map(|(actor, name, login, shared, address_moved)| {
                (
                    actor,
                    Person {
                        name,
                        login,
                        shared,
                        address_moved,
                    },
                )
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_groups_that_a_policy_names_are_kept() {
        let all = |n: usize| (0..n).map(|i| format!("g-{i:03}")).collect::<Vec<_>>();
        let named = |names: &[String]| names.iter().cloned().collect::<BTreeSet<_>>();
        let theirs = ["b", "a", "b", "private"].map(String::from);
        let policy = named(&["a", "b", "c"].map(String::from));
        assert_eq!(groups_to_keep(&theirs, &policy).unwrap(), ["a", "b"]);
        assert!(groups_to_keep(&theirs, &BTreeSet::new())
            .unwrap()
            .is_empty());
        // It doesn't matter how many they're in, only how many of those a policy names.
        assert_eq!(groups_to_keep(&all(250), &named(&all(3))).unwrap(), all(3));
        let most = brigalow_core::approvals::MAX_GROUPS;
        let kept = groups_to_keep(&all(250), &named(&all(most))).unwrap();
        assert_eq!(kept.len(), most);
        assert_eq!(groups_to_keep(&all(250), &named(&all(most + 1))), None);
    }
}
