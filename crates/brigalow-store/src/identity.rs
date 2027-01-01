use crate::{Error, ObjectKind, Tenant, Whole};
use brigalow_core::rbac::Principal;
use sqlx::types::Json;
use uuid::Uuid;

pub struct Credential {
    pub id: Uuid,
    pub principal: Principal,
    pub csrf: Option<String>,
    pub expires_at: i64,
    /// For a session, when the sign-in service last said what this person may do.
    pub confirmed_at: i64,
}
/// Whoever made this API token isn't an administrator now, going by their newest answer from the sign-in service and what
/// was given here. It works again if they are one again, so one wrong answer about somebody's groups doesn't end it for good.
macro_rules! maker_left {
    () => {
        "NOT EXISTS (SELECT 1 FROM brigalow.people o
                     LEFT JOIN brigalow.access g ON g.org_id=o.org_id AND g.actor=o.actor
                     WHERE o.org_id=$1 AND o.actor=principal->>'credential_owner'
                       AND 'org_admin'=ANY(o.group_roles||coalesce(g.roles,'{}')))"
    };
}
/// An API token that hasn't ended or been turned off.
#[derive(Debug, Clone)]
pub struct Token {
    pub id: Uuid,
    /// Who made it. It can send files as them.
    pub owner: Option<String>,
    pub project: String,
    pub policy: String,
    pub ends: i64,
    /// Not recorded for ones made before December 2026.
    pub made: Option<i64>,
    /// Within an hour of when it was last used, if that's been recorded.
    pub used: Option<i64>,
    /// Every use has been recorded, so without one it's never been used.
    pub use_recorded: bool,
    /// The name it goes by in the audit log.
    pub actor: String,
    /// Whoever made it isn't an administrator now, so it doesn't work. It would again if they were.
    pub paused: bool,
}
impl Token {
    /// How many days before it ends this is due a warning, or `None` if it isn't. One made to last less than a week
    /// doesn't need any: whoever made it knows.
    pub fn warning(&self, now: i64) -> Option<i64> {
        const DAY: i64 = 86_400;
        // Whoever asks for a week works out when it ends just before it's made.
        const WEEK: i64 = 7 * DAY - 3600;
        if self.paused || self.ends <= now || self.made.is_some_and(|made| self.ends - made < WEEK)
        {
            return None;
        }
        [1, 5]
            .into_iter()
            .find(|days| self.ends - now <= days * DAY)
    }
}
impl Tenant {
    pub async fn policy_key(&self, id: Uuid) -> Result<Option<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let key =
            sqlx::query_scalar("SELECT key_id FROM brigalow.policies WHERE org_id=$1 AND id=$2")
                .bind(self.org_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(key)
    }
    /// An API token that works.
    pub async fn token(&self, hash: &str) -> Result<Option<Credential>, Error> {
        self.credential(hash, "api", None, false).await
    }
    /// A browser's session that works. With `idle`, it has to have been used in that many seconds. `active` means
    /// that a person is using it now, and not only a page that refreshes itself.
    pub async fn session(
        &self,
        hash: &str,
        idle: Option<i64>,
        active: bool,
    ) -> Result<Option<Credential>, Error> {
        self.credential(hash, "session", idle, active).await
    }
    /// Whether nobody had used this session for `idle` seconds, even if it has ended by now. Not one that somebody ended
    /// by signing out.
    pub async fn left_alone(&self, hash: &str, idle: i64) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let left = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.credentials WHERE org_id=$1 AND secret_hash=$2 AND kind='session' AND NOT revoked
             AND coalesce(active_at,made_at,'-infinity')<=clock_timestamp()-make_interval(secs=>$3::double precision))",
        )
        .bind(self.org_id)
        .bind(hash)
        .bind(idle)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(left)
    }
    async fn credential(
        &self,
        hash: &str,
        kind: &str,
        idle: Option<i64>,
        active: bool,
    ) -> Result<Option<Credential>, Error> {
        let mut tx = self.begin().await?;
        type Row = (Uuid, Json<Principal>, Option<String>, i64, i64);
        let row: Option<Row> = sqlx::query_as(concat!("SELECT id,principal,csrf,extract(epoch FROM expires_at)::bigint,coalesce(floor(extract(epoch FROM made_at))::bigint,0) FROM brigalow.credentials WHERE org_id=$1 AND secret_hash=$2 AND kind=$3 AND NOT revoked AND expires_at>clock_timestamp()
             AND NOT EXISTS (SELECT 1 FROM brigalow.access a WHERE a.org_id=$1 AND a.blocked AND a.actor IN (principal->>'actor', principal->>'credential_owner'))
             AND ($4::bigint IS NULL OR coalesce(active_at,made_at,'-infinity')>clock_timestamp()-make_interval(secs=>$4::double precision))
             AND NOT (kind='api' AND ", maker_left!(), ")"))
            .bind(self.org_id).bind(hash).bind(kind).bind(idle).fetch_optional(&mut *tx).await?;
        // A busy token would otherwise write something for every request.
        if let Some((id, ..)) = row.as_ref().filter(|_| kind == "api") {
            sqlx::query("UPDATE brigalow.credentials SET used_at=clock_timestamp() WHERE org_id=$1 AND id=$2
                         AND (used_at IS NULL OR used_at<clock_timestamp()-interval '1 hour')")
                .bind(self.org_id).bind(id).execute(&mut *tx).await?;
        }
        if let Some((id, ..)) = row.as_ref().filter(|_| active) {
            sqlx::query("UPDATE brigalow.credentials SET active_at=clock_timestamp() WHERE org_id=$1 AND id=$2
                         AND (active_at IS NULL OR active_at<clock_timestamp()-interval '30 seconds')")
                .bind(self.org_id).bind(id).execute(&mut *tx).await?;
        }
        let Some((id, Json(mut principal), csrf, expires_at, confirmed_at)) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        // Never from the session. An older server would refuse it, and a role or group that's gone has to be gone now.
        if kind == "session" {
            principal.in_projects = self.in_projects_now(&mut tx, &principal.actor).await?;
            principal.groups = self.groups_now(&mut tx, &principal.actor).await?;
        }
        tx.commit().await?;
        Ok(Some(Credential {
            id,
            principal,
            csrf,
            expires_at,
            confirmed_at,
        }))
    }
    /// Which API token was turned away, who uses it, and why. None if it was never one of ours.
    pub async fn refused_token(
        &self,
        hash: &str,
    ) -> Result<Option<(Uuid, String, &'static str)>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<(Uuid, String, bool, bool, bool, bool)> = sqlx::query_as(concat!(
            "SELECT id, principal->>'actor', revoked, expires_at<=clock_timestamp(),
               EXISTS (SELECT 1 FROM brigalow.access a WHERE a.org_id=$1 AND a.blocked
                       AND a.actor IN (principal->>'actor', principal->>'credential_owner')), ",
            maker_left!(),
            " FROM brigalow.credentials WHERE org_id=$1 AND secret_hash=$2 AND kind='api'",
        ))
        .bind(self.org_id)
        .bind(hash)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(
            row.and_then(|(id, actor, revoked, expired, blocked, left)| {
                let reason = match (blocked, revoked, expired, left) {
                    (true, _, _, _) => "owner_blocked",
                    (_, true, _, _) => "token_revoked",
                    (_, _, true, _) => "token_expired",
                    (_, _, _, true) => "owner_not_administrator",
                    _ => return None,
                };
                Some((id, actor, reason))
            }),
        )
    }
    /// Every API token that hasn't ended or been turned off, the first to end first. Never the token itself, which isn't kept.
    pub async fn tokens(&self) -> Result<Vec<Token>, Error> {
        let mut tx = self.begin().await?;
        type Row = (
            Uuid,
            Option<String>,
            String,
            String,
            i64,
            Option<i64>,
            Option<i64>,
            bool,
            String,
            bool,
        );
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT c.id, c.principal->>'credential_owner' AS owner, j.name AS project, coalesce(p.name,'') AS policy,
                    extract(epoch FROM c.expires_at)::bigint AS ends, extract(epoch FROM c.made_at)::bigint AS made,
                    extract(epoch FROM c.used_at)::bigint AS used, c.use_recorded, c.principal->>'actor' AS actor, ",
            maker_left!(),
            " AS paused
             FROM brigalow.credentials c
             JOIN brigalow.projects j ON j.org_id=c.org_id AND j.id=c.project_id
             JOIN brigalow.policies p ON p.org_id=c.org_id AND p.id=c.policy_id
             WHERE c.org_id=$1 AND c.kind='api' AND NOT c.revoked AND c.expires_at>clock_timestamp()
               AND NOT EXISTS (SELECT 1 FROM brigalow.access a WHERE a.org_id=$1 AND a.blocked
                               AND a.actor IN (c.principal->>'actor', c.principal->>'credential_owner'))
             ORDER BY c.expires_at, c.id",
        ))
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let token =
            |(id, owner, project, policy, ends, made, used, use_recorded, actor, paused): Row| {
                Token {
                    id,
                    owner,
                    project,
                    policy,
                    ends,
                    made,
                    used,
                    use_recorded,
                    actor,
                    paused,
                }
            };
        Ok(rows.into_iter().map(token).collect())
    }
    pub async fn issue_credential(
        &self,
        hash: &str,
        principal: &Principal,
        csrf: Option<&str>,
        expires_at: i64,
        actor: &str,
    ) -> Result<Uuid, Error> {
        self.issue_credential_from(hash, principal, csrf, expires_at, actor, None)
            .await
    }
    /// `made` is when the sign-in service vouched for them, if that wasn't just now.
    pub async fn issue_credential_from(
        &self,
        hash: &str,
        principal: &Principal,
        csrf: Option<&str>,
        expires_at: i64,
        actor: &str,
        made: Option<i64>,
    ) -> Result<Uuid, Error> {
        if principal.org_id != self.org_id
            || hash.is_empty()
            || actor.is_empty()
            || csrf.is_some_and(str::is_empty)
            || principal.human != csrf.is_some()
            || (csrf.is_some() && principal.scope.is_some())
            || (csrf.is_none() && principal.scope.is_none())
        {
            return Err(Error::NotFound);
        }
        let mut principal = principal.clone();
        // The authenticated issuer owns this bearer credential. Callers cannot supply its owner.
        principal.credential_owner = csrf.is_none().then(|| actor.to_owned());
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO brigalow.credentials (org_id,id,secret_hash,kind,principal,csrf,project_id,policy_id,expires_at,made_at) SELECT $1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9::double precision),coalesce(to_timestamp($10::double precision),clock_timestamp()) WHERE to_timestamp($9::double precision)>clock_timestamp()")
            .bind(self.org_id).bind(id).bind(hash).bind(if csrf.is_some(){"session"}else{"api"}).bind(Json(&principal)).bind(csrf)
            .bind(principal.scope.as_ref().map(|s|s.project)).bind(principal.scope.as_ref().map(|s|s.policy)).bind(expires_at as f64).bind(made.map(|m| m as f64))
            .execute(&mut *tx).await?.rows_affected().eq(&1).then_some(()).ok_or(Error::NotFound)?;
        self.append(
            &mut tx,
            actor,
            "credential.issued",
            &id.to_string(),
            serde_json::json!({"kind":if csrf.is_some(){"session"}else{"api"}}),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }
    /// Deletes a few sign-in sessions that ended more than 30 days ago, and returns how many. The database refuses to
    /// delete any others, or an API token.
    pub async fn forget_old_sessions(&self) -> Result<u64, Error> {
        let mut tx = self.begin().await?;
        // An index can find what's older than now(), but not than clock_timestamp(), which changes as it runs.
        let gone = sqlx::query(
            "DELETE FROM brigalow.credentials WHERE org_id=$1 AND id IN (
                 SELECT id FROM brigalow.credentials
                 WHERE org_id=$1 AND kind='session' AND expires_at < now() - interval '30 days'
                 ORDER BY expires_at LIMIT 500 FOR UPDATE SKIP LOCKED)",
        )
        .bind(self.org_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(gone.rows_affected())
    }
    pub async fn revoke_credential(&self, id: Uuid, actor: &str) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let changed=sqlx::query("UPDATE brigalow.credentials SET revoked=true WHERE org_id=$1 AND id=$2 AND NOT revoked").bind(self.org_id).bind(id).execute(&mut *tx).await?.rows_affected()==1;
        if changed {
            self.append(
                &mut tx,
                actor,
                "credential.revoked",
                &id.to_string(),
                serde_json::Value::Null,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }
    pub async fn create_project_once(
        &self,
        actor: &str,
        name: &str,
        request_id: Uuid,
    ) -> Result<Uuid, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let inserted =
            sqlx::query("INSERT INTO brigalow.request_ids VALUES ($1,$2) ON CONFLICT DO NOTHING")
                .bind(self.org_id)
                .bind(request_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if inserted == 0 {
            return Err(Error::Conflict);
        }
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO brigalow.projects VALUES ($1,$2,$3)")
            .bind(self.org_id)
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            actor,
            "project.created",
            &id.to_string(),
            serde_json::json!({"name":name}),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }
    pub async fn organisation_name(&self) -> Result<Option<String>, Error> {
        let mut tx = self.begin().await?;
        let name = sqlx::query_scalar("SELECT name FROM brigalow.organisations WHERE org_id=$1")
            .bind(self.org_id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(name)
    }
    pub async fn project_name(&self, id: Uuid) -> Result<Option<String>, Error> {
        let mut tx = self.begin().await?;
        let name =
            sqlx::query_scalar("SELECT name FROM brigalow.projects WHERE org_id=$1 AND id=$2")
                .bind(self.org_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(name)
    }
}
impl Whole {
    pub async fn object_scope(
        &self,
        kind: ObjectKind,
        id: Uuid,
    ) -> Result<Option<(Uuid, Option<Uuid>)>, Error> {
        let query = match kind {
            ObjectKind::Project => {
                "SELECT id,NULL::uuid FROM brigalow.projects WHERE org_id=$1 AND id=$2"
            }
            ObjectKind::Key => {
                "SELECT project_id,NULL::uuid FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2"
            }
            ObjectKind::Policy => {
                "SELECT project_id,id FROM brigalow.policies WHERE org_id=$1 AND id=$2"
            }
            ObjectKind::Request => {
                "SELECT project_id,policy_id FROM brigalow.sign_requests WHERE org_id=$1 AND id=$2"
            }
        };
        let mut tx = self.begin().await?;
        let row = sqlx::query_as(query)
            .bind(self.org_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(row)
    }
}
