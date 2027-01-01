use crate::*;
use brigalow_core::keys::KeyRecord;
/// Something somebody did with a key, from the audit log.
#[derive(Debug, Clone)]
pub struct KeyEvent {
    pub actor: String,
    pub action: String,
    pub at: i64,
    pub details: serde_json::Value,
}
/// `LIKE 'key.%'` has to be there word for word in both of these. It's how Postgres knows that the index `audit_key_events` has
/// everything they need. A test asks it.
#[doc(hidden)]
pub const REVOKED_CERTIFICATES: &str =
    "SELECT entry->>'subject', coalesce(entry->'details'->'certificate'->>'sha256','') FROM brigalow.audit_entries
     WHERE org_id=$1 AND entry->>'action' LIKE 'key.%' AND entry->>'action'='key.certificate_revoked'";
#[doc(hidden)]
pub const KEY_EVENTS: &str =
    "SELECT entry->>'actor', entry->>'action', (entry->>'at')::bigint/1000, (entry->'details')::jsonb
     FROM brigalow.audit_entries
     WHERE org_id=$1 AND entry->>'subject'=$2 AND entry->>'action' LIKE 'key.%' ORDER BY seq";
impl Tenant {
    pub async fn key(&self, id: Uuid) -> Result<Option<KeyRecord>, Error> {
        let mut tx = self.begin().await?;
        let record: Option<Option<Json<KeyRecord>>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(record.flatten().map(|v| v.0))
    }
    pub async fn keys(&self) -> Result<Vec<KeyRecord>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Option<Json<KeyRecord>>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.signing_keys WHERE org_id=$1 ORDER BY project_id, id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().flatten().map(|v| v.0).collect())
    }
    /// The project, name and key of every policy whose key can't sign, and whether that's because it was turned off.
    /// `stuck` has the active keys that can't sign for another reason, such as a certificate that has expired.
    pub async fn policies_without_a_key(
        &self,
        stuck: &[Uuid],
    ) -> Result<Vec<(Uuid, String, Uuid, bool)>, Error> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query_as(
            "SELECT p.project_id, p.name, k.id, k.record->>'state' IN ('disabled','retired') FROM brigalow.policies p
             JOIN brigalow.signing_keys k ON k.org_id=p.org_id AND k.id=p.key_id
             WHERE p.org_id=$1 AND p.name IS NOT NULL
               AND (k.record->>'state' IN ('disabled','retired') OR k.id=ANY($2))",
        )
        .bind(self.org_id)
        .bind(stuck)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
    /// Active keys that signed uploads until another active key took over. `uploads` has the project and name of each
    /// policy that uploads use now. A key with no policy yet is only waiting for its turn, so it isn't one of these.
    pub async fn replaced_keys(&self, uploads: &[(Uuid, String)]) -> Result<Vec<Uuid>, Error> {
        let (projects, names): (Vec<Uuid>, Vec<String>) = uploads.iter().cloned().unzip();
        let mut tx = self.begin().await?;
        let rows = sqlx::query_scalar(
            "WITH used AS (
                 SELECT p.project_id, p.key_id FROM brigalow.policies p
                 JOIN unnest($2::uuid[], $3::text[]) AS u(project, name) ON u.project=p.project_id AND u.name=p.name
                 WHERE p.org_id=$1)
             SELECT k.id FROM brigalow.signing_keys k
             WHERE k.org_id=$1 AND k.record->>'state'='active' AND k.record->'key'->>'purpose'='intake'
               AND EXISTS (SELECT 1 FROM brigalow.policies p WHERE p.org_id=$1 AND p.key_id=k.id)
               AND NOT EXISTS (SELECT 1 FROM used WHERE used.key_id=k.id)
               AND EXISTS (SELECT 1 FROM used JOIN brigalow.signing_keys n ON n.org_id=$1 AND n.id=used.key_id
                   WHERE used.project_id=k.project_id AND n.record->>'state'='active')",
        )
        .bind(self.org_id)
        .bind(projects)
        .bind(names)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
    /// The first certificate of every active key with its project, leaving out keys whose service replaces the certificate itself.
    pub async fn active_certificates(&self) -> Result<Vec<(Uuid, Uuid, Vec<u8>)>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, Uuid, serde_json::Value)> = sqlx::query_as(
            "SELECT project_id, id, record->'chain'->0 FROM brigalow.signing_keys WHERE org_id=$1 AND record->>'state'='active'
             AND jsonb_typeof(record->'chain'->0)='array'
             AND coalesce(record->'profile_ekus','[]'::jsonb)='[]'::jsonb",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .filter_map(|(project, id, row)| Some((project, id, serde_json::from_value(row).ok()?)))
            .collect())
    }
    pub async fn insert_key(
        &self,
        actor: &str,
        key: &KeyRecord,
        remote: bool,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let inserted=sqlx::query("INSERT INTO brigalow.signing_keys (org_id,id,project_id,record,revision) VALUES ($1,$2,$3,$4,0) ON CONFLICT (org_id,id) DO NOTHING")
            .bind(self.org_id).bind(key.key.id).bind(key.project).bind(Json(key)).execute(&mut *tx).await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        self.append(&mut tx,actor,if remote { "key.remote_registered" } else { "key.generated" },&key.key.id.to_string(),serde_json::json!({"purpose":key.key.purpose,"algorithm":key.key.algorithm,"backend":key.backend,"trust":key.trust,"offline":key.offline})).await?;
        tx.commit().await?;
        Ok(())
    }
    /// Keys that nobody has activated yet.
    pub async fn unfinished_keys(&self) -> Result<Vec<KeyRecord>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Json<KeyRecord>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.signing_keys
             WHERE org_id=$1 AND record->>'state' IN ('generated','certified') ORDER BY id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }
    /// The project of each policy that waits for a second administrator, leaving out what this person proposed.
    pub async fn proposals_for(&self, actor: &str) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let projects = sqlx::query_scalar(
            "SELECT project_id FROM brigalow.policy_proposals WHERE org_id=$1 AND proposed_by<>$2",
        )
        .bind(self.org_id)
        .bind(actor)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(projects)
    }
}
impl Whole {
    /// Every certificate that its authority has revoked: the key's ID, and the certificate's fingerprint. This reads every
    /// entry about a key, so ask once and remember the answer.
    pub async fn revoked_certificates(&self) -> Result<Vec<(String, String)>, Error> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query_as(REVOKED_CERTIFICATES)
            .bind(self.org_id)
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(rows)
    }
    /// What people have done with one key, oldest first: when it was made, and each request and certificate for it.
    pub async fn key_events(&self, id: Uuid) -> Result<Vec<KeyEvent>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String, i64, serde_json::Value)> = sqlx::query_as(KEY_EVENTS)
            .bind(self.org_id)
            .bind(id.to_string())
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        let event = |(actor, action, at, details)| KeyEvent {
            actor,
            action,
            at,
            details,
        };
        Ok(rows.into_iter().map(event).collect())
    }
}
impl Tenant {
    pub async fn update_key(
        &self,
        actor: &str,
        action: &str,
        key: &KeyRecord,
    ) -> Result<(), Error> {
        self.update_key_with(actor, action, key, serde_json::Value::Null)
            .await
    }
    /// The same, with the certificate it's about, for the audit log.
    pub async fn update_key_with(
        &self,
        actor: &str,
        action: &str,
        key: &KeyRecord,
        certificate: serde_json::Value,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let mut next = key.clone();
        next.revision = next.revision.checked_add(1).ok_or(Error::Invalid)?;
        let changed=sqlx::query("UPDATE brigalow.signing_keys SET record=$3,revision=revision+1 WHERE org_id=$1 AND id=$2 AND revision=$4")
            .bind(self.org_id).bind(key.key.id).bind(Json(&next)).bind(key.revision).execute(&mut *tx).await?;
        if changed.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let mut details =
            serde_json::json!({"state":key.state,"trust":key.trust,"revision":next.revision});
        if !certificate.is_null() {
            details["certificate"] = certificate;
        }
        self.append(&mut tx, actor, action, &key.key.id.to_string(), details)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
