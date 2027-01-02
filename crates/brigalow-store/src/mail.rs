//! Email waiting to go. It's queued in the database, so a restart loses nothing and repeats nothing.
use crate::*;
use brigalow_core::{keys::KeyRecord, policy::SignRequest};

/// Every kind of message, in the order they appear in one. Somebody who adds one has to say who may get it, in the server's
/// `mail::who_may_get`, before anything compiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Blocked,
    Threat,
    Withdrawn,
    ThreatOver,
    Power,
    Retention,
    Hold,
    Closing,
    Review,
    Unread,
    Remind,
    NeededNow,
    NeededSoon,
    Owner,
    Folder,
    Nobody,
    Outcome,
    FolderDone,
    KeyActive,
    KeyRevoked,
    KeyOff,
    Certificate,
    PolicyWaiting,
    PolicyNew,
    TokenNew,
    Token,
    Siem,
    Feed,
    Access,
    Test,
}
impl Kind {
    pub const EVERY: [Self; 30] = [
        Self::Blocked,
        Self::Threat,
        Self::Withdrawn,
        Self::ThreatOver,
        Self::Power,
        Self::Retention,
        Self::Hold,
        Self::Closing,
        Self::Review,
        Self::Unread,
        Self::Remind,
        Self::NeededNow,
        Self::NeededSoon,
        Self::Owner,
        Self::Folder,
        Self::Nobody,
        Self::Outcome,
        Self::FolderDone,
        Self::KeyActive,
        Self::KeyRevoked,
        Self::KeyOff,
        Self::Certificate,
        Self::PolicyWaiting,
        Self::PolicyNew,
        Self::TokenNew,
        Self::Token,
        Self::Siem,
        Self::Feed,
        Self::Access,
        Self::Test,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Threat => "threat",
            Self::Withdrawn => "withdrawn",
            Self::ThreatOver => "threat-over",
            Self::Power => "power",
            Self::Retention => "retention",
            Self::Hold => "hold",
            Self::Closing => "closing",
            Self::Review => "review",
            Self::Unread => "unread",
            Self::Remind => "remind",
            Self::NeededNow => "needed-now",
            Self::NeededSoon => "needed-soon",
            Self::Owner => "owner",
            Self::Folder => "folder",
            Self::Nobody => "nobody",
            Self::Outcome => "outcome",
            Self::FolderDone => "folder-done",
            Self::KeyActive => "key-active",
            Self::KeyRevoked => "key-revoked",
            Self::KeyOff => "key-off",
            Self::Certificate => "certificate",
            Self::PolicyWaiting => "policy-waiting",
            Self::PolicyNew => "policy-new",
            Self::TokenNew => "token-new",
            Self::Token => "token",
            Self::Siem => "siem",
            Self::Feed => "feed",
            Self::Access => "access",
            Self::Test => "test",
        }
    }
    /// None for one that a newer version queued.
    pub fn parse(text: &str) -> Option<Self> {
        Self::EVERY.into_iter().find(|k| k.as_str() == text)
    }
}
#[derive(Debug, Clone)]
pub struct Mail {
    pub id: Uuid,
    pub actor: String,
    /// As it's written in the queue. See `Kind::parse`.
    pub kind: String,
    /// What it's about, such as a request's ID.
    pub subject: String,
    pub details: serde_json::Value,
    pub tries: i32,
}
#[derive(Debug, Clone, Default)]
pub struct MailStatus {
    pub sent_at: Option<i64>,
    pub failing_since: Option<i64>,
    pub problem: Option<String>,
    pub waiting: i64,
}
impl Whole {
    /// Queues a message, unless one with the same `reason` was ever queued. Returns whether it's new.
    pub async fn queue_mail(
        &self,
        reason: &str,
        actor: &str,
        kind: Kind,
        subject: &str,
        details: &serde_json::Value,
    ) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let done = sqlx::query(
            "INSERT INTO brigalow.outbox (org_id,id,reason,actor,kind,subject,details)
             VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (org_id,reason) DO NOTHING",
        )
        .bind(self.org_id)
        .bind(Uuid::new_v4())
        .bind(reason)
        .bind(actor)
        .bind(kind.as_str())
        .bind(subject)
        .bind(details)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(done.rows_affected() == 1)
    }
    /// Which of these reasons have been queued before.
    pub async fn mail_known(
        &self,
        reasons: &[String],
    ) -> Result<std::collections::HashSet<String>, Error> {
        if reasons.is_empty() {
            return Ok(Default::default());
        }
        let mut tx = self.begin().await?;
        let known: Vec<String> = sqlx::query_scalar(
            "SELECT reason FROM brigalow.outbox WHERE org_id=$1 AND reason=ANY($2)",
        )
        .bind(self.org_id)
        .bind(reasons)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(known.into_iter().collect())
    }
    /// Atomically claims everything due for whoever has waited longest, so several things go in one
    /// message and concurrent replicas never double-send the same batch. New items wait `settle`
    /// seconds, in case more are on the way.
    pub async fn due_mail(&self, settle: i64) -> Result<Vec<Mail>, Error> {
        let mut tx = self.begin().await?;
        type Row = (Uuid, String, String, String, serde_json::Value, i32);
        let rows: Vec<Row> = sqlx::query_as(
            "WITH target AS (
                 SELECT actor FROM brigalow.outbox
                 WHERE org_id=$1 AND done_at IS NULL AND next_try<=clock_timestamp()
                   AND created_at<=clock_timestamp()-make_interval(secs=>$2)
                 ORDER BY next_try, created_at
                 LIMIT 1
                 FOR UPDATE SKIP LOCKED
             ),
             batch AS (
                 SELECT o.id FROM brigalow.outbox o
                 JOIN target t ON o.actor = t.actor
                 WHERE o.org_id=$1 AND o.done_at IS NULL AND o.next_try<=clock_timestamp()
                 ORDER BY o.created_at, o.id
                 LIMIT 1000
                 FOR UPDATE OF o SKIP LOCKED
             ),
             claimed AS (
                 UPDATE brigalow.outbox o
                 SET next_try = clock_timestamp() + interval '5 minutes'
                 FROM batch
                 WHERE o.org_id=$1 AND o.id = batch.id
                 RETURNING o.id, o.actor, o.kind, o.subject, o.details, o.tries, o.created_at
             )
             SELECT id, actor, kind, subject, details, tries
             FROM claimed
             ORDER BY created_at, id",
        )
        .bind(self.org_id)
        .bind(settle.clamp(0, 86_400) as f64)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|(id, actor, kind, subject, details, tries)| Mail {
                id,
                actor,
                kind,
                subject,
                details,
                tries,
            })
            .collect())
    }
    /// Takes messages out of the queue as if they'd never been in it, so the same ones can be queued again.
    pub async fn mail_forget(&self, ids: &[Uuid]) -> Result<(), Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        sqlx::query(
            "DELETE FROM brigalow.outbox WHERE org_id=$1 AND id=ANY($2) AND done_at IS NULL",
        )
        .bind(self.org_id)
        .bind(ids)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Forgets finished "key-off" alerts for keys that are working again, so a later outage alerts again.
    pub async fn forget_key_off(&self, keys: &[String]) -> Result<(), Error> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        sqlx::query(
            "DELETE FROM brigalow.outbox
             WHERE org_id=$1 AND kind='key-off' AND subject=ANY($2) AND done_at IS NOT NULL",
        )
        .bind(self.org_id)
        .bind(keys)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Forgets "key-off" alerts that were marked as done without being sent, for keys that are still off, so they're queued again.
    /// A version before 1.123 that's still running during an upgrade doesn't know this kind, and marks it as not needed. That
    /// can happen at any time until it stops. `every` also takes the ones that ended for another reason, such as no address.
    pub async fn forget_unsent_key_off(&self, keys: &[String], every: bool) -> Result<(), Error> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        sqlx::query(
            "DELETE FROM brigalow.outbox
             WHERE org_id=$1 AND kind='key-off' AND subject=ANY($2) AND done_at IS NOT NULL
               AND outcome IS DISTINCT FROM 'sent' AND ($3 OR outcome='not needed any more')",
        )
        .bind(self.org_id)
        .bind(keys)
        .bind(every)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// `outcome` is "sent", or why it wasn't needed any more.
    pub async fn mail_done(&self, ids: &[Uuid], outcome: &str) -> Result<(), Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        sqlx::query("UPDATE brigalow.outbox SET done_at=clock_timestamp(), outcome=$3, tries=tries+1 WHERE org_id=$1 AND id=ANY($2) AND done_at IS NULL")
            .bind(self.org_id)
            .bind(ids)
            .bind(outcome)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn mail_later(&self, ids: &[Uuid], seconds: i64) -> Result<(), Error> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut tx = self.begin().await?;
        sqlx::query("UPDATE brigalow.outbox SET next_try=clock_timestamp()+make_interval(secs=>$3), tries=tries+1 WHERE org_id=$1 AND id=ANY($2) AND done_at IS NULL")
            .bind(self.org_id)
            .bind(ids)
            .bind(seconds.clamp(0, 86_400 * 30) as f64)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Tenant {
    pub async fn mail_result(&self, problem: Option<&str>) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        match problem {
            None => sqlx::query(
                "INSERT INTO brigalow.mail_status (org_id,sent_at) VALUES ($1,clock_timestamp())
                 ON CONFLICT (org_id) DO UPDATE SET sent_at=excluded.sent_at, failing_since=NULL, problem=NULL",
            )
            .bind(self.org_id),
            Some(problem) => sqlx::query(
                "INSERT INTO brigalow.mail_status AS m (org_id,failing_since,problem) VALUES ($1,clock_timestamp(),$2)
                 ON CONFLICT (org_id) DO UPDATE SET failing_since=coalesce(m.failing_since,excluded.failing_since), problem=excluded.problem",
            )
            .bind(self.org_id)
            .bind(problem),
        }
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Whole {
    pub async fn mail_status(&self) -> Result<MailStatus, Error> {
        let mut tx = self.begin().await?;
        type Row = (Option<i64>, Option<i64>, Option<String>);
        let row: Option<Row> = sqlx::query_as(
            "SELECT floor(extract(epoch FROM sent_at))::bigint, floor(extract(epoch FROM failing_since))::bigint, problem
             FROM brigalow.mail_status WHERE org_id=$1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        let waiting = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.outbox WHERE org_id=$1 AND done_at IS NULL",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        let (sent_at, failing_since, problem) = row.unwrap_or_default();
        Ok(MailStatus {
            sent_at,
            failing_since,
            problem,
            waiting,
        })
    }
}
impl Tenant {
    /// A time the way people here write it, such as "30 Dec 2026, 14:35 AEDT". The database knows every
    /// time zone and its daylight saving. Fails if it doesn't know this one.
    pub async fn local_time(&self, zone: &str, at: i64) -> Result<String, Error> {
        let mut tx = self.begin().await?;
        sqlx::query("SELECT set_config('timezone', $1, true)")
            .bind(zone)
            .execute(&mut *tx)
            .await?;
        let text = sqlx::query_scalar(
            "SELECT to_char(to_timestamp($1::double precision), 'FMDD Mon YYYY, HH24:MI TZ')",
        )
        .bind(at as f64)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(text)
    }
}
impl Whole {
    /// Finished messages are only kept long enough to stop repeats.
    pub async fn forget_old_mail(&self) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "DELETE FROM brigalow.outbox WHERE org_id=$1 AND id IN (
                 SELECT id FROM brigalow.outbox
                 WHERE org_id=$1 AND done_at<clock_timestamp()-interval '400 days'
                 ORDER BY done_at LIMIT 500 FOR UPDATE SKIP LOCKED)",
        )
        .bind(self.org_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Requests that needed a person and closed in the last day. Folders have a message of their own.
    pub async fn just_closed(&self) -> Result<Vec<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Json<SignRequest>> = sqlx::query_scalar(
            "SELECT r.record FROM brigalow.sign_requests r WHERE r.org_id=$1 AND r.closed_at>clock_timestamp()-interval '1 day'
             AND jsonb_typeof(r.record->'approval')='object' AND r.state IN ('signed','rejected','expired','failed')
             AND NOT EXISTS (SELECT 1 FROM brigalow.script_intakes i WHERE i.org_id=r.org_id AND i.id=r.id AND i.folder_id IS NOT NULL)
             ORDER BY r.closed_at, r.id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }
}
impl Tenant {
    /// Keys in use, for watching when their certificates expire.
    pub async fn active_keys(&self) -> Result<Vec<KeyRecord>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Json<KeyRecord>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND record->>'state'='active' ORDER BY id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }
}
