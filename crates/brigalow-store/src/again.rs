//! Which signed files to look at again, and what was found.
use crate::*;
use brigalow_core::again::{Concern, Later};

/// A signed file to look at again.
pub struct Due {
    pub id: Uuid,
    pub name: String,
    pub sha256: String,
    pub size: i64,
    /// Whether a person approved it.
    pub read: bool,
}
/// Something found since a file was signed.
pub struct LaterFile {
    pub intake: Uuid,
    pub name: String,
    pub uploader: String,
    pub found_at: i64,
    pub later: Later,
    /// Who has read it since, and when.
    pub read: Option<(String, i64)>,
    /// Why they said not to use it, if they did.
    pub stopped: Option<String>,
}
impl LaterFile {
    /// Whether nobody should use it any more.
    pub fn blocked(&self) -> bool {
        self.later.concern == Concern::Harmful || self.stopped.is_some()
    }
}
/// How the daily look at signed files is going.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Looked {
    pub at: Option<i64>,
    /// Files that were blocked after they were signed, in the last two weeks.
    pub blocked: i64,
    /// Files nobody has read, that a reviewer should. Brigalow still has its copy of each.
    pub unread: i64,
}
type Saved = (Option<Json<Later>>, Option<i64>, bool);

impl Tenant {
    /// Files that haven't been looked at with the newest rules, the longest ago first. Once a day some are due whatever
    /// happens, because that's how anyone finds out the rules have changed.
    pub async fn due_again(&self, limit: i64) -> Result<Vec<Due>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String, String, i64, bool)> = sqlx::query_as(
            "WITH latest AS (SELECT kit, checked_at FROM brigalow.rechecks WHERE org_id=$1 AND kit IS NOT NULL ORDER BY checked_at DESC LIMIT 1)
             SELECT i.id, i.record->>'name', i.record->>'sha256', (i.record->>'size')::bigint,
                    coalesce(jsonb_typeof(r.record->'approval'),'null')='object'
             FROM brigalow.script_intakes i
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed'
             LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
             WHERE i.org_id=$1 AND i.deleted_at IS NULL AND i.content IS NOT NULL
               AND r.closed_at < clock_timestamp() - interval '20 hours'
               AND (c.intake_id IS NULL OR (c.checked_at < clock_timestamp() - interval '20 hours' AND (
                    c.kit IS DISTINCT FROM (SELECT kit FROM latest)
                    OR (SELECT checked_at FROM latest) < clock_timestamp() - interval '23 hours')))
             ORDER BY c.checked_at NULLS FIRST, r.closed_at, i.id LIMIT $2",
        )
        .bind(self.org_id)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let due = |(id, name, sha256, size, read)| Due {
            id,
            name,
            sha256,
            size,
            read,
        };
        Ok(rows.into_iter().map(due).collect())
    }
    /// Keeps what the last look at a file found. `kit` is missing if it didn't finish, and that never clears anything.
    /// Says whether there's something new.
    pub async fn save_again(
        &self,
        id: Uuid,
        kit: Option<&str>,
        later: Option<&Later>,
    ) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let before: Option<Saved> = sqlx::query_as(
            "SELECT found, floor(extract(epoch FROM read_at))::bigint, stopped_reason IS NOT NULL FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=$2 FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let (known, read_at, stopped) = before.unwrap_or_default();
        let known = known.map(|k| k.0);
        sqlx::query(
            "INSERT INTO brigalow.rechecks (org_id,intake_id,kit) VALUES ($1,$2,$3)
             ON CONFLICT (org_id,intake_id) DO UPDATE SET kit=excluded.kit, checked_at=clock_timestamp()",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(kit)
        .execute(&mut *tx)
        .await?;
        let new = match (kit, later, &known) {
            // A person has said not to use it, and nothing found since changes that.
            _ if stopped => false,
            (None, ..) | (_, None, None) => false,
            (_, None, Some(_)) => {
                sqlx::query("UPDATE brigalow.rechecks SET found=NULL, found_at=NULL WHERE org_id=$1 AND intake_id=$2")
                    .bind(self.org_id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                if read_at.is_none() {
                    let details = serde_json::json!({});
                    self.append(
                        &mut tx,
                        "system",
                        "script.cleared_later",
                        &id.to_string(),
                        details,
                    )
                    .await?;
                }
                false
            }
            (_, Some(later), known) => {
                let new = known.as_ref().is_none_or(|k| later.adds_to(k));
                if new {
                    sqlx::query(
                        "UPDATE brigalow.rechecks SET found=$3, found_at=clock_timestamp(), read_by=NULL, read_at=NULL WHERE org_id=$1 AND intake_id=$2",
                    )
                    .bind(self.org_id)
                    .bind(id)
                    .bind(Json(later))
                    .execute(&mut *tx)
                    .await?;
                    let why: Vec<&str> = later
                        .reasons
                        .iter()
                        .take(5)
                        .map(|r| r.detail.as_str())
                        .collect();
                    let details = serde_json::json!({ "concern": later.concern, "reasons": why });
                    self.append(
                        &mut tx,
                        "system",
                        "script.found_later",
                        &id.to_string(),
                        details,
                    )
                    .await?;
                }
                new
            }
        };
        tx.commit().await?;
        Ok(new)
    }
    /// What's been found since files were signed, and still matters, newest first. With `intake`, only that file's,
    /// whatever's happened since.
    pub async fn found_later(&self, intake: Option<Uuid>) -> Result<Vec<LaterFile>, Error> {
        type Row = (
            Uuid,
            String,
            String,
            i64,
            Json<Later>,
            Option<String>,
            Option<i64>,
            Option<String>,
        );
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT c.intake_id, i.record->>'name', i.submitter, floor(extract(epoch FROM c.found_at))::bigint, c.found,
                    c.read_by, floor(extract(epoch FROM c.read_at))::bigint, c.stopped_reason
             FROM brigalow.rechecks c JOIN brigalow.script_intakes i ON i.org_id=c.org_id AND i.id=c.intake_id
             WHERE c.org_id=$1 AND c.found IS NOT NULL AND CASE WHEN $2::uuid IS NOT NULL THEN c.intake_id=$2
                   ELSE c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL OR (c.read_at IS NULL AND i.deleted_at IS NULL) END
             ORDER BY c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL DESC, c.found_at DESC, c.intake_id LIMIT 100",
        )
        .bind(self.org_id)
        .bind(intake)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let file = |(intake, name, uploader, found_at, later, by, at, stopped): Row| LaterFile {
            intake,
            name,
            uploader,
            found_at,
            later: later.0,
            read: by.zip(at),
            stopped,
        };
        Ok(rows.into_iter().map(file).collect())
    }
    /// Which of these files were blocked after they were signed.
    pub async fn blocked_since(&self, files: &[Uuid]) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT intake_id FROM brigalow.rechecks WHERE org_id=$1 AND intake_id=ANY($2)
             AND (found->>'concern'='harmful' OR stopped_reason IS NOT NULL)",
        )
        .bind(self.org_id)
        .bind(files)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    pub async fn looked_again(&self) -> Result<Looked, Error> {
        let mut tx = self.begin().await?;
        let (at, blocked, unread) = sqlx::query_as(
            "SELECT floor(extract(epoch FROM max(c.checked_at) FILTER (WHERE c.kit IS NOT NULL)))::bigint,
                    count(*) FILTER (WHERE (c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL)
                                       AND coalesce(c.read_at, c.found_at) > clock_timestamp() - interval '14 days'),
                    count(*) FILTER (WHERE c.found->>'concern'='unread' AND c.read_at IS NULL AND i.deleted_at IS NULL)
             FROM brigalow.rechecks c JOIN brigalow.script_intakes i ON i.org_id=c.org_id AND i.id=c.intake_id
             WHERE c.org_id=$1",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Looked {
            at,
            blocked,
            unread,
        })
    }
    /// Someone has read a file that nobody read before it was signed. They say it's fine, or why nobody should use it.
    /// It can't be whoever uploaded it, and nobody can say anything about a file that's always blocked.
    pub async fn read_later(&self, actor: &str, id: Uuid, stop: Option<&str>) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let done = sqlx::query(
            "UPDATE brigalow.rechecks c SET read_by=$3, read_at=clock_timestamp(), stopped_reason=$4
             FROM brigalow.script_intakes i
             WHERE c.org_id=$1 AND c.intake_id=$2 AND i.org_id=c.org_id AND i.id=c.intake_id
               AND i.deleted_at IS NULL AND c.read_at IS NULL AND c.found->>'concern'='unread' AND i.submitter<>$3",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(actor)
        .bind(stop)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let (action, details) = match stop {
            Some(reason) => ("script.stopped", serde_json::json!({ "reason": reason })),
            None => ("script.read_later", serde_json::json!({})),
        };
        self.append(&mut tx, actor, action, &id.to_string(), details)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
