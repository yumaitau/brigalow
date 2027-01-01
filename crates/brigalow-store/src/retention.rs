//! How long uploaded files are kept, and deleting the ones past it. The database holds the rules and checks them
//! again, so nothing here can delete a file early. See migration 0020.
use crate::{Error, Tenant, Whole};
use serde_json::json;
use uuid::Uuid;

/// The database has the same limits.
pub const LEAST_DAYS: i32 = 7;
pub const MOST_DAYS: i32 = 36_500;

/// What an administrator last chose. No days means those files are kept for good. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    pub signed_days: Option<i32>,
    pub other_days: Option<i32>,
    pub changed_by: String,
    pub changed_at: i64,
    /// Nothing is deleted before this.
    pub starts_at: i64,
}
impl Retention {
    /// When a file whose period started at `ended` is due to go.
    pub fn until(&self, signed: bool, ended: i64) -> Option<i64> {
        let days = if signed {
            self.signed_days
        } else {
            self.other_days
        };
        days.map(|d| {
            ended
                .saturating_add(i64::from(d) * 86_400)
                .max(self.starts_at)
        })
    }
}
/// How many files are stored and how big they are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stored {
    pub signed: i64,
    pub signed_bytes: i64,
    pub other: i64,
    pub other_bytes: i64,
    pub open: i64,
    pub open_bytes: i64,
    pub deleted: i64,
    /// Old enough to go now, or by the time deleting starts.
    pub due: i64,
    pub due_bytes: i64,
}
/// A file that's kept whatever its period, or was until less than a day ago.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub file: Uuid,
    pub name: String,
    /// Why the last change was made, by whom and when.
    pub reason: String,
    pub changed_by: String,
    pub changed_at: i64,
    /// Someone has ended it, and this is when that counts.
    pub ends_at: Option<i64>,
}
impl Tenant {
    /// Files on hold, the newest change first. `file` is for just one.
    pub async fn holds(&self, file: Option<Uuid>) -> Result<Vec<Hold>, Error> {
        let mut tx = self.begin().await?;
        type Row = (Uuid, Option<String>, String, String, i64, Option<i64>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT h.intake_id, i.record->>'name', h.reason, h.changed_by, floor(extract(epoch FROM h.changed_at))::bigint,
                    floor(extract(epoch FROM h.ends_at))::bigint
             FROM brigalow.files_on_hold h JOIN brigalow.script_intakes i ON i.org_id=h.org_id AND i.id=h.intake_id
             WHERE h.org_id=$1 AND ($2::uuid IS NULL OR h.intake_id=$2) ORDER BY h.changed_at DESC LIMIT 500",
        )
        .bind(self.org_id)
        .bind(file)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let hold = |(file, name, reason, changed_by, changed_at, ends_at): Row| Hold {
            file,
            name: name.unwrap_or_default(),
            reason,
            changed_by,
            changed_at,
            ends_at,
        };
        Ok(rows.into_iter().map(hold).collect())
    }
    /// When a file was last put on hold or had its hold ended, however long ago. `holds` forgets one a day after it ends.
    pub async fn hold_changed(&self, file: Uuid) -> Result<Option<i64>, Error> {
        let mut tx = self.begin().await?;
        let at = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM changed_at))::bigint FROM brigalow.file_holds
             WHERE org_id=$1 AND intake_id=$2 ORDER BY changed_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .bind(file)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(at)
    }
}
impl Whole {
    /// Puts a file on hold, or ends its hold a day from now. Says so if that's already how it is, or it's too late.
    pub async fn set_hold(
        &self,
        actor: &str,
        file: Uuid,
        held: bool,
        reason: &str,
    ) -> Result<(), Error> {
        if reason.trim().is_empty() || reason.chars().count() > 500 {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        // Deleting takes the same lock, so a file can't go while someone is putting it on hold.
        self.lock_audit(&mut tx).await?;
        type Row = (Option<String>, bool, bool);
        let row: Option<Row> = sqlx::query_as(
            "SELECT i.record->>'name', i.deleted_at IS NOT NULL,
                    coalesce((SELECT h.held FROM brigalow.files_on_hold h WHERE h.org_id=i.org_id AND h.intake_id=i.id),false)
             FROM brigalow.script_intakes i WHERE i.org_id=$1 AND i.id=$2",
        )
        .bind(self.org_id)
        .bind(file)
        .fetch_optional(&mut *tx)
        .await?;
        let (name, gone, was) = row.ok_or(Error::NotFound)?;
        if gone || was == held {
            return Err(Error::Conflict);
        }
        let ends_at: Option<i64> = sqlx::query_scalar(
            "INSERT INTO brigalow.file_holds (org_id,intake_id,held,reason,changed_by) VALUES ($1,$2,$3,$4,$5)
             RETURNING CASE WHEN NOT held THEN floor(extract(epoch FROM changed_at + interval '24 hours'))::bigint END",
        )
        .bind(self.org_id)
        .bind(file)
        .bind(held)
        .bind(reason.trim())
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;
        let action = if held {
            "script.held"
        } else {
            "script.hold_ended"
        };
        let details = json!({"name":name,"reason":reason.trim(),"ends_at":ends_at});
        self.append(&mut tx, actor, action, &file.to_string(), details)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Tenant {
    pub async fn retention(&self) -> Result<Option<Retention>, Error> {
        let mut tx = self.begin().await?;
        type Row = (Option<i32>, Option<i32>, String, i64, i64);
        let row: Option<Row> = sqlx::query_as(
            "SELECT signed_days, other_days, changed_by, floor(extract(epoch FROM changed_at))::bigint,
                    floor(extract(epoch FROM starts_at))::bigint
             FROM brigalow.retention_changes WHERE org_id=$1 ORDER BY changed_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(
            |(signed_days, other_days, changed_by, changed_at, starts_at)| Retention {
                signed_days,
                other_days,
                changed_by,
                changed_at,
                starts_at,
            },
        ))
    }
    /// Saves a choice, which starts a day from now. Saving the same thing again changes nothing, so it can't
    /// put the start off.
    pub async fn set_retention(
        &self,
        actor: &str,
        signed_days: Option<i32>,
        other_days: Option<i32>,
    ) -> Result<(), Error> {
        let fits = |d: Option<i32>| d.is_none_or(|d| (LEAST_DAYS..=MOST_DAYS).contains(&d));
        if !fits(signed_days) || !fits(other_days) {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let was: Option<(Option<i32>, Option<i32>)> = sqlx::query_as(
            "SELECT signed_days, other_days FROM brigalow.retention_changes WHERE org_id=$1 ORDER BY changed_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        let was = was.unwrap_or_default();
        if was == (signed_days, other_days) {
            return Ok(());
        }
        let starts_at: i64 = sqlx::query_scalar(
            "INSERT INTO brigalow.retention_changes (org_id,signed_days,other_days,changed_by) VALUES ($1,$2,$3,$4)
             RETURNING floor(extract(epoch FROM starts_at))::bigint",
        )
        .bind(self.org_id)
        .bind(signed_days)
        .bind(other_days)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;
        let details = json!({"signed_days":signed_days,"other_days":other_days,"starts_at":starts_at,"was":{"signed_days":was.0,"other_days":was.1}});
        self.append(
            &mut tx,
            actor,
            "retention.changed",
            &self.org_id.to_string(),
            details,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Whole {
    /// Notes that a build has just collected a signed copy, so the file is kept for its whole period from now.
    pub async fn collected(&self, file: Uuid) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        // The database puts in the time itself.
        sqlx::query("UPDATE brigalow.script_intakes SET collected_at=clock_timestamp() WHERE org_id=$1 AND id=$2 AND deleted_at IS NULL")
            .bind(self.org_id)
            .bind(file)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Tenant {
    /// When the first of these signed files started its period: when it was signed, or last collected by a build.
    pub async fn kept_since(&self, files: &[Uuid]) -> Result<Option<i64>, Error> {
        let mut tx = self.begin().await?;
        let since = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM min(ended_at)))::bigint FROM brigalow.stored_files
             WHERE org_id=$1 AND id=ANY($2) AND kind='signed'",
        )
        .bind(self.org_id)
        .bind(files)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(since)
    }
}
impl Whole {
    pub async fn stored(&self) -> Result<Stored, Error> {
        let mut tx = self.begin().await?;
        type Row = (i64, i64, i64, i64, i64, i64, i64, i64, i64);
        let row: Row = sqlx::query_as(
            "WITH chosen AS (SELECT signed_days, other_days, starts_at FROM brigalow.retention_changes WHERE org_id=$1 ORDER BY changed_at DESC LIMIT 1),
             files AS (SELECT f.*, f.ended_at < greatest(clock_timestamp(), c.starts_at) - make_interval(days =>
                         CASE f.kind WHEN 'signed' THEN c.signed_days WHEN 'other' THEN c.other_days END)
                         AND NOT EXISTS (SELECT 1 FROM brigalow.files_on_hold h WHERE h.org_id=f.org_id AND h.intake_id=f.id) AS due
                       FROM brigalow.stored_files f LEFT JOIN chosen c ON true WHERE f.org_id=$1),
             kept AS (SELECT * FROM files WHERE deleted_at IS NULL)
             SELECT count(*) FILTER (WHERE kind='signed'), coalesce(sum(bytes) FILTER (WHERE kind='signed'),0)::bigint,
                    count(*) FILTER (WHERE kind='other'), coalesce(sum(bytes) FILTER (WHERE kind='other'),0)::bigint,
                    count(*) FILTER (WHERE kind='open'), coalesce(sum(bytes) FILTER (WHERE kind='open'),0)::bigint,
                    (SELECT count(*) FROM files WHERE deleted_at IS NOT NULL),
                    count(*) FILTER (WHERE due), coalesce(sum(bytes) FILTER (WHERE due),0)::bigint
             FROM kept",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Stored {
            signed: row.0,
            signed_bytes: row.1,
            other: row.2,
            other_bytes: row.3,
            open: row.4,
            open_bytes: row.5,
            deleted: row.6,
            due: row.7,
            due_bytes: row.8,
        })
    }
    /// Deletes a few files that are past their period, with an audit entry for each. Returns how many, so the
    /// caller knows whether to come back for more.
    pub async fn delete_expired_files(&self) -> Result<usize, Error> {
        let mut tx = self.begin().await?;
        let has_due: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.expired_files WHERE org_id=$1)",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        if !has_due {
            tx.commit().await?;
            return Ok(0);
        }
        self.lock_audit(&mut tx).await?;
        type Row = (Uuid, i32, i64, serde_json::Value, serde_json::Value);
        let due: Vec<Row> = sqlx::query_as(
            "SELECT e.id, e.days, e.bytes, i.record->'name', i.record->'sha256'
             FROM brigalow.expired_files e JOIN brigalow.script_intakes i ON i.org_id=e.org_id AND i.id=e.id
             WHERE e.org_id=$1 ORDER BY e.id LIMIT 10 FOR UPDATE OF i",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        if due.is_empty() {
            tx.commit().await?;
            return Ok(0);
        }
        let mut deleted = 0usize;
        for (id, days, bytes, name, sha256) in &due {
            let changed = sqlx::query(
                "UPDATE brigalow.script_intakes SET content=NULL WHERE org_id=$1 AND id=$2 AND content IS NOT NULL",
            )
            .bind(self.org_id)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if changed != 1 {
                continue;
            }
            sqlx::query("DELETE FROM brigalow.script_readings WHERE org_id=$1 AND intake_id=$2")
                .bind(self.org_id)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            let details = json!({"name":name,"sha256":sha256,"size":bytes,"days":days});
            self.append(
                &mut tx,
                "system",
                "script.deleted",
                &id.to_string(),
                details,
            )
            .await?;
            deleted += 1;
        }
        tx.commit().await?;
        Ok(deleted)
    }
}
