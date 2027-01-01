//! Reading the audit log, and sending it on to other systems. Nothing here can change an entry.
use crate::{Error, Tenant, Whole};
use brigalow_core::audit::Entry;
use sqlx::types::Json;
use std::collections::HashMap;
use uuid::Uuid;

/// What to look for. Empty lists and `None` match everything.
#[derive(Debug, Clone, Default)]
pub struct Search {
    /// Only actions that start with one of these.
    pub actions: Vec<String>,
    /// Found in the person's name or login, the script's name, or the entry itself. For a person, that includes what other
    /// people did with the files they sent.
    pub text: Option<String>,
    /// Only entries before this one, for older pages.
    pub before: Option<i64>,
    /// Only entries after this one, oldest first, for a download.
    pub after: Option<i64>,
    /// Unix seconds: from this moment, and up to but not including that one.
    pub from: Option<i64>,
    pub to: Option<i64>,
}
/// How far a feed has got. Times are Unix seconds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Feed {
    pub seq: i64,
    pub sent_at: Option<i64>,
    pub failing_since: Option<i64>,
    pub problem: Option<String>,
}
impl Whole {
    /// Newest first, unless `after` is set.
    pub async fn activity(&self, search: &Search, limit: i64) -> Result<Vec<Entry>, Error> {
        let from_ms = search.from.map(|s| s.saturating_mul(1000));
        let to_ms = search.to.map(|s| s.saturating_mul(1000));
        let mut tx = self.begin().await?;
        // Two whole queries, so the database can walk its index either way.
        macro_rules! found {
            ($order:literal) => {
                concat!(
                    "WITH people AS (SELECT actor FROM brigalow.people
                 WHERE org_id=$1 AND $3::text IS NOT NULL AND strpos(lower(concat_ws(' ', name, login)), lower($3)) > 0
                 -- Or had it before. An email from last year has their old name.
                 UNION SELECT entry->>'subject' FROM brigalow.audit_entries
                 WHERE org_id=$1 AND $3::text IS NOT NULL AND entry->>'action'='person.renamed'
                   AND strpos(lower(concat_ws(' ', entry->'details'->'was'->>'name', entry->'details'->'was'->>'login')), lower($3)) > 0),
             files AS (SELECT id::text AS id FROM brigalow.script_intakes
                 WHERE org_id=$1 AND $3::text IS NOT NULL
                   AND (strpos(lower(concat_ws(' ', record->>'name', record->>'reference')), lower($3)) > 0
                        OR submitter IN (SELECT actor FROM people)
                        OR record->'principal'->>'credential_owner' IN (SELECT actor FROM people))
                 UNION SELECT id::text FROM brigalow.sign_requests
                 WHERE org_id=$1 AND $3::text IS NOT NULL
                   AND (strpos(lower(record->'submission'->>'artifact_name'), lower($3)) > 0
                        OR record->>'requester' IN (SELECT actor FROM people)))
             SELECT entry FROM brigalow.audit_entries
             WHERE org_id=$1 AND ($2::bigint IS NULL OR seq < $2) AND ($8::bigint IS NULL OR seq > $8)
               AND ($6::bigint IS NULL OR (entry->>'at')::bigint >= $6)
               AND ($7::bigint IS NULL OR (entry->>'at')::bigint < $7)
               AND (cardinality($4::text[]) = 0
                    OR EXISTS (SELECT 1 FROM unnest($4::text[]) AS prefix WHERE starts_with(entry->>'action', prefix)))
               AND ($3::text IS NULL OR strpos(lower(entry::text), lower($3)) > 0
                    OR entry->>'actor' IN (SELECT actor FROM people)
                    OR entry->>'subject' IN (SELECT actor FROM people)
                    OR entry->>'subject' IN (SELECT id FROM files))
             ORDER BY seq ",
                    $order,
                    " LIMIT $5"
                )
            };
        }
        let rows: Vec<Json<Entry>> = sqlx::query_scalar(match search.after {
            None => found!("DESC"),
            Some(_) => found!("ASC"),
        })
        .bind(self.org_id)
        .bind(search.before)
        .bind(&search.text)
        .bind(&search.actions)
        .bind(limit.clamp(1, 1000))
        .bind(from_ms)
        .bind(to_ms)
        .bind(search.after)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }
    /// Who may have a copy of each of these uploads: whoever downloaded it, sent it, or made the token that did.
    pub async fn held_by(
        &self,
        files: &[Uuid],
    ) -> Result<std::collections::HashSet<(Uuid, String)>, Error> {
        let mut had = self.downloaded_by(files).await?;
        if files.is_empty() {
            return Ok(had);
        }
        let mut tx = self.begin().await?;
        let sent: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT id, submitter, record->'principal'->>'credential_owner' FROM brigalow.script_intakes
             WHERE org_id=$1 AND id=ANY($2)",
        )
        .bind(self.org_id)
        .bind(files)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        for (id, by, owner) in sent {
            had.extend([Some(by), owner].into_iter().flatten().map(|who| (id, who)));
        }
        Ok(had)
    }
    /// Who downloaded each of these uploads. Not other uploads of the same file.
    pub async fn downloaded_by(
        &self,
        files: &[Uuid],
    ) -> Result<std::collections::HashSet<(Uuid, String)>, Error> {
        if files.is_empty() {
            return Ok(Default::default());
        }
        let files: Vec<String> = files.iter().map(Uuid::to_string).collect();
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT DISTINCT (entry->>'subject')::uuid, entry->>'actor' FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='script.downloaded' AND entry->>'subject'=ANY($2)",
        )
        .bind(self.org_id)
        .bind(files)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
}
impl Tenant {
    /// Every time someone downloaded a signed file, or another upload of the same file within
    /// reach, newest first. Use `only_where` with it: seeing a file isn't the same as seeing who has it.
    pub async fn downloads(&self, file: Uuid, limit: i64) -> Result<Vec<Entry>, Error> {
        let mut tx = self.begin().await?;
        // First which copies there are, as far as they can see. Only then the log, which says nothing about projects.
        let copies: Vec<String> = sqlx::query_scalar(
            "SELECT i.id::text FROM brigalow.script_intakes i WHERE i.org_id=$1 AND (i.id=$2 OR i.id IN (
                 SELECT b.intake_id FROM brigalow.fingerprints a
                 JOIN brigalow.fingerprints b ON b.org_id=a.org_id AND b.value=a.value
                 WHERE a.org_id=$1 AND a.intake_id=$2))",
        )
        .bind(self.org_id)
        .bind(file)
        .fetch_all(&mut *tx)
        .await?;
        self.widen(&mut tx).await?;
        let rows: Vec<Json<Entry>> = sqlx::query_scalar(
            "SELECT entry FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='script.downloaded' AND entry->>'subject'=ANY($2)
             ORDER BY seq DESC LIMIT $3",
        )
        .bind(self.org_id)
        .bind(copies)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }
}
impl Whole {
    /// File names for the requests and scripts among these IDs, and whether each is a script.
    pub async fn file_names(&self, ids: &[Uuid]) -> Result<HashMap<Uuid, (String, bool)>, Error> {
        if ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, Option<String>, bool)> = sqlx::query_as(
            "SELECT id, record->'submission'->>'artifact_name', false FROM brigalow.sign_requests WHERE org_id=$1 AND id=ANY($2)
             UNION ALL SELECT id, record->>'name', true FROM brigalow.script_intakes WHERE org_id=$1 AND id=ANY($2)",
        )
        .bind(self.org_id)
        .bind(ids)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        // Scripts come last, so a script's own page wins over its signing request.
        Ok(rows
            .into_iter()
            .filter_map(|(id, name, script)| Some((id, (name?, script))))
            .collect())
    }
    pub async fn last_entry(&self) -> Result<i64, Error> {
        let mut tx = self.begin().await?;
        let seq: Option<i64> =
            sqlx::query_scalar("SELECT max(seq) FROM brigalow.audit_entries WHERE org_id=$1")
                .bind(self.org_id)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(seq.unwrap_or_default())
    }
}
impl Tenant {
    pub async fn feed(&self, name: &str) -> Result<Feed, Error> {
        let mut tx = self.begin().await?;
        type Row = (i64, Option<i64>, Option<i64>, Option<String>);
        let row: Option<Row> = sqlx::query_as(
            "SELECT seq, floor(extract(epoch FROM sent_at))::bigint, floor(extract(epoch FROM failing_since))::bigint, problem
             FROM brigalow.event_feeds WHERE org_id=$1 AND name=$2",
        )
        .bind(self.org_id)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row
            .map(|(seq, sent_at, failing_since, problem)| Feed {
                seq,
                sent_at,
                failing_since,
                problem,
            })
            .unwrap_or_default())
    }
    /// Remembers the last entry a feed accepted. It never moves backwards.
    pub async fn feed_sent(&self, name: &str, seq: i64) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO brigalow.event_feeds AS f (org_id,name,seq,sent_at) VALUES ($1,$2,$3,clock_timestamp())
             ON CONFLICT (org_id,name) DO UPDATE SET seq=greatest(f.seq,excluded.seq), sent_at=excluded.sent_at,
                 failing_since=NULL, problem=NULL",
        )
        .bind(self.org_id)
        .bind(name)
        .bind(seq)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn feed_failed(&self, name: &str, problem: &str) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO brigalow.event_feeds AS f (org_id,name,failing_since,problem) VALUES ($1,$2,clock_timestamp(),$3)
             ON CONFLICT (org_id,name) DO UPDATE SET failing_since=coalesce(f.failing_since,excluded.failing_since),
                 problem=excluded.problem",
        )
        .bind(self.org_id)
        .bind(name)
        .bind(problem)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
