//! Who looks after each signed file, and asking them again whether it's still needed. See migration 0040.
use crate::*;
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const MOST_MONTHS: i32 = 36;
/// How long before a file is due its owner first hears about it. The queries have the same number.
pub const AHEAD_DAYS: i64 = 14;
/// How many files change hands in one go. Everyone else who needs the audit log waits for that.
const AT_ONCE: usize = 200;
/// And how many files go on the list of due ones in one go, for the same reason.
const LISTED_AT_ONCE: usize = 500;
/// How many files an email names.
pub const NAMED: i64 = 5;

/// Who looks after the upload `i`: whoever an administrator gave it to, or else whoever sent it, if that's a person. A build or
/// an API token can't answer a question or read an email, so for theirs there's nobody until an administrator names someone.
macro_rules! owner {
    () => {
        "coalesce((SELECT o.owner FROM brigalow.file_owners o WHERE o.org_id=i.org_id AND o.intake_id=i.id),
                  (SELECT p.actor FROM brigalow.people p WHERE p.org_id=i.org_id AND p.actor=i.submitter))"
    };
}
/// Files that somebody is asked about now: `d`. A file that was stopped a moment ago, or whose key was turned off, isn't one of
/// them, although the list is only made once an hour. Neither is any after it's all been turned off. $2 has those that a threat
/// list names.
macro_rules! asked {
    () => {
        "FROM brigalow.files_due d
         WHERE d.org_id=$1 AND d.intake_id<>ALL($2::uuid[])
           AND (SELECT p.months FROM brigalow.review_periods p WHERE p.org_id=$1 ORDER BY p.changed_at DESC LIMIT 1) IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM brigalow.rechecks c WHERE c.org_id=d.org_id AND c.intake_id=d.intake_id AND c.found IS NOT NULL
               AND (c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL))
           AND NOT EXISTS (SELECT 1 FROM brigalow.signing_keys k WHERE k.org_id=d.org_id AND k.id=d.key_id
               AND k.record->>'state' IN ('disabled','retired'))"
    };
}
/// A `Care` for the signed upload `i`, as JSON.
macro_rules! care {
    () => {
        concat!(
            "jsonb_build_object('owner', ",
            $crate::owners::owner!(),
            ", 'due', (SELECT floor(extract(epoch FROM v.due_at))::bigint FROM brigalow.review_dates v WHERE v.org_id=i.org_id AND v.id=i.id),
             'asked', EXISTS (SELECT 1 FROM brigalow.files_due d WHERE d.org_id=i.org_id AND d.intake_id=i.id),
             'answer', (SELECT jsonb_build_object('by', n.said_by, 'at', floor(extract(epoch FROM n.said_at))::bigint, 'reason', n.reason)
                 FROM brigalow.still_needed n WHERE n.org_id=i.org_id AND n.intake_id=i.id ORDER BY n.said_at DESC LIMIT 1))"
        )
    };
}
pub(crate) use {care, owner};

/// What an administrator last chose. No months means that nobody is asked. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Period {
    pub months: Option<i32>,
    pub changed_by: String,
    pub changed_at: i64,
    /// When it was turned on. No older file is due until two weeks after that.
    pub counted_from: i64,
}
/// The last time an owner said that a file is still needed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Answer {
    pub by: String,
    pub at: i64,
    pub reason: String,
}
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Care {
    /// Nobody, if a build sent it and no administrator has named anyone.
    pub owner: Option<String>,
    /// When somebody has to say again that it's needed. That's worked out for every signed file, also for ones nobody is asked
    /// about. See `superseded`.
    pub due: Option<i64>,
    /// Whether it's on the list of files to ask about now.
    pub asked: bool,
    pub answer: Option<Answer>,
}
/// People who can open everybody's files, people who can open everybody's in some projects, and people who can only open what they
/// uploaded themselves. Nobody else can look after one.
#[derive(Debug, Clone, Default)]
pub struct Keepers {
    pub any: Vec<String>,
    /// Each person with one project.
    pub inside: Vec<(String, Uuid)>,
    pub own: Vec<String>,
}
impl Keepers {
    /// The pairs as two lists, which is how a query takes them.
    fn pairs(&self) -> (Vec<String>, Vec<Uuid>) {
        self.inside.iter().cloned().unzip()
    }
}
/// Whose files to count.
#[derive(Debug, Clone, Copy)]
pub enum Whose<'a> {
    Everyone,
    /// Everything this person looks after.
    All(&'a str),
    /// Only what they look after and also sent, or that's in one of these projects, because they can't open anything else.
    Some(&'a str, &'a [Uuid]),
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Due within two weeks.
    pub soon: i64,
    pub overdue: i64,
}
/// Files to send one email about: they're due together, and the same person looks after them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Together {
    /// Nobody, if there's no owner or they can't open the files any more.
    pub owner: Option<String>,
    pub due: i64,
    pub overdue: bool,
}
/// Who looks after a file now, and what decides whether somebody may open it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Looked {
    pub owner: Option<String>,
    pub sent_by: String,
    pub project: Uuid,
}
/// What a new owner was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    pub files: i64,
    /// One of their names.
    pub name: String,
}
impl Tenant {
    pub async fn review_period(&self) -> Result<Option<Period>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<(Option<i32>, String, i64, i64)> = sqlx::query_as(
            "SELECT months, changed_by, floor(extract(epoch FROM changed_at))::bigint, floor(extract(epoch FROM counted_from))::bigint
             FROM brigalow.review_periods WHERE org_id=$1 ORDER BY changed_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(
            row.map(|(months, changed_by, changed_at, counted_from)| Period {
                months,
                changed_by,
                changed_at,
                counted_from,
            }),
        )
    }
    /// Saves a choice. Saving the same thing again changes nothing. The caller works out the list of files to ask about again.
    pub async fn set_review_period(&self, actor: &str, months: Option<i32>) -> Result<(), Error> {
        if months.is_some_and(|m| !(1..=MOST_MONTHS).contains(&m)) {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let was: Option<Option<i32>> = sqlx::query_scalar(
            "SELECT months FROM brigalow.review_periods WHERE org_id=$1 ORDER BY changed_at DESC LIMIT 1",
        )
        .bind(self.org_id)
        .fetch_optional(&mut *tx)
        .await?;
        let was = was.flatten();
        if was == months {
            return Ok(());
        }
        sqlx::query(
            "WITH was AS (SELECT months, counted_from, not_before FROM brigalow.review_periods WHERE org_id=$1 ORDER BY changed_at DESC LIMIT 1)
             INSERT INTO brigalow.review_periods (org_id,months,changed_by,counted_from,not_before)
             SELECT $1, $2, $3, coalesce((SELECT counted_from FROM was WHERE months IS NOT NULL), clock_timestamp()),
                    CASE WHEN $2 >= (SELECT months FROM was) THEN (SELECT not_before FROM was)
                         ELSE clock_timestamp() + interval '14 days' END",
        )
        .bind(self.org_id)
        .bind(months)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
        let details = json!({ "months": months, "was": was });
        let subject = self.org_id.to_string();
        self.append(&mut tx, actor, "review.period_changed", &subject, details)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Whole {
    /// Works out which files to ask about now. `listed` are ones that a threat list names. It reads every signed file that could
    /// be due, so it's for once an hour, not for a page. Signing waits for the audit log, so nothing here keeps that for long.
    pub async fn refresh_due(&self, listed: &[Uuid]) -> Result<(), Error> {
        type Row = (
            Uuid,
            bool,
            bool,
            Option<i64>,
            Option<Uuid>,
            Option<String>,
            bool,
        );
        // One at a time, or an older answer could undo a newer one. Nobody else takes this lock.
        let mut turn = self.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1))")
            .bind(self.org_id.to_string())
            .execute(&mut *turn)
            .await?;
        let signed: Vec<Row> = sqlx::query_as(concat!(
            "SELECT * FROM (SELECT i.id, v.due_at <= clock_timestamp() + interval '14 days' AS due,
                    (k.record->>'state' IN ('disabled','retired') OR c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL) IS TRUE AS bad,
                    extract(epoch FROM v.due_at)::bigint, (r.record->'policy'->>'key')::uuid, ",
            owner!(),
            ", coalesce(",
            owner!(),
            "=i.submitter, false)
             FROM brigalow.review_dates v
             JOIN brigalow.sign_requests r ON r.org_id=v.org_id AND r.id=v.id
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             LEFT JOIN brigalow.signing_keys k ON k.org_id=r.org_id AND k.id=(r.record->'policy'->>'key')::uuid
             LEFT JOIN brigalow.rechecks c ON c.org_id=r.org_id AND c.intake_id=r.id
             WHERE v.org_id=$1) s WHERE s.due OR s.bad"
        ))
        .bind(self.org_id)
        .fetch_all(&mut *turn)
        .await?;
        // One that can't be used doesn't replace another.
        let mut useless = listed.to_vec();
        useless.extend(signed.iter().filter(|s| s.2).map(|s| s.0));
        let due: Vec<Uuid> = signed.iter().filter(|s| s.1).map(|s| s.0).collect();
        let old = self.superseded(&due, &useless).await?;
        let useless: HashSet<Uuid> = useless.into_iter().collect();
        let wanted = signed
            .into_iter()
            .filter(|s| s.1 && !old.contains(&s.0) && !useless.contains(&s.0))
            .filter_map(|(id, _, _, at, key, owner, own)| Some((id, (at?, key?, owner, own))));
        let wanted: HashMap<Uuid, (i64, Uuid, Option<String>, bool)> = wanted.collect();
        let now: Vec<(Uuid, i64, Uuid, Option<String>, bool)> = sqlx::query_as(
            "SELECT intake_id, extract(epoch FROM due_at)::bigint, key_id, owner, own FROM brigalow.files_due WHERE org_id=$1",
        )
        .bind(self.org_id)
        .fetch_all(&mut *turn)
        .await?;
        let now = now
            .into_iter()
            .map(|(id, at, key, owner, own)| (id, (at, key, owner, own)));
        let now: HashMap<_, _> = now.collect();
        let gone: Vec<Uuid> = now
            .keys()
            .filter(|id| !wanted.contains_key(id))
            .copied()
            .collect();
        for some in gone.chunks(LISTED_AT_ONCE) {
            let mut tx = self.begin().await?;
            sqlx::query("DELETE FROM brigalow.files_due WHERE org_id=$1 AND intake_id=ANY($2)")
                .bind(self.org_id)
                .bind(some)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
        }
        let new = wanted.iter().filter(|(id, want)| now.get(id) != Some(want));
        let new: Vec<Uuid> = new.map(|(id, _)| *id).collect();
        for some in new.chunks(LISTED_AT_ONCE) {
            let mut tx = self.begin().await?;
            // Answers and handovers take this too. So what they changed since is seen here, or they see this.
            self.lock_audit(&mut tx).await?;
            sqlx::query(concat!(
                "INSERT INTO brigalow.files_due AS f (org_id,intake_id,key_id,due_at,owner,own)
                 SELECT r.org_id, r.id, (r.record->'policy'->>'key')::uuid, v.due_at, ",
                owner!(),
                ", coalesce(",
                owner!(),
                "=i.submitter, false)
                 FROM unnest($2::uuid[]) a
                 JOIN brigalow.review_dates v ON v.org_id=$1 AND v.id=a
                 JOIN brigalow.sign_requests r ON r.org_id=$1 AND r.id=a
                 JOIN brigalow.script_intakes i ON i.org_id=$1 AND i.id=a
                 WHERE v.due_at <= clock_timestamp() + interval '14 days'
                 ON CONFLICT (org_id,intake_id) DO UPDATE SET due_at=excluded.due_at, key_id=excluded.key_id,
                     owner=excluded.owner, own=excluded.own"
            ))
            .bind(self.org_id)
            .bind(some)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        turn.commit().await?;
        Ok(())
    }
}
impl Tenant {
    /// The files somebody is asked about now: the ones that are overdue, or the ones that will be due within two weeks.
    pub async fn due_files(&self, overdue: bool, listed: &[Uuid]) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(concat!(
            "SELECT d.intake_id ",
            asked!(),
            " AND (d.due_at <= clock_timestamp())=$3"
        ))
        .bind(self.org_id)
        .bind(listed)
        .bind(overdue)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// How many files are due.
    pub async fn due_counts(&self, whose: Whose<'_>, listed: &[Uuid]) -> Result<Counts, Error> {
        let (owner, inside) = match whose {
            Whose::Everyone => (None, None),
            Whose::All(owner) => (Some(owner), None),
            Whose::Some(owner, projects) => (Some(owner), Some(projects)),
        };
        let mut tx = self.begin().await?;
        let (soon, overdue) = sqlx::query_as(concat!(
            "SELECT count(*) FILTER (WHERE d.due_at > clock_timestamp()), count(*) FILTER (WHERE d.due_at <= clock_timestamp()) ",
            asked!(),
            " AND ($3::text IS NULL OR d.owner=$3) AND ($4::uuid[] IS NULL OR d.own OR EXISTS (
                  SELECT 1 FROM brigalow.script_intakes i WHERE i.org_id=d.org_id AND i.id=d.intake_id AND i.project_id=ANY($4)))"
        ))
        .bind(self.org_id)
        .bind(listed)
        .bind(owner)
        .bind(inside)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Counts { soon, overdue })
    }
}
impl Whole {
    /// The same files, by who looks after them and when they're due, for emails. One that's been overdue for a month has had its
    /// email.
    pub async fn due_together(
        &self,
        keepers: &Keepers,
        listed: &[Uuid],
    ) -> Result<BTreeSet<Together>, Error> {
        let mut tx = self.begin().await?;
        type One = (Option<String>, bool, i64, bool, Option<Uuid>);
        let rows: Vec<One> = sqlx::query_as(concat!(
            "SELECT DISTINCT d.owner, d.own, extract(epoch FROM d.due_at)::bigint, d.due_at <= clock_timestamp(),
                 -- Only somebody with a role in a project has to be able to open it there.
                 CASE WHEN d.owner=ANY($3) THEN (SELECT i.project_id FROM brigalow.script_intakes i WHERE i.org_id=d.org_id AND i.id=d.intake_id) END ",
            asked!(),
            " AND d.due_at > clock_timestamp() - interval '30 days'"
        ))
        .bind(self.org_id)
        .bind(listed)
        .bind(keepers.pairs().0)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let any: HashSet<&String> = keepers.any.iter().collect();
        let inside: HashSet<(&String, Uuid)> =
            keepers.inside.iter().map(|(o, p)| (o, *p)).collect();
        let sent: HashSet<&String> = keepers.own.iter().collect();
        let each = |(owner, own, due, overdue, project): One| Together {
            owner: owner.filter(|o| {
                any.contains(o)
                    || (own && sent.contains(o))
                    || project.is_some_and(|project| inside.contains(&(o, project)))
            }),
            due,
            overdue,
        };
        Ok(rows.into_iter().map(each).collect())
    }
    /// How many files there are in one of those, and the names of a few, for its email. Without an owner, it's the ones that
    /// nobody looks after.
    pub async fn due_names(
        &self,
        one: &Together,
        keepers: &Keepers,
        listed: &[Uuid],
    ) -> Result<(i64, Vec<String>), Error> {
        let (inside, projects) = keepers.pairs();
        let mut tx = self.begin().await?;
        let row = sqlx::query_as(concat!(
            "WITH f AS MATERIALIZED (SELECT d.intake_id ",
            asked!(),
            " AND d.due_at=to_timestamp($5::bigint) AND (d.due_at <= clock_timestamp())=$6
              AND (CASE WHEN d.owner=ANY($3) OR (d.owner=ANY($4) AND d.own) OR (d.owner=ANY($9) AND EXISTS (
                       SELECT 1 FROM brigalow.script_intakes i JOIN unnest($9::text[], $10::uuid[]) AS k(actor, project) ON k.actor=d.owner AND k.project=i.project_id
                       WHERE i.org_id=d.org_id AND i.id=d.intake_id)) THEN d.owner END) IS NOT DISTINCT FROM $7)
             SELECT (SELECT count(*) FROM f), ARRAY(SELECT coalesce(i.record->>'name','') FROM brigalow.script_intakes i
                 WHERE i.org_id=$1 AND i.id IN (SELECT f.intake_id FROM f ORDER BY f.intake_id LIMIT $8) ORDER BY 1)"
        ))
        .bind(self.org_id)
        .bind(listed)
        .bind(&keepers.any)
        .bind(&keepers.own)
        .bind(one.due)
        .bind(one.overdue)
        .bind(&one.owner)
        .bind(NAMED)
        .bind(inside)
        .bind(projects)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }
}
impl Tenant {
    /// Who looks after each of these files, who uploaded it, and for which project.
    pub async fn owners(&self, files: &[Uuid]) -> Result<HashMap<Uuid, Looked>, Error> {
        if files.is_empty() {
            return Ok(HashMap::new());
        }
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, Option<String>, String, Uuid)> = sqlx::query_as(concat!(
            "SELECT i.id, ",
            owner!(),
            ", i.submitter, i.project_id FROM brigalow.script_intakes i WHERE i.org_id=$1 AND i.id=ANY($2)"
        ))
        .bind(self.org_id)
        .bind(files)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let each = |(id, owner, sent_by, project)| {
            let after = Looked {
                owner,
                sent_by,
                project,
            };
            (id, after)
        };
        Ok(rows.into_iter().map(each).collect())
    }
    /// Who looks after a signed file, when it's due and what was said about it last. Nothing for one that isn't signed.
    pub async fn care(&self, id: Uuid) -> Result<Option<Care>, Error> {
        let mut tx = self.begin().await?;
        let care: Option<Json<Care>> = sqlx::query_scalar(concat!(
            "SELECT ",
            care!(),
            " FROM brigalow.script_intakes i JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed'
             WHERE i.org_id=$1 AND i.id=$2"
        ))
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(care.map(|c| c.0))
    }
    /// People with any of this in their name or sign-in name.
    pub async fn people_like(&self, text: &str) -> Result<Vec<String>, Error> {
        let mut tx = self.begin().await?;
        let actors = sqlx::query_scalar(
            "SELECT p.actor FROM brigalow.people p WHERE p.org_id=$1 AND strpos(lower(concat_ws(' ', p.name, p.login)), lower($2)) > 0",
        )
        .bind(self.org_id)
        .bind(text)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(actors)
    }
    /// Every signed file that one of these people looks after.
    pub async fn owned(&self, by: &[String]) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT r.id FROM brigalow.sign_requests r WHERE r.org_id=$1 AND r.state='signed' AND r.closed_at IS NOT NULL AND r.id IN (
                 SELECT o.intake_id FROM brigalow.file_owners o WHERE o.org_id=$1 AND o.owner=ANY($2)
                 UNION ALL
                 SELECT i.id FROM brigalow.script_intakes i WHERE i.org_id=$1
                     AND i.submitter IN (SELECT p.actor FROM brigalow.people p WHERE p.org_id=$1 AND p.actor=ANY($2))
                     AND NOT EXISTS (SELECT 1 FROM brigalow.file_owners o WHERE o.org_id=i.org_id AND o.intake_id=i.id))
             ORDER BY r.id",
        )
        .bind(self.org_id)
        .bind(by)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
}
impl Whole {
    /// Every signed file that nobody can look after now: it has no owner, or they've left or can't open it.
    pub async fn unowned(&self, keepers: &Keepers) -> Result<Vec<Uuid>, Error> {
        let (inside, projects) = keepers.pairs();
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT r.id FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             LEFT JOIN brigalow.file_owners o ON o.org_id=i.org_id AND o.intake_id=i.id
             WHERE r.org_id=$1 AND r.state='signed' AND r.closed_at IS NOT NULL
               AND (coalesce(o.owner,i.submitter)=ANY($2) OR (i.submitter=ANY($3) AND i.submitter=coalesce(o.owner,i.submitter))
                    OR EXISTS (SELECT 1 FROM unnest($4::text[], $5::uuid[]) AS k(actor, project)
                               WHERE k.actor=coalesce(o.owner,i.submitter) AND k.project=i.project_id)) IS NOT TRUE",
        )
        .bind(self.org_id)
        .bind(&keepers.any)
        .bind(&keepers.own)
        .bind(inside)
        .bind(projects)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// Each project that these files are in, with each person who uploaded one of them there.
    pub async fn sent_to(&self, files: &[Uuid]) -> Result<Vec<(Uuid, String)>, Error> {
        let mut tx = self.begin().await?;
        let all = sqlx::query_as(
            "SELECT DISTINCT project_id, submitter FROM brigalow.script_intakes WHERE org_id=$1 AND id=ANY($2)",
        )
        .bind(self.org_id)
        .bind(files)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(all)
    }
    /// Gives signed files to somebody, with an audit entry for each, and says how many changed hands. With `from`, only what that
    /// person still has. It's done a part at a time, so that nobody has to wait for thousands. If it's interrupted, what's done
    /// stays done, and doing it again does the rest. The caller checks that `to` can open them. `tell` is whether they get an
    /// email, and it's one however many there are.
    pub async fn hand_over(
        &self,
        by: &str,
        from: Option<&str>,
        to: &str,
        files: &[Uuid],
        tell: bool,
    ) -> Result<usize, Error> {
        let handover = Uuid::new_v4();
        let mut done = 0;
        for (n, some) in files.chunks(AT_ONCE).enumerate() {
            let mut tx = self.begin().await?;
            self.lock_audit(&mut tx).await?;
            let rows: Vec<(Uuid, Option<String>, Option<String>)> = sqlx::query_as(concat!(
                "SELECT w.id, w.name, w.owner FROM (SELECT i.id, i.record->>'name' AS name, ",
                owner!(),
                " AS owner FROM brigalow.script_intakes i
                 JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed'
                 WHERE i.org_id=$1 AND i.id=ANY($2)) w
                 WHERE w.owner IS DISTINCT FROM $3 AND ($4::text IS NULL OR w.owner=$4) ORDER BY w.id"
            ))
            .bind(self.org_id)
            .bind(some)
            .bind(to)
            .bind(from)
            .fetch_all(&mut *tx)
            .await?;
            let moved: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
            for (id, name, was) in rows {
                sqlx::query(
                    "INSERT INTO brigalow.file_owners (org_id,intake_id,owner,given_by,handover) VALUES ($1,$2,$3,$4,$5)
                     ON CONFLICT (org_id,intake_id) DO UPDATE SET owner=excluded.owner, given_by=excluded.given_by,
                         given_at=clock_timestamp(), handover=excluded.handover",
                )
                .bind(self.org_id)
                .bind(id)
                .bind(to)
                .bind(by)
                .bind(handover)
                .execute(&mut *tx)
                .await?;
                let details = json!({ "name": name, "owner": to, "was": was });
                self.append(
                    &mut tx,
                    by,
                    "script.owner_changed",
                    &id.to_string(),
                    details,
                )
                .await?;
                done += 1;
            }
            sqlx::query(
                "UPDATE brigalow.files_due d SET owner=$3, own=i.submitter=$3 FROM brigalow.script_intakes i
                 WHERE d.org_id=$1 AND d.intake_id=ANY($2) AND i.org_id=d.org_id AND i.id=d.intake_id",
            )
            .bind(self.org_id)
            .bind(&moved)
            .bind(to)
            .execute(&mut *tx)
            .await?;
            if tell && done > 0 {
                // It's there from the first part on, in case this is interrupted. It waits while there's more to come, because it
                // says how many they have when it goes.
                let last = (n + 1) * AT_ONCE >= files.len();
                sqlx::query(
                    "INSERT INTO brigalow.outbox AS o (org_id,id,reason,actor,kind,subject,details,next_try)
                     VALUES ($1,$2,$3,$4,$8,$5,$6,clock_timestamp()+make_interval(mins=>$7))
                     ON CONFLICT (org_id,reason) DO UPDATE SET next_try=excluded.next_try WHERE o.done_at IS NULL",
                )
                .bind(self.org_id)
                .bind(Uuid::new_v4())
                .bind(format!("owner:{handover}"))
                .bind(to)
                .bind(handover.to_string())
                .bind(json!({ "by": by, "from": from }))
                .bind(if last { 0 } else { 1 })
                .bind(crate::mail::Kind::Owner.as_str())
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        Ok(done)
    }
    /// What somebody was given in one handover, still has, and can open. That's only what they sent and what's in these projects,
    /// unless they can open `any`.
    pub async fn handed(
        &self,
        handover: Uuid,
        to: &str,
        any: bool,
        projects: &[Uuid],
    ) -> Result<Option<Handed>, Error> {
        let mut tx = self.begin().await?;
        let (files, name): (i64, String) = sqlx::query_as(
            "SELECT count(*) AS files, coalesce(min(i.record->>'name'),'') AS name FROM brigalow.file_owners o
             JOIN brigalow.script_intakes i ON i.org_id=o.org_id AND i.id=o.intake_id
             WHERE o.org_id=$1 AND o.owner=$2 AND o.handover=$3 AND ($4 OR i.submitter=$2 OR i.project_id=ANY($5))",
        )
        .bind(self.org_id)
        .bind(to)
        .bind(handover)
        .bind(any)
        .bind(projects)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((files > 0).then_some(Handed { files, name }))
    }
}
impl Tenant {
    /// The owner says that a file is still needed, and why. Its next period starts now. It only counts while they're asked, and
    /// while it's still theirs: somebody may just have handed it over, stopped it or answered.
    pub async fn still_needed(
        &self,
        actor: &str,
        id: Uuid,
        reason: &str,
        listed: &[Uuid],
    ) -> Result<(), Error> {
        if reason.trim().is_empty() || reason.chars().count() > 500 {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        // Handing over and stopping take the same lock.
        self.lock_audit(&mut tx).await?;
        let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(concat!(
            "SELECT ",
            owner!(),
            ", i.record->>'name' FROM brigalow.script_intakes i WHERE i.org_id=$1 AND i.id=$3 AND EXISTS (SELECT 1 ",
            asked!(),
            " AND d.intake_id=i.id)"
        ))
        .bind(self.org_id)
        .bind(listed)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((_, name)) = row.filter(|(owner, _)| owner.as_deref() == Some(actor)) else {
            return Err(Error::Conflict);
        };
        sqlx::query("INSERT INTO brigalow.still_needed (org_id,intake_id,said_by,reason) VALUES ($1,$2,$3,$4)")
            .bind(self.org_id)
            .bind(id)
            .bind(actor)
            .bind(reason.trim())
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM brigalow.files_due WHERE org_id=$1 AND intake_id=$2")
            .bind(self.org_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let next: Option<i64> = sqlx::query_scalar(
            "SELECT extract(epoch FROM due_at)::bigint FROM brigalow.review_dates WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let details = json!({ "name": name, "reason": reason.trim(), "next": next });
        self.append(
            &mut tx,
            actor,
            "script.still_needed",
            &id.to_string(),
            details,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// How many times somebody said in a period that a file is still needed.
    pub async fn answers(&self, from: Option<i64>, to: Option<i64>) -> Result<i64, Error> {
        let mut tx = self.begin().await?;
        let answers = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.still_needed WHERE org_id=$1
               AND ($2::bigint IS NULL OR said_at >= to_timestamp($2)) AND ($3::bigint IS NULL OR said_at < to_timestamp($3))",
        )
        .bind(self.org_id)
        .bind(from)
        .bind(to)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(answers)
    }
}
