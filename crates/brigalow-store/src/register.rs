//! Every uploaded file that's been signed: for auditors, and for finding out what a key signed.
use crate::{
    again::{last_look, LastLook},
    approvals::{progress, Progress},
    intake::Listed,
    people::uploaded_by,
    *,
};
use brigalow_core::{again::Later, intake::Intake};
use std::collections::{HashMap, HashSet};

/// The most files to look inside for one file's code.
pub const MOST_CODE: usize = 50_000;
/// Which signed files to find. Anything left out isn't limited.
#[derive(Debug, Clone, Default)]
pub struct Find {
    /// One person's own uploads.
    pub submitter: Option<String>,
    /// Part of a file's name, a folder or build, a ticket number, a SHA-256 hash, or whoever uploaded it, approved it, or read it later.
    pub text: Option<String>,
    /// Whether a person approved it.
    pub read: Option<bool>,
    pub key: Option<Uuid>,
    /// Only ones with no timestamp. They stop working when the certificate expires.
    pub unstamped: bool,
    /// Only ones that something has happened to since.
    pub since: Option<Since>,
    /// Files that a threat list has named since. They're blocked too.
    pub listed: Vec<Uuid>,
    /// When it was signed, in seconds. `to` isn't included.
    pub from: Option<i64>,
    pub to: Option<i64>,
    /// Only these.
    pub only: Option<Vec<Uuid>>,
}
/// What can happen to a file after it's signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Since {
    /// Nobody read it, and now a reviewer should.
    Review,
    /// Nobody should use it any more.
    Blocked,
    /// The key that signed it was turned off, which only happens in an emergency.
    KeyOff,
}
impl Since {
    fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Blocked => "blocked",
            Self::KeyOff => "key_off",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        [Self::Review, Self::Blocked, Self::KeyOff]
            .into_iter()
            .find(|s| s.as_str() == text)
    }
}
/// Why a file was stopped, and the other file that was said about.
#[derive(serde::Deserialize)]
struct Stop {
    why: String,
    of: Option<Uuid>,
}
pub struct SignedFile {
    pub listed: Listed,
    /// The key that signed it.
    pub key: Option<Uuid>,
    /// Where it was in its folder, if it came in one.
    pub path: Option<String>,
    /// The folder or build it came in: its ID and its name.
    pub folder: Option<(Uuid, String)>,
    /// What's been found since it was signed.
    pub later: Option<Later>,
    /// Who has read it since, if nobody had before, and why they said not to use it if they did.
    pub read_since: Option<String>,
    pub stopped: Option<String>,
    /// The other file they said that about. See `LaterFile::copied_from`.
    pub copied_from: Option<Uuid>,
    pub since: Option<Since>,
    /// When it was last checked again.
    pub again: Option<LastLook>,
    /// Who looks after it, and when they have to say again that it's needed.
    pub care: crate::owners::Care,
}
/// Whether whoever asks can open the file that was said about, for a file that was stopped with it. The database leaves out what they
/// can't reach, $2 limits some to their own, and nobody can tell any more which one an old stop was about: that's for people who see
/// everything. A search can't match on anything that the list doesn't show, or a right guess would be an answer.
macro_rules! may_know_who_stopped {
    () => {
        "(c.copied_from IS NULL
          OR ($2::text IS NULL AND (SELECT coalesce(current_setting('brigalow.reach', true), 'all') = 'all'))
          OR EXISTS (SELECT 1 FROM brigalow.script_intakes o WHERE o.org_id=c.org_id AND o.id=c.copied_from
                     AND ($2::text IS NULL OR o.submitter=$2)))"
    };
}
/// Signed files for a `Find`. $12 has what `downloaded_as` found for its text.
macro_rules! found {
    () => {
        concat!(
        " FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
         LEFT JOIN brigalow.rechecks c ON c.org_id=r.org_id AND c.intake_id=r.id
         LEFT JOIN brigalow.folders f ON f.org_id=i.org_id AND f.id=i.folder_id
         LEFT JOIN brigalow.signing_keys k ON k.org_id=r.org_id AND k.id=(r.record->'policy'->>'key')::uuid
         CROSS JOIN LATERAL (SELECT CASE
             WHEN c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL OR r.id=ANY($9) THEN 'blocked'
             WHEN k.record->>'state' IN ('disabled','retired') THEN 'key_off'
             WHEN c.found->>'concern'='unread' AND c.read_at IS NULL AND i.deleted_at IS NULL THEN 'review' END AS since) s
         WHERE r.org_id=$1 AND r.state='signed' AND r.closed_at IS NOT NULL
           AND ($2::text IS NULL OR i.submitter=$2)
           AND ($3::text IS NULL OR strpos(lower(concat_ws(' ', i.record->>'name', i.record->>'reference', i.record->>'sha256', f.name)), lower($3)) > 0
                OR ",
        uploaded_by!(),
        " OR i.id=ANY($12)
                OR EXISTS (SELECT 1 FROM brigalow.people p WHERE p.org_id=$1
                    AND strpos(lower(concat_ws(' ', p.name, p.login)), lower($3)) > 0
                    AND (p.actor=c.read_by AND ",
        may_know_who_stopped!(),
        " OR EXISTS (SELECT 1 FROM brigalow.approval_decisions d
                        WHERE d.org_id=$1 AND d.request_id=r.id AND d.actor=p.actor AND d.decision='approve'
                        AND coalesce(r.record->'approval'->'decisions' ? d.actor, true)))))
           AND ($4::boolean IS NULL OR r.by_a_person=$4)
           AND ($5::uuid IS NULL OR (r.record->'policy'->>'key')::uuid=$5)
           AND ($6::bigint IS NULL OR r.closed_at >= to_timestamp($6))
           AND ($7::bigint IS NULL OR r.closed_at < to_timestamp($7))
           AND ($8::text IS NULL OR s.since=$8)
           AND (NOT $10::boolean OR r.record->>'timestamp' IS NULL)
           AND ($11::uuid[] IS NULL OR r.id=ANY($11))"
        )
    };
}
/// When the signed upload `i`, with its request `r`, was ready to be signed: at its last approval, or else when its checks
/// were done. A file that waited for a service can be signed hours later. Versions don't go by this, but by when they were
/// uploaded: reviewers don't approve in that order, and the one that corrects another was still sent after it.
macro_rules! ready_at {
    () => {
        "least(r.closed_at, coalesce((SELECT max(d.decided_at) FROM brigalow.approval_decisions d
              WHERE d.org_id=r.org_id AND d.request_id=r.id AND d.decision='approve'), i.checked_at))"
    };
}
pub(crate) use ready_at;
type Row = (
    Uuid,
    Uuid,
    String,
    Option<String>,
    String,
    String,
    bool,
    i64,
    Option<i64>,
    bool,
    bool,
);
/// An upload, as far as it matters for telling versions apart. Times are in microseconds.
#[derive(Debug, Clone)]
pub(crate) struct Named {
    pub id: Uuid,
    project: Uuid,
    name: String,
    folder: Option<String>,
    pub sha256: String,
    pub submitter: String,
    pub sent: i64,
    /// Zero if it hasn't been.
    signed: i64,
    /// A person approved it, after hearing that a newer version had been signed.
    pub asked: bool,
    stopped: bool,
}
impl Named {
    /// Whether they have the same name in the same project. If both came in folders, they were in the same place there.
    pub fn like(&self, other: &Self) -> bool {
        let apart = |(a, b)| a != b;
        self.project == other.project
            && self.name == other.name
            && !self
                .folder
                .as_ref()
                .zip(other.folder.as_ref())
                .is_some_and(apart)
    }
    /// Whether they were in the same place in a folder, or both came by themselves.
    pub fn same_place(&self, other: &Self) -> bool {
        self.folder.as_deref().unwrap_or_default() == other.folder.as_deref().unwrap_or_default()
    }
}
/// One of the different files that were signed under a name.
#[derive(Debug, PartialEq)]
pub(crate) struct Version {
    pub sha256: String,
    /// The highest is the newest.
    pub place: i64,
    /// The last time it was uploaded, and when that was signed.
    pub id: Uuid,
    signed: i64,
    stopped: bool,
}
/// The different files among these uploads, which have to be in the order they were sent. A version gets its place when it's
/// first sent, not when it's approved or signed: reviewers don't work in that order, and a file can wait for a service. It
/// gets a new place if it's sent again after a later one was signed, because then somebody has gone back to it. Sent again
/// while that one still waits for a reviewer, it's only the same version once more.
pub(crate) fn versions<'a>(signed: impl Iterator<Item = &'a Named>) -> Vec<Version> {
    let signed: Vec<&Named> = signed.collect();
    let mut out: Vec<Version> = vec![];
    let mut known: HashMap<&str, usize> = HashMap::new();
    for (at, one) in signed.iter().enumerate() {
        let Some(version) = known.get(one.sha256.as_str()) else {
            known.insert(&one.sha256, out.len());
            out.push(Version {
                sha256: one.sha256.clone(),
                place: one.sent,
                id: one.id,
                signed: one.signed,
                stopped: one.stopped,
            });
            continue;
        };
        let version = &mut out[*version];
        let since = signed[..at]
            .iter()
            .rev()
            .take_while(|o| o.sent > version.place);
        let mut later = since.filter(|o| o.sha256 != one.sha256);
        if later.any(|o| o.signed < one.sent) {
            version.place = one.sent;
        }
        (version.id, version.signed, version.stopped) = (one.id, one.signed, one.stopped);
    }
    out
}
/// What else has been signed under a file's name, in the same project and the same place in a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Versions {
    /// The newest one (see `versions`) and when it was signed, if this file isn't exactly the same as it. It may well replace
    /// this one.
    pub newest: Option<(Uuid, i64)>,
    /// How many different files there are besides this one that people can still use.
    pub others: usize,
    /// Exactly the same file was sent and signed again after this.
    pub again: bool,
}
impl Versions {
    /// Whether this is the one people mean by its name, so that it's the one to ask about.
    pub fn current(&self) -> bool {
        self.newest.is_none() && !self.again
    }
}
/// How often one person approved another's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// Whoever uploaded them. For a file sent with an API token, whoever made the token.
    pub author: String,
    pub reviewer: String,
    pub files: i64,
    /// How many of those were approved within a minute of being ready to read.
    pub quick: i64,
}
/// What became of the files uploaded in a period.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Numbers {
    /// How many ended each way: `automatic`, `approved`, `rejected`, `blocked`, `withdrawn`, `expired`, `failed`, `waiting` or
    /// `busy`. Each upload is in exactly one.
    pub ended: HashMap<String, i64>,
    /// How many different files that was, because the same one can be sent again.
    pub different: i64,
    /// Seconds in which half of those that a person decided had their decision, and the longest that one took.
    pub half: Option<i64>,
    pub longest: Option<i64>,
    /// Who decided how many, the most first.
    pub deciders: Vec<(String, i64)>,
}
impl Tenant {
    /// What else was signed under the names of these signed files. `submitter` limits it to one person's own uploads.
    pub async fn versions(
        &self,
        of: &[Uuid],
        submitter: Option<&str>,
        listed: &[Uuid],
    ) -> Result<HashMap<Uuid, Versions>, Error> {
        let (files, signed) = self.named(of, submitter, listed).await?;
        let mut known: HashMap<_, Vec<Version>> = HashMap::new();
        let mut out = HashMap::new();
        for file in &files {
            let versions = known
                .entry((file.project, &file.name, &file.folder))
                .or_insert_with(|| versions(signed.iter().filter(|o| file.like(o))));
            // One that's been stopped doesn't replace anything.
            let usable = || versions.iter().filter(|v| !v.stopped);
            let same = usable().find(|v| v.sha256 == file.sha256);
            let own = same.map(|v| v.place);
            let others = || usable().filter(|v| v.sha256 != file.sha256);
            let newest = others().max_by_key(|v| v.place);
            let newest = newest.filter(|v| own.is_none_or(|own| v.place > own));
            let found = Versions {
                newest: newest.map(|v| (v.id, v.signed.div_euclid(1_000_000))),
                others: others().count(),
                again: same.is_some_and(|v| v.id != file.id),
            };
            if found.others > 0 || found.again {
                out.insert(file.id, found);
            }
        }
        Ok(out)
    }
    /// Which of these signed files aren't the one people mean by their name any more: a newer version was signed, or the same file
    /// was sent again. Only that one is asked about. `useless` are ones that nobody can use, which don't replace anything.
    pub async fn superseded(&self, of: &[Uuid], useless: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        if of.is_empty() {
            return Ok(HashSet::new());
        }
        let (files, signed) = self.named(of, None, useless).await?;
        let mut by_name: HashMap<(Uuid, &str), Vec<&Named>> = HashMap::new();
        for one in signed.iter().filter(|s| !s.stopped) {
            let name = (one.project, one.name.as_str());
            by_name.entry(name).or_default().push(one);
        }
        let mut newest: HashMap<_, Option<Uuid>> = HashMap::new();
        let mut old = HashSet::new();
        for file in &files {
            let meant = newest
                .entry((file.project, &file.name, &file.folder))
                .or_insert_with(|| {
                    let all = by_name.get(&(file.project, file.name.as_str()));
                    let all = all.into_iter().flatten().copied();
                    let found = versions(all.filter(|o| file.like(o)));
                    found.into_iter().max_by_key(|v| v.place).map(|v| v.id)
                });
            if meant.is_some_and(|id| id != file.id) {
                old.insert(file.id);
            }
        }
        Ok(old)
    }
    /// These files, and everything that was signed under any of their names, by when it was uploaded.
    pub(crate) async fn named(
        &self,
        of: &[Uuid],
        submitter: Option<&str>,
        listed: &[Uuid],
    ) -> Result<(Vec<Named>, Vec<Named>), Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(
            "WITH wanted AS (SELECT DISTINCT project_id, lower(record->>'name') AS name FROM brigalow.script_intakes
                 WHERE org_id=$1 AND id=ANY($2))
             SELECT i.id, i.project_id, w.name, lower(i.folder_path), i.record->>'sha256', i.submitter, i.id=ANY($2),
                    (extract(epoch FROM i.created_at)*1000000)::bigint, CASE WHEN r.state='signed' THEN (extract(epoch FROM r.closed_at)*1000000)::bigint END,
                    coalesce(r.by_a_person, false) AND coalesce(i.record->'verdict'->'reasons' @> '[{\"rule\":\"older-version\"}]', false),
                    coalesce(c.found->>'concern'='harmful', false) OR c.stopped_reason IS NOT NULL OR i.id=ANY($4)
             FROM wanted w
             JOIN brigalow.script_intakes i ON i.org_id=$1 AND i.project_id=w.project_id AND lower(i.record->>'name')=w.name
             LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
             WHERE i.id=ANY($2) OR (r.state='signed' AND r.closed_at IS NOT NULL AND ($3::text IS NULL OR i.submitter=$3))
             ORDER BY i.created_at, i.id",
        )
        .bind(self.org_id)
        .bind(of)
        .bind(submitter)
        .bind(listed)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let (mut files, mut signed) = (vec![], vec![]);
        for (id, project, name, folder, sha256, by, wanted, sent, at, asked, stopped) in rows {
            let one = Named {
                id,
                project,
                name,
                folder,
                sha256,
                submitter: by,
                sent,
                signed: at.unwrap_or_default(),
                asked,
                stopped,
            };
            if at.is_some() && submitter.is_none_or(|s| s == one.submitter) {
                signed.push(one.clone());
            }
            if wanted {
                files.push(one);
            }
        }
        Ok((files, signed))
    }
}
impl Whole {
    /// Each signed copy's own fingerprint, for the ones that have been downloaded. There's more than one for a file only if a
    /// newer version of Brigalow puts the copy together differently. This reads the whole audit log, so ask only once.
    pub async fn signed_copies(&self) -> Result<HashMap<Uuid, Vec<String>>, Error> {
        let mut tx = self.begin().await?;
        let copies: Vec<(String, String)> = sqlx::query_as(
            "SELECT DISTINCT entry->>'subject', entry->'details'->>'signed_sha256' FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='script.downloaded' AND entry->>'subject' IS NOT NULL
               AND entry->'details'->>'signed_sha256' IS NOT NULL ORDER BY 1, 2",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut out: HashMap<Uuid, Vec<String>> = HashMap::new();
        for (file, sha256) in copies {
            if let Ok(file) = file.parse::<Uuid>() {
                out.entry(file).or_default().push(sha256);
            }
        }
        Ok(out)
    }
    /// Everybody who has downloaded each signed file. This reads the whole audit log too.
    pub async fn everyone_who_downloaded(&self) -> Result<HashMap<Uuid, Vec<String>>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT DISTINCT entry->>'subject', entry->>'actor' FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='script.downloaded' AND entry->>'subject' IS NOT NULL ORDER BY 1, 2",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut out: HashMap<Uuid, Vec<String>> = HashMap::new();
        for (file, actor) in rows {
            if let Ok(file) = file.parse::<Uuid>() {
                out.entry(file).or_default().push(actor);
            }
        }
        Ok(out)
    }
}
impl Tenant {
    /// What became of everything that was uploaded in a period, and how long people took over what they had to read.
    pub async fn numbers(&self, from: Option<i64>, to: Option<i64>) -> Result<Numbers, Error> {
        let mut tx = self.begin().await?;
        let ended: Vec<(String, i64)> = sqlx::query_as(
            "SELECT CASE
                 WHEN i.state='blocked' THEN 'blocked'
                 WHEN i.state='failed' THEN 'failed'
                 WHEN r.state='signed' AND r.by_a_person THEN 'approved'
                 WHEN r.state='signed' THEN 'automatic'
                 WHEN r.state='rejected' AND r.record->>'failure' IN ('approval_denied', $4) THEN 'rejected'
                 WHEN r.state='rejected' AND r.record->>'failure'=$5 THEN 'withdrawn'
                 WHEN r.state='expired' THEN 'expired'
                 WHEN r.state='awaiting_approval' THEN 'waiting'
                 WHEN r.state IN ('rejected','failed') THEN 'failed'
                 ELSE 'busy' END, count(*)
             FROM brigalow.script_intakes i LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE i.org_id=$1 AND ($2::bigint IS NULL OR i.created_at >= to_timestamp($2))
               AND ($3::bigint IS NULL OR i.created_at < to_timestamp($3))
             GROUP BY 1",
        )
        .bind(self.org_id)
        .bind(from)
        .bind(to)
        .bind(brigalow_core::policy::MISTAKEN)
        .bind(brigalow_core::policy::WITHDRAWN)
        .fetch_all(&mut *tx)
        .await?;
        let different = sqlx::query_scalar(
            "SELECT count(DISTINCT i.record->>'sha256') FROM brigalow.script_intakes i
             WHERE i.org_id=$1 AND ($2::bigint IS NULL OR i.created_at >= to_timestamp($2))
               AND ($3::bigint IS NULL OR i.created_at < to_timestamp($3))",
        )
        .bind(self.org_id)
        .bind(from)
        .bind(to)
        .fetch_one(&mut *tx)
        .await?;
        // From the end of the checks to the last decision, whoever's it was. An author who takes a file back hasn't decided it.
        let (half, longest) = sqlx::query_as(
            "SELECT floor(percentile_cont(0.5) WITHIN GROUP (ORDER BY t.took))::bigint, floor(max(t.took))::bigint FROM (
                 SELECT extract(epoch FROM greatest(max(d.decided_at), max(c.decided_at)) - greatest(i.checked_at, i.created_at)) AS took
                 FROM brigalow.script_intakes i
                 JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state NOT IN ('awaiting_approval','expired')
                 JOIN brigalow.approval_decisions d ON d.org_id=r.org_id AND d.request_id=r.id AND d.actor<>i.submitter
                 LEFT JOIN brigalow.changed_minds c ON c.org_id=d.org_id AND c.request_id=d.request_id AND c.actor=d.actor
                 WHERE i.org_id=$1 AND ($2::bigint IS NULL OR i.created_at >= to_timestamp($2))
                   AND ($3::bigint IS NULL OR i.created_at < to_timestamp($3))
                 GROUP BY i.id, i.checked_at, i.created_at) t",
        )
        .bind(self.org_id)
        .bind(from)
        .bind(to)
        .fetch_one(&mut *tx)
        .await?;
        let deciders = sqlx::query_as(
            "SELECT d.actor, count(DISTINCT d.request_id) FROM brigalow.script_intakes i
             JOIN brigalow.approval_decisions d ON d.org_id=i.org_id AND d.request_id=i.id AND d.actor<>i.submitter
             WHERE i.org_id=$1 AND ($2::bigint IS NULL OR i.created_at >= to_timestamp($2))
               AND ($3::bigint IS NULL OR i.created_at < to_timestamp($3))
             GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 100",
        )
        .bind(self.org_id)
        .bind(from)
        .bind(to)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Numbers {
            ended: ended.into_iter().collect(),
            different,
            half,
            longest,
            deciders,
        })
    }
    /// Who approved whose files in the last `days` days, counting signed ones, most first.
    pub async fn pairs(&self, days: i32) -> Result<Vec<Pair>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
            "SELECT coalesce(i.record->'principal'->>'credential_owner', i.submitter), d.actor, count(*),
                    count(*) FILTER (WHERE d.decided_at < greatest(i.checked_at, i.created_at) + interval '1 minute')
             FROM brigalow.approval_decisions d
             JOIN brigalow.sign_requests r ON r.org_id=d.org_id AND r.id=d.request_id AND r.state='signed'
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE d.org_id=$1 AND d.decision='approve' AND d.decided_at > clock_timestamp()-make_interval(days=>$2)
               AND coalesce(r.record->'approval'->'decisions' ? d.actor, true)
             GROUP BY 1, 2 ORDER BY 3 DESC, 1, 2 LIMIT 1000",
        )
        .bind(self.org_id)
        .bind(days)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let pair = |(author, reviewer, files, quick)| Pair {
            author,
            reviewer,
            files,
            quick,
        };
        Ok(rows.into_iter().map(pair).collect())
    }
    /// The most recently signed first. `after` is the last one already seen.
    pub async fn signed(
        &self,
        find: &Find,
        after: Option<Uuid>,
        limit: i64,
    ) -> Result<Vec<SignedFile>, Error> {
        type Row = (
            Json<Intake>,
            i64,
            Option<i64>,
            Option<i64>,
            Option<Json<Progress>>,
            Option<Uuid>,
            Option<String>,
            Option<Json<Later>>,
            Option<String>,
            Option<Json<Stop>>,
            Option<String>,
            Option<i64>,
            Option<bool>,
            Option<Uuid>,
            Option<String>,
            Json<crate::owners::Care>,
        );
        let mut tx = self.begin().await?;
        let downloaded = self.downloaded_as(&mut tx, find.text.as_deref()).await?;
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT i.record, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            ", (r.record->'policy'->>'key')::uuid, i.folder_path, c.found, c.read_by, CASE WHEN c.stopped_reason IS NOT NULL THEN jsonb_build_object('why', c.stopped_reason, 'of', c.copied_from) END, s.since, ",
            last_look!(),
            ", f.id, f.name, ",
            crate::owners::care!(),
            found!(),
            " AND ($13::uuid IS NULL OR (r.closed_at, r.id) < (SELECT b.closed_at, b.id FROM brigalow.sign_requests b
                 JOIN brigalow.script_intakes own ON own.org_id=b.org_id AND own.id=b.id AND ($2::text IS NULL OR own.submitter=$2)
                 WHERE b.org_id=$1 AND b.id=$13))
             ORDER BY r.closed_at DESC, r.id DESC LIMIT $14"
        ))
        .bind(self.org_id)
        .bind(&find.submitter)
        .bind(&find.text)
        .bind(find.read)
        .bind(find.key)
        .bind(find.from)
        .bind(find.to)
        .bind(find.since.map(Since::as_str))
        .bind(&find.listed)
        .bind(find.unstamped)
        .bind(&find.only)
        .bind(downloaded)
        .bind(after)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let file = |(
            Json(intake),
            created_at,
            checked_at,
            deleted_at,
            request,
            key,
            path,
            later,
            read_since,
            stopped,
            since,
            looked_at,
            finished,
            folder,
            folder_name,
            care,
        ): Row| {
            let request = request.map(|r: Json<Progress>| r.0);
            SignedFile {
                listed: Listed {
                    intake,
                    created_at,
                    checked_at,
                    request,
                    deleted_at,
                    blocked_since: since.as_deref() == Some("blocked"),
                },
                key,
                path,
                folder: folder.zip(folder_name),
                later: later.map(|l| l.0),
                read_since,
                copied_from: stopped.as_ref().and_then(|s| s.of),
                stopped: stopped.map(|s| s.0.why),
                since: since.as_deref().and_then(Since::parse),
                again: LastLook::of(looked_at, finished),
                care: care.0,
            }
        };
        Ok(rows.into_iter().map(file).collect())
    }
    /// Signed files whose code can be compared, the last signed first, with their names. Big ones and ones that Brigalow has
    /// deleted are left out.
    pub async fn signed_code(&self) -> Result<Vec<(Uuid, String)>, Error> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query_as(
            "SELECT i.id, i.record->>'name' FROM brigalow.sign_requests r
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.state='signed' AND r.closed_at IS NOT NULL AND i.deleted_at IS NULL
               AND octet_length(i.content) <= 262144
             ORDER BY r.closed_at DESC, r.id DESC LIMIT $2",
        )
        .bind(self.org_id)
        .bind(MOST_CODE as i64)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
    /// What's in these files.
    pub async fn contents(&self, of: &[Uuid]) -> Result<Vec<(Uuid, Vec<u8>)>, Error> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query_as(
            "SELECT id, content FROM brigalow.script_intakes WHERE org_id=$1 AND id=ANY($2) AND content IS NOT NULL",
        )
        .bind(self.org_id)
        .bind(of)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
    /// How many there are, and how many of those nobody read.
    pub async fn count_signed(&self, find: &Find) -> Result<(i64, i64), Error> {
        let mut tx = self.begin().await?;
        let downloaded = self.downloaded_as(&mut tx, find.text.as_deref()).await?;
        let counts = sqlx::query_as(concat!(
            "SELECT count(*), count(*) FILTER (WHERE NOT r.by_a_person)",
            found!()
        ))
        .bind(self.org_id)
        .bind(&find.submitter)
        .bind(&find.text)
        .bind(find.read)
        .bind(find.key)
        .bind(find.from)
        .bind(find.to)
        .bind(find.since.map(Since::as_str))
        .bind(&find.listed)
        .bind(find.unstamped)
        .bind(&find.only)
        .bind(downloaded)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(counts)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    /// The newest file, from each upload's contents, when it was sent and when it was signed.
    fn newest(sent: &[(&str, i64, i64)]) -> String {
        let named = |(sha256, sent, signed): &(&str, i64, i64)| Named {
            id: Uuid::new_v4(),
            project: Uuid::nil(),
            name: "a.ps1".into(),
            folder: None,
            sha256: (*sha256).into(),
            submitter: "sam".into(),
            sent: *sent,
            signed: *signed,
            asked: false,
            stopped: false,
        };
        let all: Vec<_> = sent.iter().map(named).collect();
        let found = versions(all.iter());
        found.into_iter().max_by_key(|v| v.place).unwrap().sha256
    }
    #[test]
    fn the_newest_version_is_the_one_people_mean() {
        // In order, approved the other way round, and signed hours late.
        assert_eq!(newest(&[("a", 1, 2), ("b", 3, 4)]), "b");
        assert_eq!(newest(&[("a", 1, 9), ("b", 3, 4)]), "b");
        // The old one is only sent again while the new one waits for a reviewer. That doesn't bring it back.
        assert_eq!(newest(&[("a", 1, 2), ("b", 3, 9), ("a", 5, 6)]), "b");
        // Somebody went back to it on purpose, and then forward again.
        assert_eq!(newest(&[("a", 1, 2), ("b", 3, 4), ("a", 5, 6)]), "a");
        assert_eq!(
            newest(&[
                ("a", 1, 2),
                ("b", 3, 4),
                ("a", 5, 6),
                ("a", 7, 8),
                ("b", 9, 10)
            ]),
            "b"
        );
        // The same, when the old one had also been sent while the new one waited.
        assert_eq!(
            newest(&[("a", 1, 2), ("b", 3, 9), ("a", 5, 6), ("a", 10, 11)]),
            "a"
        );
        // One that waits in between doesn't hide that another was signed.
        assert_eq!(
            newest(&[("a", 1, 2), ("c", 3, 4), ("b", 4, 99), ("a", 5, 6)]),
            "a"
        );
    }
}
