//! Every uploaded file that's been signed: for auditors, and for finding out what a key signed.
use crate::{
    again::{last_look, LastLook},
    approvals::{progress, Progress},
    intake::Listed,
    people::{downloaded_as, uploaded_by},
    *,
};
use brigalow_core::{again::Later, intake::Intake};
use std::collections::HashMap;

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
}
impl Since {
    fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Blocked => "blocked",
        }
    }
    fn parse(text: &str) -> Option<Self> {
        [Self::Review, Self::Blocked]
            .into_iter()
            .find(|s| s.as_str() == text)
    }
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
    pub since: Option<Since>,
    /// When it was last checked again.
    pub again: Option<LastLook>,
}
macro_rules! found {
    () => {
        concat!(
        " FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
         LEFT JOIN brigalow.rechecks c ON c.org_id=r.org_id AND c.intake_id=r.id
         LEFT JOIN brigalow.folders f ON f.org_id=i.org_id AND f.id=i.folder_id
         CROSS JOIN LATERAL (SELECT CASE
             WHEN c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL OR r.id=ANY($9) THEN 'blocked'
             WHEN c.found->>'concern'='unread' AND c.read_at IS NULL AND i.deleted_at IS NULL THEN 'review' END AS since) s
         WHERE r.org_id=$1 AND r.state='signed' AND r.closed_at IS NOT NULL
           AND ($2::text IS NULL OR i.submitter=$2)
           AND ($3::text IS NULL OR strpos(lower(concat_ws(' ', i.record->>'name', i.record->>'reference', i.record->>'sha256', f.name)), lower($3)) > 0
                OR ",
        uploaded_by!(),
        " OR ",
        downloaded_as!(),
        "
                OR EXISTS (SELECT 1 FROM brigalow.people p WHERE p.org_id=$1
                    AND strpos(lower(concat_ws(' ', p.name, p.login)), lower($3)) > 0
                    AND (p.actor=c.read_by OR EXISTS (SELECT 1 FROM brigalow.approval_decisions d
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
/// were done. Versions go by this. A file that waited for a service can be signed hours later, after one that corrects it.
macro_rules! ready_at {
    () => {
        "least(r.closed_at, coalesce((SELECT max(d.decided_at) FROM brigalow.approval_decisions d
              WHERE d.org_id=r.org_id AND d.request_id=r.id AND d.decision='approve'), i.checked_at))"
    };
}
pub(crate) use ready_at;
/// What else has been signed under a file's name, in the same project and the same place in a folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Versions {
    /// The newest one (see `ready_at`) and when it was signed, if this file isn't exactly the same as it. It may well
    /// replace this one.
    pub newest: Option<(Uuid, i64)>,
    /// How many different files there are besides this one that people can still use.
    pub others: usize,
}
impl Tenant {
    /// What else was signed under the names of these signed files. `submitter` limits it to one person's own uploads.
    pub async fn versions(
        &self,
        of: &[Uuid],
        submitter: Option<&str>,
        listed: &[Uuid],
    ) -> Result<HashMap<Uuid, Versions>, Error> {
        let mut tx = self.begin().await?;
        // One row for each different file, however many times it was signed. Stopping one stops them all.
        let rows: Vec<(Uuid, Uuid, i64, i64, bool, bool)> = sqlx::query_as(concat!(
            "SELECT DISTINCT ON (n.id, i.record->>'sha256') n.id, i.id, (extract(epoch FROM ",
            ready_at!(),
            ")*1000000)::bigint, floor(extract(epoch FROM r.closed_at))::bigint,
                    i.record->>'sha256' = n.record->>'sha256',
                    coalesce(c.found->>'concern'='harmful', false) OR c.stopped_reason IS NOT NULL OR i.id=ANY($4)
             FROM brigalow.script_intakes n
             JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id
                  AND lower(i.record->>'name')=lower(n.record->>'name')
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id AND r.state='signed' AND r.closed_at IS NOT NULL
             LEFT JOIN brigalow.rechecks c ON c.org_id=i.org_id AND c.intake_id=i.id
             WHERE n.org_id=$1 AND n.id=ANY($2) AND ($3::text IS NULL OR i.submitter=$3)
               AND lower(coalesce(i.folder_path,n.folder_path,''))=lower(coalesce(n.folder_path,i.folder_path,''))
             ORDER BY n.id, i.record->>'sha256', 3 DESC, i.id",
        ))
        .bind(self.org_id)
        .bind(of)
        .bind(submitter)
        .bind(listed)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut out: HashMap<Uuid, Versions> = HashMap::new();
        let mut own: HashMap<Uuid, i64> = HashMap::new();
        let mut last: HashMap<Uuid, i64> = HashMap::new();
        // One that's been stopped doesn't replace anything.
        for (file, other, at, signed, same, _) in rows.into_iter().filter(|r| !r.5) {
            if same {
                own.insert(file, at);
                continue;
            }
            let found = out.entry(file).or_default();
            found.others += 1;
            if last.get(&file).is_none_or(|last| at > *last) {
                last.insert(file, at);
                found.newest = Some((other, signed));
            }
        }
        for (file, found) in &mut out {
            // If this very file was the last one, nothing has replaced it. Two can be signed in the same second.
            if own.get(file) >= last.get(file) {
                found.newest = None;
            }
        }
        Ok(out)
    }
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
            Option<String>,
            Option<String>,
            Option<i64>,
            Option<bool>,
            Option<Uuid>,
            Option<String>,
        );
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT i.record, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            ", (r.record->'policy'->>'key')::uuid, i.folder_path, c.found, c.read_by, c.stopped_reason, s.since, ",
            last_look!(),
            ", f.id, f.name",
            found!(),
            " AND ($12::uuid IS NULL OR (r.closed_at, r.id) < (SELECT b.closed_at, b.id FROM brigalow.sign_requests b WHERE b.org_id=$1 AND b.id=$12))
             ORDER BY r.closed_at DESC, r.id DESC LIMIT $13"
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
                stopped,
                since: since.as_deref().and_then(Since::parse),
                again: LastLook::of(looked_at, finished),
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
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(counts)
    }
}
