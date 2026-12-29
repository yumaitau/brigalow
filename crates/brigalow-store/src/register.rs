//! Every uploaded file that's been signed: for auditors, and for finding out what a key signed.
use crate::{
    again::{last_look, LastLook},
    approvals::{progress, Progress},
    intake::Listed,
    people::{downloaded_as, uploaded_by},
    *,
};
use brigalow_core::{again::Later, intake::Intake};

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
           AND (NOT $10::boolean OR r.record->>'timestamp' IS NULL)"
        )
    };
}
impl Tenant {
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
            " AND ($11::uuid IS NULL OR (r.closed_at, r.id) < (SELECT b.closed_at, b.id FROM brigalow.sign_requests b WHERE b.org_id=$1 AND b.id=$11))
             ORDER BY r.closed_at DESC, r.id DESC LIMIT $12"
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
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(counts)
    }
}
