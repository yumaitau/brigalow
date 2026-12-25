//! Every uploaded file that's been signed: for auditors, and for finding out what a key signed.
use crate::{
    approvals::{progress, Progress},
    intake::Listed,
    *,
};
use brigalow_core::intake::Intake;

/// Which signed files to find. Anything left out isn't limited.
#[derive(Debug, Clone, Default)]
pub struct Find {
    /// One person's own uploads.
    pub submitter: Option<String>,
    /// Part of a name, a ticket number or a SHA-256 hash.
    pub text: Option<String>,
    /// Whether a person approved it.
    pub read: Option<bool>,
    pub key: Option<Uuid>,
    /// When it was signed, in seconds. `to` isn't included.
    pub from: Option<i64>,
    pub to: Option<i64>,
}
pub struct SignedFile {
    pub listed: Listed,
    /// The key that signed it.
    pub key: Option<Uuid>,
    /// Where it was in its folder, if it came in one.
    pub path: Option<String>,
}
macro_rules! found {
    () => {
        " FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
         WHERE r.org_id=$1 AND r.state='signed' AND r.closed_at IS NOT NULL
           AND ($2::text IS NULL OR i.submitter=$2)
           AND ($3::text IS NULL OR strpos(lower(concat_ws(' ', i.record->>'name', i.record->>'reference', i.record->>'sha256')), lower($3)) > 0)
           AND ($4::boolean IS NULL OR (coalesce(jsonb_typeof(r.record->'approval'),'null')='object')=$4)
           AND ($5::uuid IS NULL OR (r.record->'policy'->>'key')::uuid=$5)
           AND ($6::bigint IS NULL OR r.closed_at >= to_timestamp($6))
           AND ($7::bigint IS NULL OR r.closed_at < to_timestamp($7))"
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
        );
        let mut tx = self.begin().await?;
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT i.record, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            ", (r.record->'policy'->>'key')::uuid, i.folder_path",
            found!(),
            " AND ($8::uuid IS NULL OR (r.closed_at, r.id) < (SELECT b.closed_at, b.id FROM brigalow.sign_requests b WHERE b.org_id=$1 AND b.id=$8))
             ORDER BY r.closed_at DESC, r.id DESC LIMIT $9"
        ))
        .bind(self.org_id)
        .bind(&find.submitter)
        .bind(&find.text)
        .bind(find.read)
        .bind(find.key)
        .bind(find.from)
        .bind(find.to)
        .bind(after)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let file = |(Json(intake), created_at, checked_at, deleted_at, request, key, path): Row| {
            let request = request.map(|r: Json<Progress>| r.0);
            SignedFile {
                listed: Listed {
                    intake,
                    created_at,
                    checked_at,
                    request,
                    deleted_at,
                },
                key,
                path,
            }
        };
        Ok(rows.into_iter().map(file).collect())
    }
    /// How many there are, and how many of those nobody read.
    pub async fn count_signed(&self, find: &Find) -> Result<(i64, i64), Error> {
        let mut tx = self.begin().await?;
        let counts = sqlx::query_as(concat!(
            "SELECT count(*), count(*) FILTER (WHERE coalesce(jsonb_typeof(r.record->'approval'),'null')<>'object')",
            found!()
        ))
        .bind(self.org_id)
        .bind(&find.submitter)
        .bind(&find.text)
        .bind(find.read)
        .bind(find.key)
        .bind(find.from)
        .bind(find.to)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(counts)
    }
}
