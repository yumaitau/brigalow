//! Folders of files sent together. A folder never decides anything: each file is still checked, decided and
//! signed by itself. See migration 0021.
use crate::{
    approvals::{progress, Progress},
    intake::Listed,
    *,
};
use brigalow_core::intake::{Intake, MAX_FOLDER_FILES};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    pub id: Uuid,
    pub project: Uuid,
    /// Who sent it. Only they can add to it.
    pub owner: String,
    pub name: String,
    pub reference: Option<String>,
    pub created_at: i64,
    /// When the last file was added.
    pub added_at: Option<i64>,
    /// How many files the browser set out to send, and when it got to the end.
    pub expected: i32,
    pub sent_at: Option<i64>,
    pub counts: Counts,
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub files: i64,
    pub busy: i64,
    pub review: i64,
    /// Without any that were blocked since.
    pub signed: i64,
    pub blocked_since: i64,
    pub stopped: i64,
    /// Files nobody could sign, such as ones that are already signed.
    pub left_out: i64,
}
/// Where a file belongs.
#[derive(Debug, Clone, Copy)]
pub struct Place<'a> {
    pub folder: Uuid,
    pub path: &'a str,
}
pub struct FolderFile {
    pub path: String,
    /// The upload, or why there isn't one.
    pub file: Result<Listed, String>,
    /// Whether sending the same file again would change nothing.
    pub settled: bool,
}
/// The folder an upload came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub folder: Uuid,
    pub name: String,
    pub path: String,
    /// When the folder was created.
    pub created_at: i64,
}
/// What happened to a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placed {
    Done,
    /// There's already an upload at that path, and this can't take its place.
    Kept,
    /// Another file in the folder has the same path, apart from capital letters. Windows can only keep one of them.
    Twin,
}
type FolderRow = (
    Uuid,
    Uuid,
    String,
    String,
    Option<String>,
    i64,
    Option<i64>,
    i32,
    Option<i64>,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
    i64,
);
/// Each path counts once, and lands in the same group the website shows it in.
const FOLDERS: &str =
    "SELECT f.id, f.project_id, f.owner, f.name, f.reference, floor(extract(epoch FROM f.created_at))::bigint,
            floor(extract(epoch FROM max(p.added_at)))::bigint, f.expected, floor(extract(epoch FROM f.sent_at))::bigint, count(p.path),
            count(*) FILTER (WHERE i.state='scanning' OR (i.state='submitted' AND (r.id IS NULL OR r.state NOT IN ('awaiting_approval','signed','rejected','expired','failed')))),
            count(*) FILTER (WHERE r.state='awaiting_approval'),
            count(*) FILTER (WHERE r.state='signed' AND NOT b.blocked),
            count(*) FILTER (WHERE i.state IN ('blocked','failed') OR r.state IN ('rejected','expired','failed')),
            count(p.problem), count(*) FILTER (WHERE r.state='signed' AND b.blocked)
     FROM brigalow.folders f
     LEFT JOIN brigalow.folder_files p ON p.org_id=f.org_id AND p.folder_id=f.id
     LEFT JOIN brigalow.script_intakes i ON i.org_id=p.org_id AND i.id=p.intake_id
     LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
     CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM brigalow.rechecks c WHERE c.org_id=i.org_id AND c.intake_id=i.id
             AND c.found IS NOT NULL AND (c.found->>'concern'='harmful' OR c.stopped_reason IS NOT NULL))
         OR i.id IN (SELECT unnest($5::uuid[])) AS blocked) b
     WHERE f.org_id=$1 AND ($2::uuid IS NULL OR f.id=$2) AND ($3::text IS NULL OR f.owner=$3)
       AND ($4::int IS NULL OR f.sent_at > clock_timestamp() - make_interval(days => $4))
     GROUP BY f.org_id, f.id ORDER BY coalesce(f.sent_at, f.created_at) DESC, f.id LIMIT 100";
/// Whether sending the file `i` again would change nothing. `r` is its signing request, if it has one. It's worth
/// sending again if it never got a decision, or if its signed copy can't be downloaded any more.
macro_rules! settled {
    () => {
        "(i.deleted_at IS NULL AND i.state<>'failed' AND coalesce(r.state,'') NOT IN ('expired','failed')
          AND (r.state IS DISTINCT FROM 'rejected' OR r.record->>'failure' IN ('approval_denied','withdrawn'))
          AND (r.state IS DISTINCT FROM 'signed' OR EXISTS (SELECT 1 FROM brigalow.signing_keys k
               WHERE k.org_id=r.org_id AND k.id=(r.record->'key'->'key'->>'id')::uuid AND k.record->>'state'='active')))"
    };
}

impl Tenant {
    pub async fn create_folder(
        &self,
        owner: &str,
        project: Uuid,
        name: &str,
        reference: Option<&str>,
        expected: i32,
    ) -> Result<Uuid, Error> {
        let id = Uuid::new_v4();
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        sqlx::query("INSERT INTO brigalow.folders (org_id,id,project_id,owner,name,reference,expected) VALUES ($1,$2,$3,$4,$5,$6,$7)")
            .bind(self.org_id)
            .bind(id)
            .bind(project)
            .bind(owner)
            .bind(name)
            .bind(reference)
            .bind(expected)
            .execute(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            owner,
            "folder.created",
            &id.to_string(),
            serde_json::json!({"name":name,"reference":reference,"files":expected}),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }
    /// Starts sending a folder again. Files that were left out get another chance, so they come off the list.
    pub async fn resume_folder(
        &self,
        owner: &str,
        folder: Uuid,
        expected: i32,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        let done = sqlx::query(
            "UPDATE brigalow.folders SET expected=$4, sent_at=NULL WHERE org_id=$1 AND id=$2 AND owner=$3",
        )
        .bind(self.org_id)
        .bind(folder)
        .bind(owner)
        .bind(expected)
        .execute(&mut *tx)
        .await?;
        if done.rows_affected() != 1 {
            return Err(Error::NotFound);
        }
        sqlx::query("DELETE FROM brigalow.folder_files WHERE org_id=$1 AND folder_id=$2 AND problem IS NOT NULL")
            .bind(self.org_id)
            .bind(folder)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    /// The browser got to the end.
    pub async fn finish_folder(&self, owner: &str, folder: Uuid) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        let done = sqlx::query("UPDATE brigalow.folders SET sent_at=clock_timestamp() WHERE org_id=$1 AND id=$2 AND owner=$3")
            .bind(self.org_id)
            .bind(folder)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        match done.rows_affected() {
            1 => Ok(()),
            _ => Err(Error::NotFound),
        }
    }
    /// Newest first. `owner` limits the list to one person's own, and `days` to ones sent recently. `listed` is the signed
    /// files that a threat list names now. Only the caller knows which matches an administrator has chosen to ignore.
    pub async fn folders(
        &self,
        owner: Option<&str>,
        days: Option<i32>,
        listed: &[Uuid],
    ) -> Result<Vec<Folder>, Error> {
        self.some_folders(None, owner, days, listed).await
    }
    pub async fn folder(&self, id: Uuid, listed: &[Uuid]) -> Result<Option<Folder>, Error> {
        let found = self.some_folders(Some(id), None, None, listed).await?;
        Ok(found.into_iter().next())
    }
    async fn some_folders(
        &self,
        id: Option<Uuid>,
        owner: Option<&str>,
        days: Option<i32>,
        listed: &[Uuid],
    ) -> Result<Vec<Folder>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<FolderRow> = sqlx::query_as(FOLDERS)
            .bind(self.org_id)
            .bind(id)
            .bind(owner)
            .bind(days)
            .bind(listed)
            .fetch_all(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|r| Folder {
                id: r.0,
                project: r.1,
                owner: r.2,
                name: r.3,
                reference: r.4,
                created_at: r.5,
                added_at: r.6,
                expected: r.7,
                sent_at: r.8,
                counts: Counts {
                    files: r.9,
                    busy: r.10,
                    review: r.11,
                    signed: r.12,
                    stopped: r.13,
                    left_out: r.14,
                    blocked_since: r.15,
                },
            })
            .collect())
    }
    /// Everything in a folder, in the order it would be on a computer.
    pub async fn folder_files(&self, folder: Uuid) -> Result<Vec<FolderFile>, Error> {
        type Row = (
            String,
            Option<String>,
            Option<Json<Intake>>,
            Option<i64>,
            Option<i64>,
            Option<i64>,
            Option<Json<Progress>>,
            bool,
        );
        let mut tx = self.begin().await?;
        // The sandbox's report can be long, and a list never shows it.
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT p.path, p.problem, i.record - 'report', floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            ", i.id IS NOT NULL AND ",
            settled!(),
            " FROM brigalow.folder_files p
             LEFT JOIN brigalow.script_intakes i ON i.org_id=p.org_id AND i.id=p.intake_id
             LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE p.org_id=$1 AND p.folder_id=$2 ORDER BY lower(p.path), p.path"
        ))
        .bind(self.org_id)
        .bind(folder)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(
                |(path, problem, intake, created_at, checked_at, deleted_at, request, settled)| {
                    FolderFile {
                        path,
                        settled,
                        file: match intake {
                            Some(Json(intake)) => Ok(Listed {
                                intake,
                                created_at: created_at.unwrap_or_default(),
                                checked_at,
                                request: request.map(|r| r.0),
                                deleted_at,
                                blocked_since: false,
                            }),
                            None => Err(problem.unwrap_or_default()),
                        },
                    }
                },
            )
            .collect())
    }
    /// Puts a file in its owner's folder, or says why it was left out. An upload can take the place of one that's
    /// been decided. Nothing takes the place of one that's still being checked or reviewed, or a reviewer could be
    /// asked about a file that's no longer in the folder. A reason never takes the place of an upload.
    pub(crate) async fn place(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &str,
        place: Place<'_>,
        file: Result<Uuid, &str>,
    ) -> Result<Placed, Error> {
        let kept: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.folder_files p
             JOIN brigalow.script_intakes i ON i.org_id=p.org_id AND i.id=p.intake_id
             LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE p.org_id=$1 AND p.folder_id=$2 AND p.path=$3 AND i.submitter=$4 AND i.id IS DISTINCT FROM $5
               AND ($5::uuid IS NULL OR i.state='scanning'
                    OR (i.state='submitted' AND coalesce(r.state,'') NOT IN ('signed','rejected','expired','failed'))))",
        )
        .bind(self.org_id)
        .bind(place.folder)
        .bind(place.path)
        .bind(owner)
        .bind(file.ok())
        .fetch_one(&mut **tx)
        .await?;
        if kept {
            return Ok(Placed::Kept);
        }
        if file.is_ok() {
            // Compared here, because what `lower` does in Postgres depends on how the database was made.
            let others: Vec<String> = sqlx::query_scalar(
                "SELECT path FROM brigalow.folder_files WHERE org_id=$1 AND folder_id=$2 AND path<>$3 AND intake_id IS NOT NULL",
            )
            .bind(self.org_id)
            .bind(place.folder)
            .bind(place.path)
            .fetch_all(&mut **tx)
            .await?;
            let small = place.path.to_lowercase();
            if others.iter().any(|other| other.to_lowercase() == small) {
                return Ok(Placed::Twin);
            }
        }
        let done = sqlx::query(
            "INSERT INTO brigalow.folder_files (org_id,folder_id,path,intake_id,problem)
             SELECT f.org_id, f.id, $4, $5, $6 FROM brigalow.folders f WHERE f.org_id=$1 AND f.id=$2 AND f.owner=$3
               AND (SELECT count(*) FROM brigalow.folder_files c WHERE c.org_id=$1 AND c.folder_id=$2 AND c.path<>$4) < $7
             ON CONFLICT (org_id,folder_id,path) DO UPDATE
               SET intake_id=excluded.intake_id, problem=excluded.problem, added_at=clock_timestamp()",
        )
        .bind(self.org_id)
        .bind(place.folder)
        .bind(owner)
        .bind(place.path)
        .bind(file.ok())
        .bind(file.err())
        .bind(MAX_FOLDER_FILES as i64)
        .execute(&mut **tx)
        .await?;
        match done.rows_affected() {
            1 => Ok(Placed::Done),
            _ => Err(Error::Invalid),
        }
    }
    /// Records why a file in a folder can't be signed. Nothing about its contents is kept.
    pub async fn leave_out(
        &self,
        owner: &str,
        place: Place<'_>,
        problem: &str,
    ) -> Result<Placed, Error> {
        let mut tx = self.begin().await?;
        // One at a time, so two requests can't both take the last place.
        self.lock_audit(&mut tx).await?;
        let placed = self.place(&mut tx, owner, place, Err(problem)).await?;
        tx.commit().await?;
        Ok(placed)
    }
    /// Uses the copy that's already in the folder, if there's one with the same name and contents, and sending it
    /// again would change nothing. `None` if there isn't.
    pub async fn same_file(
        &self,
        owner: &str,
        place: Place<'_>,
        name: &str,
        sha256: &str,
    ) -> Result<Option<Placed>, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let found: Option<Uuid> = sqlx::query_scalar(concat!(
            "SELECT i.id FROM brigalow.folder_files p
             JOIN brigalow.script_intakes i ON i.org_id=p.org_id AND i.id=p.intake_id
             LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE p.org_id=$1 AND p.folder_id=$2 AND i.submitter=$3 AND i.record->>'name'=$4 AND i.record->>'sha256'=$5
               AND ",
            settled!(),
            " ORDER BY i.created_at, i.id LIMIT 1",
        ))
        .bind(self.org_id)
        .bind(place.folder)
        .bind(owner)
        .bind(name)
        .bind(sha256)
        .fetch_optional(&mut *tx)
        .await?;
        let placed = match found {
            Some(id) => Some(self.place(&mut tx, owner, place, Ok(id)).await?),
            None => None,
        };
        tx.commit().await?;
        Ok(placed)
    }
    /// Uploads in a folder whose signing request is signed or awaiting approval, but whose signing key is no longer active. Ones
    /// that wait can also need a key for their build record. What's signed can still be downloaded without that one.
    /// `ended` has the active keys whose certificates have expired. They can't sign what's waiting, but what they signed
    /// can still be downloaded.
    pub async fn folder_key_off(
        &self,
        folder: Uuid,
        ended: &[Uuid],
    ) -> Result<HashSet<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Uuid> = sqlx::query_scalar(
            "SELECT i.id FROM brigalow.folder_files p
             JOIN brigalow.script_intakes i ON i.org_id=p.org_id AND i.id=p.intake_id
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE p.org_id=$1 AND p.folder_id=$2
               AND r.state IN ('signed', 'awaiting_approval')
               AND NOT EXISTS (
                   SELECT 1 FROM brigalow.signing_keys k
                   WHERE k.org_id=r.org_id
                     AND k.id=coalesce((r.record->'key'->'key'->>'id')::uuid, (r.record->'policy'->>'key')::uuid)
                     AND k.record->>'state'='active'
                     AND NOT (r.state='awaiting_approval' AND k.id=ANY($3))
               )",
        )
        .bind(self.org_id)
        .bind(folder)
        .bind(ended)
        .fetch_all(&mut *tx)
        .await?;
        let no_record = self.without_a_record_key(&mut tx, Some(folder)).await?;
        tx.commit().await?;
        Ok(rows.into_iter().chain(no_record).collect())
    }
    /// The ticket or change number that came with each upload, for the ones that had one.
    pub async fn tickets(&self, uploads: &[Uuid]) -> Result<HashMap<Uuid, String>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, record->>'reference' FROM brigalow.script_intakes
             WHERE org_id=$1 AND id=ANY($2) AND record->>'reference' IS NOT NULL",
        )
        .bind(self.org_id)
        .bind(uploads)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
    /// When each upload was sent, in microseconds.
    pub async fn sent(&self, uploads: &[Uuid]) -> Result<HashMap<Uuid, i64>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, i64)> = sqlx::query_as(
            "SELECT id, (extract(epoch FROM created_at)*1000000)::bigint FROM brigalow.script_intakes
             WHERE org_id=$1 AND id=ANY($2)",
        )
        .bind(self.org_id)
        .bind(uploads)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
    /// Which folder each upload came from, for the ones that came from one.
    pub async fn sources(&self, uploads: &[Uuid]) -> Result<HashMap<Uuid, Source>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, Uuid, String, String, i64)> = sqlx::query_as(
            "SELECT i.id, f.id, f.name, coalesce(i.folder_path,''), floor(extract(epoch FROM f.created_at))::bigint
             FROM brigalow.script_intakes i JOIN brigalow.folders f ON f.org_id=i.org_id AND f.id=i.folder_id
             WHERE i.org_id=$1 AND i.id=ANY($2)",
        )
        .bind(self.org_id)
        .bind(uploads)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|(id, folder, name, path, created_at)| {
                let source = Source {
                    folder,
                    name,
                    path,
                    created_at,
                };
                (id, source)
            })
            .collect())
    }
}
