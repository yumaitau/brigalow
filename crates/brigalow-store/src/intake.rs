use crate::{
    approvals::{progress, Progress},
    folders::Place,
    people::uploaded_by,
    *,
};
use brigalow_core::{
    build::Build,
    intake::{CheckedBy, Intake, Report, Route, State, Verdict},
    intel::Compared,
    policy::RequestState,
    rbac::Principal,
};
use std::collections::{HashMap, HashSet};
pub struct Listed {
    pub intake: Intake,
    pub created_at: i64,
    /// When the automatic checks finished, or gave up.
    pub checked_at: Option<i64>,
    /// The signing request sharing this ID, once one exists.
    pub request: Option<Progress>,
    /// When the file itself was deleted, because it was older than the organisation keeps them.
    pub deleted_at: Option<i64>,
    /// It was signed, but nobody should use it any more. Only whoever loads it can say, because it depends on which
    /// threat lists are in use.
    pub blocked_since: bool,
}
impl Listed {
    /// When it was ready to be signed, if it has been. The same as `ready_at!`.
    pub fn ready_at(&self) -> Option<i64> {
        let request = self.request.as_ref()?;
        let approvals = request.decisions.iter();
        let approved =
            approvals.filter(|d| d.decision == brigalow_core::approvals::Decision::Approve);
        let ready = approved.map(|d| d.at).max().or(self.checked_at);
        request.closed_at.map(|at| ready.map_or(at, |r| r.min(at)))
    }
}
/// Which earlier version of a file to look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Earlier {
    Signed,
    /// Turned down by a person, not by a rule.
    Refused,
    /// The same, but they said later that it was a mistake.
    Mistaken,
}
type Stored = (
    Json<Intake>,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
    Option<i64>,
    Option<Json<Progress>>,
);
fn listed(row: Stored) -> (Listed, Option<Vec<u8>>) {
    let (Json(intake), content, created_at, checked_at, deleted_at, request) = row;
    let listed = Listed {
        intake,
        created_at,
        checked_at,
        request: request.map(|r| r.0),
        deleted_at,
        blocked_since: false,
    };
    (listed, content)
}
/// Files nobody has decided about, and that no server has said it has in hand for two minutes. Servers say so every
/// 20 seconds.
macro_rules! lost {
    ($select:literal, $more:literal) => {
        concat!(
            $select,
            " FROM brigalow.script_intakes i WHERE i.org_id=$1 AND i.state IN ('scanning','submitted') AND i.id<>ALL($2)
              AND coalesce(i.seen_at,i.created_at) < clock_timestamp() - interval '2 minutes'
              AND NOT EXISTS (SELECT 1 FROM brigalow.sign_requests r WHERE r.org_id=i.org_id AND r.id=i.id)",
            $more
        )
    };
}

/// Which part of the list of uploads to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    /// Waiting for a person.
    Review,
    Busy,
    /// Even if it's been blocked since.
    Signed,
    Stopped,
}
impl Group {
    pub const EVERY: [Self; 4] = [Self::Review, Self::Busy, Self::Signed, Self::Stopped];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Review => "review",
            Self::Busy => "busy",
            Self::Signed => "signed",
            Self::Stopped => "stopped",
        }
    }
}
/// Uploads for some people and a search ($4 has what `downloaded_as` found for it), each with the group it's in. The website works out the same thing in
/// `outcome::state`, and a test holds the two together.
macro_rules! chosen {
    () => {
        concat!(
        " FROM brigalow.script_intakes i LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
         CROSS JOIN LATERAL (SELECT CASE
             WHEN i.state IN ('blocked','failed') THEN 'stopped'
             WHEN i.state='scanning' OR r.state IS NULL OR r.state IN ('signing','gating') THEN 'busy'
             WHEN r.state='awaiting_approval' THEN 'review'
             WHEN r.state='signed' THEN 'signed'
             ELSE 'stopped' END AS name) g
         WHERE i.org_id=$1 AND ($2::text IS NULL OR i.submitter=$2)
           AND ($3::text IS NULL OR strpos(lower(concat_ws(' ', i.record->>'name', i.record->>'reference', i.record->>'sha256')), lower($3)) > 0
                OR ",
        uploaded_by!(),
        " OR i.id=ANY($4))"
        )
    };
}
/// What the daily check looks for. Files are named, because a list of the latest uploads may not go back far enough.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Daily {
    /// Files that have been checking for over 15 minutes, the oldest first. One being tried on Windows gets 45 from then.
    pub slow: Vec<(Uuid, String)>,
    /// Files that couldn't be finished lately, that nobody has uploaded again, the newest first.
    pub unfinished: Vec<(Uuid, String)>,
    /// Files that are only waiting for the timestamp or signing service to answer, the oldest first.
    pub waiting: Vec<(Uuid, String)>,
    /// Requests that close within a day, or are past half their time if they had less than two, with no decision.
    pub closing: i64,
    /// The last three scripts that had a turn in the Windows sandbox all came back with nothing.
    pub windows_down: bool,
}
/// The last file with the same name that somebody sent after another one of theirs.
pub struct Newer {
    pub id: Uuid,
    /// When it came.
    pub at: i64,
    /// Nothing in it is different.
    pub same: bool,
    /// When it was signed, if it was.
    pub signed: Option<i64>,
}
impl Tenant {
    /// `place` is where it goes in its owner's folder, if it came with one.
    pub async fn create_intake(
        &self,
        intake: &Intake,
        content: &[u8],
        place: Option<Place<'_>>,
        gb_a_day: u32,
    ) -> Result<(), Error> {
        if intake.state != State::Scanning
            || intake.principal.org_id != self.org_id
            || content.is_empty()
            || intake.size != content.len()
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        // One person cannot fill the scan queue for the organisation.
        let active: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.script_intakes WHERE org_id=$1 AND state='scanning' AND submitter=$2",
        )
        .bind(self.org_id)
        .bind(&intake.principal.actor)
        .fetch_one(&mut *tx)
        .await?;
        // A folder leaves some room, so its owner can still upload something urgent.
        if active >= if place.is_some() { 40 } else { 50 } {
            return Err(Error::Conflict);
        }
        // Whoever made an API token answers for what it sends, however many tokens they make, and for whichever projects.
        self.widen(&mut tx).await?;
        let who = intake.principal.credential_owner.as_ref();
        let sent: i64 = sqlx::query_scalar(
            "SELECT coalesce(sum((record->>'size')::bigint),0)::bigint FROM brigalow.script_intakes
             WHERE org_id=$1 AND created_at > clock_timestamp() - interval '24 hours'
               AND (submitter=$2 OR record->'principal'->>'credential_owner'=$2)",
        )
        .bind(self.org_id)
        .bind(who.unwrap_or(&intake.principal.actor))
        .fetch_one(&mut *tx)
        .await?;
        self.narrow(&mut tx).await?;
        if sent.saturating_add(intake.size as i64) > i64::from(gb_a_day) * 1_073_741_824 {
            return Err(Error::Spent);
        }
        let inserted = sqlx::query("INSERT INTO brigalow.script_intakes (org_id,id,project_id,submitter,content,state,record,folder_id,folder_path) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (org_id,id) DO NOTHING")
            .bind(self.org_id)
            .bind(intake.id)
            .bind(intake.project)
            .bind(&intake.principal.actor)
            .bind(content)
            .bind(intake.state.as_str())
            .bind(Json(intake))
            .bind(place.map(|p| p.folder))
            .bind(place.map(|p| p.path))
            .execute(&mut *tx)
            .await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        let mut details = serde_json::json!({"name":intake.name,"sha256":intake.sha256,"size":intake.size,"reference":intake.reference,"origin":intake.origin});
        // A file that the checks block never gets a signing request, so this is all that says which commit it was.
        if let Some(build) = Build::of(&intake.principal) {
            details["build"] = serde_json::json!(build);
        }
        if let Some(place) = place {
            let placed = self
                .place(&mut tx, &intake.principal.actor, place, Ok(intake.id))
                .await?;
            match placed {
                folders::Placed::Done => {}
                folders::Placed::Kept => return Err(Error::Kept),
                folders::Placed::Twin => return Err(Error::Twin),
            }
            details["folder"] = place.folder.to_string().into();
            details["path"] = place.path.into();
        }
        self.append(
            &mut tx,
            &intake.principal.actor,
            "script.uploaded",
            &intake.id.to_string(),
            details,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Who sent the files that are in a folder now, and how many each. One pipeline is here once for each of its builds.
    pub async fn senders(&self, folder: Uuid) -> Result<Vec<(Principal, i64)>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Json<Principal>, i64)> = sqlx::query_as(
            "SELECT i.record->'principal', count(*) FROM brigalow.folder_files p
             JOIN brigalow.script_intakes i ON i.org_id=p.org_id AND i.id=p.intake_id
             WHERE p.org_id=$1 AND p.folder_id=$2 GROUP BY 1",
        )
        .bind(self.org_id)
        .bind(folder)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|(p, n)| (p.0, n)).collect())
    }
    /// An upload and its contents, unless they've been deleted.
    pub async fn intake(&self, id: Uuid) -> Result<Option<(Listed, Option<Vec<u8>>)>, Error> {
        self.one(id, true).await
    }
    /// An upload without its contents, which can be 50 MB.
    pub async fn intake_only(&self, id: Uuid) -> Result<Option<Listed>, Error> {
        Ok(self.one(id, false).await?.map(|(listed, _)| listed))
    }
}
impl Whole {
    /// Keeps what was read in a program, so that showing it doesn't mean reading the file again.
    pub async fn save_reading(&self, id: Uuid, reading: &serde_json::Value) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO brigalow.script_readings (org_id,intake_id,reading) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(self.org_id)
            .bind(id)
            .bind(reading)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Tenant {
    pub async fn reading(&self, id: Uuid) -> Result<Option<serde_json::Value>, Error> {
        let mut tx = self.begin().await?;
        let row = sqlx::query_scalar(
            "SELECT reading FROM brigalow.script_readings WHERE org_id=$1 AND intake_id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }
    async fn one(&self, id: Uuid, whole: bool) -> Result<Option<(Listed, Option<Vec<u8>>)>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<Stored> = sqlx::query_as(concat!(
            "SELECT i.record, CASE WHEN $3 THEN i.content END, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            " FROM brigalow.script_intakes i LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE i.org_id=$1 AND i.id=$2"
        ))
        .bind(self.org_id)
        .bind(id)
        .bind(whole)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(listed))
    }
    /// The newest upload by this person or pipeline of each file, by its name and what's in it, that Brigalow still has and
    /// that got an answer or is about to. One that was blocked a while ago isn't included, because the rules may have
    /// changed since.
    pub async fn already_sent(
        &self,
        project: Uuid,
        submitter: &str,
        names: &[String],
        sha256: &[String],
    ) -> Result<Vec<Listed>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Stored> = sqlx::query_as(concat!(
            "SELECT DISTINCT ON (w.name, w.sha256) i.record, NULL::bytea, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, NULL::bigint, ",
            progress!(),
            " FROM unnest($4::text[], $5::text[]) AS w(name, sha256)
             JOIN brigalow.script_intakes i ON i.org_id=$1 AND i.project_id=$2 AND lower(i.record->>'name')=lower(w.name)
                  AND i.record->>'name'=w.name AND i.record->>'sha256'=w.sha256 AND i.submitter=$3 AND i.deleted_at IS NULL
             LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE i.state<>'failed' AND (r.state IS NULL OR r.state NOT IN ('failed','expired'))
               -- Two jobs of one build can send the same file at the same moment. Once either is signed, the other has nothing
               -- left to wait for.
               AND NOT ((r.state IS NULL OR r.state='awaiting_approval') AND i.state IN ('scanning','submitted') AND EXISTS (
                   SELECT 1 FROM brigalow.script_intakes twin
                   JOIN brigalow.sign_requests done ON done.org_id=twin.org_id AND done.id=twin.id AND done.state='signed'
                   WHERE twin.org_id=$1 AND twin.project_id=$2 AND lower(twin.record->>'name')=lower(w.name) AND twin.record->>'name'=w.name
                     AND twin.record->>'sha256'=w.sha256 AND twin.submitter=$3 AND twin.deleted_at IS NULL
                     -- One signed before this was even sent is an older version that somebody may be bringing back.
                     AND done.closed_at > i.created_at
                     -- Nobody can download it once its key is turned off.
                     AND EXISTS (SELECT 1 FROM brigalow.signing_keys k WHERE k.org_id=$1
                                 AND k.id=(done.record->'key'->'key'->>'id')::uuid AND k.record->>'state'='active')))
               -- A person said no. Otherwise it was rejected for some other reason, such as a key that was turned off.
               AND (r.state IS DISTINCT FROM 'rejected' OR r.record->>'failure'='approval_denied')
               AND NOT (i.state='blocked' AND coalesce(i.checked_at,i.created_at) < clock_timestamp() - interval '1 day')
             ORDER BY w.name, w.sha256, i.created_at DESC, i.id"
        ))
        .bind(self.org_id)
        .bind(project)
        .bind(submitter)
        .bind(names)
        .bind(sha256)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|row| listed(row).0).collect())
    }
    /// The last earlier version of a file that was signed, or that a person rejected, and its contents if they're still
    /// here. A version has the same name in the same project. If both came in folders, they were in the same place
    /// there, and that beats a file which came by itself. `submitter` limits it to one person's own uploads.
    pub async fn earlier(
        &self,
        of: Uuid,
        which: Earlier,
        submitter: Option<&str>,
    ) -> Result<Option<(Listed, Option<Vec<u8>>)>, Error> {
        let newest = match which {
            Earlier::Signed => {
                let (files, signed) = self.named(&[of], submitter, &[]).await?;
                let Some(file) = files.first() else {
                    return Ok(None);
                };
                let before = |same_place: bool| {
                    let like = signed.iter().filter(move |o| {
                        o.sent < file.sent && file.like(o) && (!same_place || o.same_place(file))
                    });
                    let all = crate::register::versions(like);
                    all.into_iter().max_by_key(|v| v.place).map(|v| v.id)
                };
                match before(true).or_else(|| before(false)) {
                    Some(id) => Some(id),
                    None => return Ok(None),
                }
            }
            Earlier::Refused | Earlier::Mistaken => None,
        };
        let how = match which {
            Earlier::Mistaken => brigalow_core::policy::MISTAKEN,
            _ => "approval_denied",
        };
        let mut tx = self.begin().await?;
        let row: Option<Stored> = sqlx::query_as(concat!(
            "SELECT i.record, i.content, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            " FROM brigalow.script_intakes n
             JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id
                  AND lower(i.record->>'name')=lower(n.record->>'name') AND i.created_at < n.created_at
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE n.org_id=$1 AND n.id=$2 AND ($3::text IS NULL OR i.submitter=$3)
               AND CASE WHEN $4::uuid IS NOT NULL THEN i.id=$4
                   ELSE r.state='rejected' AND r.record->>'failure'=$5 END
               AND lower(coalesce(i.folder_path,n.folder_path,''))=lower(coalesce(n.folder_path,i.folder_path,''))
             ORDER BY lower(coalesce(i.folder_path,''))=lower(coalesce(n.folder_path,'')) DESC,
                 r.closed_at DESC, i.id
             LIMIT 1"
        ))
        .bind(self.org_id)
        .bind(of)
        .bind(submitter)
        .bind(newest)
        .bind(how)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(listed))
    }
    /// Which of these have an earlier version, and whether the last one anybody decided was signed. A version is what
    /// `earlier` says it is.
    pub async fn new_versions(&self, of: &[Uuid]) -> Result<HashMap<Uuid, bool>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, bool)> = sqlx::query_as(concat!(
            "SELECT DISTINCT ON (n.id) n.id, r.state='signed'
             FROM brigalow.script_intakes n
             JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id
                  AND lower(i.record->>'name')=lower(n.record->>'name') AND i.created_at < n.created_at
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE n.org_id=$1 AND n.id=ANY($2)
               AND (r.state='signed' OR (r.state='rejected' AND r.record->>'failure'='approval_denied'))
               AND i.record->>'sha256' IS DISTINCT FROM n.record->>'sha256'
               AND lower(coalesce(i.folder_path,n.folder_path,''))=lower(coalesce(n.folder_path,i.folder_path,''))
             ORDER BY n.id, CASE WHEN r.state='signed' THEN ",
            crate::register::ready_at!(),
            " ELSE r.closed_at END DESC, i.id",
        ))
        .bind(self.org_id)
        .bind(of)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
    /// The last file the same person or build has sent since with the same name, for the same project, and when. It may well
    /// replace this one. If both came in folders, they were in the same place there. One whose checks couldn't finish doesn't
    /// count. If the last one is exactly this file, there's nothing newer, whatever came in between.
    pub async fn newer(&self, than: Uuid) -> Result<Option<Newer>, Error> {
        let mut tx = self.begin().await?;
        let last: Option<(Uuid, i64, bool, Option<i64>)> = sqlx::query_as(
            "SELECT i.id, floor(extract(epoch FROM i.created_at))::bigint,
                    i.record->>'sha256' IS NOT DISTINCT FROM n.record->>'sha256',
                    (SELECT floor(extract(epoch FROM r.closed_at))::bigint FROM brigalow.sign_requests r
                     WHERE r.org_id=i.org_id AND r.id=i.id AND r.state='signed')
             FROM brigalow.script_intakes n
             JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id AND i.submitter=n.submitter
                  AND lower(i.record->>'name')=lower(n.record->>'name') AND i.created_at > n.created_at
             WHERE n.org_id=$1 AND n.id=$2 AND i.state<>'failed'
               AND lower(coalesce(i.folder_path,n.folder_path,''))=lower(coalesce(n.folder_path,i.folder_path,''))
             ORDER BY i.created_at DESC, i.id LIMIT 1",
        )
        .bind(self.org_id)
        .bind(than)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(last.map(|(id, at, same, signed)| Newer {
            id,
            at,
            same,
            signed,
        }))
    }
    /// Which of these have been changed and sent again since, by the same person, where the last one is signed. Like
    /// `newer`, this only looks at the last one. Files in folders are left out.
    pub async fn newer_signed(&self, waiting: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Uuid> = sqlx::query_scalar(
            "SELECT n.id FROM brigalow.script_intakes n
             WHERE n.org_id=$1 AND n.id=ANY($2) AND n.folder_id IS NULL AND (
                 SELECT r.state='signed' AND i.record->>'sha256' IS DISTINCT FROM n.record->>'sha256'
                 FROM brigalow.script_intakes i
                 LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
                 WHERE i.state<>'failed' AND i.org_id=n.org_id AND i.project_id=n.project_id AND lower(i.record->>'name')=lower(n.record->>'name')
                   AND i.created_at > n.created_at AND i.submitter=n.submitter AND i.folder_id IS NULL
                 ORDER BY i.created_at DESC, i.id LIMIT 1)",
        )
        .bind(self.org_id)
        .bind(waiting)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().collect())
    }
    /// The same file, byte for byte, that somebody else sent for the same project: one that's been signed since this one came,
    /// or else one that's waiting too. Its ID, who sent it, and when it was signed.
    pub async fn same_from_another(
        &self,
        of: Uuid,
    ) -> Result<Option<(Uuid, String, Option<i64>)>, Error> {
        let mut tx = self.begin().await?;
        let other = sqlx::query_as(
            "SELECT i.id, i.submitter, CASE WHEN r.state='signed' THEN floor(extract(epoch FROM r.closed_at))::bigint END
             FROM brigalow.script_intakes n
             JOIN brigalow.script_intakes i ON i.org_id=n.org_id AND i.project_id=n.project_id AND i.submitter<>n.submitter
                  AND lower(i.record->>'name')=lower(n.record->>'name') AND i.record->>'sha256'=n.record->>'sha256'
             JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE n.org_id=$1 AND n.id=$2
               AND ((r.state='signed' AND r.closed_at > n.created_at) OR r.state='awaiting_approval')
             ORDER BY r.state='signed' DESC, r.closed_at DESC, i.created_at DESC, i.id LIMIT 1",
        )
        .bind(self.org_id)
        .bind(of)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(other)
    }
}
impl Whole {
    /// What the malware scanner said about itself in the latest check of a new file and of a signed one, and when.
    pub async fn scanner_said(&self) -> Result<Vec<(String, i64)>, Error> {
        let mut tx = self.begin().await?;
        let said = sqlx::query_as(
            "(SELECT i.record->'report'->'antivirus'->>'engine', floor(extract(epoch FROM coalesce(i.checked_at,i.created_at)))::bigint
              FROM brigalow.script_intakes i
              WHERE i.org_id=$1 AND i.record->'report'->'antivirus'->>'engine' IS NOT NULL
              ORDER BY i.created_at DESC LIMIT 1)
             UNION ALL
             (SELECT c.kit, floor(extract(epoch FROM c.checked_at))::bigint FROM brigalow.rechecks c
              WHERE c.org_id=$1 AND c.kit IS NOT NULL ORDER BY c.checked_at DESC LIMIT 1)",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(said)
    }
    /// What an administrator would otherwise go looking for each day.
    pub async fn daily(&self) -> Result<Daily, Error> {
        let mut tx = self.begin().await?;
        // A folder's files wait their turn, which can take hours. One that couldn't be finished stops counting once
        // someone uploads it again, and three days covers a weekend. Where reviewers only ever get a day, every request
        // would close within one, so those count once half their time has gone.
        let slow = sqlx::query_as(
            "SELECT i.id, i.record->>'name' FROM brigalow.script_intakes i
             WHERE i.org_id=$1 AND i.state='scanning' AND i.folder_id IS NULL
               AND coalesce(i.windows_at+interval '45 minutes', i.created_at+interval '15 minutes') < clock_timestamp()
             ORDER BY i.created_at, i.id LIMIT 1000",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        let unfinished = sqlx::query_as(
            "SELECT i.id, i.record->>'name' FROM brigalow.script_intakes i
             LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE i.org_id=$1 AND i.created_at > clock_timestamp()-interval '3 days'
               AND (i.state='failed' OR r.state='failed'
                    OR (r.state='rejected' AND coalesce(r.record->>'failure','') NOT IN ('approval_denied','withdrawn','rejected_by_mistake')))
               AND NOT EXISTS (SELECT 1 FROM brigalow.script_intakes n
                               WHERE n.org_id=i.org_id AND n.project_id=i.project_id AND n.created_at>i.created_at
                                 AND lower(n.record->>'name')=lower(i.record->>'name'))
             ORDER BY i.created_at DESC, i.id LIMIT 1000",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        let waiting = sqlx::query_as(
            "SELECT i.id, i.record->>'name' FROM brigalow.sign_requests r
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.dispatch_at IS NOT NULL AND r.state='signing' AND r.record->>'failure' IS NOT NULL
             ORDER BY i.checked_at, i.id LIMIT 1000",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        let closing = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.sign_requests r
             WHERE r.org_id=$1 AND r.state='awaiting_approval'
               AND (r.record->'approval'->>'expires_at')::bigint - extract(epoch FROM clock_timestamp())::bigint
                   BETWEEN 0 AND least(86400, (r.record->'approval'->'rule'->>'ttl_seconds')::bigint / 2)",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        // One can fail because Azure was busy for a moment. Three in a row need someone to look.
        let windows_down = sqlx::query_scalar(
            "SELECT count(*)=3 AND bool_and(ran IS NULL) FROM (
                 SELECT i.record->'report'->'windows' AS ran FROM brigalow.script_intakes i
                 WHERE i.org_id=$1 AND i.windows_at > clock_timestamp()-interval '7 days' AND i.state IN ('submitted','blocked')
                 ORDER BY i.windows_at DESC LIMIT 3) latest",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Daily {
            slow,
            unfinished,
            waiting,
            closing,
            windows_down,
        })
    }
}
impl Tenant {
    /// Newest first. `submitter` limits the list to one person's own uploads, and `search` to names,
    /// ticket numbers and SHA-256 hashes that contain it.
    pub async fn intakes(
        &self,
        submitter: Option<&str>,
        search: Option<&str>,
        group: Option<Group>,
    ) -> Result<Vec<Listed>, Error> {
        let mut tx = self.begin().await?;
        let downloaded = self.downloaded_as(&mut tx, search).await?;
        type Row = (
            Json<Intake>,
            i64,
            Option<i64>,
            Option<i64>,
            Option<Json<Progress>>,
        );
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT i.record, floor(extract(epoch FROM i.created_at))::bigint,
                    floor(extract(epoch FROM i.checked_at))::bigint, floor(extract(epoch FROM i.deleted_at))::bigint, ",
            progress!(),
            chosen!(),
            " AND ($5::text IS NULL OR g.name=$5)
             ORDER BY i.created_at DESC, i.id LIMIT 100"
        ))
        .bind(self.org_id)
        .bind(submitter)
        .bind(search)
        .bind(downloaded)
        .bind(group.map(Group::as_str))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(
                |(Json(intake), created_at, checked_at, deleted_at, request)| Listed {
                    intake,
                    created_at,
                    checked_at,
                    request: request.map(|r| r.0),
                    deleted_at,
                    blocked_since: false,
                },
            )
            .collect())
    }
    /// How many uploads are in each group, for the same people and search. Not only the latest.
    pub async fn group_sizes(
        &self,
        submitter: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<(Group, i64)>, Error> {
        let mut tx = self.begin().await?;
        let downloaded = self.downloaded_as(&mut tx, search).await?;
        let rows: Vec<(String, i64)> = sqlx::query_as(concat!(
            "SELECT g.name, count(*)",
            chosen!(),
            " GROUP BY g.name"
        ))
        .bind(self.org_id)
        .bind(submitter)
        .bind(search)
        .bind(downloaded)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let known = |(name, n): (String, i64)| {
            let group = Group::EVERY.into_iter().find(|g| g.as_str() == name)?;
            Some((group, n))
        };
        Ok(rows.into_iter().filter_map(known).collect())
    }
}
impl Whole {
    /// Commits evidence and its decision once. A late or duplicate result changes nothing.
    pub async fn finish_scan(
        &self,
        id: Uuid,
        outcome: Result<(Report, Verdict, Compared), &'static str>,
        checked_by: Option<CheckedBy>,
    ) -> Result<Intake, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let row: Option<Json<Intake>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.script_intakes WHERE org_id=$1 AND id=$2 AND state='scanning' FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut intake = row.ok_or(Error::Conflict)?.0;
        match outcome {
            Ok((report, verdict, compared)) => {
                intake.state = if verdict.route == Route::Block {
                    State::Blocked
                } else {
                    State::Submitted
                };
                intake.report = Some(report);
                intake.verdict = Some(verdict);
                intake.compared = Some(compared);
                intake.checked_by = checked_by;
            }
            Err(reason) => {
                intake.state = State::Failed;
                intake.failure = Some(reason.into());
            }
        }
        self.update_intake(&mut tx, &intake).await?;
        let details = serde_json::json!({
            "outcome": intake.state,
            "severity": intake.verdict.as_ref().map(|v| v.severity),
            "route": intake.verdict.as_ref().map(|v| v.route),
            "rules": intake.verdict.as_ref().map(|v| v.reasons.iter().take(50).map(|r| r.rule.clone()).collect::<Vec<_>>()),
            "techniques": intake.verdict.as_ref().map(|v| brigalow_core::attack::all(&v.reasons)),
            "threat_lists": intake.compared.as_ref().map(|c| c.loaded().map(|l| l.name.clone()).collect::<Vec<_>>()),
            "checked_by": intake.checked_by,
            "threat_matches": intake.compared.as_ref().map(|c| c.matches.len()),
            "reason": intake.failure,
        });
        self.append(
            &mut tx,
            "system",
            "script.scanned",
            &id.to_string(),
            details,
        )
        .await?;
        tx.commit().await?;
        Ok(intake)
    }
    /// Records why a scanned script never became a signing request.
    pub async fn fail_intake(&self, id: Uuid, reason: &'static str) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        self.fail_locked(&mut tx, id, reason).await?;
        tx.commit().await?;
        Ok(())
    }
    async fn fail_locked(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        reason: &'static str,
    ) -> Result<(), Error> {
        let row: Option<Json<Intake>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.script_intakes i WHERE org_id=$1 AND id=$2 AND state IN ('scanning','submitted')
             AND NOT EXISTS (SELECT 1 FROM brigalow.sign_requests r WHERE r.org_id=i.org_id AND r.id=i.id) FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(Json(mut intake)) = row else {
            return Ok(());
        };
        intake.state = State::Failed;
        intake.failure = Some(reason.into());
        self.update_intake(tx, &intake).await?;
        self.append(
            tx,
            "system",
            "script.failed",
            &id.to_string(),
            serde_json::json!({"reason":reason}),
        )
        .await?;
        Ok(())
    }
    async fn update_intake(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        intake: &Intake,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE brigalow.script_intakes SET record=$3,state=$4,checked_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(intake.id)
        .bind(Json(intake))
        .bind(intake.state.as_str())
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
    /// Says which files this server has in hand, so no other one takes them.
    pub async fn keep_intakes(&self, working: &[Uuid]) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "UPDATE brigalow.script_intakes SET seen_at=clock_timestamp()
             WHERE org_id=$1 AND id=ANY($2) AND state IN ('scanning','submitted')",
        )
        .bind(self.org_id)
        .bind(working)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Gives up the files this server has in hand, because it's stopping. That isn't their fault, so it doesn't count.
    pub async fn let_go(&self, working: &[Uuid]) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "UPDATE brigalow.script_intakes SET seen_at='-infinity', starts=greatest(starts-1,0)
             WHERE org_id=$1 AND id=ANY($2) AND state IN ('scanning','submitted')",
        )
        .bind(self.org_id)
        .bind(working)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Counts a start of a file's checks. False if it has already been decided, or isn't there.
    pub async fn begin_scan(&self, id: Uuid) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let begun = sqlx::query(
            "UPDATE brigalow.script_intakes SET starts=starts+1, seen_at=clock_timestamp(), windows_at=NULL
             WHERE org_id=$1 AND id=$2 AND state='scanning'",
        )
        .bind(self.org_id)
        .bind(id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;
        Ok(begun == 1)
    }
    /// Notes that a script has gone to the Windows sandbox, or is waiting for a turn there.
    pub async fn going_to_windows(&self, id: Uuid) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query("UPDATE brigalow.script_intakes SET windows_at=clock_timestamp() WHERE org_id=$1 AND id=$2 AND state='scanning'")
            .bind(self.org_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}
impl Tenant {
    /// Whether a script is there now.
    pub async fn on_windows(&self, id: Uuid) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let there = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.script_intakes
             WHERE org_id=$1 AND id=$2 AND state='scanning' AND windows_at IS NOT NULL)",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(there)
    }
}
impl Whole {
    /// Takes files that another server had in hand when it stopped, and whether each came in a folder. Their checks
    /// start again from the beginning, so nothing half finished is ever relied on.
    pub async fn take_over(&self, working: &[Uuid]) -> Result<Vec<(Intake, bool)>, Error> {
        let mut tx = self.begin().await?;
        let lost = lost!(
            "SELECT i.id",
            " AND i.starts < 3 ORDER BY i.created_at LIMIT 50"
        );
        let ids: Vec<Uuid> = sqlx::query_scalar(lost)
            .bind(self.org_id)
            .bind(working)
            .fetch_all(&mut *tx)
            .await?;
        if ids.is_empty() {
            tx.commit().await?;
            return Ok(vec![]);
        }
        // Everything that decides about a file holds this, so nobody else can take or finish one meanwhile.
        self.lock_audit(&mut tx).await?;
        let lost = lost!(
            "SELECT i.record, i.folder_id IS NOT NULL",
            " AND i.starts < 3 AND i.id=ANY($3) ORDER BY i.created_at FOR UPDATE OF i"
        );
        let rows: Vec<(Json<Intake>, bool)> = sqlx::query_as(lost)
            .bind(self.org_id)
            .bind(working)
            .bind(&ids)
            .fetch_all(&mut *tx)
            .await?;
        let mut taken = vec![];
        for (Json(mut intake), folder) in rows {
            intake.state = State::Scanning;
            (intake.report, intake.verdict, intake.compared) = (None, None, None);
            intake.checked_by = None;
            sqlx::query(
                "UPDATE brigalow.script_intakes SET record=$3,state=$4,checked_at=NULL,seen_at=clock_timestamp() WHERE org_id=$1 AND id=$2",
            )
            .bind(self.org_id)
            .bind(intake.id)
            .bind(Json(&intake))
            .bind(intake.state.as_str())
            .execute(&mut *tx)
            .await?;
            let id = intake.id.to_string();
            self.append(
                &mut tx,
                "system",
                "script.resumed",
                &id,
                serde_json::json!({}),
            )
            .await?;
            taken.push((intake, folder));
        }
        tx.commit().await?;
        Ok(taken)
    }
    /// Fails files whose checks have been cut off three times, instead of leaving them spinning. `working` is what
    /// this server still has in hand.
    pub async fn expire_intakes(&self, working: &[Uuid]) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        let lost = lost!("SELECT i.id", " AND i.starts >= 3 LIMIT 20");
        let stale: Vec<Uuid> = sqlx::query_scalar(lost)
            .bind(self.org_id)
            .bind(working)
            .fetch_all(&mut *tx)
            .await?;
        if !stale.is_empty() {
            self.lock_audit(&mut tx).await?;
            for id in stale {
                self.fail_locked(&mut tx, id, "scan_interrupted").await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }
}
/// What a person sees, combining scan state with the authoritative signing request.
pub fn display_state(listed: &Listed) -> &str {
    match (listed.intake.state, &listed.request) {
        (State::Submitted, Some(request)) => &request.state,
        (State::Submitted, None) => RequestState::Signing.as_str(),
        (state, _) => state.as_str(),
    }
}
