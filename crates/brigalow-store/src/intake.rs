use crate::{
    approvals::{progress, Progress},
    folders::Place,
    *,
};
use brigalow_core::{
    intake::{Intake, Report, Route, State, Verdict},
    intel::Compared,
    policy::RequestState,
};
pub struct Listed {
    pub intake: Intake,
    pub created_at: i64,
    /// When the automatic checks finished, or gave up.
    pub checked_at: Option<i64>,
    /// The signing request sharing this ID, once one exists.
    pub request: Option<Progress>,
    /// When the file itself was deleted, because it was older than the organisation keeps them.
    pub deleted_at: Option<i64>,
}
type Stored = (
    Json<Intake>,
    Option<Vec<u8>>,
    i64,
    Option<i64>,
    Option<i64>,
    Option<Json<Progress>>,
);
impl Tenant {
    /// `place` is where it goes in its owner's folder, if it came with one.
    pub async fn create_intake(
        &self,
        intake: &Intake,
        content: &[u8],
        place: Option<Place<'_>>,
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
        if let Some(place) = place {
            let placed = self
                .place(&mut tx, &intake.principal.actor, place, Ok(intake.id))
                .await?;
            if placed == folders::Placed::Kept {
                return Err(Error::Kept);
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
    /// An upload and its contents, unless they've been deleted.
    pub async fn intake(&self, id: Uuid) -> Result<Option<(Listed, Option<Vec<u8>>)>, Error> {
        self.one(id, true).await
    }
    /// An upload without its contents, which can be 50 MB.
    pub async fn intake_only(&self, id: Uuid) -> Result<Option<Listed>, Error> {
        Ok(self.one(id, false).await?.map(|(listed, _)| listed))
    }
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
        Ok(row.map(
            |(Json(intake), content, created_at, checked_at, deleted_at, request)| {
                (
                    Listed {
                        intake,
                        created_at,
                        checked_at,
                        request: request.map(|r| r.0),
                        deleted_at,
                    },
                    content,
                )
            },
        ))
    }
    /// Newest first. `submitter` limits the list to one person's own uploads, and `search` to names,
    /// ticket numbers and SHA-256 hashes that contain it.
    pub async fn intakes(
        &self,
        submitter: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<Listed>, Error> {
        let mut tx = self.begin().await?;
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
            " FROM brigalow.script_intakes i LEFT JOIN brigalow.sign_requests r ON r.org_id=i.org_id AND r.id=i.id
             WHERE i.org_id=$1 AND ($2::text IS NULL OR i.submitter=$2)
               AND ($3::text IS NULL OR strpos(lower(concat_ws(' ', i.record->>'name', i.record->>'reference', i.record->>'sha256')), lower($3)) > 0)
             ORDER BY i.created_at DESC, i.id LIMIT 100"
        ))
        .bind(self.org_id)
        .bind(submitter)
        .bind(search)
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
                },
            )
            .collect())
    }
    /// Commits evidence and its decision once. A late or duplicate result changes nothing.
    pub async fn finish_scan(
        &self,
        id: Uuid,
        outcome: Result<(Report, Verdict, Compared), &'static str>,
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
    /// A restart loses in-flight scans. Fail them visibly instead of leaving them spinning. `working` is what
    /// this server still has in hand, because a file can wait a long time behind others.
    pub async fn expire_intakes(&self, working: &[Uuid]) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        let stale: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM brigalow.script_intakes i WHERE org_id=$1 AND state IN ('scanning','submitted')
             AND created_at < clock_timestamp() - interval '30 minutes' AND id<>ALL($2)
             AND NOT EXISTS (SELECT 1 FROM brigalow.sign_requests r WHERE r.org_id=i.org_id AND r.id=i.id) LIMIT 20",
        )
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
