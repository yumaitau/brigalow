use crate::*;
use brigalow_core::{
    approvals::{Approval, Decision, Status},
    keys::{KeyRecord, KeyState},
    policy::{Policy, RequestState, SignRequest},
    rbac::Principal,
    windows::ReleaseWindow,
};
use serde::{Deserialize, Serialize};
/// One person's decision. Times are Unix seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decided {
    pub actor: String,
    pub decision: Decision,
    /// Missing on approvals, and on denials made before Brigalow asked for one.
    pub reason: Option<String>,
    pub at: i64,
}
/// How far a request got, who decided, when and why. For showing people, never for authorising.
#[derive(Debug, Clone, Deserialize)]
pub struct Progress {
    pub state: String,
    pub failure: Option<String>,
    pub approval: Option<Approval>,
    pub closed_at: Option<i64>,
    pub decisions: Vec<Decided>,
}
/// `Progress` for the row `r` of `sign_requests`, or NULL when there is no such row.
macro_rules! progress {
    () => {
        "CASE WHEN r.id IS NOT NULL THEN jsonb_build_object(
             'state', r.state, 'failure', r.record->>'failure', 'approval', r.record->'approval',
             'closed_at', floor(extract(epoch FROM r.closed_at))::bigint,
             'decisions', coalesce((
                 SELECT jsonb_agg(jsonb_build_object('actor', d.actor, 'decision', d.decision,
                     'reason', d.reason, 'at', floor(extract(epoch FROM d.decided_at))::bigint)
                     ORDER BY d.decided_at, d.actor)
                 FROM brigalow.approval_decisions d
                 WHERE d.org_id=r.org_id AND d.request_id=r.id), '[]'::jsonb)) END"
    };
}
pub(crate) use progress;
impl Tenant {
    pub async fn progress(&self, id: Uuid) -> Result<Option<Progress>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<Json<Progress>> = sqlx::query_scalar(concat!(
            "SELECT ",
            progress!(),
            " FROM brigalow.sign_requests r WHERE r.org_id=$1 AND r.id=$2"
        ))
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(|r| r.0))
    }
    /// Requests somebody decided, newest first.
    pub async fn decided_requests(&self) -> Result<Vec<(SignRequest, Progress)>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Json<SignRequest>, Json<Progress>)> = sqlx::query_as(concat!(
            "SELECT r.record, ",
            progress!(),
            " FROM brigalow.sign_requests r WHERE r.org_id=$1 AND r.closed_at IS NOT NULL
             AND EXISTS (SELECT 1 FROM brigalow.approval_decisions d WHERE d.org_id=r.org_id AND d.request_id=r.id)
             ORDER BY r.closed_at DESC, r.id LIMIT 50"
        ))
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(|(r, p)| (r.0, p.0)).collect())
    }
    /// Soonest deadline first, without their keys, which are long and which nobody needs until it's signed. Folders
    /// can have thousands of files between them, so if there's ever a limit to hit, they hit it first.
    pub async fn pending_requests(&self) -> Result<Vec<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        let rows:Vec<Json<SignRequest>>=sqlx::query_scalar("SELECT r.record || '{\"key\":null,\"output\":null,\"timestamp\":null}' FROM brigalow.sign_requests r
             LEFT JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.state='awaiting_approval' AND (r.record->'approval'->>'expires_at')::bigint>floor(extract(epoch FROM clock_timestamp()))::bigint
             ORDER BY i.folder_id IS NOT NULL, (r.record->'approval'->>'expires_at')::bigint, r.id LIMIT 5000").bind(self.org_id).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        let mut rows: Vec<_> = rows.into_iter().map(|r| r.0).collect();
        rows.sort_by_key(|r| r.approval.as_ref().map(|a| a.expires_at));
        Ok(rows)
    }

    /// How many requests this key still has to sign: waiting for a decision, or being signed now.
    pub async fn waiting_for_key(&self, key: Uuid) -> Result<i64, Error> {
        let mut tx = self.begin().await?;
        let waiting = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.sign_requests WHERE org_id=$1
               AND (state IN ('gating','signing') OR (state='awaiting_approval'
                 AND (record->'approval'->>'expires_at')::bigint>floor(extract(epoch FROM clock_timestamp()))::bigint))
               AND $2::text IN (record->'policy'->>'key', record->'policy'->>'attestation_key', record->'key'->'key'->>'id')",
        )
        .bind(self.org_id)
        .bind(key.to_string())
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(waiting)
    }

    pub(crate) async fn now(tx: &mut Transaction<'_, Postgres>) -> Result<i64, Error> {
        Ok(
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut **tx)
                .await?,
        )
    }
    pub async fn window(&self, id: Uuid) -> Result<Option<ReleaseWindow>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<(Json<ReleaseWindow>, i64, bool)> = sqlx::query_as(
            "SELECT record,used,closed FROM brigalow.release_windows WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        row.map(|(mut w, used, closed)| {
            w.0.used = used.try_into().map_err(|_| Error::Invalid)?;
            w.0.closed = closed;
            Ok(w.0)
        })
        .transpose()
    }
    pub async fn windows(&self) -> Result<Vec<ReleaseWindow>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Json<ReleaseWindow>, i64, bool)> = sqlx::query_as(
            "SELECT record,used,closed FROM brigalow.release_windows WHERE org_id=$1 ORDER BY closed ASC, (record->>'ends_at')::bigint DESC, id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|(mut w, used, closed)| {
                w.0.used = used.try_into().map_err(|_| Error::Invalid)?;
                w.0.closed = closed;
                Ok(w.0)
            })
            .collect()
    }
    pub async fn create_window(&self, actor: &str, window: &ReleaseWindow) -> Result<(), Error> {
        if !window.valid() || window.used != 0 || window.closed {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let key:Option<Option<Json<KeyRecord>>>=sqlx::query_scalar("SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2 AND project_id=$3 FOR UPDATE").bind(self.org_id).bind(window.key).bind(window.project).fetch_optional(&mut *tx).await?;
        let key = key.flatten().ok_or(Error::NotFound)?.0;
        if !key.offline
            || key.state != KeyState::Active
            || window.ends_at <= Self::now(&mut tx).await?
        {
            return Err(Error::Invalid);
        }
        let overlap:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM brigalow.release_windows WHERE org_id=$1 AND key_id=$2 AND NOT closed AND (record->>'starts_at')::bigint<$4 AND (record->>'ends_at')::bigint>$3)").bind(self.org_id).bind(window.key).bind(window.starts_at).bind(window.ends_at).fetch_one(&mut *tx).await?;
        if overlap {
            return Err(Error::Conflict);
        }
        sqlx::query("INSERT INTO brigalow.release_windows(org_id,id,project_id,key_id,record) VALUES($1,$2,$3,$4,$5)").bind(self.org_id).bind(window.id).bind(window.project).bind(window.key).bind(Json(window)).execute(&mut *tx).await?;
        self.append(
            &mut tx,
            actor,
            "window.opened",
            &window.id.to_string(),
            serde_json::to_value(window).map_err(|_| Error::Invalid)?,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn close_window(&self, id: Uuid, actor: &str) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let changed=sqlx::query("UPDATE brigalow.release_windows SET closed=true WHERE org_id=$1 AND id=$2 AND NOT closed").bind(self.org_id).bind(id).execute(&mut *tx).await?.rows_affected();
        if changed != 1 {
            return Err(Error::NotFound);
        }
        self.append(
            &mut tx,
            actor,
            "window.closed",
            &id.to_string(),
            serde_json::json!({}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn claim_window(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request: &mut SignRequest,
        now: i64,
    ) -> Result<bool, Error> {
        let key = request.key.as_ref().ok_or(Error::Invalid)?;
        if !key.offline {
            return Ok(true);
        }
        let row:Option<(Json<ReleaseWindow>,i64)>=sqlx::query_as("SELECT record,used FROM brigalow.release_windows WHERE org_id=$1 AND key_id=$2 AND project_id=$3 AND NOT closed AND (record->>'starts_at')::bigint<=$4 AND (record->>'ends_at')::bigint>$4 AND (record->>'cap' IS NULL OR used<(record->>'cap')::bigint) ORDER BY id LIMIT 1 FOR UPDATE").bind(self.org_id).bind(key.key.id).bind(key.project).bind(now).fetch_optional(&mut **tx).await?;
        let Some((mut window, used)) = row else {
            return Ok(false);
        };
        window.0.used = used.try_into().map_err(|_| Error::Invalid)?;
        if !window.0.available(now) || window.0.key != key.key.id || window.0.project != key.project
        {
            return Ok(false);
        }
        let changed=sqlx::query("UPDATE brigalow.release_windows SET used=used+1 WHERE org_id=$1 AND id=$2 AND NOT closed AND used=$3").bind(self.org_id).bind(window.0.id).bind(used).execute(&mut **tx).await?.rows_affected();
        if changed != 1 {
            return Err(Error::Conflict);
        }
        request.window = Some(window.0.id);
        self.append(
            tx,
            &request.requester,
            "window.used",
            &window.0.id.to_string(),
            serde_json::json!({"request":request.submission.request_id,"used":used+1}),
        )
        .await?;
        Ok(true)
    }
    pub(crate) async fn persist_request(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        request: &SignRequest,
        actor: &str,
        action: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE brigalow.sign_requests SET record=$3,state=$4,dispatched=false,
                dispatch_at=CASE WHEN $4 IN ('signing','gating') THEN clock_timestamp() END,
                closed_at=CASE WHEN $4 IN ('rejected','expired','failed') THEN clock_timestamp() END
             WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(request.submission.request_id)
        .bind(Json(request))
        .bind(request.state.as_str())
        .execute(&mut **tx)
        .await?;
        self.append(
            tx,
            actor,
            action,
            &request.submission.request_id.to_string(),
            serde_json::json!({"state":request.state,"reason":request.failure}),
        )
        .await?;
        Ok(())
    }
    pub async fn decide(
        &self,
        p: &Principal,
        id: Uuid,
        decision: Decision,
        reason: Option<&str>,
        lab: bool,
    ) -> Result<SignRequest, Error> {
        if p.org_id != self.org_id {
            return Err(Error::NotFound);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let row: Option<Option<Json<SignRequest>>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.sign_requests WHERE org_id=$1 AND id=$2 FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut request = row.flatten().ok_or(Error::NotFound)?.0;
        if request.state != RequestState::AwaitingApproval {
            return Err(Error::Conflict);
        }
        let now = Self::now(&mut tx).await?;
        let approval = request.approval.as_mut().ok_or(Error::Invalid)?;
        if !p.allows(brigalow_core::rbac::Action::Approve)
            || !p.permits_scope(request.project, Some(request.submission.policy))
            || !approval.independent_of(&p.actor)
            || !approval.rule.names(&p.actor)
        {
            return Err(Error::Forbidden);
        }
        if approval.status(now) == Status::Expired {
            request.state = RequestState::Expired;
            self.persist_request(&mut tx, &request, "system", "request.expired")
                .await?;
            tx.commit().await?;
            return Err(Error::Conflict);
        }
        let status = approval.decide(p, decision, now).map_err(|e| {
            if e == brigalow_core::approvals::Error::Forbidden {
                Error::Forbidden
            } else {
                Error::Conflict
            }
        })?;
        let reason =
            brigalow_core::approvals::reason(decision, reason).map_err(|_| Error::Invalid)?;
        sqlx::query(
            "INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision,reason) VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(&p.actor)
        .bind(match decision {
            Decision::Approve => "approve",
            Decision::Deny => "deny",
        })
        .bind(&reason)
        .execute(&mut *tx)
        .await?;
        self.append(
            &mut tx,
            &p.actor,
            "approval.decided",
            &id.to_string(),
            serde_json::json!({"decision":decision,"reason":reason}),
        )
        .await?;
        match status {
            Status::Denied => {
                request.state = RequestState::Rejected;
                request.failure = Some("approval_denied".into());
            }
            Status::Approved => {
                let policy:Option<Option<Json<Policy>>>=sqlx::query_scalar("SELECT record FROM brigalow.policies WHERE org_id=$1 AND id=$2 AND project_id=$3").bind(self.org_id).bind(request.submission.policy).bind(request.project).fetch_optional(&mut *tx).await?;
                let policy = policy.flatten().ok_or(Error::NotFound)?.0;
                if serde_json::to_value(&policy).map_err(|_| Error::Invalid)?
                    != serde_json::to_value(&request.policy).map_err(|_| Error::Invalid)?
                {
                    request.failure = Some("policy_changed".into());
                }
                let key:Option<Option<Json<KeyRecord>>>=sqlx::query_scalar("SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2 AND project_id=$3 FOR UPDATE").bind(self.org_id).bind(policy.key).bind(request.project).fetch_optional(&mut *tx).await?;
                let key = key.flatten().ok_or(Error::NotFound)?.0;
                if request.failure.is_none() {
                    request.failure = policy
                        .authorise(&key, request.principal.as_ref().ok_or(Error::Invalid)?, lab)
                        .err();
                }
                request.key = Some(key);
                let gating = !policy.gates.is_empty();
                request.policy = Some(policy);
                if request.failure.is_none()
                    && !gating
                    && !self.claim_window(&mut tx, &mut request, now).await?
                {
                    request.failure = Some("release_window_required_or_exhausted".into());
                }
                request.state = if request.failure.is_none() {
                    if gating {
                        RequestState::Gating
                    } else {
                        RequestState::Signing
                    }
                } else {
                    RequestState::Rejected
                };
            }
            Status::Pending => {}
            Status::Expired => request.state = RequestState::Expired,
        }
        self.persist_request(
            &mut tx,
            &request,
            &p.actor,
            &format!("request.{}", request.state.as_str()),
        )
        .await?;
        tx.commit().await?;
        Ok(request)
    }
    /// Closes requests nobody decided in time, and returns them.
    pub async fn expire_requests(&self) -> Result<Vec<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        let now = Self::now(&mut tx).await?;
        let has_expired: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.sign_requests WHERE org_id=$1 AND state='awaiting_approval' AND (record->'approval'->>'expires_at')::bigint<=$2)",
        )
        .bind(self.org_id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        if !has_expired {
            tx.commit().await?;
            return Ok(vec![]);
        }
        self.lock_audit(&mut tx).await?;
        let now = Self::now(&mut tx).await?;
        let rows:Vec<Json<SignRequest>>=sqlx::query_scalar("SELECT record FROM brigalow.sign_requests WHERE org_id=$1 AND state='awaiting_approval' AND (record->'approval'->>'expires_at')::bigint<=$2 ORDER BY id LIMIT 100 FOR UPDATE").bind(self.org_id).bind(now).fetch_all(&mut *tx).await?;
        let mut expired = vec![];
        for row in rows {
            let mut request = row.0;
            request.state = RequestState::Expired;
            self.persist_request(&mut tx, &request, "system", "request.expired")
                .await?;
            expired.push(request);
        }
        tx.commit().await?;
        Ok(expired)
    }
}
