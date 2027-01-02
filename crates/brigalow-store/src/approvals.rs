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
    /// False for an approval that stopped counting, because Brigalow couldn't tell that they still had the role.
    #[serde(default = "yes")]
    pub counts: bool,
}
fn yes() -> bool {
    true
}
/// What's wrong with the approval of `p`, someone in `people` with their row `x` of `access`, or NULL. They need the role for the
/// whole organisation, or in the request's own project. A sign-in that's refused is recorded in `people` too. So this knows about a
/// lost role as soon as they, or an administrator, do anything.
macro_rules! standing {
    ($project:literal) => {
        concat!(
            "CASE WHEN coalesce(x.blocked,false) THEN 'blocked'
              WHEN NOT 'approver'=ANY(coalesce(p.group_roles,'{}')||coalesce(x.roles,'{}'))
               AND NOT EXISTS (SELECT 1 FROM brigalow.project_roles j WHERE j.org_id=p.org_id AND j.actor=p.actor
                   AND j.role='approver' AND j.project_id=",
            $project,
            ") THEN 'no_role' END"
        )
    };
}
pub(crate) use standing;
/// How far a request got, who decided, when and why. For showing people, never for authorising.
#[derive(Debug, Clone, Deserialize)]
pub struct Progress {
    pub state: String,
    pub failure: Option<String>,
    pub approval: Option<Approval>,
    pub closed_at: Option<i64>,
    pub decisions: Vec<Decided>,
    /// The name of the policy it was made under.
    #[serde(default)]
    pub policy: Option<String>,
}
/// `Progress` for the row `r` of `sign_requests`, or NULL when there is no such row.
macro_rules! progress {
    () => {
        "CASE WHEN r.id IS NOT NULL THEN jsonb_build_object(
             'state', r.state, 'failure', r.record->>'failure', 'approval', r.record->'approval',
             'policy', r.record->'policy'->>'name',
             'closed_at', floor(extract(epoch FROM r.closed_at))::bigint,
             'decisions', coalesce((
                 SELECT jsonb_agg(jsonb_build_object('actor', d.actor, 'decision', d.decision,
                     'reason', d.reason, 'at', floor(extract(epoch FROM d.decided_at))::bigint,
                     'counts', d.decision='deny' OR (NOT d.changed
                         AND coalesce(r.record->'approval'->'decisions' ? d.actor, true)))
                     ORDER BY d.decided_at, d.actor)
                 FROM (SELECT a.actor, a.decision, a.reason, a.decided_at, c.actor IS NOT NULL AS changed
                       FROM brigalow.approval_decisions a LEFT JOIN brigalow.changed_minds c
                         ON c.org_id=a.org_id AND c.request_id=a.request_id AND c.actor=a.actor
                       WHERE a.org_id=r.org_id AND a.request_id=r.id
                       UNION ALL
                       SELECT c.actor, 'deny', c.reason, c.decided_at, false FROM brigalow.changed_minds c
                       WHERE c.org_id=r.org_id AND c.request_id=r.id) d), '[]'::jsonb)) END"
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
    /// can have thousands of files between them, so if there's ever a limit to hit, they hit it first. After somebody's
    /// first 20, the rest of theirs come after everyone else's. Otherwise one person could bury all the others.
    pub async fn pending_requests(&self) -> Result<Vec<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Json<SignRequest>, bool)> = sqlx::query_as("SELECT record, extra FROM (
                 SELECT r.record || '{\"key\":null,\"output\":null,\"timestamp\":null}' AS record, r.id, i.folder_id IS NOT NULL AS folder,
                     (r.record->'approval'->>'expires_at')::bigint AS ends,
                     i.folder_id IS NULL AND row_number() OVER (PARTITION BY coalesce(r.record->'principal'->>'credential_owner', r.record->>'requester'), i.folder_id IS NULL
                         ORDER BY (r.record->'approval'->>'expires_at')::bigint, r.id) > 20 AS extra
                 FROM brigalow.sign_requests r LEFT JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
                 WHERE r.org_id=$1 AND r.state='awaiting_approval'
                   AND (r.record->'approval'->>'expires_at')::bigint>floor(extract(epoch FROM clock_timestamp()))::bigint) w
             ORDER BY folder, extra, ends, id LIMIT 5000").bind(self.org_id).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        let mut rows: Vec<_> = rows.into_iter().map(|(r, extra)| (r.0, extra)).collect();
        rows.sort_by_key(|(r, extra)| (*extra, r.approval.as_ref().map(|a| a.expires_at)));
        let rows = rows.into_iter().map(|(r, _)| r).collect();
        Ok(rows)
    }
}
impl Whole {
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
}
impl Tenant {
    pub(crate) async fn now(tx: &mut Transaction<'_, Postgres>) -> Result<i64, Error> {
        Ok(
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut **tx)
                .await?,
        )
    }
    /// The time by the database's clock, in seconds.
    pub async fn clock(&self) -> Result<i64, Error> {
        let mut tx = self.begin().await?;
        let now = Self::now(&mut tx).await?;
        tx.commit().await?;
        Ok(now)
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
        // It was given a place before it had to wait and was approved again.
        if !key.offline || request.window.is_some() {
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
        if !p.allows_in(brigalow_core::rbac::Action::Approve, request.project)
            || !p.permits_scope(request.project, Some(request.submission.policy))
            || !approval.independent_of(&p.actor)
            || !approval.rule.permits(p)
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
        // What they said before stays as it was. If they've changed their mind, that's kept beside it.
        let before: Option<String> = sqlx::query_scalar(
            "SELECT decision FROM brigalow.approval_decisions WHERE org_id=$1 AND request_id=$2 AND actor=$3",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(&p.actor)
        .fetch_optional(&mut *tx)
        .await?;
        let changed = before.is_some() && decision == Decision::Deny;
        // This one would be the last that's needed, so everyone who approved it earlier has to be an approver still.
        if approval.clone().decide(p, request.project, decision, now) == Ok(Status::Approved) {
            let earlier: Vec<String> = approval.decisions.keys().cloned().collect();
            for (actor, why) in self
                .lapsed(&mut tx, request.project, &approval.rule, &earlier)
                .await?
            {
                approval.decisions.remove(&actor);
                self.append(
                    &mut tx,
                    "system",
                    "approval.lapsed",
                    &id.to_string(),
                    serde_json::json!({"approver":actor,"reason":why}),
                )
                .await?;
            }
        }
        let status = approval
            .decide(p, request.project, decision, now)
            .map_err(|e| {
                if e == brigalow_core::approvals::Error::Forbidden {
                    Error::Forbidden
                } else {
                    Error::Conflict
                }
            })?;
        let reason =
            brigalow_core::approvals::reason(decision, reason).map_err(|_| Error::Invalid)?;
        if changed {
            sqlx::query(
                "INSERT INTO brigalow.changed_minds (org_id,request_id,actor,reason) VALUES ($1,$2,$3,$4)",
            )
            .bind(self.org_id)
            .bind(id)
            .bind(&p.actor)
            .bind(&reason)
            .execute(&mut *tx)
            .await?;
        } else {
            let saved = sqlx::query(
                "INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision,reason) VALUES ($1,$2,$3,$4,$5)
                 ON CONFLICT (org_id,request_id,actor) DO NOTHING",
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
            // Their first approval keeps its time. `wait_for_service` counts from this one all the same.
            if let (0, Some(approval)) = (saved.rows_affected(), request.approval.as_mut()) {
                approval.expires_at = now + i64::from(approval.rule.ttl_seconds);
            }
        }
        let mut details = serde_json::json!({"decision":decision,"reason":reason});
        if changed {
            details["was"] = "approve".into();
        }
        self.append(
            &mut tx,
            &p.actor,
            "approval.decided",
            &id.to_string(),
            details,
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
                if let (None, Some(id)) = (&request.failure, request.record_key()) {
                    if self.any_off(&mut tx, &[id]).await? {
                        request.failure = Some("key_off".into());
                    }
                }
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
    /// Whoever sent a request takes it back, while it's still waiting for somebody. Nothing is removed: it's closed, and
    /// what they said is kept with the decisions, where nobody can change it. That also stops it being signed if someone
    /// puts it back in the queue. `Conflict` if it has ended, or the last approval came first.
    pub async fn withdraw(
        &self,
        p: &Principal,
        id: Uuid,
        reason: Option<&str>,
    ) -> Result<SignRequest, Error> {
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
        if !request.may_withdraw(p) {
            return Err(Error::Forbidden);
        }
        let now = Self::now(&mut tx).await?;
        let waiting = request.approval.as_ref().map(|a| a.status(now));
        if request.state != RequestState::AwaitingApproval || waiting != Some(Status::Pending) {
            return Err(Error::Conflict);
        }
        let reason = brigalow_core::approvals::reason(Decision::Approve, reason)
            .map_err(|_| Error::Invalid)?;
        sqlx::query(
            "INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision,reason) VALUES ($1,$2,$3,'deny',$4)",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(&p.actor)
        .bind(reason.as_deref().unwrap_or("No reason given"))
        .execute(&mut *tx)
        .await?;
        self.append(
            &mut tx,
            &p.actor,
            "request.withdrawn",
            &id.to_string(),
            serde_json::json!({"reason":reason}),
        )
        .await?;
        request.state = RequestState::Rejected;
        request.failure = Some(brigalow_core::policy::WITHDRAWN.into());
        self.persist_request(&mut tx, &request, &p.actor, "request.rejected")
            .await?;
        tx.commit().await?;
        Ok(request)
    }
    /// Whoever rejected an upload says it was a mistake. Their rejection and its reason stay, and so does the end of the
    /// request: nothing here can lead to a signature. `Conflict` if they didn't reject it, or it ended some other way.
    pub async fn rejected_by_mistake(
        &self,
        actor: &str,
        id: Uuid,
        reason: &str,
    ) -> Result<SignRequest, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let row: Option<Json<SignRequest>> = sqlx::query_scalar(
            "SELECT r.record FROM brigalow.sign_requests r
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.id=$2 AND r.state='rejected' AND r.record->>'failure'='approval_denied'
               AND (EXISTS (SELECT 1 FROM brigalow.approval_decisions d
                            WHERE d.org_id=r.org_id AND d.request_id=r.id AND d.actor=$3 AND d.decision='deny')
                 OR EXISTS (SELECT 1 FROM brigalow.changed_minds c
                            WHERE c.org_id=r.org_id AND c.request_id=r.id AND c.actor=$3))
             FOR UPDATE OF r",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await?;
        let Json(mut request) = row.ok_or(Error::Conflict)?;
        request.failure = Some(brigalow_core::policy::MISTAKEN.into());
        sqlx::query("UPDATE brigalow.sign_requests SET record=$3 WHERE org_id=$1 AND id=$2")
            .bind(self.org_id)
            .bind(id)
            .bind(Json(&request))
            .execute(&mut *tx)
            .await?;
        let details = serde_json::json!({ "reason": reason });
        self.append(
            &mut tx,
            actor,
            "approval.mistaken",
            &id.to_string(),
            details,
        )
        .await?;
        tx.commit().await?;
        Ok(request)
    }
}
impl Whole {
    /// What somebody said when they took a rejection back. Nothing for one from before 1.98, which didn't ask.
    pub async fn why_mistaken(&self, id: Uuid) -> Result<Option<String>, Error> {
        let mut tx = self.begin().await?;
        let why: Option<Option<String>> = sqlx::query_scalar(
            "SELECT entry->'details'->>'reason' FROM brigalow.audit_entries
             WHERE org_id=$1 AND entry->>'action'='approval.mistaken' AND entry->>'subject'=$2 ORDER BY seq DESC LIMIT 1",
        )
        .bind(self.org_id)
        .bind(id.to_string())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(why.flatten())
    }
}
impl Tenant {
    /// Closes an approved upload that isn't signed yet, for someone the caller has checked. Its approval counts for a
    /// day, so there has to be a way to take it back. The same goes for one whose server stopped while it was signing: the
    /// next one signs it within ten minutes. What they said is kept with the decisions, like a rejection. If a server is
    /// signing it at this moment, that signature can't be saved any more. `Conflict` if it isn't about to be signed.
    pub async fn stop_waiting(
        &self,
        actor: &str,
        id: Uuid,
        reason: &str,
    ) -> Result<SignRequest, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let row: Option<Option<Json<SignRequest>>> = sqlx::query_scalar(
            "SELECT r.record FROM brigalow.sign_requests r
             JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
             WHERE r.org_id=$1 AND r.id=$2 FOR UPDATE OF r",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let mut request = row.flatten().ok_or(Error::NotFound)?.0;
        if request.state != RequestState::Signing {
            return Err(Error::Conflict);
        }
        // Someone who approved it has a decision there already, which stays as it was.
        let decided = sqlx::query(
            "INSERT INTO brigalow.approval_decisions (org_id,request_id,actor,decision,reason) VALUES ($1,$2,$3,'deny',$4)
             ON CONFLICT (org_id,request_id,actor) DO NOTHING",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(actor)
        .bind(reason)
        .execute(&mut *tx)
        .await?;
        let changed = decided.rows_affected() == 0;
        if changed {
            sqlx::query(
                "INSERT INTO brigalow.changed_minds (org_id,request_id,actor,reason) VALUES ($1,$2,$3,$4)",
            )
            .bind(self.org_id)
            .bind(id)
            .bind(actor)
            .bind(reason)
            .execute(&mut *tx)
            .await?;
        }
        let theirs = request.requester == actor;
        let (action, mut details) = match theirs {
            true => ("request.withdrawn", serde_json::json!({"reason":reason})),
            false => (
                "approval.decided",
                serde_json::json!({"decision":"deny","reason":reason}),
            ),
        };
        if changed {
            details["was"] = "approve".into();
        }
        self.append(&mut tx, actor, action, &id.to_string(), details)
            .await?;
        request.state = RequestState::Rejected;
        request.failure = Some(match theirs {
            true => brigalow_core::policy::WITHDRAWN.into(),
            false => "approval_denied".into(),
        });
        self.persist_request(&mut tx, &request, actor, "request.rejected")
            .await?;
        tx.commit().await?;
        Ok(request)
    }
}
impl Whole {
    /// Looks at everyone who approved this upload again, now that it's waited for a service and is about to be signed. Someone
    /// may have been blocked meanwhile, or taken out of the group, which Brigalow only hears about when they sign in. If too
    /// few are left, it goes back to the reviewers. `None` if it can be signed, or this server doesn't have it any more.
    pub async fn ask_again(&self, id: Uuid, mark: Uuid) -> Result<Option<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let row: Option<Json<SignRequest>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.sign_requests
             WHERE org_id=$1 AND id=$2 AND claim=$3 AND dispatched AND state='signing' FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(mark)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(Json(mut request)) = row else {
            return Ok(None);
        };
        let Some(approval) = request.approval.as_mut() else {
            return Ok(None);
        };
        let earlier: Vec<String> = approval.decisions.keys().cloned().collect();
        let lapsed = self
            .lapsed(&mut tx, request.project, &approval.rule, &earlier)
            .await?;
        for (actor, _) in &lapsed {
            approval.decisions.remove(actor);
        }
        let now = Tenant::now(&mut tx).await?;
        if lapsed.is_empty() || approval.status(now) == Status::Approved {
            return Ok(None);
        }
        // They have as long as they had the first time, however late it is. Whatever else had to pass is asked again too.
        approval.expires_at = now + i64::from(approval.rule.ttl_seconds);
        request.gate_results.clear();
        let gone: Vec<String> = lapsed.iter().map(|(actor, _)| actor.clone()).collect();
        for (actor, why) in lapsed {
            let details = serde_json::json!({"approver":actor,"reason":why});
            self.append(
                &mut tx,
                "system",
                "approval.lapsed",
                &id.to_string(),
                details,
            )
            .await?;
        }
        // The others they approved are looked at now as well. Each waits for its own time, up to ten minutes apart, so the
        // reviewers would get an email about every few.
        sqlx::query(
            "UPDATE brigalow.sign_requests SET dispatch_at=clock_timestamp()
             WHERE org_id=$1 AND id<>$2 AND state='signing' AND NOT dispatched AND dispatch_at>clock_timestamp()
               AND record->>'failure' IS NOT NULL AND record->'approval'->'decisions' ?| $3",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(gone)
        .execute(&mut *tx)
        .await?;
        request.failure = None;
        request.state = RequestState::AwaitingApproval;
        self.persist_request(&mut tx, &request, "system", "request.awaiting_approval")
            .await?;
        tx.commit().await?;
        Ok(Some(request))
    }
}
impl Tenant {
    /// Which of these approvers can't be counted now for a request in this project, and why.
    async fn lapsed(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        project: Uuid,
        rule: &brigalow_core::approvals::Rule,
        actors: &[String],
    ) -> Result<Vec<(String, String)>, Error> {
        if actors.is_empty() {
            return Ok(vec![]);
        }
        let any_reviewer = rule.any_reviewer();
        let named: Vec<String> = rule.named_people().map(str::to_string).collect();
        let groups: Vec<String> = rule.groups().map(str::to_string).collect();
        Ok(sqlx::query_as(concat!(
            "SELECT actor, why FROM (SELECT a.actor, coalesce(",
            standing!("$4"),
            ", CASE WHEN NOT $5 AND NOT (a.actor = ANY($6::text[]))
                 AND (coalesce(p.groups_left_out,false) OR NOT (coalesce(p.groups,'{}') && $7::text[]))
                 THEN 'left_group' END
             , CASE WHEN coalesce(p.seen_at,'-infinity') < clock_timestamp() - make_interval(hours=>$3) THEN 'not_confirmed' END) AS why FROM unnest($2::text[]) a(actor)
               LEFT JOIN brigalow.people p ON p.org_id=$1 AND p.actor=a.actor
               LEFT JOIN brigalow.access x ON x.org_id=$1 AND x.actor=a.actor) s
             WHERE why IS NOT NULL ORDER BY actor"
        ))
        .bind(self.org_id)
        .bind(actors)
        .bind(brigalow_core::approvals::COUNTS_FOR_HOURS)
        .bind(project)
        .bind(any_reviewer)
        .bind(&named)
        .bind(&groups)
        .fetch_all(&mut **tx)
        .await?)
    }
    /// Requests that are still waiting, with everyone whose approval stopped counting.
    pub async fn lapsed_approvals(&self) -> Result<Vec<(Uuid, String)>, Error> {
        let mut tx = self.begin().await?;
        let rows = sqlx::query_as(
            "SELECT d.request_id, d.actor FROM brigalow.sign_requests r
             JOIN brigalow.approval_decisions d ON d.org_id=r.org_id AND d.request_id=r.id
             WHERE r.org_id=$1 AND r.state='awaiting_approval' AND d.decision='approve'
               AND NOT coalesce(r.record->'approval'->'decisions' ? d.actor, true)",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
}
impl Tenant {
    /// Requests that wait for a decision and need a build record, whose key for those has been turned off. Only the ones in this
    /// folder, if it's given. People's and API tokens' files under the same policy get no record, so they aren't here.
    pub(crate) async fn without_a_record_key(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        folder: Option<Uuid>,
    ) -> Result<Vec<Uuid>, Error> {
        type Row = (Uuid, Json<Option<Policy>>, Json<Option<Principal>>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT r.id, coalesce(r.record->'policy','null'::jsonb), coalesce(r.record->'principal','null'::jsonb)
             FROM brigalow.sign_requests r
             JOIN brigalow.signing_keys k ON k.org_id=r.org_id AND k.id=(r.record->'policy'->>'attestation_key')::uuid
             WHERE r.org_id=$1 AND r.state='awaiting_approval' AND k.record->>'state' IN ('disabled','retired')
               AND ($2::uuid IS NULL OR EXISTS (SELECT 1 FROM brigalow.folder_files p
                   WHERE p.org_id=r.org_id AND p.folder_id=$2 AND p.intake_id=r.id))
             ORDER BY r.id",
        )
        .bind(self.org_id)
        .bind(folder)
        .fetch_all(&mut **tx)
        .await?;
        let needs = |(id, policy, sender): Row| {
            let key = policy.0?.record_key_for(sender.0.as_ref());
            key.map(|_| id)
        };
        Ok(rows.into_iter().filter_map(needs).collect())
    }
}
impl Whole {
    /// Closes requests that can never be signed, because a key they need has been turned off or its certificate has ended, and
    /// returns them. Neither can be undone. Left waiting, reviewers had to reject them to clear their lists, and a build
    /// took that to mean that somebody had said no to the file, so it was never sent again with the new key.
    pub async fn close_unsignable(&self, ended: &[Uuid]) -> Result<Vec<SignRequest>, Error> {
        const DEAD: &str = "r.org_id=$1 AND r.state='awaiting_approval' AND EXISTS (SELECT 1 FROM brigalow.signing_keys k
            WHERE k.org_id=r.org_id AND k.id=coalesce((r.record->'key'->'key'->>'id')::uuid, (r.record->'policy'->>'key')::uuid)
              AND (k.record->>'state' IN ('disabled','retired') OR k.id=ANY($2)))";
        let mut tx = self.begin().await?;
        let no_record = self.without_a_record_key(&mut tx, None).await?;
        let any: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM brigalow.sign_requests r WHERE {DEAD})"
        )))
        .bind(self.org_id)
        .bind(ended)
        .fetch_one(&mut *tx)
        .await?;
        if !any && no_record.is_empty() {
            tx.commit().await?;
            return Ok(vec![]);
        }
        self.lock_audit(&mut tx).await?;
        let rows: Vec<Json<SignRequest>> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT r.record FROM brigalow.sign_requests r
             WHERE ({DEAD}) OR (r.org_id=$1 AND r.state='awaiting_approval' AND r.id=ANY($3))
             ORDER BY r.id LIMIT 100 FOR UPDATE OF r"
        )))
        .bind(self.org_id)
        .bind(ended)
        .bind(&no_record)
        .fetch_all(&mut *tx)
        .await?;
        let mut closed = vec![];
        for Json(mut request) in rows {
            let key = request.key.as_ref().map(|k| k.key.id);
            let key = key.or(request.policy.as_ref().map(|p| p.key));
            let over = key.is_some_and(|k| ended.contains(&k));
            let why = if over {
                "certificate_expired"
            } else {
                "key_off"
            };
            (request.state, request.failure) = (RequestState::Failed, Some(why.into()));
            self.persist_request(&mut tx, &request, "system", "request.failed")
                .await?;
            closed.push(request);
        }
        tx.commit().await?;
        Ok(closed)
    }
    /// Closes requests nobody decided in time, and returns them.
    pub async fn expire_requests(&self) -> Result<Vec<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        let now = Tenant::now(&mut tx).await?;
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
        let now = Tenant::now(&mut tx).await?;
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
