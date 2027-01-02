use crate::*;
use brigalow_core::{
    keys::{binding_allowed, KeyRecord},
    policy::{Policy, RequestState, SignRequest, Submission},
    rbac::Principal,
};
/// A policy that waits for a second administrator.
#[derive(Debug, Clone)]
pub struct Proposal {
    pub policy: Policy,
    pub by: String,
    pub at: i64,
}
/// Which timestamp service was used, and which sent an answer that couldn't be trusted. Only for the audit log: an older
/// version couldn't read a request with this in it.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Stamped {
    pub by: Option<String>,
    pub untrusted: Vec<String>,
}
impl Stamped {
    /// What another round of asking found. Nobody may lose a wrong answer on the way, because people watch for those.
    pub fn add(&mut self, later: Self) {
        self.by = later.by;
        for name in later.untrusted {
            if !self.untrusted.contains(&name) {
                self.untrusted.push(name);
            }
        }
    }
}
/// Why an upload is tried a second time: the server stopped during the first.
const INTERRUPTED: &str = "signing_interrupted";
/// What the log says about a new policy. Nobody can change one, so this stays true. No approval means that nobody has to.
fn about(policy: &Policy, proposed_by: Option<&str>) -> serde_json::Value {
    let approvals = policy.approval.as_ref().map_or(0, |a| a.required);
    let mut all = serde_json::json!({"name":policy.name,"project":policy.project,"key":policy.key,"purpose":policy.purpose,"approvals":approvals});
    if let Some(by) = proposed_by {
        all["proposed_by"] = by.into();
    }
    all
}
impl Whole {
    /// What can be signed now. New work first: after a long outage, hundreds of files can become due together, and an urgent
    /// one shouldn't have to wait for them.
    pub async fn due_signing_jobs(&self) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT id FROM brigalow.sign_requests WHERE org_id=$1
            AND dispatch_at<=statement_timestamp() ORDER BY record->>'failure' IS NOT NULL,dispatch_at,id LIMIT 8",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// Commit exclusive dispatch before external I/O. An expired dispatch is never replayed: it comes back failed. The one
    /// exception is an upload. Every try signs the same approved file, and only one can be saved, so a restart in the middle
    /// doesn't cost anybody another approval. One that was waiting for a service is tried again as often as it takes. Any
    /// other gets one more try, in case it's what stopped the server.
    /// One whose key was turned off while it waited comes back rejected. `mark` is new each time, for `hand_back`.
    pub async fn claim_signing_job(
        &self,
        id: Uuid,
        mark: Uuid,
    ) -> Result<Option<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let job: Option<(Json<SignRequest>, bool)> = sqlx::query_as(
            "SELECT record,dispatched FROM brigalow.sign_requests
             WHERE org_id=$1 AND id=$2 AND dispatch_at<=clock_timestamp()
             AND state IN ('gating','signing') FOR UPDATE",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((Json(mut request), dispatched)) = job else {
            tx.commit().await?;
            return Ok(None);
        };
        let signing = request.state == RequestState::Signing;
        let mut waited = signing && request.failure.as_deref().is_some_and(|f| f != INTERRUPTED);
        if dispatched && signing && request.failure.is_none() {
            let upload: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM brigalow.script_intakes WHERE org_id=$1 AND id=$2)",
            )
            .bind(self.org_id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            if upload {
                request.failure = Some(INTERRUPTED.into());
                sqlx::query(
                    "UPDATE brigalow.sign_requests SET record=$3 WHERE org_id=$1 AND id=$2",
                )
                .bind(self.org_id)
                .bind(id)
                .bind(Json(&request))
                .execute(&mut *tx)
                .await?;
                waited = true;
            }
        }
        if dispatched && !waited {
            request.failure = Some(
                if request.state == RequestState::Signing {
                    "signing_outcome_unknown"
                } else {
                    "gate_interrupted"
                }
                .into(),
            );
            request.state = RequestState::Failed;
            self.persist_request(&mut tx, &request, "system", "request.failed")
                .await?;
            tx.commit().await?;
            return Ok(Some(request));
        }
        // The request has the key as it was when it was made. Turning a key off takes the same lock as this, so no
        // request is claimed after that. The HSM may not refuse by itself: Brigalow can't turn a key off in Azure.
        if request.state == RequestState::Signing {
            let key = request.key.as_ref().map(|k| k.key.id);
            let keys: Vec<Uuid> = key.into_iter().chain(request.record_key()).collect();
            if self.any_off(&mut tx, &keys).await? {
                request.failure = Some("key_off".into());
                request.state = RequestState::Rejected;
                self.persist_request(&mut tx, &request, "system", "request.rejected")
                    .await?;
                tx.commit().await?;
                return Ok(Some(request));
            }
        }
        sqlx::query(
            "UPDATE brigalow.sign_requests SET dispatched=true, claim=$3,
                     dispatch_at=clock_timestamp()+interval '10 minutes' WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(mark)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(request))
    }
    /// Puts a request back in the queue if it was taken with this mark and still is. Only for a server that hasn't
    /// signed anything for it yet. Returns whether there was anything to put back.
    pub async fn hand_back(&self, id: Uuid, mark: Uuid) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        // Taking a request needs this lock too. So if the database is still busy with that, this waits for it to finish.
        self.lock_audit(&mut tx).await?;
        let back = sqlx::query(
            "UPDATE brigalow.sign_requests SET dispatched=false, claim=NULL, dispatch_at=clock_timestamp()
             WHERE org_id=$1 AND id=$2 AND claim=$3 AND dispatched AND state IN ('gating','signing')",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(mark)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(back.rows_affected() == 1)
    }
    /// Keeps an uploaded file in the queue while something it needs is away, so nobody has to approve it again. It's tried
    /// again after a quarter of the time it has waited, between half a minute and ten minutes. False if it isn't an upload,
    /// or it has waited a day since the checks or the last approval: somebody has to look at it then.
    pub async fn wait_for_service(
        &self,
        id: Uuid,
        mark: Uuid,
        reason: &str,
        stamped: &Stamped,
    ) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let first: Option<(String, bool)> = sqlx::query_as(
            "WITH ready AS (
                 SELECT r.id, r.record->>'failure' AS was, greatest(i.checked_at, (SELECT max(d.decided_at)
                     FROM brigalow.approval_decisions d WHERE d.org_id=r.org_id AND d.request_id=r.id),
                     -- When it was last put to the reviewers, or somebody approved it a second time.
                     to_timestamp((r.record->'approval'->>'expires_at')::bigint - (r.record->'approval'->'rule'->>'ttl_seconds')::bigint)) AS at
                 FROM brigalow.sign_requests r JOIN brigalow.script_intakes i ON i.org_id=r.org_id AND i.id=r.id
                 WHERE r.org_id=$1 AND r.id=$2)
             UPDATE brigalow.sign_requests r SET dispatched=false, claim=NULL,
                 record=jsonb_set(r.record,'{failure}',to_jsonb($4::text)),
                 dispatch_at=clock_timestamp()+least(interval '10 minutes', greatest(interval '30 seconds', (clock_timestamp()-ready.at)/4))
             FROM ready
             WHERE r.org_id=$1 AND r.id=ready.id AND r.claim=$3 AND r.dispatched AND r.state='signing'
               AND ready.at > clock_timestamp()-interval '24 hours'
             RETURNING r.record->>'requester', ready.was IS DISTINCT FROM $4",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(mark)
        .bind(reason)
        .fetch_optional(&mut *tx)
        .await?;
        // The log says it once, or it would fill up. A wrong answer from a timestamp service is news each time.
        let wrong = !stamped.untrusted.is_empty();
        if let Some((requester, _)) = first.as_ref().filter(|(_, new)| *new || wrong) {
            let mut details = serde_json::json!({ "reason": reason });
            if wrong {
                details["timestamp_untrusted"] = stamped.untrusted.clone().into();
            }
            self.append(
                &mut tx,
                requester,
                "request.waiting",
                &id.to_string(),
                details,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(first.is_some())
    }
}
impl Tenant {
    /// Whether any of these keys has been turned off in Brigalow, which is for good.
    pub(crate) async fn any_off(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        keys: &[Uuid],
    ) -> Result<bool, Error> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.signing_keys
             WHERE org_id=$1 AND id=ANY($2) AND record->>'state' IN ('disabled','retired'))",
        )
        .bind(self.org_id)
        .bind(keys)
        .fetch_one(&mut **tx)
        .await?)
    }
    pub async fn policy(&self, id: Uuid) -> Result<Option<Policy>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<Option<Json<Policy>>> =
            sqlx::query_scalar("SELECT record FROM brigalow.policies WHERE org_id=$1 AND id=$2")
                .bind(self.org_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(row.flatten().map(|v| v.0))
    }
    pub async fn policies(&self) -> Result<Vec<Policy>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Option<Json<Policy>>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.policies WHERE org_id=$1 ORDER BY project_id, name, id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().flatten().map(|v| v.0).collect())
    }
    pub async fn policy_named(&self, project: Uuid, name: &str) -> Result<Option<Policy>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<Option<Json<Policy>>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.policies WHERE org_id=$1 AND project_id=$2 AND name=$3",
        )
        .bind(self.org_id)
        .bind(project)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.flatten().map(|v| v.0))
    }
    pub async fn create_policy(
        &self,
        actor: &str,
        policy: &Policy,
        lab: bool,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        self.insert_policy(&mut tx, policy, lab).await?;
        self.append(
            &mut tx,
            actor,
            "policy.created",
            &policy.id.to_string(),
            about(policy, None),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Keeps a policy until a second administrator confirms it. Nothing can sign with it before that.
    pub async fn propose_policy(
        &self,
        actor: &str,
        policy: &Policy,
        lab: bool,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        self.check_policy(&mut tx, policy, lab).await?;
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM brigalow.policies WHERE org_id=$1 AND project_id=$2 AND name=$3)",
        )
        .bind(self.org_id)
        .bind(policy.project)
        .bind(&policy.name)
        .fetch_one(&mut *tx)
        .await?;
        let att_taken: bool = match policy.attestation_key {
            Some(id) => {
                sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM brigalow.policies WHERE org_id=$1 AND record->>'attestation_key'=$2
                        UNION ALL
                        SELECT 1 FROM brigalow.policy_proposals WHERE org_id=$1 AND record->>'attestation_key'=$2
                    )",
                )
                .bind(self.org_id)
                .bind(id.to_string())
                .fetch_one(&mut *tx)
                .await?
            }
            None => false,
        };
        let kept = sqlx::query(
            "INSERT INTO brigalow.policy_proposals (org_id,id,project_id,name,record,proposed_by)
            VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
        )
        .bind(self.org_id)
        .bind(policy.id)
        .bind(policy.project)
        .bind(&policy.name)
        .bind(Json(policy))
        .bind(actor)
        .execute(&mut *tx)
        .await?;
        if taken || att_taken || kept.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        self.append(
            &mut tx,
            actor,
            "policy.proposed",
            &policy.id.to_string(),
            serde_json::json!({"key":policy.key,"purpose":policy.purpose,"name":policy.name}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// What waits for a second administrator, oldest first.
    pub async fn proposals(&self) -> Result<Vec<Proposal>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Json<Policy>, String, i64)> = sqlx::query_as(
            "SELECT record, proposed_by, extract(epoch FROM proposed_at)::bigint
             FROM brigalow.policy_proposals WHERE org_id=$1 ORDER BY proposed_at, id",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let rows = rows.into_iter();
        Ok(rows
            .map(|(policy, by, at)| Proposal {
                policy: policy.0,
                by,
                at,
            })
            .collect())
    }
    /// Turns a proposal into a policy. Whoever proposed it can't, and everything about its key is checked again.
    pub async fn confirm_policy(
        &self,
        actor: &str,
        id: Uuid,
        lab: bool,
    ) -> Result<(Policy, String), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let (policy, by) = self.take_proposal(&mut tx, id).await?;
        if by == actor {
            return Err(Error::Forbidden);
        }
        self.insert_policy(&mut tx, &policy, lab).await?;
        self.append(
            &mut tx,
            actor,
            "policy.created",
            &policy.id.to_string(),
            about(&policy, Some(&by)),
        )
        .await?;
        tx.commit().await?;
        Ok((policy, by))
    }
    pub async fn remove_proposal(&self, actor: &str, id: Uuid) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let (policy, by) = self.take_proposal(&mut tx, id).await?;
        if policy
            .approval
            .as_ref()
            .is_some_and(|rule| rule.has_groups())
        {
            self.forget_other_groups(&mut tx).await?;
        }
        self.append(
            &mut tx,
            actor,
            "policy.proposal_removed",
            &id.to_string(),
            serde_json::json!({"name":policy.name,"proposed_by":by}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Two people pressing at once can't both have it.
    async fn take_proposal(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<(Policy, String), Error> {
        let row: Option<(Json<Policy>, String)> = sqlx::query_as(
            "DELETE FROM brigalow.policy_proposals WHERE org_id=$1 AND id=$2 RETURNING record, proposed_by",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
        let (policy, by) = row.ok_or(Error::NotFound)?;
        Ok((policy.0, by))
    }
    async fn check_policy(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        policy: &Policy,
        lab: bool,
    ) -> Result<(), Error> {
        let key:Option<Option<Json<KeyRecord>>>=sqlx::query_scalar("SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2 AND project_id=$3 FOR UPDATE").bind(self.org_id).bind(policy.key).bind(policy.project).fetch_optional(&mut **tx).await?;
        let key = key.flatten().ok_or(Error::NotFound)?.0;
        if !policy.valid()
            || !binding_allowed(&key, policy.purpose, lab)
            || !policy.algorithms.contains(&key.key.algorithm)
        {
            return Err(Error::Invalid);
        }
        if let Some(id) = policy.attestation_key {
            let attestor: Option<Option<Json<KeyRecord>>> = sqlx::query_scalar(
                "SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND project_id=$2 AND id=$3 FOR UPDATE"
            ).bind(self.org_id).bind(policy.project).bind(id).fetch_optional(&mut **tx).await?;
            let attestor = attestor.flatten().ok_or(Error::NotFound)?.0;
            if !attestor.can_attest(policy.project)
                || attestor.backend != key.backend
                || attestor.public_key == key.public_key
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
    async fn insert_policy(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        policy: &Policy,
        lab: bool,
    ) -> Result<(), Error> {
        self.check_policy(tx, policy, lab).await?;
        let inserted = sqlx::query(
            "INSERT INTO brigalow.policies (org_id,id,project_id,key_id,record,name)
            VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING",
        )
        .bind(self.org_id)
        .bind(policy.id)
        .bind(policy.project)
        .bind(policy.key)
        .bind(Json(policy))
        .bind(&policy.name)
        .execute(&mut **tx)
        .await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
impl Whole {
    /// The parts of a request that the website's database login can't rewrite: the policy it was made under, and who has
    /// decided, as (actor, whether they approved, whether that no longer counts, because they've been blocked, or have lost the
    /// role or left the group).
    pub async fn fixed_facts(
        &self,
        id: Uuid,
    ) -> Result<Option<(Policy, Vec<(String, bool, bool)>)>, Error> {
        let mut tx = self.begin().await?;
        let policy: Option<Json<Policy>> = sqlx::query_scalar(
            "SELECT p.record FROM brigalow.sign_requests r
             JOIN brigalow.policies p ON p.org_id=r.org_id AND p.id=r.policy_id
             WHERE r.org_id=$1 AND r.id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(Json(policy)) = policy else {
            tx.commit().await?;
            return Ok(None);
        };
        let (any_reviewer, named, groups): (bool, Vec<String>, Vec<String>) = match &policy.approval
        {
            Some(rule) => (
                rule.any_reviewer(),
                rule.named_people().map(str::to_string).collect(),
                rule.groups().map(str::to_string).collect(),
            ),
            None => (true, vec![], vec![]),
        };
        let decisions = sqlx::query_as(concat!(
            "SELECT d.actor, d.decision='approve', ((",
            crate::approvals::standing!("r.project_id"),
            ") IS NOT NULL OR (NOT $3 AND NOT (d.actor = ANY($4::text[]))
               AND (coalesce(p.groups_left_out,false) OR NOT (coalesce(p.groups,'{}') && $5::text[]))))
             FROM brigalow.approval_decisions d
             JOIN brigalow.sign_requests r ON r.org_id=d.org_id AND r.id=d.request_id
             LEFT JOIN brigalow.people p ON p.org_id=d.org_id AND p.actor=d.actor
             LEFT JOIN brigalow.access x ON x.org_id=d.org_id AND x.actor=d.actor
             WHERE d.org_id=$1 AND d.request_id=$2
             UNION ALL
             SELECT c.actor, false, false FROM brigalow.changed_minds c WHERE c.org_id=$1 AND c.request_id=$2"
        ))
        .bind(self.org_id)
        .bind(id)
        .bind(any_reviewer)
        .bind(&named)
        .bind(&groups)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some((policy, decisions)))
    }
}
impl Tenant {
    pub async fn sign_request(&self, id: Uuid) -> Result<Option<SignRequest>, Error> {
        Ok(self.request_status(id).await?.map(|(request, _)| request))
    }
    pub async fn request_status(&self, id: Uuid) -> Result<Option<(SignRequest, bool)>, Error> {
        let mut tx = self.begin().await?;
        let row: Option<(Option<Json<SignRequest>>, i64, bool)> = sqlx::query_as(
            "SELECT record, floor(extract(epoch FROM clock_timestamp()))::bigint, coalesce(dispatch_at<=statement_timestamp(), false) FROM brigalow.sign_requests WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.and_then(|(record, now, due)| {
            record.map(|Json(mut request)| {
                if request.state == RequestState::AwaitingApproval
                    && request
                        .approval
                        .as_ref()
                        .is_some_and(|approval| now >= approval.expires_at)
                {
                    request.state = RequestState::Expired;
                }
                (request, due)
            })
        }))
    }
    /// Commit durable intent before any backend call. No automatic retry after a crash.
    pub async fn prepare_sign(
        &self,
        p: &Principal,
        project: Uuid,
        input: Submission,
        lab: bool,
    ) -> Result<SignRequest, Error> {
        if p.org_id != self.org_id {
            return Err(Error::NotFound);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let used =
            sqlx::query("INSERT INTO brigalow.request_ids VALUES ($1,$2) ON CONFLICT DO NOTHING")
                .bind(self.org_id)
                .bind(input.request_id)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if used != 1 {
            return Err(Error::Conflict);
        }
        let mut request = SignRequest {
            submission: input,
            project,
            requester: p.actor.clone(),
            verified_claims: p.claims.clone(),
            state: RequestState::Rejected,
            policy: None,
            key: None,
            output: None,
            timestamp: None,
            failure: None,
            approval: None,
            // Ownership is captured by the approval rule below. Keep the principal snapshot
            // readable by existing signing clients with strict principal deserialization.
            principal: Some(Principal {
                credential_owner: None,
                ..p.as_sender(project)
            }),
            window: None,
            gate_results: vec![],
            attestation: None,
        };
        let row: Option<(Uuid, Option<Json<Policy>>)> = sqlx::query_as(
            "SELECT key_id, record FROM brigalow.policies WHERE org_id=$1 AND id=$2 AND project_id=$3",
        )
        .bind(self.org_id)
        .bind(request.submission.policy)
        .bind(project)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((key_id, Some(policy))) = row {
            let policy = policy.0;
            let key:Option<Option<Json<KeyRecord>>>=sqlx::query_scalar("SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2 AND project_id=$3 FOR UPDATE").bind(self.org_id).bind(key_id).bind(project).fetch_optional(&mut *tx).await?;
            if let Some(key) = key.flatten() {
                if policy.id != request.submission.policy
                    || policy.project != project
                    || policy.key != key_id
                {
                    request.failure = Some("key_binding".into());
                } else if !policy.accepts(request.submission.digest_alg) {
                    request.failure = Some("algorithm".into());
                } else {
                    request.failure = policy.authorise(&key.0, p, lab).err();
                }
                // Nobody should have to read a file that can't get its build record any more.
                let record_key = policy.record_key_for(Some(p));
                if let (None, Some(id)) = (&request.failure, record_key) {
                    if self.any_off(&mut tx, &[id]).await? {
                        request.failure = Some("key_off".into());
                    }
                }
                request.key = Some(key.0);
            } else {
                request.failure = Some("key_binding".into());
            }
            let now = Self::now(&mut tx).await?;
            if request.failure.is_none() {
                if let Some(rule) = &policy.approval {
                    let mut approval =
                        brigalow_core::approvals::Approval::new(rule.clone(), p.actor.clone(), now)
                            .map_err(|_| Error::Invalid)?;
                    approval.credential_owner.clone_from(&p.credential_owner);
                    if p.actor.starts_with("api:") && p.credential_owner.is_none() {
                        request.failure = Some("credential_reissuance_required".into());
                    } else {
                        request.approval = Some(approval);
                        request.state = RequestState::AwaitingApproval;
                    }
                } else if !policy.gates.is_empty() {
                    request.state = RequestState::Gating;
                } else if self.claim_window(&mut tx, &mut request, now).await? {
                    request.state = RequestState::Signing;
                } else {
                    request.failure = Some("release_window_required_or_exhausted".into());
                }
            }
            request.policy = Some(policy);
            sqlx::query("INSERT INTO brigalow.sign_requests (org_id,id,project_id,policy_id,record,state,dispatch_at,closed_at) VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $6 IN ('signing','gating') THEN clock_timestamp() END,CASE WHEN $6='rejected' THEN clock_timestamp() END)").bind(self.org_id).bind(request.submission.request_id).bind(project).bind(request.submission.policy).bind(Json(&request)).bind(request.state.as_str()).execute(&mut *tx).await?;
        } else {
            request.failure = Some("unknown_policy_or_project".into());
        }
        let id = request.submission.request_id.to_string();
        self.append(&mut tx,&p.actor,"request.submitted",&id,serde_json::json!({"policy":request.submission.policy,"project":project,"digest":request.submission.digest,"artifact_name":request.submission.artifact_name})).await?;
        if matches!(
            request.state,
            RequestState::Signing | RequestState::AwaitingApproval | RequestState::Gating
        ) {
            self.append(
                &mut tx,
                &p.actor,
                "request.authorised",
                &id,
                serde_json::json!({"verified_claims":p.claims}),
            )
            .await?;
            self.append(
                &mut tx,
                &p.actor,
                &format!("request.{}", request.state.as_str()),
                &id,
                serde_json::json!({}),
            )
            .await?;
        } else {
            self.append(
                &mut tx,
                &p.actor,
                "request.rejected",
                &id,
                serde_json::json!({"reason":request.failure}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(request)
    }
}
impl Whole {
    pub async fn finish_sign(&self, request: &SignRequest, stamped: &Stamped) -> Result<(), Error> {
        if !matches!(request.state, RequestState::Signed | RequestState::Failed) {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let state = if request.state == RequestState::Signed {
            "signed"
        } else {
            "failed"
        };
        let changed=sqlx::query("UPDATE brigalow.sign_requests SET record=$3,state=$4,dispatch_at=NULL,dispatched=false,closed_at=clock_timestamp() WHERE org_id=$1 AND id=$2 AND state='signing' AND dispatched").bind(self.org_id).bind(request.submission.request_id).bind(Json(request)).bind(state).execute(&mut *tx).await?.rows_affected();
        if changed != 1 {
            return Err(Error::Conflict);
        }
        let mut details = serde_json::json!({"reason":request.failure});
        // It can get its timestamp and then fail at something else. Then there's no signature for it to be on.
        let by = stamped.by.as_deref();
        if let Some(by) = by.filter(|_| request.state == RequestState::Signed) {
            details["timestamp_service"] = by.into();
        }
        if !stamped.untrusted.is_empty() {
            details["timestamp_untrusted"] = stamped.untrusted.clone().into();
        }
        self.append(
            &mut tx,
            &request.requester,
            &format!("request.{state}"),
            &request.submission.request_id.to_string(),
            details,
        )
        .await?;
        if request.state == RequestState::Signed {
            // Someone may have stopped the same file while this one was waiting.
            let id = request.submission.request_id;
            self.stop_the_same(&mut tx, "system", Some(id)).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}
