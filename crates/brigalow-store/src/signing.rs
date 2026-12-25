use crate::*;
use brigalow_core::{
    keys::{binding_allowed, KeyRecord},
    policy::{Policy, RequestState, SignRequest, Submission},
    rbac::Principal,
};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestCounts {
    pub by_state: BTreeMap<String, i64>,
    pub signed_with_sbom: i64,
}
impl Tenant {
    pub async fn due_signing_jobs(&self) -> Result<Vec<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let ids = sqlx::query_scalar(
            "SELECT id FROM brigalow.sign_requests WHERE org_id=$1
            AND dispatch_at<=statement_timestamp() ORDER BY dispatch_at,id LIMIT 8",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ids)
    }
    /// Commit exclusive dispatch before external I/O. An expired dispatch is never replayed.
    pub async fn claim_signing_job(&self, id: Uuid) -> Result<Option<SignRequest>, Error> {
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
        if dispatched {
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
            return Ok(None);
        }
        sqlx::query(
            "UPDATE brigalow.sign_requests SET dispatched=true,
                     dispatch_at=clock_timestamp()+interval '10 minutes' WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(request))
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
        let key:Option<Option<Json<KeyRecord>>>=sqlx::query_scalar("SELECT record FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2 AND project_id=$3 FOR UPDATE").bind(self.org_id).bind(policy.key).bind(policy.project).fetch_optional(&mut *tx).await?;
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
            ).bind(self.org_id).bind(policy.project).bind(id).fetch_optional(&mut *tx).await?;
            let attestor = attestor.flatten().ok_or(Error::NotFound)?.0;
            if !attestor.can_attest(policy.project)
                || attestor.backend != key.backend
                || attestor.public_key == key.public_key
            {
                return Err(Error::Invalid);
            }
        }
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
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() != 1 {
            return Err(Error::Conflict);
        }
        self.append(
            &mut tx,
            actor,
            "policy.created",
            &policy.id.to_string(),
            serde_json::json!({"key":policy.key,"purpose":policy.purpose}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn sign_request(&self, id: Uuid) -> Result<Option<SignRequest>, Error> {
        Ok(self.request_status(id).await?.map(|(request, _)| request))
    }
    pub async fn signed_sbom_requests(&self, limit: i64) -> Result<Vec<SignRequest>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<Option<Json<SignRequest>>> = sqlx::query_scalar(
            "SELECT record FROM brigalow.sign_requests
             WHERE org_id=$1
               AND state='signed'
               AND closed_at IS NOT NULL
               AND jsonb_typeof(record->'sbom_attestation')='object'
             ORDER BY closed_at DESC, id DESC
             LIMIT $2",
        )
        .bind(self.org_id)
        .bind(limit.clamp(1, 500))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows.into_iter().flatten().map(|v| v.0).collect())
    }
    pub async fn request_counts(&self) -> Result<RequestCounts, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT state, count(*) FROM brigalow.sign_requests
             WHERE org_id=$1
             GROUP BY state",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        let signed_with_sbom: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM brigalow.sign_requests
             WHERE org_id=$1
               AND state='signed'
               AND jsonb_typeof(record->'sbom_attestation')='object'",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(RequestCounts {
            by_state: rows.into_iter().collect(),
            signed_with_sbom,
        })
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
                ..p.clone()
            }),
            window: None,
            gate_results: vec![],
            attestation: None,
            sbom_attestation: None,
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
                } else {
                    request.failure = policy.authorise(&key.0, p, lab).err();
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
    pub async fn finish_sign(&self, request: &SignRequest) -> Result<(), Error> {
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
        self.append(
            &mut tx,
            &request.requester,
            &format!("request.{state}"),
            &request.submission.request_id.to_string(),
            serde_json::json!({"reason":request.failure}),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
