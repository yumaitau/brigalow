use crate::{Error, Tenant};
/// How many refused pipelines the audit log records in an hour, whoever they are. Nobody can clear the
/// log, and anyone can get a real identity from a public build system, so this has to be small.
pub const REFUSALS_PER_HOUR: u32 = 50;
/// And how many refused actions for one person.
const DENIALS_EACH: u32 = 10;
const HOUR: u32 = 3600;
impl Tenant {
    /// Whether to record this refused pipeline: once an hour for each `key`, and only so many in all.
    pub async fn take_refusal_slot(&self, key: &str, actor: &str) -> Result<bool, Error> {
        let spent = ("pipeline.refusals_suppressed", "refusal-audit-budget");
        self.take_one_of_few("refusal", key, actor, spent).await
    }
    /// The same for something a person's role doesn't allow. It has its own limit, so neither can hide the other.
    /// So does each `person`, or one of them could use up everybody's.
    pub async fn take_denial_slot(
        &self,
        key: &str,
        person: &str,
        actor: &str,
    ) -> Result<bool, Error> {
        let spent = ("access.denials_suppressed", "denial-audit-budget");
        // Only something new counts towards what one person can have written down.
        let new = self
            .take_budget_slot(&format!("denied:{key}"), actor, 1, HOUR, None)
            .await?;
        Ok(new
            && self
                .take_budget_slot(
                    &format!("denied-by:{person}"),
                    actor,
                    DENIALS_EACH,
                    HOUR,
                    Some(spent),
                )
                .await?
            && self.take_one_of_few("denial", key, actor, spent).await?)
    }
    /// And for a sign-in that didn't finish. Anyone who can reach the site can cause those.
    pub async fn take_sign_in_slot(&self, key: &str) -> Result<bool, Error> {
        let spent = ("access.sign_ins_suppressed", "sign-in-audit-budget");
        self.take_one_of_few("sign-in", key, "system", spent).await
    }
    async fn take_one_of_few(
        &self,
        kind: &str,
        key: &str,
        actor: &str,
        spent: (&str, &str),
    ) -> Result<bool, Error> {
        if key.is_empty() {
            return Err(Error::Invalid);
        }
        let all = format!("{kind}s");
        // Looked at first, so strangers can't fill this table either.
        let mut tx = self.begin().await?;
        let full: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.rate_limits WHERE org_id=$1 AND credential=$3
             AND count>$2 AND resets_at>floor(extract(epoch FROM clock_timestamp()))::bigint)",
        )
        .bind(self.org_id)
        .bind(i64::from(REFUSALS_PER_HOUR))
        .bind(&all)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(!full
            && self
                .take_budget_slot(&format!("{kind}:{key}"), actor, 1, HOUR, None)
                .await?
            && self
                .take_budget_slot(&all, "system", REFUSALS_PER_HOUR, HOUR, Some(spent))
                .await?)
    }
    /// Database-clock fixed window anchored at first use; shared across server replicas.
    /// Audit once per exhausted window; an attacker cannot amplify audit writes per rejected call.
    pub async fn take_rate_slot(
        &self,
        credential: &str,
        actor: &str,
        limit: u32,
        seconds: u32,
    ) -> Result<bool, Error> {
        self.take_budget_slot(
            credential,
            actor,
            limit,
            seconds,
            Some(("credential.rate_limited", "request-budget")),
        )
        .await
    }

    async fn take_budget_slot(
        &self,
        credential: &str,
        actor: &str,
        limit: u32,
        seconds: u32,
        when_spent: Option<(&str, &str)>,
    ) -> Result<bool, Error> {
        if credential.is_empty()
            || credential.len() > 128
            || limit == 0
            || limit > 100000
            || seconds == 0
            || seconds > 3600
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        let now: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await?;
        let count:i64=sqlx::query_scalar("INSERT INTO brigalow.rate_limits(org_id,credential,resets_at,count) VALUES($1,$2,$3,1) ON CONFLICT(org_id,credential) DO UPDATE SET count=CASE WHEN brigalow.rate_limits.resets_at<=$4 THEN 1 ELSE least(brigalow.rate_limits.count+1,$5) END,resets_at=CASE WHEN brigalow.rate_limits.resets_at<=$4 THEN $3 ELSE brigalow.rate_limits.resets_at END RETURNING count")
            .bind(self.org_id).bind(credential).bind(now.saturating_add(i64::from(seconds))).bind(now).bind(i64::from(limit)+2).fetch_one(&mut *tx).await?;
        if let Some((action, subject)) = when_spent.filter(|_| count == i64::from(limit) + 1) {
            self.lock_audit(&mut tx).await?;
            self.append(
                &mut tx,
                actor,
                action,
                subject,
                serde_json::json!({"limit":limit,"period_seconds":seconds}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(count <= i64::from(limit))
    }

    pub async fn prune_rate_limits(&self) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "DELETE FROM brigalow.rate_limits WHERE org_id=$1 AND credential IN
            (SELECT credential FROM brigalow.rate_limits WHERE org_id=$1
             AND resets_at < floor(extract(epoch FROM clock_timestamp()))::bigint - 3600
             ORDER BY resets_at LIMIT 100 FOR UPDATE SKIP LOCKED)",
        )
        .bind(self.org_id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
