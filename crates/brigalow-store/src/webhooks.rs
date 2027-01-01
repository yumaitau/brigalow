//! Messages for another system that are waiting to go. They're queued in the database, so a restart doesn't lose them.
use crate::*;

#[derive(Debug, Clone)]
pub struct Webhook {
    /// The same for every try, so the receiver can tell that it's had this one.
    pub id: Uuid,
    pub event: String,
    pub project: Uuid,
    pub request: Uuid,
    /// How many times it's been tried before.
    pub tries: i32,
    /// How many seconds ago it was queued.
    pub age: i64,
    pub problem: Option<String>,
}
/// What to show when messages aren't getting through.
#[derive(Debug, Clone)]
pub struct Late {
    pub waiting: i64,
    /// Why the latest try failed.
    pub problem: String,
}
impl Tenant {
    /// Queues a message, unless `most` are waiting already. Returns whether it's in the queue. Safe to do again.
    pub async fn queue_webhook(
        &self,
        id: Uuid,
        event: &str,
        project: Uuid,
        request: Uuid,
        most: i64,
    ) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "INSERT INTO brigalow.webhook_outbox (org_id,id,event,project_id,request_id)
             SELECT $1,$2,$3,$4,$5
             WHERE (SELECT count(*) FROM brigalow.webhook_outbox WHERE org_id=$1) < $6
             ON CONFLICT (org_id,id) DO NOTHING",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(event)
        .bind(project)
        .bind(request)
        .bind(most)
        .execute(&mut *tx)
        .await?;
        let queued = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.webhook_outbox WHERE org_id=$1 AND id=$2)",
        )
        .bind(self.org_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(queued)
    }
    /// Takes one message that's due. Nobody else gets it for five minutes, so two servers don't send it at once. Ones
    /// that are too old to send come first, so they can't pile up. Then ones that were never tried, so a long queue
    /// doesn't hold up what's new. `only_old` is for when there's nowhere to send the others.
    pub async fn due_webhook(
        &self,
        too_old: i64,
        only_old: bool,
    ) -> Result<Option<Webhook>, Error> {
        let mut tx = self.begin().await?;
        type Row = (Uuid, String, Uuid, Uuid, i32, i64, Option<String>);
        let row: Option<Row> = sqlx::query_as(
            "UPDATE brigalow.webhook_outbox SET next_try=clock_timestamp()+interval '5 minutes'
             WHERE org_id=$1 AND id=(
                 SELECT id FROM brigalow.webhook_outbox
                 WHERE org_id=$1 AND next_try<=clock_timestamp()
                   AND (NOT $3 OR created_at<=clock_timestamp()-make_interval(secs=>$2))
                 ORDER BY created_at>clock_timestamp()-make_interval(secs=>$2), tries, next_try
                 LIMIT 1 FOR UPDATE SKIP LOCKED)
             RETURNING id, event, project_id, request_id, tries,
               floor(extract(epoch FROM clock_timestamp()-created_at))::bigint, problem",
        )
        .bind(self.org_id)
        .bind(too_old as f64)
        .bind(only_old)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row.map(
            |(id, event, project, request, tries, age, problem)| Webhook {
                id,
                event,
                project,
                request,
                tries,
                age,
                problem,
            },
        ))
    }
    pub async fn webhook_later(&self, id: Uuid, seconds: i64, problem: &str) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        sqlx::query(
            "UPDATE brigalow.webhook_outbox SET next_try=clock_timestamp()+make_interval(secs=>$3),
               tries=tries+1, problem=$4 WHERE org_id=$1 AND id=$2",
        )
        .bind(self.org_id)
        .bind(id)
        .bind(seconds as f64)
        .bind(problem)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Takes a message out of the queue and records what became of it, together, so the audit log has each one once.
    pub async fn webhook_done(
        &self,
        message: &Webhook,
        action: &str,
        details: serde_json::Value,
    ) -> Result<(), Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let gone = sqlx::query("DELETE FROM brigalow.webhook_outbox WHERE org_id=$1 AND id=$2")
            .bind(self.org_id)
            .bind(message.id)
            .execute(&mut *tx)
            .await?;
        if gone.rows_affected() == 1 {
            let subject = message.request.to_string();
            self.append(&mut tx, "system", action, &subject, details)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    /// How many messages wait, if any of them has been tried without arriving.
    pub async fn late_webhooks(&self) -> Result<Option<Late>, Error> {
        let mut tx = self.begin().await?;
        let (waiting, problem): (i64, Option<String>) = sqlx::query_as(
            "SELECT count(*), (array_agg(problem ORDER BY next_try DESC) FILTER (WHERE problem IS NOT NULL))[1]
             FROM brigalow.webhook_outbox WHERE org_id=$1",
        )
        .bind(self.org_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(problem.map(|problem| Late { waiting, problem }))
    }
}
