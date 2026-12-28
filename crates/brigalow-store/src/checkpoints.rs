use crate::{Error, Tenant};
use brigalow_core::{
    audit::{Checkpoint, SignedCheckpoint},
    keys::Key,
};
use sqlx::types::Json;
impl Tenant {
    pub async fn checkpoint_head(&self, key: &Key) -> Result<Checkpoint, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        // Never allow a signing-policy key to be reused as the audit checkpoint key.
        let registered_for_signing: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2)",
        )
        .bind(self.org_id)
        .bind(key.id)
        .fetch_one(&mut *tx)
        .await?;
        if registered_for_signing {
            return Err(Error::Forbidden);
        }
        let (seq,hash):(i64,String)=sqlx::query_as("SELECT seq,entry->>'entry_hash' FROM brigalow.audit_entries WHERE org_id=$1 ORDER BY seq DESC LIMIT 1").bind(self.org_id).fetch_optional(&mut *tx).await?.ok_or(Error::NotFound)?;
        let at: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        Ok(Checkpoint {
            version: 1,
            org_id: self.org_id,
            seq: u64::try_from(seq).map_err(|_| Error::Audit)?,
            entry_hash: hash,
            at,
            key_id: key.id,
            algorithm: key.algorithm,
        })
    }
    /// Where each earlier checkpoint was, and the hash it was signed for. A log that has been rewritten won't have the same ones.
    pub async fn earlier_checkpoints(
        &self,
    ) -> Result<std::collections::BTreeMap<u64, Option<String>>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(i64, Option<String>)> = sqlx::query_as(
            "SELECT seq, record->'checkpoint'->>'entry_hash' FROM brigalow.audit_checkpoints WHERE org_id=$1",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|(seq, hash)| Ok((u64::try_from(seq).map_err(|_| Error::Audit)?, hash)))
            .collect()
    }
    /// `Conflict` means there's already one here that agrees with the log. `Audit` means the log itself has changed.
    pub async fn save_checkpoint(&self, signed: &SignedCheckpoint) -> Result<(), Error> {
        let checkpoint = &signed.checkpoint;
        let seq = i64::try_from(checkpoint.seq).map_err(|_| Error::Invalid)?;
        if checkpoint.org_id != self.org_id
            || checkpoint.message().is_err()
            || signed.signature.is_empty()
            || signed.signature.len() > 1024
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let hash: Option<String> = sqlx::query_scalar(
            "SELECT entry->>'entry_hash' FROM brigalow.audit_entries WHERE org_id=$1 AND seq=$2",
        )
        .bind(self.org_id)
        .bind(seq)
        .fetch_optional(&mut *tx)
        .await?;
        if hash.as_deref() != Some(&checkpoint.entry_hash) {
            return Err(Error::Audit);
        }
        // A checkpoint authenticates this exact prefix, even if new events have arrived.
        let changed=sqlx::query("INSERT INTO brigalow.audit_checkpoints(org_id,seq,record) VALUES($1,$2,$3) ON CONFLICT DO NOTHING").bind(self.org_id).bind(seq).bind(Json(signed)).execute(&mut *tx).await?.rows_affected();
        if changed != 1 {
            let earlier: Option<String> = sqlx::query_scalar("SELECT record->'checkpoint'->>'entry_hash' FROM brigalow.audit_checkpoints WHERE org_id=$1 AND seq=$2")
                .bind(self.org_id)
                .bind(seq)
                .fetch_optional(&mut *tx)
                .await?
                .flatten();
            return Err(match earlier.as_deref() == Some(&checkpoint.entry_hash) {
                true => Error::Conflict,
                false => Error::Audit,
            });
        }
        tx.commit().await?;
        Ok(())
    }
}
