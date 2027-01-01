//! Tenant-scoped persistence. The pool is private; each operation opens a scoped transaction.
use brigalow_core::audit::{Entry, Event, GENESIS};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    types::Json,
    ConnectOptions, Connection, PgPool, Postgres, Transaction,
};
use std::time::Duration;
use uuid::Uuid;

pub mod access;
pub mod activity;
pub mod admin;
pub mod again;
pub mod approvals;
mod checkpoints;
pub mod folders;
pub mod identity;
pub mod intake;
pub mod intel;
pub mod keys;
pub mod mail;
pub mod owners;
pub mod people;
pub mod private_ca;
mod rate_limit;
pub mod register;
pub mod retention;
pub mod signing;
pub mod webhooks;

mod migrations;
pub use migrations::MIGRATOR;

// Do not expose driver errors: Postgres errors may contain submitted data or credentials.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("decision forbidden")]
    Forbidden,
    #[error("invalid state or policy")]
    Invalid,
    #[error("database operation failed")]
    Database,
    /// It's restarting, or can't be reached. Nothing is wrong with what was asked, so trying again can work.
    #[error("the database didn\u{2019}t answer")]
    Unreachable,
    #[error("request already used")]
    Conflict,
    #[error("runtime database role must be restricted and inherit brigalow_app")]
    UnsafeRole,
    #[error("invalid audit event")]
    Audit,
    #[error("object not found")]
    NotFound,
    #[error("an earlier version is still being decided")]
    Kept,
    #[error("another file has the same path, apart from capital letters")]
    Twin,
    #[error("this person or build has sent too much in the last day")]
    Spent,
}
/// Postgres's code for closing a connection that sat idle in the middle of a transaction.
const IDLE: &str = "25P03";
/// And for stopping a query at its time limit. That's nearly always one that was waiting for a lock.
const TOO_LONG: &str = "57014";
impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        // Only which kind it was. The error itself can have people's data in it.
        let gone = match &error {
            sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::WorkerCrashed => true,
            // Postgres says so itself when it's stopping or starting, or has lost or given up on the connection.
            sqlx::Error::Database(e) => e.code().is_some_and(|c| {
                c.starts_with("08") || c.starts_with("57P0") || c == IDLE || c == TOO_LONG
            }),
            _ => false,
        };
        match gone {
            true => Self::Unreachable,
            false => Self::Database,
        }
    }
}

/// How long Postgres puts up with a connection from the website, the certificate tool or the audit tool. Updating the
/// database uses other connections, which have no limits, so an update is never cut off.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// For one query, including waiting for a lock. Whoever asked for a page has given up by then.
    pub query: Duration,
    /// Between two queries of one transaction. If the network drops a connection, Postgres can't tell, and keeps the
    /// locks it held. One of those is the audit lock, which everything that changes something needs.
    pub idle: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            query: Duration::from_secs(120),
            idle: Duration::from_secs(30),
        }
    }
}
/// Connections that keep to these limits. One that's gone quiet is swapped for a new one when it's handed back. sqlx tests
/// and closes a connection without a time limit, and over TLS even closing waits for an answer, so each one would keep its
/// place in the pool until the network gave up on it. It closes old and idle ones like that too, so none are retired for
/// their age. They're all tested before they're used.
pub(crate) fn limited(options: &PgConnectOptions, limits: Limits) -> PgPoolOptions {
    // One that's only slow is still busy with a query that nobody's waiting for, so there's no hurry to swap it. Postgres
    // would go on with that query beside the new connection.
    const QUIET: Duration = Duration::from_secs(30);
    let options = options.clone().disable_statement_logging();
    PgPoolOptions::new()
        .max_lifetime(None)
        .idle_timeout(None)
        .after_connect(move |connection, _| Box::pin(keep_to(connection, limits)))
        .after_release(move |connection, _| {
            let options = options.clone();
            Box::pin(async move {
                let answer = tokio::time::timeout(QUIET, connection.ping()).await;
                if matches!(answer, Ok(Ok(()))) {
                    return Ok(true);
                }
                loop {
                    let fresh = tokio::time::timeout(Duration::from_secs(5), async {
                        let mut fresh = options.connect().await?;
                        keep_to(&mut fresh, limits).await?;
                        Ok::<_, sqlx::Error>(fresh)
                    });
                    match (fresh.await, &answer) {
                        // Dropping the old one closes it without saying goodbye.
                        (Ok(Ok(fresh)), _) => {
                            *connection = fresh;
                            return Ok(true);
                        }
                        // It did answer, with an error, so closing it doesn't have to wait.
                        (_, Ok(_)) => return Ok(false),
                        _ => tokio::time::sleep(Duration::from_secs(1)).await,
                    }
                }
            })
        })
}
async fn keep_to(connection: &mut sqlx::PgConnection, limits: Limits) -> Result<(), sqlx::Error> {
    sqlx::query(
        "SELECT set_config('statement_timeout', $1, false),
                set_config('idle_in_transaction_session_timeout', $2, false)",
    )
    .bind(limits.query.as_millis().to_string())
    .bind(limits.idle.as_millis().to_string())
    .execute(connection)
    .await?;
    Ok(())
}
/// A little longer than a query can take, so the database gets to answer first.
pub const PATIENCE: Duration = Duration::from_secs(150);
/// Stops waiting after `limit`, as if the database hadn't answered. A connection can go quiet instead of closing, and
/// waiting for that has no end. Dropping the work undoes a transaction that wasn't saved yet. One that was just being
/// saved may be there after all, so only use this where doing it again does no harm.
pub async fn within<T>(
    limit: Duration,
    work: impl std::future::Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout(limit, work)
        .await
        .unwrap_or(Err(Error::Unreachable))
}

#[derive(Clone)]
pub struct Store {
    pool: PgPool,
}
#[derive(Clone)]
pub struct Tenant {
    pool: PgPool,
    org_id: Uuid,
}

#[derive(Debug, Clone, Copy)]
pub enum ObjectKind {
    Project,
    Key,
    Policy,
    Request,
}
impl ObjectKind {
    pub const ALL: [Self; 4] = [Self::Project, Self::Key, Self::Policy, Self::Request];
    fn lookup_sql(self) -> &'static str {
        match self {
            Self::Project => "SELECT id FROM brigalow.projects WHERE org_id=$1 AND id=$2",
            Self::Key => "SELECT id FROM brigalow.signing_keys WHERE org_id=$1 AND id=$2",
            Self::Policy => "SELECT id FROM brigalow.policies WHERE org_id=$1 AND id=$2",
            Self::Request => "SELECT id FROM brigalow.sign_requests WHERE org_id=$1 AND id=$2",
        }
    }
}

impl Store {
    pub async fn connect(options: PgConnectOptions) -> Result<Self, Error> {
        Self::connect_within(options, Limits::default()).await
    }
    pub async fn connect_within(options: PgConnectOptions, limits: Limits) -> Result<Self, Error> {
        let pool = limited(&options, limits)
            .max_connections(8)
            .acquire_timeout(Duration::from_secs(3))
            .connect_with(options.disable_statement_logging())
            .await?;
        let safe: bool = sqlx::query_scalar("SELECT NOT rolsuper AND NOT rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND pg_has_role(current_user, 'brigalow_app', 'member') AND NOT EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='brigalow' AND pg_has_role(current_user,c.relowner,'member')) FROM pg_roles WHERE rolname=current_user")
            .fetch_one(&pool).await?;
        if !safe {
            pool.close().await;
            return Err(Error::UnsafeRole);
        }
        // Refuse missing/old schema; migrations never run with application credentials.
        let mut connection = pool.acquire().await?;
        let current = schema_current(&mut connection).await?;
        drop(connection);
        if !current {
            pool.close().await;
            return Err(Error::Database);
        }
        Ok(Self { pool })
    }
    /// Only call with an organisation established by authenticated server-side identity.
    /// Phase 0 exposes no tenant HTTP endpoints.
    pub fn tenant(&self, org_id: Uuid) -> Tenant {
        Tenant {
            pool: self.pool.clone(),
            org_id,
        }
    }
    pub async fn healthy(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

tokio::task_local! {
    static ADDRESS: Option<std::net::IpAddr>;
}
/// Runs `work` for a request from this network address. What it writes in the audit log says so. Work that Brigalow does
/// by itself has no address.
pub async fn coming_from<T>(
    address: Option<std::net::IpAddr>,
    work: impl std::future::Future<Output = T>,
) -> T {
    ADDRESS.scope(address, work).await
}
/// The address of the request that this is for, to hand on to a task that outlives it.
pub fn address() -> Option<std::net::IpAddr> {
    ADDRESS.try_with(|a| *a).ok().flatten()
}
impl Tenant {
    /// The organisation everything here is limited to.
    pub fn org(&self) -> Uuid {
        self.org_id
    }
    async fn begin(&self) -> Result<Transaction<'static, Postgres>, Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT set_config('brigalow.org_id', $1, true)")
            .bind(self.org_id.to_string())
            .execute(&mut *tx)
            .await?;
        Ok(tx)
    }
    pub async fn find(&self, kind: ObjectKind, id: Uuid) -> Result<Option<Uuid>, Error> {
        let mut tx = self.begin().await?;
        let found = sqlx::query_scalar(kind.lookup_sql())
            .bind(self.org_id)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(found)
    }
    pub async fn projects(&self) -> Result<Vec<(Uuid, String)>, Error> {
        let mut tx = self.begin().await?;
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, name FROM brigalow.projects WHERE org_id=$1 ORDER BY name, id LIMIT 500",
        )
        .bind(self.org_id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(rows)
    }
    pub async fn create_project(&self, actor: &str, name: &str) -> Result<Uuid, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO brigalow.projects (org_id,id,name) VALUES ($1,$2,$3)")
            .bind(self.org_id)
            .bind(id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        self.append(
            &mut tx,
            actor,
            "project.created",
            &id.to_string(),
            serde_json::json!({"name": name}),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }
    pub async fn record(
        &self,
        actor: &str,
        action: &str,
        subject: &str,
        details: serde_json::Value,
    ) -> Result<Entry, Error> {
        let mut tx = self.begin().await?;
        self.lock_audit(&mut tx).await?;
        let entry = self
            .append(&mut tx, actor, action, subject, details)
            .await?;
        tx.commit().await?;
        Ok(entry)
    }
    async fn lock_audit(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
        // Hash collisions only serialise unrelated organisations; they never merge chains.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(self.org_id.to_string())
            .execute(&mut **tx)
            .await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM brigalow.organisations WHERE org_id=$1)",
        )
        .bind(self.org_id)
        .fetch_one(&mut **tx)
        .await?;
        if !exists {
            return Err(Error::NotFound);
        }
        Ok(())
    }
    async fn append(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        actor: &str,
        action: &str,
        subject: &str,
        mut details: serde_json::Value,
    ) -> Result<Entry, Error> {
        let address = address();
        if address.is_some() && details.is_null() {
            details = serde_json::json!({});
        }
        if let (Some(address), Some(details)) = (address, details.as_object_mut()) {
            details.insert("network_address".into(), address.to_string().into());
        }
        let head: Option<(i64, String)> = sqlx::query_as("SELECT seq, entry->>'entry_hash' FROM brigalow.audit_entries WHERE org_id=$1 ORDER BY seq DESC LIMIT 1")
            .bind(self.org_id).fetch_optional(&mut **tx).await?;
        let (seq, prev) = match head {
            None => (1_i64, GENESIS.to_string()),
            Some((n, h)) => (n.checked_add(1).ok_or(Error::Audit)?, h),
        };
        let at: i64 =
            sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp()) * 1000)::bigint")
                .fetch_one(&mut **tx)
                .await?;
        let entry = Entry::new(
            u64::try_from(seq).map_err(|_| Error::Audit)?,
            prev,
            Event {
                org_id: self.org_id,
                at,
                actor: actor.into(),
                action: action.into(),
                subject: subject.into(),
                details,
            },
        )
        .map_err(|_| Error::Audit)?;
        sqlx::query("INSERT INTO brigalow.audit_entries (org_id,seq,entry) VALUES ($1,$2,$3)")
            .bind(self.org_id)
            .bind(seq)
            .bind(Json(&entry))
            .execute(&mut **tx)
            .await?;
        Ok(entry)
    }
    /// Ordered page for a single organisation; callers can stream JSONL without unbounded memory.
    pub async fn audit_page(&self, after: i64, limit: i64) -> Result<Vec<Entry>, Error> {
        let mut tx = self.begin().await?;
        let entries: Vec<Json<Entry>> = sqlx::query_scalar("SELECT entry FROM brigalow.audit_entries WHERE org_id=$1 AND seq>$2 ORDER BY seq LIMIT $3")
            .bind(self.org_id).bind(after).bind(limit.clamp(1,1000)).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(entries.into_iter().map(|entry| entry.0).collect())
    }
    /// Whether other systems are about to hear about this, or the audit log says they were just told, or that Brigalow
    /// couldn't tell them. Only looks at the latest entries, because the log can be very long.
    pub async fn told_others(&self, id: Uuid, event: &str) -> Result<bool, Error> {
        let mut tx = self.begin().await?;
        let told = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM (SELECT entry FROM brigalow.audit_entries WHERE org_id=$1 ORDER BY seq DESC LIMIT 10000) a
               WHERE a.entry->>'subject'=$2 AND a.entry->'details'->>'event'=$3
                 AND a.entry->>'action' IN ('notification.delivered','notification.failed'))
             OR EXISTS (SELECT 1 FROM brigalow.webhook_outbox WHERE org_id=$1 AND request_id=$2::uuid AND event=$3)",
        )
        .bind(self.org_id)
        .bind(id.to_string())
        .bind(event)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(told)
    }
}

mod gates;

/// Read-only schema gate shared by runtime startup and operator validation.
pub async fn schema_current(connection: &mut sqlx::PgConnection) -> Result<bool, Error> {
    let applied: Vec<(i64, Vec<u8>, bool)> = sqlx::query_as(
        "SELECT version, checksum, success FROM public._sqlx_migrations ORDER BY version",
    )
    .fetch_all(connection)
    .await?;
    Ok(applied.len() == MIGRATOR.iter().count()
        && applied
            .iter()
            .zip(MIGRATOR.iter())
            .all(|((version, checksum, success), expected)| {
                *success
                    && *version == expected.version
                    && checksum.as_slice() == expected.checksum.as_ref()
            }))
}

#[cfg(test)]
mod error_tests {
    use super::Error;
    #[test]
    fn only_a_database_that_didnt_answer_is_worth_trying_again() {
        let lost = std::io::Error::other("host=db.internal password=hunter2");
        for error in [sqlx::Error::Io(lost), sqlx::Error::PoolTimedOut] {
            let error = Error::from(error);
            assert!(matches!(error, Error::Unreachable));
            assert!(!format!("{error} {error:?}").contains("hunter2"));
        }
        let wrong = Error::from(sqlx::Error::RowNotFound);
        assert!(matches!(wrong, Error::Database));
    }
}
