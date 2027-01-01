//! Explicit operator-only bootstrap. Never used by the HTTP runtime.
use crate::{Whole, Why, MIGRATOR};
use sqlx::{
    migrate::MigrateError,
    postgres::{PgConnectOptions, PgPoolOptions},
    ConnectOptions, PgPool,
};
use uuid::Uuid;

/// What went wrong, for whoever is setting up or upgrading the database.
/// Never the database's own words: they can have submitted data or a password in them. Its error codes can't.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("Can\u{2019}t reach the database. Check its address and port, that it\u{2019}s running and isn\u{2019}t out of connections, and that it accepts connections from here.")]
    Unreachable,
    #[error("Can\u{2019}t make a secure connection to the database. Check the CA file in your settings, and that the address is the one in the database\u{2019}s certificate.")]
    Tls,
    #[error("The database refused this login. Check the user name and password, and that it can sign in from here.")]
    Login,
    #[error("The database server has no database with that name. Create it, or correct the name in your settings.")]
    NoDatabase,
    #[error("This login can\u{2019}t set up the database. Use the owner\u{2019}s login, not the one the website uses.")]
    UnsafeRole,
    #[error("The database isn\u{2019}t set up yet. Run brigalow-admin migrate first.")]
    NotSetUp,
    #[error("A newer version of Brigalow has already updated this database. Use the brigalow-admin that came with that version.")]
    Newer,
    #[error("Update {0} in this database isn\u{2019}t the one that came with this version, so nothing was changed. Check that you\u{2019}re using an official release.")]
    Different(i64),
    #[error("Update {0} didn\u{2019}t finish{code}. Nothing from it was kept, but earlier updates were. The database\u{2019}s own log says why. Once that\u{2019}s fixed, run this again.", code = in_brackets(.1))]
    Update(i64, Option<String>),
    #[error(
        "Use a name of 1 to 200 characters, on one line, and an ID that isn\u{2019}t all zeros."
    )]
    Invalid,
    #[error("That ID is already in use with a different name. Nothing was changed. To correct an organisation\u{2019}s name, use org-rename.")]
    Conflict,
    #[error("There\u{2019}s no organisation with that ID. Run brigalow-admin org-create first.")]
    NoOrganisation,
    #[error("The database reported an error{code}. Its own log says more.", code = in_brackets(.0))]
    Database(Option<String>),
}
fn in_brackets(code: &Option<String>) -> String {
    let code = code.as_ref();
    code.map(|c| format!(" (code {c})")).unwrap_or_default()
}
impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        let code = match &error {
            sqlx::Error::Tls(_) => return Self::Tls,
            // Whatever answered isn't Postgres, so it's the wrong address or port.
            sqlx::Error::Protocol(_) => return Self::Unreachable,
            // A certificate that isn't trusted, or a CA file that can't be read, comes back as one of these.
            sqlx::Error::Io(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::InvalidData | std::io::ErrorKind::NotFound
                ) =>
            {
                return Self::Tls
            }
            sqlx::Error::Database(e) => e.code().map(|c| c.into_owned()),
            _ => None,
        };
        match code.as_deref() {
            Some("28000" | "28P01") => Self::Login,
            Some("3D000") => Self::NoDatabase,
            // No such schema or table.
            Some("3F000" | "42P01") => Self::NotSetUp,
            // Something stopped it: a time limit set on the server, or a person. The database did answer.
            Some("57014") => Self::Database(code),
            _ => match crate::Error::from(error) {
                crate::Error::Unreachable => Self::Unreachable,
                _ => Self::Database(code),
            },
        }
    }
}
impl Error {
    /// For steps that don't need Brigalow's tables, where "run migrate first" would send people in a circle.
    fn before_set_up(error: sqlx::Error) -> Self {
        match error.into() {
            Self::NotSetUp => Self::Database(None),
            error => error,
        }
    }
}
impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        match error {
            crate::Error::Unreachable => Self::Unreachable,
            _ => Self::Database(None),
        }
    }
}
impl From<MigrateError> for Error {
    fn from(error: MigrateError) -> Self {
        match error {
            MigrateError::VersionMissing(_) => Self::Newer,
            MigrateError::VersionMismatch(version) => Self::Different(version),
            MigrateError::ExecuteMigration(e, version) => {
                let code = e.as_database_error().and_then(|e| e.code());
                let code = code.map(|c| c.into_owned());
                match e.into() {
                    Self::Unreachable => Self::Unreachable,
                    _ => Self::Update(version, code),
                }
            }
            MigrateError::Execute(e) => Self::before_set_up(e),
            _ => Self::Database(None),
        }
    }
}

const MOVED: &str = "database.moved";
pub struct Admin {
    pool: PgPool,
    actor: String,
}
impl Admin {
    pub async fn connect(options: PgConnectOptions) -> Result<Self, Error> {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect_with(options.disable_statement_logging())
            .await?;
        // Bootstrap creates non-login group roles and crosses tenant RLS intentionally.
        // These privileges must never be granted to the runtime login.
        let (name, allowed): (String, bool) = sqlx::query_as(
            "SELECT rolname, (rolsuper OR (rolcreaterole AND rolbypassrls)) AND has_schema_privilege(current_user, 'public', 'CREATE') FROM pg_roles WHERE rolname=current_user"
        ).fetch_one(&pool).await.map_err(Error::before_set_up)?;
        if !allowed {
            pool.close().await;
            return Err(Error::UnsafeRole);
        }
        Ok(Self {
            pool,
            actor: format!("database-operator:{name}"),
        })
    }
    pub async fn migrate(&self) -> Result<(), Error> {
        MIGRATOR.run(&self.pool).await?;
        self.fill_in_senders().await
    }
    /// Says who sent each request from before migration 0043. That means unpacking every record, which takes half a minute for
    /// 100,000 of them, and signing would wait for all of it if it were part of the migration. So it comes after, a few at a time.
    /// Everything works before it's done, only slower for people with roles in projects. If it's interrupted, the next run
    /// carries on.
    async fn fill_in_senders(&self) -> Result<(), Error> {
        let mut after = (Uuid::nil(), Uuid::nil());
        loop {
            let last: Option<(Uuid, Uuid)> = sqlx::query_as(
                "WITH batch AS (
                     SELECT org_id, id FROM brigalow.sign_requests WHERE sender IS NULL AND record IS NOT NULL AND (org_id, id) > ($1, $2)
                     ORDER BY org_id, id LIMIT 200),
                 done AS (
                     UPDATE brigalow.sign_requests r SET sender=r.record->>'requester' FROM batch
                     WHERE r.org_id=batch.org_id AND r.id=batch.id)
                 SELECT org_id, id FROM batch ORDER BY org_id DESC, id DESC LIMIT 1",
            )
            .bind(after.0)
            .bind(after.1)
            .fetch_optional(&self.pool)
            .await?;
            match last {
                Some(last) => after = last,
                None => return Ok(()),
            }
        }
    }
    /// Same UUID/name is idempotent; conflicts never rename an existing tenant.
    pub async fn create_org(&self, org_id: Uuid, name: &str) -> Result<bool, Error> {
        if name.trim().is_empty()
            || name.chars().count() > 200
            || name.chars().any(char::is_control)
            || org_id.is_nil()
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.pool.begin().await?;
        let created = sqlx::query(
            "INSERT INTO brigalow.organisations(org_id,name) VALUES($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        let actual: String = sqlx::query_scalar(
            "SELECT name FROM brigalow.organisations WHERE org_id=$1 FOR UPDATE",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        if actual != name {
            return Err(Error::Conflict);
        }
        if created {
            let tenant = Whole::of(self.pool.clone(), org_id, Why::Settings);
            tenant.lock_audit(&mut tx).await?;
            tenant
                .append(
                    &mut tx,
                    &self.actor,
                    "organisation.created",
                    &org_id.to_string(),
                    serde_json::json!({"name": name}),
                )
                .await?;
        }
        tx.commit().await?;
        Ok(created)
    }
    /// Records that Brigalow has moved to this copy of the database, such as one restored from a backup. Its log goes on
    /// from where the copy was made, so the SIEM can have other entries with the same numbers. Without this, that would
    /// look as if someone had changed them. False if the last entry says so already.
    pub async fn note_moved(&self, org_id: Uuid) -> Result<bool, Error> {
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM brigalow.organisations WHERE org_id=$1)",
        )
        .bind(org_id)
        .fetch_one(&self.pool)
        .await?;
        if !known {
            return Err(Error::NoOrganisation);
        }
        let mut tx = self.pool.begin().await?;
        let tenant = Whole::of(self.pool.clone(), org_id, Why::Settings);
        tenant.lock_audit(&mut tx).await?;
        let last: Option<(i64, String)> = sqlx::query_as(
            "SELECT seq, entry->>'action' FROM brigalow.audit_entries WHERE org_id=$1 ORDER BY seq DESC LIMIT 1",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (last, action) = last.unwrap_or_default();
        if action == MOVED {
            return Ok(false);
        }
        tenant
            .append(
                &mut tx,
                &self.actor,
                MOVED,
                &org_id.to_string(),
                serde_json::json!({"last_entry": last}),
            )
            .await?;
        tx.commit().await?;
        Ok(true)
    }
    /// Corrects an organisation's name. False if it already had this one.
    pub async fn rename_org(&self, org_id: Uuid, name: &str) -> Result<bool, Error> {
        if name.trim().is_empty()
            || name.chars().count() > 200
            || name.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        let mut tx = self.pool.begin().await?;
        let before: Option<String> = sqlx::query_scalar(
            "SELECT name FROM brigalow.organisations WHERE org_id=$1 FOR UPDATE",
        )
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?;
        let before = before.ok_or(Error::NoOrganisation)?;
        if before == name {
            return Ok(false);
        }
        sqlx::query("UPDATE brigalow.organisations SET name=$2 WHERE org_id=$1")
            .bind(org_id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        let tenant = Whole::of(self.pool.clone(), org_id, Why::Settings);
        tenant.lock_audit(&mut tx).await?;
        tenant
            .append(
                &mut tx,
                &self.actor,
                "organisation.renamed",
                &org_id.to_string(),
                serde_json::json!({"name": name, "before": before}),
            )
            .await?;
        tx.commit().await?;
        Ok(true)
    }
    /// Fixed-ID project so key and portal configuration can be written before first sign-in.
    pub async fn create_project(&self, org_id: Uuid, id: Uuid, name: &str) -> Result<bool, Error> {
        if name.trim().is_empty()
            || name.chars().count() > 200
            || name.chars().any(char::is_control)
            || org_id.is_nil()
            || id.is_nil()
        {
            return Err(Error::Invalid);
        }
        let tenant = Whole::of(self.pool.clone(), org_id, Why::Settings);
        let mut tx = self.pool.begin().await?;
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM brigalow.organisations WHERE org_id=$1)",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        if !known {
            return Err(Error::NoOrganisation);
        }
        tx.rollback().await?;
        let mut tx = tenant.begin().await?;
        tenant.lock_audit(&mut tx).await?;
        let created = sqlx::query(
            "INSERT INTO brigalow.projects(org_id,id,name) VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(id)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        let actual: String =
            sqlx::query_scalar("SELECT name FROM brigalow.projects WHERE org_id=$1 AND id=$2")
                .bind(org_id)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        if actual != name {
            return Err(Error::Conflict);
        }
        if created {
            tenant
                .append(
                    &mut tx,
                    &self.actor,
                    "project.created",
                    &id.to_string(),
                    serde_json::json!({"name": name}),
                )
                .await?;
        }
        tx.commit().await?;
        Ok(created)
    }
    pub async fn close(&self) {
        self.pool.close().await;
    }
}
