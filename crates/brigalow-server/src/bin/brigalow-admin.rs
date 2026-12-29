//! Offline operator command. No HTTP endpoint, HSM access or automatic migration.
use brigalow_server::config::Config;
use brigalow_store::admin::Admin;
use clap::{Parser, Subcommand};
use uuid::Uuid;
#[derive(Parser)]
#[command(about = "Sets up and updates Brigalow\u{2019}s database. For operators only")]
struct Args {
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Set up the database, or update it for this version. Running it again is safe.
    Migrate,
    /// Add an organisation. Doing it again with the same ID and name changes nothing.
    OrgCreate {
        #[arg(long)]
        org: Uuid,
        #[arg(long)]
        name: String,
    },
    /// Record in the audit log that Brigalow has moved to this copy of the database. Do it after restoring a backup, and
    /// before starting Brigalow on it.
    DatabaseMoved {
        #[arg(long)]
        org: Uuid,
    },
    /// Correct an organisation's name. Everything else about it stays the same.
    OrgRename {
        #[arg(long)]
        org: Uuid,
        #[arg(long)]
        name: String,
    },
    /// Add a project to an organisation. Doing it again with the same ID and name changes nothing.
    ProjectCreate {
        #[arg(long)]
        org: Uuid,
        #[arg(long)]
        project: Uuid,
        #[arg(long)]
        name: String,
    },
}
async fn run(args: Args) -> Result<&'static str, String> {
    let config = Config::load()
        .and_then(|config| config.check_database_ca().map(|()| config))
        .map_err(|e| format!("Your settings can\u{2019}t be used: {e}."))?;
    let admin = Admin::connect(config.database_options())
        .await
        .map_err(|e| e.to_string())?;
    let done = |created, new| match created {
        true => new,
        false => "It was already there, so nothing changed.",
    };
    let result = match args.command {
        Command::Migrate => admin.migrate().await.map(|_| "The database is up to date."),
        Command::OrgCreate { org, name } => admin
            .create_org(org, &name)
            .await
            .map(|created| done(created, "Added the organisation.")),
        Command::DatabaseMoved { org } => admin.note_moved(org).await.map(|added| {
            if added {
                "The audit log now says that this copy is in use."
            } else {
                "The audit log already says that this copy is in use, so nothing changed."
            }
        }),
        Command::OrgRename { org, name } => admin.rename_org(org, &name).await.map(|changed| {
            if changed {
                "Changed the organisation\u{2019}s name."
            } else {
                "It already had that name, so nothing changed."
            }
        }),
        Command::ProjectCreate { org, project, name } => admin
            .create_project(org, project, &name)
            .await
            .map(|created| done(created, "Added the project.")),
    };
    admin.close().await;
    result.map_err(|e| e.to_string())
}
#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run(Args::parse()).await {
        Ok(done) => {
            println!("{done}");
            std::process::ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("{why}");
            std::process::ExitCode::FAILURE
        }
    }
}
