//! Operator-only audit checkpoint signing; dedicated HSM key, never a policy key.
//! Works with a PKCS#11 HSM or Azure Key Vault.
use brigalow_core::{
    audit::{Entry, Verifier},
    Purpose,
};
use brigalow_crypto::{Algorithm, Key, KeyBackend};
use brigalow_server::config::{Backend, Config};
use brigalow_store::Store;
use clap::{Parser, Subcommand};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    about = "Signs checkpoints of the audit log, with a key made only for that. For operators only"
)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Get a key ready for signing checkpoints. Do this once.
    Init {
        /// A folder to make. It can't exist yet.
        #[arg(long)]
        output: PathBuf,
        /// Azure Key Vault only: the ID your configuration gives the audit key. Its purpose must be attestation.
        #[arg(long)]
        remote_key: Option<Uuid>,
        /// Azure Key Vault only: the organisation in that key's configuration.
        #[arg(long)]
        org: Option<Uuid>,
        /// Azure Key Vault only: the project in that key's configuration.
        #[arg(long)]
        project: Option<Uuid>,
    },
    /// Check the whole audit log, copy it out, and sign where it ends.
    Checkpoint {
        /// The organisation's ID.
        #[arg(long)]
        org: Uuid,
        /// The audit-key.json that init made.
        #[arg(long)]
        key: PathBuf,
        /// A folder to make. It can't exist yet.
        #[arg(long)]
        output: PathBuf,
    },
}

fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;
    file.write_all(bytes).and_then(|_| file.sync_all())
}

/// Never the database's own words, which can have people's data in them.
fn database(error: brigalow_store::Error) -> String {
    use brigalow_store::Error;
    match error {
        Error::Unreachable => "Can\u{2019}t reach the database or make a secure connection to it, or it took too long to answer. Check its address, port and CA file, and that it\u{2019}s running.",
        Error::UnsafeRole => "This is the wrong database login. Use the limited one the website uses, not the owner\u{2019}s.",
        Error::NotFound => "That organisation has nothing in its audit log. Check its ID.",
        Error::Forbidden => "Brigalow already uses that key to sign files, so it can\u{2019}t sign checkpoints too. Use a key made only for this.",
        Error::Audit => DAMAGED,
        _ => "The database refused. Check the login and the organisation\u{2019}s ID, and that brigalow-admin migrate has been run for this version. The database\u{2019}s own log says more.",
    }
    .into()
}
const NOT_WRITTEN: &str = "Can\u{2019}t write to the output folder. Check that there\u{2019}s space, and that you\u{2019}re allowed to.";
const DAMAGED: &str = "The audit log doesn\u{2019}t add up, so nothing was signed. Someone may have changed or removed an entry. Keep any files this made, and tell your IT security team.";
/// Reading the log fails in the database when an entry isn't in the right form, as well as when the database is at fault.
fn reading(error: brigalow_store::Error, after: u64) -> String {
    match error {
        brigalow_store::Error::Database => format!("Can\u{2019}t read the audit log after entry {after}, so nothing was signed. The database refused, or an entry there has been altered. The database\u{2019}s own log says more. If that shows no fault, tell your IT security team."),
        e => database(e),
    }
}
/// An entry that isn't the one an earlier checkpoint was signed for.
fn rewritten(entry: &Entry, earlier: &BTreeMap<u64, Option<String>>) -> Result<(), String> {
    match earlier.get(&entry.seq) {
        Some(signed) if signed.as_deref() != Some(&entry.entry_hash) => Err(format!("Entry {} isn\u{2019}t the one an earlier checkpoint was signed for, so nothing was signed. Someone may have changed the audit log. Keep any files this made and your copies of earlier checkpoints, and tell your IT security team.", entry.seq)),
        _ => Ok(()),
    }
}

fn supported_backend(backend: Backend) -> bool {
    matches!(backend, Backend::Pkcs11 | Backend::AzureKeyVault)
}

/// A key in Key Vault can also be named in the server's settings, where a custodian could start using it to sign
/// files. An attestation key never signs a file's hash directly, so it can't be used to forge a checkpoint.
fn audit_only(backend: Backend, key: &Key) -> bool {
    backend == Backend::Pkcs11 || key.purpose == Purpose::Attestation
}

fn execute(args: Args) -> Result<String, String> {
    let config = Config::load()
        .and_then(|config| {
            // Making a key in your own HSM doesn't use the database.
            let alone = matches!(args.command, Command::Init { .. });
            match alone && config.backend == Backend::Pkcs11 {
                true => Ok(config),
                false => config.check_database_ca().map(|()| config),
            }
        })
        .map_err(|e| format!("Your settings can\u{2019}t be used: {e}."))?;
    if !supported_backend(config.backend) {
        return Err(
            "Checkpoints need a real HSM. Set backend to pkcs11 or azure_key_vault.".into(),
        );
    }
    // Construct and call the key backend outside any Tokio runtime (reqwest::blocking safe).
    let backend = config
        .key_backend()
        .map_err(|e| format!("Can\u{2019}t open the HSM: {e}."))?
        .ok_or("Can\u{2019}t open the HSM.")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "Can\u{2019}t start.")?;
    let output = match &args.command {
        Command::Init { output, .. } | Command::Checkpoint { output, .. } => output.clone(),
    };
    // First, so that a folder that's already there doesn't leave an unused key behind in the HSM.
    std::fs::create_dir(&output).map_err(|_| {
        format!(
            "Can\u{2019}t make the folder {}. Choose one that doesn\u{2019}t exist yet, somewhere you can write.",
            output.display()
        )
    })?;
    let done = match args.command {
        Command::Init {
            remote_key,
            org,
            project,
            ..
        } => init(
            &config,
            backend.as_ref(),
            &rt,
            &output,
            (remote_key, org, project),
        ),
        Command::Checkpoint { org, key, .. } => {
            checkpoint(&config, backend.as_ref(), &rt, &output, org, &key)
        }
    };
    done.map_err(|why| {
        // Only goes if it's empty. Whatever was finished stays.
        match std::fs::remove_dir(&output) {
            Ok(()) => why,
            Err(_) => format!(
                "{why}\nWhat had been written, which may not be complete, is in {}.",
                output.display()
            ),
        }
    })
}

fn init(
    config: &Config,
    backend: &dyn KeyBackend,
    rt: &tokio::runtime::Runtime,
    output: &Path,
    remote: (Option<Uuid>, Option<Uuid>, Option<Uuid>),
) -> Result<String, String> {
    let made = config.backend == Backend::Pkcs11;
    let key = if made {
        if remote != (None, None, None) {
            return Err("Leave out --remote-key, --org and --project. They\u{2019}re only for Azure Key Vault. Your HSM makes a new key.".into());
        }
        backend
            .generate(Algorithm::P256, Purpose::Release)
            .map_err(|_| "The HSM couldn\u{2019}t make a key that can be used. Check it for one left over from this.")?
    } else {
        let (Some(id), Some(org_id), Some(project_id)) = remote else {
            return Err("Azure Key Vault needs --remote-key, --org and --project.".into());
        };
        let key = backend
            .remote_key(id, org_id, project_id)
            .map_err(|_| "Can\u{2019}t use that key. Check that your settings list it with that ID, organisation and project, and that Key Vault lets you use it.")?;
        usable(config, backend, &key)?;
        // Refuse any key already registered in brigalow.signing_keys.
        let already_signing = rt.block_on(async {
            let store = Store::connect(config.database_options()).await?;
            let found = store
                .whole(org_id, brigalow_store::Why::Evidence)
                .key(key.id)
                .await;
            store.close().await;
            found
        });
        if already_signing.map_err(database)?.is_some() {
            return Err(database(brigalow_store::Error::Forbidden));
        }
        key
    };
    let left = |why: &str| match made {
        true => format!(
            "{why} The HSM has already made the key {}, and nothing uses it.",
            key.id
        ),
        false => why.to_string(),
    };
    let public = backend
        .public_key(&key)
        .map_err(|_| left("Can\u{2019}t read the public key from the HSM."))?;
    let reference = serde_json::to_vec(&key).map_err(|_| left(NOT_WRITTEN))?;
    write(&output.join("audit-key.json"), &reference)
        .and_then(|_| write(&output.join("audit-public.der"), &public))
        .map_err(|_| left(NOT_WRITTEN))?;
    Ok(format!(
        "The audit key is ready, in {}. Give audit-public.der to whoever checks the log, by a route you trust.",
        output.display()
    ))
}

/// Refuses keys that could sign files, and short-lived ones, which can't be pinned.
fn usable(config: &Config, backend: &dyn KeyBackend, key: &Key) -> Result<(), String> {
    match backend.managed(key) || !audit_only(config.backend, key) {
        true => Err("That key can\u{2019}t sign checkpoints. In your settings, its purpose has to be attestation, and it can\u{2019}t come from Artifact Signing.".into()),
        false => Ok(()),
    }
}

fn read_key(path: &Path) -> Result<Key, String> {
    let mut bytes = vec![];
    std::fs::File::open(path)
        .and_then(|file| file.take(4097).read_to_end(&mut bytes))
        .map_err(|_| format!("Can\u{2019}t read {}.", path.display()))?;
    let key = (bytes.len() <= 4096).then(|| serde_json::from_slice(&bytes).ok());
    let key = key.flatten().filter(|key: &Key| !key.id.is_nil());
    key.ok_or_else(|| {
        format!(
            "{} isn\u{2019}t an audit key. Use the audit-key.json that brigalow-audit init made.",
            path.display()
        )
    })
}

fn checkpoint(
    config: &Config,
    backend: &dyn KeyBackend,
    rt: &tokio::runtime::Runtime,
    output: &Path,
    org: Uuid,
    key: &Path,
) -> Result<String, String> {
    let key = read_key(key)?;
    usable(config, backend, &key)?;
    let checkpoint = rt.block_on(async {
        let store = Store::connect(config.database_options())
            .await
            .map_err(database)?;
        let tenant = store.whole(org, brigalow_store::Why::Evidence);
        // Before the end of the log is read, so one made meanwhile by someone else can't look like a missing entry.
        let earlier = tenant.earlier_checkpoints().await.map_err(database)?;
        let checkpoint = tenant
            .checkpoint_head(&key)
            .await
            .map_err(|e| reading(e, 0))?;
        // One for an entry that no longer exists.
        if earlier.keys().any(|seq| *seq > checkpoint.seq) {
            return Err(DAMAGED.into());
        }
        let mut verifier = Verifier::default();
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(output.join("audit.jsonl"))
            .map_err(|_| NOT_WRITTEN)?;
        while verifier.count() < checkpoint.seq {
            let after = i64::try_from(verifier.count()).map_err(|_| DAMAGED)?;
            let entries = tenant
                .audit_page(after, 1000)
                .await
                .map_err(|e| reading(e, verifier.count()))?;
            if entries.is_empty() {
                return Err(DAMAGED.into());
            }
            for entry in entries
                .into_iter()
                .take((checkpoint.seq - verifier.count()) as usize)
            {
                verifier.push(&entry).map_err(|_| DAMAGED)?;
                rewritten(&entry, &earlier)?;
                serde_json::to_writer(&mut file, &entry).map_err(|_| NOT_WRITTEN)?;
                file.write_all(b"\n").map_err(|_| NOT_WRITTEN)?;
            }
        }
        if !verifier.matches_checkpoint(&checkpoint) {
            return Err(DAMAGED.into());
        }
        file.sync_all().map_err(|_| NOT_WRITTEN)?;
        store.close().await;
        Ok::<_, String>(checkpoint)
    })?;
    let seq = checkpoint.seq;
    // Sign with the HSM synchronously outside the Tokio runtime.
    let signed = brigalow_crypto::audit::sign(backend, &key, checkpoint).map_err(|_| {
        "The HSM couldn\u{2019}t sign the checkpoint. Check that the key is still there and turned on."
    })?;
    rt.block_on(async {
        let store = Store::connect(config.database_options())
            .await
            .map_err(database)?;
        let saved = store
            .whole(org, brigalow_store::Why::Evidence)
            .save_checkpoint(&signed)
            .await;
        store.close().await;
        saved.map_err(|e| not_saved(e, seq))
    })?;
    // From here on it's in the database, and a second one at the same entry is refused.
    let message = signed.checkpoint.message().ok();
    let record = serde_json::to_vec(&signed).ok();
    let written = message.zip(record).is_some_and(|(message, record)| {
        write(&output.join("checkpoint.json"), &record)
            .and_then(|_| write(&output.join("checkpoint.bytes"), &message))
            .and_then(|_| write(&output.join("checkpoint.sig"), &signed.signature))
            .is_ok()
    });
    if !written {
        return Err(format!("The checkpoint at entry {seq} is saved in the database, but not all of it could be written to the output folder. Don\u{2019}t make another. Copy its record from the table brigalow.audit_checkpoints."));
    }
    Ok(format!(
        "Signed a checkpoint at entry {seq}, in {}. Keep a copy somewhere other than the database.",
        output.display()
    ))
}

fn not_saved(error: brigalow_store::Error, seq: u64) -> String {
    match error {
        brigalow_store::Error::Conflict => format!("There\u{2019}s already a checkpoint at entry {seq}, and it matches the log. Make another when there\u{2019}s something new. If there should be newer entries by now, compare the log with your SIEM\u{2019}s copy."),
        brigalow_store::Error::Audit => format!("Entry {seq} changed while its checkpoint was being signed, so the checkpoint wasn\u{2019}t saved. Someone may be changing the audit log. Keep any files this made, and tell your IT security team."),
        // It can stop answering just after saving it.
        brigalow_store::Error::Unreachable => format!("The database stopped answering while the checkpoint at entry {seq} was being saved, so it may or may not be there. Look in the table brigalow.audit_checkpoints before you make another."),
        e => database(e),
    }
}

fn main() {
    match execute(Args::parse()) {
        Ok(done) => eprintln!("{done}"),
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_log_never_sounds_ordinary() {
        use brigalow_store::Error;
        let alarm = "tell your IT security team";
        assert!(not_saved(Error::Audit, 7).contains(alarm));
        assert!(database(Error::Audit).contains(alarm));
        assert!(reading(Error::Database, 7).contains(alarm));
        // These are ordinary.
        assert!(not_saved(Error::Conflict, 7).contains("already a checkpoint at entry 7"));
        for e in [Error::Conflict, Error::Unreachable, Error::Database] {
            assert!(!not_saved(e, 7).contains(alarm));
        }
    }

    #[test]
    fn an_entry_has_to_be_the_one_an_earlier_checkpoint_signed() {
        let event = brigalow_core::audit::Event {
            org_id: Uuid::from_u128(1),
            at: 1,
            actor: "a".into(),
            action: "b".into(),
            subject: "c".into(),
            details: serde_json::json!({}),
        };
        let entry = Entry::new(1, brigalow_core::audit::GENESIS.into(), event).unwrap();
        let at = |seq, hash: Option<&str>| BTreeMap::from([(seq, hash.map(String::from))]);
        assert!(rewritten(&entry, &BTreeMap::new()).is_ok());
        assert!(rewritten(&entry, &at(1, Some(&entry.entry_hash))).is_ok());
        assert!(rewritten(&entry, &at(2, Some("another"))).is_ok());
        for wrong in [Some("another"), None] {
            assert!(rewritten(&entry, &at(1, wrong)).is_err());
        }
    }

    #[test]
    fn only_real_hsms_can_sign_checkpoints() {
        assert!(supported_backend(Backend::Pkcs11));
        assert!(supported_backend(Backend::AzureKeyVault));
        assert!(!supported_backend(Backend::Disabled));
        assert!(!supported_backend(Backend::Software));
        assert!(!supported_backend(Backend::CscMock));
    }

    #[test]
    fn a_vault_key_that_could_sign_files_is_refused() {
        let key = |purpose| Key {
            id: Uuid::from_u128(1),
            algorithm: Algorithm::P256,
            purpose,
        };
        assert!(audit_only(
            Backend::AzureKeyVault,
            &key(Purpose::Attestation)
        ));
        for purpose in [Purpose::Release, Purpose::Intake, Purpose::Test] {
            assert!(!audit_only(Backend::AzureKeyVault, &key(purpose)));
        }
        assert!(audit_only(Backend::Pkcs11, &key(Purpose::Release)));
    }

    #[test]
    fn cli_parses_remote_key_init_for_cloud_hsm() {
        let id = Uuid::from_u128(1);
        let org = Uuid::from_u128(2);
        let project = Uuid::from_u128(3);
        let parsed = Args::try_parse_from([
            "brigalow-audit",
            "init",
            "--output",
            "/tmp/audit-key",
            "--remote-key",
            &id.to_string(),
            "--org",
            &org.to_string(),
            "--project",
            &project.to_string(),
        ])
        .unwrap();
        match parsed.command {
            Command::Init {
                output,
                remote_key,
                org: parsed_org,
                project: parsed_project,
            } => {
                assert_eq!(output, PathBuf::from("/tmp/audit-key"));
                assert_eq!(remote_key, Some(id));
                assert_eq!(parsed_org, Some(org));
                assert_eq!(parsed_project, Some(project));
            }
            _ => panic!("expected init subcommand"),
        }
    }
}
