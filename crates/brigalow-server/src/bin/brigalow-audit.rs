//! Operator-only audit checkpoint signing; dedicated HSM key, never a policy key.
//! Works with a PKCS#11 HSM or Azure Key Vault.
use brigalow_core::{audit::Verifier, Purpose};
use brigalow_crypto::{Algorithm, Key};
use brigalow_server::config::{Backend, Config};
use brigalow_store::Store;
use clap::{Parser, Subcommand};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Init {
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
    Checkpoint {
        #[arg(long)]
        org: Uuid,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), ()> {
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .map_err(|_| ())?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| ())
}

fn supported_backend(backend: Backend) -> bool {
    matches!(backend, Backend::Pkcs11 | Backend::AzureKeyVault)
}

/// A key in Key Vault can also be named in the server's settings, where a custodian could start using it to sign
/// files. An attestation key never signs a file's hash directly, so it can't be used to forge a checkpoint.
fn audit_only(backend: Backend, key: &Key) -> bool {
    backend == Backend::Pkcs11 || key.purpose == Purpose::Attestation
}

fn execute(args: Args) -> Result<(), ()> {
    let config = Config::load().map_err(|_| ())?;
    if !supported_backend(config.backend) {
        return Err(());
    }
    // Construct and call the key backend outside any Tokio runtime (reqwest::blocking safe).
    let backend = config.key_backend().map_err(|_| ())?.ok_or(())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    match args.command {
        Command::Init {
            output,
            remote_key,
            org,
            project,
        } => {
            // First, so that a folder that's already there doesn't leave an unused key behind in the HSM.
            std::fs::create_dir(&output).map_err(|_| ())?;
            let key = match config.backend {
                Backend::Pkcs11 => {
                    if remote_key.is_some() || org.is_some() || project.is_some() {
                        return Err(());
                    }
                    backend
                        .generate(Algorithm::P256, Purpose::Release)
                        .map_err(|_| ())?
                }
                Backend::AzureKeyVault => {
                    let (Some(id), Some(org_id), Some(project_id)) = (remote_key, org, project)
                    else {
                        return Err(());
                    };
                    if id.is_nil() || org_id.is_nil() || project_id.is_nil() {
                        return Err(());
                    }
                    let key = backend.remote_key(id, org_id, project_id).map_err(|_| ())?;
                    // Ephemeral managed-certificate profiles cannot be pinned as long-lived audit keys.
                    if backend.managed(&key) || !audit_only(config.backend, &key) {
                        return Err(());
                    }
                    // Refuse any key already registered in brigalow.signing_keys.
                    let already_signing = rt.block_on(async {
                        let store = Store::connect(config.database_options()).await.ok()?;
                        let found = store.tenant(org_id).key(key.id).await.ok()?;
                        store.close().await;
                        Some(found.is_some())
                    });
                    if already_signing != Some(false) {
                        return Err(());
                    }
                    key
                }
                _ => return Err(()),
            };
            let public = backend.public_key(&key).map_err(|_| ())?;
            write(
                &output.join("audit-key.json"),
                &serde_json::to_vec(&key).map_err(|_| ())?,
            )?;
            write(&output.join("audit-public.der"), &public)?;
        }
        Command::Checkpoint { org, key, output } => {
            // Create output directory first, but no signature is published until persistence succeeds.
            std::fs::create_dir(&output).map_err(|_| ())?;
            let mut bytes = vec![];
            std::fs::File::open(key)
                .map_err(|_| ())?
                .take(4097)
                .read_to_end(&mut bytes)
                .map_err(|_| ())?;
            if bytes.len() > 4096 {
                return Err(());
            }
            let key: Key = serde_json::from_slice(&bytes).map_err(|_| ())?;
            if backend.managed(&key) || !audit_only(config.backend, &key) {
                return Err(());
            }
            let checkpoint = rt.block_on(async {
                let store = Store::connect(config.database_options())
                    .await
                    .map_err(|_| ())?;
                let tenant = store.tenant(org);
                let checkpoint = tenant.checkpoint_head(&key).await.map_err(|_| ())?;
                let mut verifier = Verifier::default();
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(output.join("audit.jsonl"))
                    .map_err(|_| ())?;
                while verifier.count() < checkpoint.seq {
                    let after = i64::try_from(verifier.count()).map_err(|_| ())?;
                    let entries = tenant.audit_page(after, 1000).await.map_err(|_| ())?;
                    if entries.is_empty() {
                        return Err(());
                    }
                    for entry in entries
                        .into_iter()
                        .take((checkpoint.seq - verifier.count()) as usize)
                    {
                        verifier.push(&entry).map_err(|_| ())?;
                        serde_json::to_writer(&mut file, &entry).map_err(|_| ())?;
                        file.write_all(b"\n").map_err(|_| ())?;
                    }
                }
                if !verifier.matches_checkpoint(&checkpoint) {
                    return Err(());
                }
                file.sync_all().map_err(|_| ())?;
                store.close().await;
                Ok::<_, ()>(checkpoint)
            })?;
            // Sign with the HSM synchronously outside the Tokio runtime.
            let signed =
                brigalow_crypto::audit::sign(backend.as_ref(), &key, checkpoint).map_err(|_| ())?;
            rt.block_on(async {
                let store = Store::connect(config.database_options())
                    .await
                    .map_err(|_| ())?;
                store
                    .tenant(org)
                    .save_checkpoint(&signed)
                    .await
                    .map_err(|_| ())?;
                store.close().await;
                Ok::<_, ()>(())
            })?;
            write(
                &output.join("checkpoint.json"),
                &serde_json::to_vec(&signed).map_err(|_| ())?,
            )?;
            write(
                &output.join("checkpoint.bytes"),
                &signed.checkpoint.message().map_err(|_| ())?,
            )?;
            write(&output.join("checkpoint.sig"), &signed.signature)?;
        }
    }
    eprintln!("Audit operation complete. Retain checkpoint independently; pin the audit public key out of band.");
    Ok(())
}

fn main() {
    if execute(Args::parse()).is_err() {
        eprintln!("Audit operation failed; reconcile persisted checkpoints before retrying.");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
