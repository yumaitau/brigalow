//! Optional operator-only private CA. No HTTP listener, root key, or software fallback.
use brigalow_core::Purpose;
use brigalow_crypto::{
    certificates,
    private_ca::{self, Issuer, Profile},
    Algorithm, Key, KeyBackend,
};
use brigalow_server::config::{Backend, Config};
use brigalow_store::private_ca::CaStore;
use clap::{Parser, Subcommand};
use der::{Decode, DecodePem, Encode, EncodePem};
use serde::Deserialize;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    about = "Issues and revokes daily signing certificates from your own certificate authority. For operators only"
)]
struct Args {
    /// Non-secret issuer/profile JSON. Runtime DB/HSM configuration uses BRIGALOW_CONFIG.
    #[arg(long)]
    ca: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    /// Generate a non-exportable intermediate key and CSR. Sign CSR with your offline root.
    Init {
        #[arg(long)]
        subject: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Issue today's 72-hour leaf after verifying CSR proof of possession.
    Issue {
        #[arg(long)]
        profile: Uuid,
        #[arg(long)]
        csr: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Recover committed public outputs without signing again; day is days since Unix epoch (UTC).
    Export {
        #[arg(long)]
        profile: Uuid,
        #[arg(long)]
        day: i64,
        #[arg(long)]
        output: PathBuf,
    },
    /// Revoke one day's certificate. Make and publish a new CRL afterwards.
    Revoke {
        #[arg(long)]
        profile: Uuid,
        #[arg(long)]
        day: i64,
    },
    /// Write a signed DER CRL for operator publication; valid for up to 24 hours, bounded by issuer expiry.
    Crl {
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaConfig {
    org: Uuid,
    issuer_key_file: PathBuf,
    chain: Vec<PathBuf>,
    anchors: Vec<PathBuf>,
    profiles: Vec<Profile>,
}
type Done = Result<String, String>;

fn read(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = vec![];
    std::fs::File::open(path)
        .and_then(|file| file.take(1_048_577).read_to_end(&mut bytes))
        .map_err(|_| format!("Can\u{2019}t read {}.", path.display()))?;
    if bytes.len() > 1_048_576 {
        return Err(format!("{} is too big. The most is 1 MB.", path.display()));
    }
    Ok(bytes)
}
fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes).and_then(|_| file.sync_all())
}
/// A folder this made. If nothing was put in it, it goes again.
struct Folder<'a>(&'a Path);
impl Drop for Folder<'_> {
    fn drop(&mut self) {
        // Refuses unless it's empty.
        let _ = std::fs::remove_dir(self.0);
    }
}
fn make_folder(path: &Path) -> Result<Folder<'_>, String> {
    std::fs::create_dir(path).map(|()| Folder(path)).map_err(|_| {
        format!(
            "Can\u{2019}t make the folder {}. Choose one that doesn\u{2019}t exist yet, somewhere you can write.",
            path.display()
        )
    })
}
/// Writes a certificate and the ones above it. The caller says what to do if this fails, as the certificate exists by then.
fn export(path: &Path, chain: &[Vec<u8>]) -> Option<()> {
    let mut pem = String::new();
    for cert in chain {
        let cert = x509_cert::Certificate::from_der(cert).ok()?;
        pem.push_str(&cert.to_pem(der::pem::LineEnding::LF).ok()?);
    }
    let json = serde_json::to_vec(&serde_json::json!({ "chain": chain })).ok()?;
    write(&path.join("chain.pem"), pem.as_bytes()).ok()?;
    write(&path.join("chain.json"), &json).ok()?;
    write(&path.join("leaf.der"), chain.first()?).ok()
}
/// Never the database's own words, which can have people's data in them.
fn database(error: brigalow_store::Error) -> String {
    use brigalow_store::Error;
    match error {
        Error::Unreachable => "Can\u{2019}t reach the database or make a secure connection to it, or it took too long to answer. Check its address, port and CA file, and that it\u{2019}s running.",
        Error::UnsafeRole => "This is the wrong database login. It has to be the one made for the certificate authority, not the website\u{2019}s or the owner\u{2019}s.",
        Error::NotFound => "There\u{2019}s no organisation with that ID. Check org in the --ca file.",
        _ => "The database refused. Check the login, and that brigalow-admin migrate has been run for this version. The database\u{2019}s own log says more.",
    }
    .into()
}
fn init(backend: &dyn KeyBackend, subject: &str, output: &Path) -> Done {
    if subject.len() > 1024 || subject.trim().is_empty() {
        return Err(
            "Use a --subject of 1 to 1,024 characters, such as CN=Internal signing intermediate."
                .into(),
        );
    }
    if subject.parse::<x509_cert::name::Name>().is_err() {
        return Err(
            "That --subject can\u{2019}t be used. Write it like CN=Internal signing intermediate."
                .into(),
        );
    }
    // Before the key, so that a folder that's already there doesn't leave an unused one behind in the HSM.
    let _folder = make_folder(output)?;
    let key = backend
        .generate(Algorithm::P256, Purpose::Release)
        .map_err(|_| "The HSM couldn\u{2019}t make a key that can be used. Check it for one left over from this.")?;
    let left = |why: &str| {
        format!(
            "{why} The HSM has already made the key {}, and nothing uses it.",
            key.id
        )
    };
    let csr = certificates::csr(backend, &key, subject)
        .map_err(|_| left("The HSM couldn\u{2019}t sign the request."))?;
    let written = serde_json::to_vec(&key).is_ok_and(|reference| {
        write(&output.join("issuer-key.json"), &reference)
            .and_then(|_| write(&output.join("issuer.csr"), csr.as_bytes()))
            .is_ok()
    });
    if !written {
        return Err(left(
            "Can\u{2019}t write to the output folder. Check that there\u{2019}s space.",
        ));
    }
    Ok(format!(
        "The issuing key is ready, in {}. Have your offline root sign issuer.csr. The private key never leaves the HSM.",
        output.display()
    ))
}
fn load(path: Option<&Path>) -> Result<CaConfig, String> {
    let path = path
        .ok_or("Add --ca and the file that lists your issuer and profiles, before the command.")?;
    let ca: CaConfig = serde_json::from_slice(&read(path)?).map_err(|_| {
        format!(
            "{} isn\u{2019}t in the right form. It needs org, issuer_key_file, chain, anchors and profiles, and nothing else.",
            path.display()
        )
    })?;
    if ca.org.is_nil() || ca.profiles.len() > 1000 {
        return Err(
            "The --ca file needs your organisation\u{2019}s ID, and at most 1,000 profiles.".into(),
        );
    }
    let mut ids = std::collections::BTreeSet::new();
    for profile in &ca.profiles {
        profile.validate().map_err(|_| format!("Profile {} can\u{2019}t be used. Its oid has to be under your own number, such as 1.3.6.1.4.1.<your number>.1, and its subject has to look like CN=Internal application signing.", profile.id))?;
        if !ids.insert(profile.id) {
            return Err(format!("Profile {} is in the --ca file twice.", profile.id));
        }
    }
    Ok(ca)
}
async fn execute(args: Args) -> Done {
    let unusable = |e| format!("Your settings can\u{2019}t be used: {e}.");
    let config = Config::load().map_err(unusable)?;
    if config.backend != Backend::Pkcs11 {
        return Err(
            "A certificate authority needs its key in your own HSM. Set backend to pkcs11.".into(),
        );
    }
    let backend = config
        .key_backend()
        .map_err(|e| format!("Can\u{2019}t open the HSM: {e}."))?
        .ok_or("Can\u{2019}t open the HSM.")?;
    let command = match args.command {
        Command::Init { subject, output } => return init(backend.as_ref(), &subject, &output),
        command => command,
    };
    config.check_database_ca().map_err(unusable)?;
    let ca = load(args.ca.as_deref())?;
    let key: Key = serde_json::from_slice(&read(&ca.issuer_key_file)?).map_err(|_| {
        format!(
            "{} isn\u{2019}t an issuing key. Use the issuer-key.json that brigalow-ca init made.",
            ca.issuer_key_file.display()
        )
    })?;
    let all = |paths: &[PathBuf]| paths.iter().map(|p| read(p)).collect::<Result<Vec<_>, _>>();
    let issuer = Issuer::new(backend.as_ref(), &key, all(&ca.chain)?, all(&ca.anchors)?)
        .map_err(|e| match e {
            brigalow_crypto::Error::Certificate => "The certificates in the --ca file can\u{2019}t be used. They have to be DER files. The first in chain has to be the one your root made from issuer.csr, and has to be allowed to sign certificates and CRLs.",
            _ => "Can\u{2019}t find the issuing key in the HSM. Check the token, and that issuer_key_file is the right one.",
        })?;
    let store = CaStore::connect(config.database_options(), ca.org)
        .await
        .map_err(database)?;
    let done = match command {
        Command::Issue {
            profile,
            csr,
            output,
        } => issue(&store, &issuer, &key, &ca, profile, &csr, &output).await,
        Command::Export {
            profile,
            day,
            output,
        } => recover(&store, profile, day, &output).await,
        Command::Revoke { profile, day } => revoke(&store, profile, day).await,
        Command::Crl { output } => crl(&store, &issuer, &key, &output).await,
        Command::Init { .. } => unreachable!(),
    };
    store.close().await;
    done
}
async fn issue(
    store: &CaStore,
    issuer: &Issuer<'_>,
    key: &Key,
    ca: &CaConfig,
    profile: Uuid,
    csr: &Path,
    output: &Path,
) -> Done {
    let profile = ca
        .profiles
        .iter()
        .find(|p| p.id == profile)
        .ok_or("That --profile isn\u{2019}t in the --ca file.")?;
    let unusable = "That CSR can\u{2019}t be used. It has to be a PEM file for an RSA 3072, P-256 or Ed25519 key, signed by that key.";
    let csr = x509_cert::request::CertReq::from_pem(read(csr)?).map_err(|_| unusable)?;
    let csr = csr.to_der().map_err(|_| unusable)?;
    let public = private_ca::csr_public_key(&csr).map_err(|_| unusable)?;
    let record = serde_json::to_value(profile).map_err(|_| "Can\u{2019}t use that profile.")?;
    // There's only one a day, so what can be checked without signing is checked before today's is used up.
    let now = store.clock().await.map_err(database)?;
    if !u64::try_from(now).is_ok_and(|now| issuer.outlasts_a_leaf(now)) {
        return Err("The issuing certificate isn\u{2019}t valid for the next 72 hours, which is how long this one would last. Have your root sign a new one. Today\u{2019}s hasn\u{2019}t been used up.".into());
    }
    let _folder = make_folder(output)?;
    let leaf = match store.reserve(key.id, profile.id, record, public).await {
        Ok(leaf) => leaf,
        Err(brigalow_store::Error::Forbidden) => return Err("This profile isn\u{2019}t the same as when it was first used. Put it back as it was, or give the changed one a new ID.".into()),
        Err(brigalow_store::Error::Conflict) => return Err(already(store, profile.id).await),
        // It can stop answering just after saving it.
        Err(brigalow_store::Error::Unreachable) => return Err("The database stopped answering, so today\u{2019}s certificate may or may not have been started. Nothing was signed. Run this again, and it will say if it was.".into()),
        Err(e) => return Err(database(e)),
    };
    let day = leaf.day;
    let started = |why: &str| {
        format!("{why} Today\u{2019}s certificate for this profile was started but not finished, so there can\u{2019}t be another until tomorrow, UTC. It\u{2019}s day {day} in the audit log.")
    };
    let at = u64::try_from(leaf.issued_at)
        .map_err(|_| started("The database\u{2019}s clock is wrong."))?;
    let chain = issuer
        .issue(&leaf.public_key, &leaf.serial, profile, at)
        .map_err(|e| match e {
            brigalow_crypto::Error::Certificate => started("The new certificate doesn\u{2019}t lead back to the root in anchors, so it was thrown away. Check chain and anchors in the --ca file."),
            _ => started("The HSM couldn\u{2019}t sign the certificate."),
        })?;
    store
        .finish(&leaf, chain.clone())
        .await
        .map_err(|e| match e {
            brigalow_store::Error::Conflict => started("Someone revoked it before it was finished."),
            // It can stop answering just after saving it.
            brigalow_store::Error::Unreachable => format!("The database stopped answering while the certificate was being saved. Try export with --day {day} to see if it\u{2019}s there."),
            e => started(&database(e)),
        })?;
    export(output, &chain).ok_or_else(|| format!("The certificate was issued, but couldn\u{2019}t be written to {}. Use export with --day {day} to get it. Don\u{2019}t issue another.", output.display()))?;
    Ok(format!(
        "Issued the certificate for profile {}, in {}. It\u{2019}s day {day}, and lasts 72 hours.",
        profile.id,
        output.display()
    ))
}
/// Why there can't be another today: it's finished, or something stopped it partway.
async fn already(store: &CaStore, profile: Uuid) -> String {
    let today = store.clock().await.map(|now| now.div_euclid(86_400));
    let found = match today {
        Ok(day) => store.leaf(profile, day).await.map(|leaf| (day, leaf)),
        Err(e) => Err(e),
    };
    match found {
        Ok((day, Some(leaf))) if leaf.chain.is_some() => format!("This profile has already had its certificate for today, and there\u{2019}s only one a day. To get it again, use export with --day {day}."),
        Ok((day, Some(_))) => format!("Today\u{2019}s certificate for this profile was started but isn\u{2019}t finished, and there\u{2019}s only one a day. Another issue may still be running. If not, it was interrupted, and there can\u{2019}t be another until tomorrow, UTC. It\u{2019}s day {day} in the audit log."),
        // The day changed in between.
        Ok((_, None)) => "A new day has just started, UTC. Run this again.".into(),
        Err(e) => database(e),
    }
}
async fn recover(store: &CaStore, profile: Uuid, day: i64, output: &Path) -> Done {
    let leaf = store.leaf(profile, day).await.map_err(database)?;
    let leaf = leaf.ok_or_else(|| nothing(day))?;
    let chain = leaf.chain.ok_or_else(|| format!("The certificate for day {day} was started but never finished, so there\u{2019}s nothing to export."))?;
    let _folder = make_folder(output)?;
    export(output, &chain).ok_or("Can\u{2019}t write to the output folder. Check that there\u{2019}s space, then use a new folder.")?;
    Ok(format!(
        "Exported the certificate for day {day}, in {}. {}",
        output.display(),
        match leaf.revoked_at {
            Some(_) => "It has been revoked.",
            None => "It hasn\u{2019}t been revoked.",
        }
    ))
}
fn nothing(day: i64) -> String {
    format!("Nothing was issued for that profile on day {day}. Days are counted from 1 January 1970, UTC, and issue says which day it was.")
}
async fn revoke(store: &CaStore, profile: Uuid, day: i64) -> Done {
    match store.revoke(profile, day).await {
        Ok(()) => Ok(format!("Revoked the certificate for day {day}. Computers won\u{2019}t know until you make a new CRL with crl, and publish it.")),
        // It's already revoked, or was never there. The difference matters to someone in a hurry.
        Err(brigalow_store::Error::Conflict) => match store.leaf(profile, day).await {
            Ok(Some(leaf)) if leaf.revoked_at.is_none() => Err("It wasn\u{2019}t revoked, because it was only just being issued. Run this again.".into()),
            Ok(Some(_)) => Err(format!("The certificate for day {day} was already revoked. Check that a CRL has been published since.")),
            Ok(None) => Err(nothing(day)),
            Err(e) => Err(database(e)),
        },
        Err(e) => Err(database(e)),
    }
}
async fn crl(store: &CaStore, issuer: &Issuer<'_>, key: &Key, output: &Path) -> Done {
    if output.exists() {
        return Err(format!(
            "{} already exists. Choose a new name.",
            output.display()
        ));
    }
    let again = "Run this again for a new one.";
    let intent = store.reserve_crl(key.id).await.map_err(database)?;
    let number = u64::try_from(intent.number).ok();
    let at = u64::try_from(intent.at).ok();
    let made = number
        .zip(at)
        .and_then(|(number, at)| issuer.crl(number, &intent.revoked, at).ok());
    let der = made.ok_or("Can\u{2019}t sign the CRL. Check that the issuing certificate hasn\u{2019}t expired, and that the HSM is working.")?;
    store
        .finish_crl(key.id, &intent, der.clone())
        .await
        .map_err(|e| match e {
            brigalow_store::Error::Conflict => format!("Something was revoked, or another CRL was made, while this one was being signed. {again}"),
            e => database(e),
        })?;
    write(output, &der).map_err(|_| {
        format!(
            "CRL {} was signed, but couldn\u{2019}t be written to {}. {again}",
            intent.number,
            output.display()
        )
    })?;
    Ok(format!(
        "Made CRL {}, in {}. Publish it now. It lasts at most 24 hours.",
        intent.number,
        output.display()
    ))
}
#[tokio::main]
async fn main() {
    match execute(Args::parse()).await {
        Ok(done) => eprintln!("{done}"),
        Err(why) => {
            eprintln!("{why}");
            std::process::exit(1);
        }
    }
}
