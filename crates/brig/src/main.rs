mod sign;
use brigalow_core::audit::{Entry, Verifier};
use brigalow_crypto::authenticode::Comments;
use std::io::{BufRead, BufReader, Read};

/// An audit log whose chain is whole.
struct Verified {
    count: u64,
    last: String,
    /// When the last entry was made, in seconds.
    at: u64,
    /// Whether it ends the way every download from the website does, with the entry for that download. On a busy site, a
    /// few others can come after it.
    ends_with_download: bool,
}
fn verify(
    path: &std::ffi::OsStr,
    checkpoint: Option<(&std::ffi::OsStr, &std::ffi::OsStr)>,
) -> Result<Verified, String> {
    let file = std::fs::File::open(path).map_err(|_| "cannot open audit export")?;
    let mut reader = BufReader::new(file);
    let mut verifier = Verifier::default();
    let (mut at, mut since_download) = (0, u64::MAX);
    loop {
        let mut line = Vec::new();
        let size = reader
            .by_ref()
            .take(1_048_577)
            .read_until(b'\n', &mut line)
            .map_err(|_| "cannot read audit export")?;
        if size == 0 {
            break;
        }
        let seq = verifier.count() + 1;
        if size > 1_048_576 {
            return Err(format!(
                "audit verification failed at seq {seq}: line too large"
            ));
        }
        let entry: Entry = serde_json::from_slice(&line)
            .map_err(|_| format!("audit verification failed at seq {seq}: invalid entry"))?;
        verifier.push(&entry).map_err(|e| e.to_string())?;
        at = u64::try_from(entry.at).unwrap_or_default() / 1000;
        since_download = match entry.action.as_str() {
            "audit.exported" => 0,
            _ => since_download.saturating_add(1),
        };
    }
    if let Some((checkpoint, public)) = checkpoint {
        let read = |path: &std::ffi::OsStr| -> Result<Vec<u8>, String> {
            let mut bytes = vec![];
            std::fs::File::open(path)
                .map_err(|_| "cannot open checkpoint input")?
                .take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| "cannot read checkpoint input")?;
            if bytes.len() > 65536 {
                return Err("checkpoint input too large".into());
            }
            Ok(bytes)
        };
        let signed: brigalow_core::audit::SignedCheckpoint =
            serde_json::from_slice(&read(checkpoint)?).map_err(|_| "invalid checkpoint")?;
        brigalow_crypto::audit::verify(&signed, &read(public)?)
            .map_err(|_| "checkpoint signature invalid")?;
        if !verifier.matches_checkpoint(&signed.checkpoint) {
            return Err("audit export does not match exact signed checkpoint".into());
        }
    }
    let last = verifier.last_hash().unwrap_or_default().to_owned();
    let count = verifier.finish().map_err(|e| e.to_string())?;
    Ok(Verified {
        count,
        last,
        at,
        ends_with_download: since_download <= 20,
    })
}
/// What to say about a log with no signed checkpoint, which could have been cut short.
fn about_the_end(log: &Verified) -> String {
    let made = utc(log.at);
    let count = log.count;
    let first = match log.ends_with_download {
        true => format!("It was made at {made} UTC. If that isn\u{2019}t when it was downloaded, entries are missing from the end."),
        false => format!("Warning: this stops at {made} UTC, and doesn\u{2019}t end with its own download as it should. Entries are probably missing from the end. Get a new copy, and compare."),
    };
    format!("{first}\nEntry {count} in your SIEM should have the same hash.")
}

const USAGE: &str = "\
usage:
  brig sign --server <https://origin> --org <uuid> --project <uuid> --policy <id|name> --output <file> [--format raw|cms] [--ca-file <pem>] [--request <uuid>] [--] <artifact>
  brig verify --ca-file <anchor.pem|der> [--signature <detached.p7s>] [--tsa-ca-file <tsa-anchor.pem|der>] [--timestamp <token.tst>] [--crl-file <list.crl>]... [--json] [--] <artifact>
  brig audit verify [--checkpoint <checkpoint.json> --public-key <trusted.der>] [--] <export.jsonl>
  brig --version";

const FAILED: &str = "didn\u{2019}t pass. Either it isn\u{2019}t signed, it changed after it was signed, or its certificate has expired or doesn\u{2019}t come from the certificate in --ca-file.";

/// A time as people write it, such as 2026-12-25 04:10:00.
fn utc(at: u64) -> String {
    let (days, rest) = (at / 86_400, at % 86_400);
    // Howard Hinnant's civil_from_days, for dates after 1970.
    let z = days + 719_468;
    let (era, of_era) = (z / 146_097, z % 146_097);
    let year = (of_era - of_era / 1460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year + year / 4 - year / 100);
    let m = (5 * of_year + 2) / 153;
    let day = of_year - (153 * m + 2) / 5 + 1;
    let month = if m < 10 { m + 3 } else { m - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    format!(
        "{year}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

fn verify_artifact(args: &[std::ffi::OsString]) -> Result<String, String> {
    use brigalow_core::intake::{self, Kind};
    use brigalow_crypto::{revocation, verify};

    let mut ca_file: Option<&std::ffi::OsStr> = None;
    let mut sig_file: Option<&std::ffi::OsStr> = None;
    let mut tsa_ca_file: Option<&std::ffi::OsStr> = None;
    let mut ts_file: Option<&std::ffi::OsStr> = None;
    let mut crl_files: Vec<&std::ffi::OsStr> = vec![];
    let mut as_json = false;
    let mut artifact_path: Option<&std::ffi::OsStr> = None;
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let arg = args[i].as_os_str();
        if !flags_done && arg == "--" {
            flags_done = true;
            i += 1;
            continue;
        }
        if !flags_done && arg == "--json" {
            as_json = true;
            i += 1;
            continue;
        }
        if !flags_done && arg.to_str().is_some_and(|s| s.starts_with("--")) {
            if i + 1 >= args.len() {
                return Err(USAGE.into());
            }
            match arg.to_str() {
                Some("--ca-file") if ca_file.is_none() => ca_file = Some(args[i + 1].as_os_str()),
                Some("--signature") if sig_file.is_none() => {
                    sig_file = Some(args[i + 1].as_os_str());
                }
                Some("--tsa-ca-file") if tsa_ca_file.is_none() => {
                    tsa_ca_file = Some(args[i + 1].as_os_str());
                }
                Some("--timestamp") if ts_file.is_none() => {
                    ts_file = Some(args[i + 1].as_os_str());
                }
                Some("--crl-file") if crl_files.len() < 8 => {
                    crl_files.push(args[i + 1].as_os_str());
                }
                _ => return Err(USAGE.into()),
            }
            i += 2;
        } else {
            if artifact_path.replace(arg).is_some() {
                return Err(USAGE.into());
            }
            i += 1;
        }
    }
    let ca_path = ca_file.ok_or_else(|| USAGE.to_string())?;
    let artifact_path = artifact_path.ok_or_else(|| USAGE.to_string())?;
    if ts_file.is_some() && tsa_ca_file.is_none() {
        return Err("--timestamp also needs --tsa-ca-file, the timestamp service\u{2019}s root certificate.".into());
    }

    let read_capped =
        |path: &std::ffi::OsStr, max: usize, label: &str| -> Result<Vec<u8>, String> {
            let mut buf = Vec::new();
            std::fs::File::open(path)
                .map_err(|_| format!("cannot open {label}"))?
                .take(u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1))
                .read_to_end(&mut buf)
                .map_err(|_| format!("cannot read {label}"))?;
            if buf.len() > max {
                return Err(format!("{label} exceeds size limit"));
            }
            Ok(buf)
        };

    let ca_bytes = read_capped(ca_path, 262_144, "CA file")?;
    let anchors = verify::parse_anchors(&ca_bytes)
        .map_err(|_| "invalid PEM or DER trust anchor in --ca-file".to_string())?;
    let tsa_anchors = match tsa_ca_file {
        Some(path) => {
            let bytes = read_capped(path, 262_144, "TSA CA file")?;
            Some(
                verify::parse_anchors(&bytes)
                    .map_err(|_| "invalid PEM or DER trust anchor in --tsa-ca-file".to_string())?,
            )
        }
        None => None,
    };
    let detached_timestamp = match ts_file {
        Some(path) => Some(read_capped(path, 262_144, "timestamp token")?),
        None => None,
    };
    let mut lists = vec![];
    for path in &crl_files {
        let bytes = read_capped(
            path,
            revocation::LARGEST,
            "the list of revoked certificates",
        )?;
        lists.push(revocation::List::read(&bytes).map_err(|_| {
            "what\u{2019}s in --crl-file isn\u{2019}t a complete list of revoked certificates"
                .to_string()
        })?);
    }
    let opts = verify::VerifyOptions {
        tsa_anchors: tsa_anchors.as_deref(),
        detached_timestamp: detached_timestamp.as_deref(),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| "system clock before Unix epoch".to_string())?
        .as_secs();

    let name = std::path::Path::new(artifact_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let artifact = read_capped(artifact_path, 50 * 1_048_576, "artifact")?;

    let verified = if let Some(sig_path) = sig_file {
        let sig_bytes = read_capped(sig_path, 1_048_576, "signature file")?;
        verify::verify_detached_cms_with(&artifact, &sig_bytes, &anchors, now, &opts)
            .map_err(|_| format!("This file {FAILED}"))?
    } else if intake::file_type(name).is_some() {
        match intake::kind(name) {
            Kind::Script => verify::verify_powershell_with(Comments::of(name), &artifact, &anchors, now, &opts)
                .map_err(|_| format!("This script {FAILED}"))?,
            Kind::Macros => verify::verify_office_macro_with(name, &artifact, &anchors, now, &opts)
                .map_err(|_| format!("This file\u{2019}s macros {FAILED} An older (V1 or V2) macro signature isn\u{2019}t enough."))?,
            Kind::Program => verify::verify_program_with(name, &artifact, &anchors, now, &opts)
                .map_err(|_| format!("This program {FAILED}"))?,
        }
    } else {
        return Err(
            "This type of file doesn\u{2019}t hold its own signature. Add --signature with the .p7s file that came with it."
                .into(),
        );
    };

    if !lists.is_empty() {
        use revocation::Standing;
        let lists: Vec<_> = lists.iter().collect();
        match revocation::standing(&verified.chain, &anchors, &lists, verified.valid_at, now) {
            Ok(Standing::Good) => {}
            Ok(Standing::Revoked) => {
                return Err("Its authority has revoked the certificate this was signed with. Don\u{2019}t run it, and tell your security team.".into());
            }
            _ => {
                return Err("The signature is good, but nobody can tell whether its certificate was revoked. --crl-file has to be a current list from the authority that issued the certificate. Download it again.".into());
            }
        }
    }
    let revocation = match lists.is_empty() {
        true => "This doesn\u{2019}t check whether the certificate has been revoked. Add --crl-file to check that.",
        false => "The certificate isn\u{2019}t on its authority\u{2019}s list of revoked ones.",
    };
    let macros = verified.kind == verify::VerifiedKind::OfficeMacroV3;
    if as_json {
        let payload = serde_json::json!({
            "verified": true,
            "kind": verified.kind.as_str(),
            "kind_label": verified.kind.label(),
            "subject": verified.subject,
            "issuer": verified.issuer,
            "serial_hex": verified.serial_hex,
            "cert_sha256_hex": verified.cert_sha256_hex,
            "not_after": verified.not_after,
            "algorithm": format!("{:?}", verified.algorithm),
            "hash": verified.hash.name(),
            "has_timestamp": verified.has_timestamp,
            "timestamp_verified_at": verified.timestamp_verified_at,
            "tsa_subject": verified.tsa_subject,
            "artifact_sha256": verified.artifact_sha256,
            "covers": if macros { "macros" } else { "file" },
            "revocation_checked": !lists.is_empty(),
        });
        Ok(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into()))
    } else {
        let ts_line = match (verified.timestamp_verified_at, &verified.tsa_subject) {
            (Some(at), tsa) => {
                let by = tsa.as_deref().unwrap_or("the timestamp service");
                format!("checked: signed before {} UTC, says {by}", utc(at))
            }
            (None, _) if verified.has_timestamp => {
                "there is one, but it wasn\u{2019}t checked. Add --tsa-ca-file to check it".into()
            }
            (None, _) => "none".into(),
        };
        let covers = if macros {
            "\nOnly the macros are signed. Anyone can change the rest of the document without breaking the signature."
        } else {
            ""
        };
        Ok(format!(
            "Verified {} signature\n  Subject:   {}\n  Issuer:    {}\n  Algorithm: {:?} with {}\n  Timestamp: {}\n  SHA-256:   {}{covers}\n{revocation}",
            verified.kind.label(),
            verified.subject,
            verified.issuer,
            verified.algorithm,
            verified.hash.name(),
            ts_line,
            verified.artifact_sha256
        ))
    }
}

type AuditVerifyArgs<'a> = (
    &'a std::ffi::OsStr,
    Option<(&'a std::ffi::OsStr, &'a std::ffi::OsStr)>,
);

fn parse_audit_verify(args: &[std::ffi::OsString]) -> Result<AuditVerifyArgs<'_>, ()> {
    let mut export = None;
    let mut checkpoint = None;
    let mut public_key = None;
    let mut i = 0;
    let mut flags_done = false;
    while i < args.len() {
        let arg = args[i].as_os_str();
        if !flags_done && arg == "--" {
            flags_done = true;
            i += 1;
            continue;
        }
        if !flags_done && arg.to_str().is_some_and(|s| s.starts_with("--")) {
            if i + 1 >= args.len() {
                return Err(());
            }
            match arg.to_str() {
                Some("--checkpoint") if checkpoint.is_none() => {
                    checkpoint = Some(args[i + 1].as_os_str());
                }
                Some("--public-key") if public_key.is_none() => {
                    public_key = Some(args[i + 1].as_os_str());
                }
                _ => return Err(()),
            }
            i += 2;
        } else {
            if export.replace(arg).is_some() {
                return Err(());
            }
            i += 1;
        }
    }
    let export = export.ok_or(())?;
    let pair = match (checkpoint, public_key) {
        (None, None) => None,
        (Some(c), Some(p)) => Some((c, p)),
        _ => return Err(()),
    };
    Ok((export, pair))
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--help" || args[0] == "-h") {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.first().is_some_and(|arg| arg == "sign") {
        return match sign::run(&args[1..]).await {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if args.first().is_some_and(|arg| arg == "verify") {
        if args.len() == 2 && (args[1] == "--help" || args[1] == "-h") {
            println!("{USAGE}");
            return std::process::ExitCode::SUCCESS;
        }
        return match verify_artifact(&args[1..]) {
            Ok(msg) => {
                println!("{msg}");
                std::process::ExitCode::SUCCESS
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::ExitCode::FAILURE
            }
        };
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("brig {}", env!("CARGO_PKG_VERSION"));
        return std::process::ExitCode::SUCCESS;
    }
    if args.first().is_some_and(|a| a == "audit")
        && ((args.len() == 2 && (args[1] == "--help" || args[1] == "-h"))
            || (args.len() == 3 && args[1] == "verify" && (args[2] == "--help" || args[2] == "-h")))
    {
        println!("{USAGE}");
        return std::process::ExitCode::SUCCESS;
    }
    if args.len() < 3 || args[0] != "audit" || args[1] != "verify" {
        eprintln!("{USAGE}");
        return std::process::ExitCode::FAILURE;
    }
    let Ok((export, checkpoint)) = parse_audit_verify(&args[2..]) else {
        eprintln!("{USAGE}");
        return std::process::ExitCode::FAILURE;
    };
    match verify(export, checkpoint) {
        Ok(log) => {
            let (count, last) = (log.count, &log.last);
            if checkpoint.is_some() {
                println!("Verified {count} audit entries and exact signed checkpoint.");
            } else {
                println!(
                    "Verified {count} audit entries (chain integrity only; no signed checkpoint)."
                );
            }
            println!("Last entry: {count}\nIts hash:   {last}");
            if checkpoint.is_none() {
                println!("{}", about_the_end(&log));
            }
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::{OsStr, OsString};

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_log_that_was_cut_short_doesnt_look_whole() {
        let log = |ends_with_download| Verified {
            count: 85,
            last: "aa".into(),
            at: 1_798_161_000,
            ends_with_download,
        };
        let whole = about_the_end(&log(true));
        assert!(whole.contains("made at 2026-12-25 01:10:00 UTC") && !whole.contains("Warning"));
        let cut = about_the_end(&log(false));
        assert!(cut.starts_with("Warning") && cut.contains("stops at 2026-12-25 01:10:00 UTC"));
        for said in [whole, cut] {
            assert!(said.ends_with("Entry 85 in your SIEM should have the same hash."));
        }
    }
    #[test]
    fn times_are_shown_as_dates() {
        assert_eq!(super::utc(0), "1970-01-01 00:00:00");
        assert_eq!(super::utc(951_827_696), "2000-02-29 12:34:56");
        assert_eq!(super::utc(1_798_161_000), "2026-12-25 01:10:00");
    }
    #[test]
    fn parse_audit_verify_accepts_flexible_flag_order_and_double_dash() {
        let a = os(&["export.jsonl"]);
        assert_eq!(
            parse_audit_verify(&a),
            Ok((OsStr::new("export.jsonl"), None))
        );

        let b = os(&[
            "export.jsonl",
            "--checkpoint",
            "c.json",
            "--public-key",
            "k.der",
        ]);
        assert_eq!(
            parse_audit_verify(&b),
            Ok((
                OsStr::new("export.jsonl"),
                Some((OsStr::new("c.json"), OsStr::new("k.der")))
            ))
        );

        let c = os(&[
            "--public-key",
            "k.der",
            "--checkpoint",
            "c.json",
            "--",
            "--weird.jsonl",
        ]);
        assert_eq!(
            parse_audit_verify(&c),
            Ok((
                OsStr::new("--weird.jsonl"),
                Some((OsStr::new("c.json"), OsStr::new("k.der")))
            ))
        );

        // Missing pair, unknown flags, duplicate flags, or extra positionals are rejected.
        assert!(parse_audit_verify(&os(&["export.jsonl", "--checkpoint", "c.json"])).is_err());
        assert!(parse_audit_verify(&os(&["export.jsonl", "--unknown", "x"])).is_err());
        assert!(parse_audit_verify(&os(&[
            "export.jsonl",
            "--checkpoint",
            "a.json",
            "--checkpoint",
            "b.json",
            "--public-key",
            "k.der",
        ]))
        .is_err());
        assert!(parse_audit_verify(&os(&["a.jsonl", "b.jsonl"])).is_err());
        assert!(parse_audit_verify(&os(&[])).is_err());
    }
}
