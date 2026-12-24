mod sign;
use brigalow_core::audit::{Entry, Verifier};
use std::io::{BufRead, BufReader, Read};

fn verify(
    path: &std::ffi::OsStr,
    checkpoint: Option<(&std::ffi::OsStr, &std::ffi::OsStr)>,
) -> Result<u64, String> {
    let file = std::fs::File::open(path).map_err(|_| "cannot open audit export")?;
    let mut reader = BufReader::new(file);
    let mut verifier = Verifier::default();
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
    verifier.finish().map_err(|e| e.to_string())
}

const USAGE: &str = "\
usage:
  brig sign --server <https://origin> --org <uuid> --project <uuid> --policy <id|name> --output <file> [--format raw|cms] [--ca-file <pem>] [--] <artifact>
  brig audit verify [--checkpoint <checkpoint.json> --public-key <trusted.der>] [--] <export.jsonl>
  brig --version";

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
        Ok(count) => {
            if checkpoint.is_some() {
                println!("Verified {count} audit entries and exact signed checkpoint.");
            } else {
                println!(
                    "Verified {count} audit entries (chain integrity only; no signed checkpoint)."
                );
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
